"""FTP passthrough to the scope's file store. Off unless DWARF3_FTP=on.

Tools that import files over FTP can then use the relay's address for both control and files.

The relay carries only the control channel (port 21). It refuses EPSV and EPRT itself, so the client
falls back to PASV. The scope answers PASV with its own address, so the data connections go straight
to the scope. The client must be able to reach the scope directly.

FTP clients wait for each reply before the next command. A client that pipelines commands
could see the relay's refusal out of order.
"""
import asyncio
import itertools
import os

FTP_PORT = 21
# Extended passive and active modes. Their data connection would go to the relay's address, where nothing listens.
REFUSED = frozenset({"EPSV", "EPRT"})
REFUSAL = b"502 Command not implemented.\r\n"
UNREACHABLE = b"421 Scope not reachable, try again later.\r\n"
SECRET_COMMANDS = frozenset({"PASS", "ACCT"})
MAX_LINE = 8192
CONNECT_TIMEOUT_S = 10.0


def enabled(env=os.environ) -> bool:
    return env.get("DWARF3_FTP", "off").strip().lower() in ("on", "1", "true", "yes")


def port(env=os.environ) -> int:
    return int(env.get("DWARF3_FTP_PORT", FTP_PORT))


def command(line: bytes) -> str:
    """The command word of a control line, upper case."""
    return line.strip().split(b" ", 1)[0].decode("ascii", "replace").upper()


def loggable(line: bytes) -> str:
    """The line for the log, with passwords removed."""
    text = line.rstrip(b"\r\n").decode("utf-8", "replace")
    return command(line) + " ***" if command(line) in SECRET_COMMANDS else text


class FtpRelay:
    def __init__(self, upstream: str, log=None, upstream_port: int = FTP_PORT):
        self.upstream = upstream
        self.upstream_port = upstream_port
        self.log = log
        self.refused = 0
        self._ids = itertools.count(1)

    def _write_log(self, **event) -> None:
        if self.log is not None:
            self.log.write(**event)

    async def serve(self, host: str, listen_port: int = FTP_PORT):
        return await asyncio.start_server(self.handle, host, listen_port, limit=MAX_LINE)

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        conn = next(self._ids)
        peer = writer.get_extra_info("peername")
        self._write_log(event="ftp_open", conn=conn, peer=str(peer))
        try:
            up_reader, up_writer = await asyncio.wait_for(
                asyncio.open_connection(self.upstream, self.upstream_port, limit=MAX_LINE), CONNECT_TIMEOUT_S)
        except (OSError, asyncio.TimeoutError) as exc:
            self._write_log(event="ftp_upstream_failed", conn=conn, error=str(exc) or type(exc).__name__)
            writer.write(UNREACHABLE)
            await self._close(writer)
            return
        tasks = [asyncio.create_task(self._from_client(conn, reader, writer, up_writer)),
                 asyncio.create_task(self._from_scope(up_reader, writer))]
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        await self._close(up_writer)
        await self._close(writer)
        self._write_log(event="ftp_end", conn=conn)

    async def _from_client(self, conn, reader, writer, up_writer) -> None:
        while True:
            try:
                line = await reader.readuntil(b"\n")
            except asyncio.IncompleteReadError as exc:
                if exc.partial:
                    up_writer.write(exc.partial)
                    await up_writer.drain()
                return
            except asyncio.LimitOverrunError:
                return  # not FTP: no control line is this long
            except ConnectionError:
                return
            if command(line) in REFUSED:
                self.refused += 1
                self._write_log(event="ftp_refused", conn=conn, command=command(line))
                writer.write(REFUSAL)
                await writer.drain()
                continue
            self._write_log(event="ftp_command", conn=conn, line=loggable(line))
            up_writer.write(line)
            await up_writer.drain()

    async def _from_scope(self, up_reader, writer) -> None:
        try:
            while chunk := await up_reader.read(65536):
                writer.write(chunk)
                await writer.drain()
        except ConnectionError:
            return

    @staticmethod
    async def _close(writer) -> None:
        try:
            writer.close()
            await writer.wait_closed()
        except (ConnectionError, OSError):
            pass
