"""FTP passthrough to the scope's file store. Off unless DWARF3_FTP=on.

Tools that import files over FTP can then use the relay's address for both control and files.

The relay carries the control channel (port 21) and the passive data connections. It rewrites the
scope's PASV (227) and EPSV (229) replies so that they point at a port on the relay, which the relay
forwards to the scope's data port. FTP clients refuse a data address that differs from the control
address (basic-ftp, Python's ftplib), so the data has to come through the relay too.
Active mode (PORT, EPRT) passes through unchanged: the scope connects to the client itself.

DWARF3_FTP_PASV_PORTS=50000-50100 limits the relay's data ports to a range, for a firewall.
By default the system picks a free port.
"""
import asyncio
import itertools
import os
import re

FTP_PORT = 21
UNREACHABLE = b"421 Scope not reachable, try again later.\r\n"
SECRET_COMMANDS = frozenset({"PASS", "ACCT"})
MAX_LINE = 8192
CONNECT_TIMEOUT_S = 10.0
DATA_ACCEPT_TIMEOUT_S = 60.0
PASV_REPLY = re.compile(rb"^227 .*?\(?(\d+),(\d+),(\d+),(\d+),(\d+),(\d+)\)?")
EPSV_REPLY = re.compile(rb"^229 .*?\((.)\1\1(\d+)\1\)")


def enabled(env=os.environ) -> bool:
    return env.get("DWARF3_FTP", "off").strip().lower() in ("on", "1", "true", "yes")


def port(env=os.environ) -> int:
    return int(env.get("DWARF3_FTP_PORT", FTP_PORT))


def pasv_ports(env=os.environ) -> range | None:
    value = env.get("DWARF3_FTP_PASV_PORTS", "").strip()
    if not value:
        return None
    low, _, high = value.partition("-")
    return range(int(low), int(high or low) + 1)


def command(line: bytes) -> str:
    """The command word of a control line, upper case."""
    return line.strip().split(b" ", 1)[0].decode("ascii", "replace").upper()


def loggable(line: bytes) -> str:
    """The line for the log, with passwords removed."""
    text = line.rstrip(b"\r\n").decode("utf-8", "replace")
    return command(line) + " ***" if command(line) in SECRET_COMMANDS else text


def pasv_reply(host: str, data_port: int) -> bytes:
    return b"227 Entering Passive Mode (%s,%d,%d).\r\n" % (
        host.replace(".", ",").encode(), data_port // 256, data_port % 256)


def epsv_reply(data_port: int) -> bytes:
    return b"229 Entering Extended Passive Mode (|||%d|)\r\n" % data_port


async def _pipe(reader, writer) -> None:
    try:
        while chunk := await reader.read(65536):
            writer.write(chunk)
            await writer.drain()
        if writer.can_write_eof():
            writer.write_eof()
    except (ConnectionError, OSError):
        pass


async def _close(writer) -> None:
    try:
        writer.close()
        await writer.wait_closed()
    except (ConnectionError, OSError):
        pass


class DataLink:
    """One passive data connection: a port on the relay, forwarded to the scope's data port."""

    def __init__(self, scope_host: str, scope_port: int):
        self.scope_host, self.scope_port = scope_host, scope_port
        self.server: asyncio.AbstractServer | None = None
        self.task: asyncio.Task | None = None
        self.used = False

    async def open(self, host: str, ports: range | None) -> int:
        for candidate in (ports or [0]):
            try:
                self.server = await asyncio.start_server(self._accept, host, candidate)
                break
            except OSError:
                continue
        else:
            raise OSError("no free FTP data port in DWARF3_FTP_PASV_PORTS")
        self.task = asyncio.create_task(self._expire())
        return self.server.sockets[0].getsockname()[1]

    async def _expire(self) -> None:
        await asyncio.sleep(DATA_ACCEPT_TIMEOUT_S)
        if not self.used:
            self.close()

    async def _accept(self, reader, writer) -> None:
        if self.used:  # one transfer per PASV, as the scope does
            await _close(writer)
            return
        self.used = True
        self.server.close()
        try:
            up_reader, up_writer = await asyncio.wait_for(
                asyncio.open_connection(self.scope_host, self.scope_port), CONNECT_TIMEOUT_S)
        except (OSError, asyncio.TimeoutError):
            await _close(writer)
            return
        await asyncio.gather(_pipe(reader, up_writer), _pipe(up_reader, writer))
        await _close(up_writer)
        await _close(writer)

    def close(self) -> None:
        if self.server is not None:
            self.server.close()
        if self.task is not None and not self.task.done() and self.task is not asyncio.current_task():
            self.task.cancel()


class FtpRelay:
    def __init__(self, upstream: str, log=None, upstream_port: int = FTP_PORT, data_ports: range | None = None):
        self.upstream = upstream
        self.upstream_port = upstream_port
        self.data_ports = data_ports
        self.log = log
        self.transfers = 0
        self._ids = itertools.count(1)

    def _write_log(self, **event) -> None:
        if self.log is not None:
            self.log.write(**event)

    async def serve(self, host: str, listen_port: int = FTP_PORT):
        return await asyncio.start_server(self.handle, host, listen_port, limit=MAX_LINE)

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        conn = next(self._ids)
        self._write_log(event="ftp_open", conn=conn, peer=str(writer.get_extra_info("peername")))
        try:
            up_reader, up_writer = await asyncio.wait_for(
                asyncio.open_connection(self.upstream, self.upstream_port, limit=MAX_LINE), CONNECT_TIMEOUT_S)
        except (OSError, asyncio.TimeoutError) as exc:
            self._write_log(event="ftp_upstream_failed", conn=conn, error=str(exc) or type(exc).__name__)
            writer.write(UNREACHABLE)
            await _close(writer)
            return
        # The relay's own address as the client sees it: data connections must come back here.
        local_host = writer.get_extra_info("sockname")[0]
        links: list[DataLink] = []
        tasks = [asyncio.create_task(self._from_client(conn, reader, up_writer)),
                 asyncio.create_task(self._from_scope(conn, up_reader, writer, local_host, links))]
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        await _close(up_writer)
        await _close(writer)
        for link in links:
            if not link.used:
                link.close()
        self._write_log(event="ftp_end", conn=conn)

    async def _from_client(self, conn, reader, up_writer) -> None:
        while True:
            try:
                line = await reader.readuntil(b"\n")
            except asyncio.IncompleteReadError as exc:
                if exc.partial:
                    up_writer.write(exc.partial)
                    await up_writer.drain()
                return
            except (asyncio.LimitOverrunError, ConnectionError):
                return  # no FTP control line is this long
            self._write_log(event="ftp_command", conn=conn, line=loggable(line))
            up_writer.write(line)
            await up_writer.drain()

    async def _from_scope(self, conn, up_reader, writer, local_host: str, links: list) -> None:
        while True:
            try:
                line = await up_reader.readuntil(b"\n")
            except asyncio.IncompleteReadError as exc:
                if exc.partial:
                    writer.write(exc.partial)
                    await writer.drain()
                return
            except (asyncio.LimitOverrunError, ConnectionError):
                return
            line = await self._rewrite(conn, line, local_host, links)
            writer.write(line)
            await writer.drain()

    async def _rewrite(self, conn, line: bytes, local_host: str, links: list) -> bytes:
        """Point a passive-mode reply at a relay port that forwards to the scope's data port."""
        pasv, epsv = PASV_REPLY.match(line), EPSV_REPLY.match(line)
        if not (pasv or epsv):
            return line
        if pasv:
            nums = [int(g) for g in pasv.groups()]
            scope_host, scope_port = ".".join(map(str, nums[:4])), nums[4] * 256 + nums[5]
        else:
            scope_host, scope_port = self.upstream, int(epsv.group(2))
        for old in links:
            if not old.used:
                old.close()
        link = DataLink(scope_host, scope_port)
        try:
            relay_port = await link.open(local_host, self.data_ports)
        except OSError as exc:
            self._write_log(event="ftp_data_failed", conn=conn, error=str(exc))
            return b"425 Can't open data connection.\r\n"
        links.append(link)
        self.transfers += 1
        self._write_log(event="ftp_data", conn=conn, mode="pasv" if pasv else "epsv",
                        scope_port=scope_port, relay_port=relay_port)
        return pasv_reply(local_host, relay_port) if pasv else epsv_reply(relay_port)
