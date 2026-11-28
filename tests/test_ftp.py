import asyncio
import re

from dwarf_relay import ftp

FILE = b"SIMPLE  =                    T" * 1000  # a few kB, like the start of a FITS file


class FakeScope:
    """Just enough of the scope's vsFTPd: a control channel and one passive data port per PASV/EPSV."""

    def __init__(self):
        self.received: list[bytes] = []
        self.uploaded = b""
        self.data_peers: list = []
        self._data = None  # the open passive server
        self._data_conn: asyncio.Future | None = None

    async def _open_data(self):
        loop = asyncio.get_running_loop()
        self._data_conn = loop.create_future()

        async def accept(reader, writer):
            self.data_peers.append(writer.get_extra_info("peername"))
            if not self._data_conn.done():
                self._data_conn.set_result((reader, writer))
        self._data = await asyncio.start_server(accept, "127.0.0.1", 0)
        self.last_data_port = self._data.sockets[0].getsockname()[1]
        return self.last_data_port

    async def handle(self, reader, writer):
        writer.write(b"220 (vsFTPd 3.0.5)\r\n")
        await writer.drain()
        while line := await reader.readline():
            self.received.append(line)
            word = line.split()[0].upper() if line.strip() else b""
            if word == b"PASV":
                p = await self._open_data()
                reply = b"227 Entering Passive Mode (127,0,0,1,%d,%d).\r\n" % (p // 256, p % 256)
            elif word == b"EPSV":
                reply = b"229 Entering Extended Passive Mode (|||%d|)\r\n" % await self._open_data()
            elif word in (b"RETR", b"STOR"):
                writer.write(b"150 Opening BINARY mode data connection.\r\n")
                await writer.drain()
                data_reader, data_writer = await asyncio.wait_for(self._data_conn, 3)
                if word == b"RETR":
                    data_writer.write(FILE)
                    await data_writer.drain()
                else:
                    self.uploaded = await data_reader.read()
                data_writer.close()
                self._data.close()
                reply = b"226 Transfer complete.\r\n"
            elif word == b"FEAT":
                reply = b"211-Features:\r\n EPSV\r\n PASV\r\n211 End\r\n"
            elif word == b"QUIT":
                writer.write(b"221 Goodbye.\r\n")
                await writer.drain()
                break
            else:
                reply = {b"USER": b"331 Please specify the password.\r\n", b"PASS": b"230 Login successful.\r\n",
                         b"PORT": b"200 PORT command successful.\r\n", b"TYPE": b"200 Switching to Binary mode.\r\n"}.get(word, b"500 Unknown command.\r\n")
            writer.write(reply)
            await writer.drain()
        writer.close()


class Events:
    def __init__(self):
        self.items: list[dict] = []

    def write(self, **event):
        self.items.append(event)


class Session:
    """A client talking to a relay in front of a fake scope, everything on 127.0.0.1."""

    async def __aenter__(self):
        self.scope = FakeScope()
        self.scope_server = await asyncio.start_server(self.scope.handle, "127.0.0.1", 0)
        self.events = Events()
        self.relay = ftp.FtpRelay("127.0.0.1", log=self.events,
                                  upstream_port=self.scope_server.sockets[0].getsockname()[1])
        self.relay_server = await self.relay.serve("127.0.0.1", 0)
        self.relay_port = self.relay_server.sockets[0].getsockname()[1]
        self.reader, self.writer = await asyncio.open_connection("127.0.0.1", self.relay_port)
        self.greeting = await self.reply()
        return self

    async def __aexit__(self, *exc):
        self.writer.close()
        self.relay_server.close()
        self.scope_server.close()

    async def reply(self) -> bytes:
        return await asyncio.wait_for(self.reader.readline(), 3)

    async def send(self, line: bytes) -> bytes:
        self.writer.write(line)
        await self.writer.drain()
        return await self.reply()


def data_port(reply: bytes) -> tuple[str, int]:
    if reply.startswith(b"227"):
        n = [int(x) for x in re.search(rb"\((\d+),(\d+),(\d+),(\d+),(\d+),(\d+)\)", reply).groups()]
        return ".".join(map(str, n[:4])), n[4] * 256 + n[5]
    return "127.0.0.1", int(re.search(rb"\|\|\|(\d+)\|", reply).group(1))


async def retrieve(s: Session, mode: bytes) -> tuple[bytes, bytes]:
    reply = await s.send(mode)
    host, port = data_port(reply)
    data_reader, data_writer = await asyncio.open_connection(host, port)
    s.writer.write(b"RETR /Astronomy/x.fits\r\n")
    await s.writer.drain()
    assert (await s.reply()).startswith(b"150")
    body = await asyncio.wait_for(data_reader.read(), 3)
    data_writer.close()
    assert (await s.reply()).startswith(b"226")
    return reply, body


def test_pasv_reply_points_at_the_relay_and_the_file_comes_through():
    async def run():
        async with Session() as s:
            await s.send(b"USER Anonymous\r\n")
            await s.send(b"PASS \r\n")
            reply, body = await retrieve(s, b"PASV\r\n")
            host, port = data_port(reply)
            assert host == "127.0.0.1" and port != s.scope.last_data_port
            assert body == FILE
            # The scope sees the data connection from the relay, as vsFTPd requires (same address as control).
            assert s.scope.data_peers and s.relay.transfers == 1
    asyncio.run(run())


def test_epsv_reply_points_at_a_relay_port_and_the_file_comes_through():
    async def run():
        async with Session() as s:
            reply, body = await retrieve(s, b"EPSV\r\n")
            assert reply.startswith(b"229") and body == FILE
            assert b"EPSV\r\n" in s.scope.received  # EPSV now reaches the scope
    asyncio.run(run())


def test_upload_goes_through_the_data_link():
    async def run():
        async with Session() as s:
            host, port = data_port(await s.send(b"PASV\r\n"))
            data_reader, data_writer = await asyncio.open_connection(host, port)
            s.writer.write(b"STOR up.bin\r\n")
            await s.writer.drain()
            assert (await s.reply()).startswith(b"150")
            data_writer.write(b"payload")
            await data_writer.drain()
            data_writer.write_eof()
            assert (await s.reply()).startswith(b"226")
            data_writer.close()
            assert s.scope.uploaded == b"payload"
    asyncio.run(run())


def test_multiline_replies_and_other_commands_pass_unchanged():
    async def run():
        async with Session() as s:
            assert s.greeting == b"220 (vsFTPd 3.0.5)\r\n"
            lines = [await s.send(b"FEAT\r\n")] + [await s.reply() for _ in range(3)]
            assert lines == [b"211-Features:\r\n", b" EPSV\r\n", b" PASV\r\n", b"211 End\r\n"]
            assert await s.send(b"PORT 127,0,0,1,4,1\r\n") == b"200 PORT command successful.\r\n"
            assert await s.send(b"QUIT\r\n") == b"221 Goodbye.\r\n"
            assert s.scope.received == [b"FEAT\r\n", b"PORT 127,0,0,1,4,1\r\n", b"QUIT\r\n"]
    asyncio.run(run())


def test_password_stays_out_of_the_log():
    async def run():
        async with Session() as s:
            await s.send(b"USER Anonymous\r\n")
            await s.send(b"PASS secret\r\n")
            return s.events.items
    items = asyncio.run(run())
    assert [e["line"] for e in items if e["event"] == "ftp_command"] == ["USER Anonymous", "PASS ***"]
    assert "secret" not in repr(items)


def test_unreachable_scope_gets_421():
    async def run():
        probe = await asyncio.start_server(lambda r, w: None, "127.0.0.1", 0)
        dead_port = probe.sockets[0].getsockname()[1]
        probe.close()
        await probe.wait_closed()
        relay = ftp.FtpRelay("127.0.0.1", upstream_port=dead_port)
        server = await relay.serve("127.0.0.1", 0)
        reader, writer = await asyncio.open_connection("127.0.0.1", server.sockets[0].getsockname()[1])
        line = await asyncio.wait_for(reader.readline(), 3)
        writer.close()
        server.close()
        return line
    assert asyncio.run(run()) == ftp.UNREACHABLE


def test_settings():
    assert not ftp.enabled({})
    assert ftp.enabled({"DWARF3_FTP": "on"}) and ftp.enabled({"DWARF3_FTP": "1"})
    assert not ftp.enabled({"DWARF3_FTP": "off"})
    assert ftp.port({}) == 21 and ftp.port({"DWARF3_FTP_PORT": "2121"}) == 2121
    assert ftp.pasv_ports({}) is None
    assert ftp.pasv_ports({"DWARF3_FTP_PASV_PORTS": "50000-50002"}) == range(50000, 50003)


def test_reply_parsing():
    assert ftp.PASV_REPLY.match(b"227 Entering Passive Mode (192,168,7,81,178,115).\r\n").groups() == \
        (b"192", b"168", b"7", b"81", b"178", b"115")
    assert ftp.EPSV_REPLY.match(b"229 Entering Extended Passive Mode (|||32667|)\r\n").group(2) == b"32667"
    assert ftp.pasv_reply("192.168.3.8", 45683) == b"227 Entering Passive Mode (192,168,3,8,178,115).\r\n"
    assert ftp.command(b"epsv ALL\r\n") == "EPSV" and ftp.loggable(b"PASS x\r\n") == "PASS ***"
