import asyncio

from dwarf_relay import ftp

SCOPE_PASV = b"227 Entering Passive Mode (192,168,7,81,151,5).\r\n"


class FakeScope:
    """Just enough of the scope's vsFTPd: replies to each line and records what reached it."""

    def __init__(self):
        self.received: list[bytes] = []

    async def handle(self, reader, writer):
        writer.write(b"220 (vsFTPd 3.0.5)\r\n")
        await writer.drain()
        replies = {b"USER": b"331 Please specify the password.\r\n", b"PASS": b"230 Login successful.\r\n",
                   b"EPSV": b"229 Entering Extended Passive Mode (|||32667|)\r\n", b"PASV": SCOPE_PASV,
                   b"NOOP": b"200 NOOP ok.\r\n"}
        while line := await reader.readline():
            self.received.append(line)
            word = line.split()[0].upper() if line.strip() else b""
            if word == b"QUIT":
                writer.write(b"221 Goodbye.\r\n")
                await writer.drain()
                break
            writer.write(replies.get(word, b"500 Unknown command.\r\n"))
            await writer.drain()
        writer.close()


class Events:
    def __init__(self):
        self.items: list[dict] = []

    def write(self, **event):
        self.items.append(event)


async def session(lines: list[bytes], upstream_port: int | None = None, log=None):
    """Run the lines through a relay in front of a fake scope. Returns (replies, scope, relay)."""
    scope = FakeScope()
    scope_server = await asyncio.start_server(scope.handle, "127.0.0.1", 0)
    port = upstream_port or scope_server.sockets[0].getsockname()[1]
    relay = ftp.FtpRelay("127.0.0.1", log=log, upstream_port=port)
    relay_server = await relay.serve("127.0.0.1", 0)
    reader, writer = await asyncio.open_connection("127.0.0.1", relay_server.sockets[0].getsockname()[1])
    replies = [await asyncio.wait_for(reader.readline(), 2)]
    for line in lines:
        writer.write(line)
        await writer.drain()
        replies.append(await asyncio.wait_for(reader.readline(), 2))
    writer.close()
    relay_server.close()
    scope_server.close()
    return replies, scope, relay


def test_epsv_and_eprt_are_refused_by_the_relay_and_never_reach_the_scope():
    replies, scope, relay = asyncio.run(session([b"USER Anonymous\r\n", b"PASS \r\n", b"EPSV\r\n",
                                                 b"eprt |1|10.0.0.1|5000|\r\n", b"PASV\r\n"]))
    assert replies[0].startswith(b"220")
    assert replies[3] == ftp.REFUSAL and replies[4] == ftp.REFUSAL
    assert replies[5] == SCOPE_PASV  # the scope's own address, unchanged, so data goes straight to it
    assert [l.split()[0].upper() for l in scope.received] == [b"USER", b"PASS", b"PASV"]
    assert relay.refused == 2


def test_other_commands_pass_through_unchanged():
    replies, scope, _ = asyncio.run(session([b"NOOP\r\n", b"SIZE /Astronomy\r\n", b"QUIT\r\n"]))
    assert scope.received == [b"NOOP\r\n", b"SIZE /Astronomy\r\n", b"QUIT\r\n"]
    assert replies[1:] == [b"200 NOOP ok.\r\n", b"500 Unknown command.\r\n", b"221 Goodbye.\r\n"]


def test_password_stays_out_of_the_log():
    events = Events()
    asyncio.run(session([b"USER Anonymous\r\n", b"PASS secret\r\n", b"EPSV\r\n"], log=events))
    lines = [e.get("line") for e in events.items if e["event"] == "ftp_command"]
    assert lines == ["USER Anonymous", "PASS ***"]
    assert {"event": "ftp_refused", "conn": 1, "command": "EPSV"} in events.items
    assert "secret" not in repr(events.items)


def test_unreachable_scope_gets_421():
    async def run():
        # A port that was just free: nothing listens there.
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


def test_off_by_default_and_switches():
    assert not ftp.enabled({})
    assert ftp.enabled({"DWARF3_FTP": "on"}) and ftp.enabled({"DWARF3_FTP": "1"})
    assert not ftp.enabled({"DWARF3_FTP": "off"})
    assert ftp.port({}) == 21 and ftp.port({"DWARF3_FTP_PORT": "2121"}) == 2121


def test_command_word_parsing():
    assert ftp.command(b"epsv ALL\r\n") == "EPSV"
    assert ftp.command(b"  RETR /Astronomy/x.fits\r\n") == "RETR"
    assert ftp.loggable(b"PASS hunter2\r\n") == "PASS ***"
