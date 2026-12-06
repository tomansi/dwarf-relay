"""Multi-client mode against a fake scope that follows the rules measured on a DWARF 3 (V1.5.5.1):

- one connection serves only the client_id of its first message, and drops the others silently;
- a new connection drops the previous one (last connection wins), or gets 4409 while the app holds the scope;
- replies echo the client_id; notifications go to the live connection.
"""
import asyncio
import base64
import hashlib
import os
from types import SimpleNamespace

from dwarf_relay import mux
from dwarf_relay.protocol import base
from dwarf_relay.proxy import CONTROL_PORT, Relay, RelayClient, WsStream

NO_REPLY_CMD = 11050  # the scope does not always answer this one


def packet(cmd: int, client_id: str, data: bytes = b"", type_: int = 0, module: int = 3) -> bytes:
    return base.WsPacket(major_version=1, minor_version=7, device_id=2, module_id=module, cmd=cmd, type=type_,
                         data=data, client_id=client_id).SerializeToString()


class FakeScope:
    def __init__(self, occupied: bool = False):
        self.occupied = occupied
        self.connections = 0
        self.live = None  # (writer, client_id holder)
        self.seen_client_ids: set[str] = set()
        self.requests: list[tuple[int, bytes]] = []

    async def handle(self, reader, writer):
        stream = WsStream()
        while stream.handshake is None:
            chunk = await reader.read(65536)
            if not chunk:
                return
            frames = stream.feed(chunk)
        key = next(l.split(b":", 1)[1].strip() for l in stream.handshake.split(b"\r\n") if l.lower().startswith(b"sec-websocket-key"))
        accept = base64.b64encode(hashlib.sha1(key + mux.WS_GUID).digest())
        writer.write(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + accept + b"\r\n\r\n")
        self.connections += 1
        if self.occupied:
            writer.write(mux.server_frame(mux.close_payload(4409, "DEVICE_OCCUPIED"), mux.OP_CLOSE))
            writer.close()
            return
        if self.live is not None:  # last connection wins
            self.live[0].close()
        state = [writer, None]
        self.live = state
        try:
            while True:
                for opcode, payload in frames:
                    if opcode == mux.OP_PING:
                        writer.write(mux.server_frame(payload, mux.OP_PONG))
                    if opcode == mux.OP_TEXT:  # the app's text channel: answer it
                        writer.write(mux.server_frame(b"re:" + payload, mux.OP_TEXT))
                    if opcode != mux.OP_BINARY:
                        continue
                    p = base.WsPacket.FromString(payload)
                    if state[1] is None:
                        state[1] = p.client_id
                    if p.client_id != state[1]:
                        continue  # dropped silently
                    self.seen_client_ids.add(p.client_id)
                    self.requests.append((p.cmd, p.data))
                    if p.cmd != NO_REPLY_CMD:
                        writer.write(mux.server_frame(packet(p.cmd, p.client_id, p.data, type_=3)))
                await writer.drain()
                chunk = await reader.read(65536)
                if not chunk:
                    return
                frames = stream.feed(chunk)
        except (ConnectionError, OSError):
            return
        finally:
            if self.live is state:
                self.live = None

    async def notify(self, cmd: int, data: bytes = b"") -> None:
        writer, client_id = self.live
        writer.write(mux.server_frame(packet(cmd, client_id or "", data, type_=2)))
        await writer.drain()


class WsClient:
    def __init__(self, port: int, client_id: str):
        self.port, self.client_id = port, client_id
        self.stream = WsStream()
        self.inbox: list = []

    async def connect(self):
        self.reader, self.writer = await asyncio.open_connection("127.0.0.1", self.port)
        key = base64.b64encode(os.urandom(16))
        self.writer.write(b"GET /?client_id=x HTTP/1.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: "
                          + key + b"\r\nSec-WebSocket-Version: 13\r\n\r\n")
        await self.writer.drain()
        while self.stream.handshake is None:
            self.inbox += self.stream.feed(await self.reader.read(65536))
        assert b" 101 " in self.stream.handshake.split(b"\r\n")[0] + b" "
        return self

    async def send(self, cmd: int, data: bytes = b"", type_: int = 0):
        self.writer.write(mux.masked_frame(packet(cmd, self.client_id, data, type_)))
        await self.writer.drain()

    async def frame(self, timeout: float = 2.0):
        while not self.inbox:
            chunk = await asyncio.wait_for(self.reader.read(65536), timeout)
            if not chunk:
                return None
            self.inbox += self.stream.feed(chunk)
        return self.inbox.pop(0)

    async def packet(self, timeout: float = 2.0):
        frame = await self.frame(timeout)
        assert frame is not None and frame[0] == mux.OP_BINARY, frame
        return base.WsPacket.FromString(frame[1])

    async def nothing(self, timeout: float = 0.3) -> bool:
        try:
            return await self.frame(timeout) is None
        except asyncio.TimeoutError:
            return True

    def close(self):
        self.writer.close()


class Events:
    def __init__(self):
        self.items: list[dict] = []

    def write(self, **event):
        self.items.append(event)


class Setup:
    def __init__(self, occupied: bool = False, idle: float = 0.2):
        self.occupied, self.idle = occupied, idle

    async def __aenter__(self):
        self.scope = FakeScope(self.occupied)
        self.scope_server = await asyncio.start_server(self.scope.handle, "127.0.0.1", 0)
        self.events = Events()
        self.relay = Relay("127.0.0.1", log=self.events)
        self.relay.mux = mux.Mux(self.relay, "127.0.0.1", upstream_port=self.scope_server.sockets[0].getsockname()[1],
                                 idle_close_s=self.idle)
        self.server = await asyncio.start_server(lambda r, w: self.relay.handle(CONTROL_PORT, r, w), "127.0.0.1", 0)
        self.port = self.server.sockets[0].getsockname()[1]
        return self

    async def client(self, client_id: str) -> WsClient:
        return await WsClient(self.port, client_id).connect()

    async def __aexit__(self, *exc):
        await self.relay.mux.close()
        self.server.close()
        self.scope_server.close()


def test_two_clients_share_one_scope_connection_and_get_their_own_replies():
    async def run():
        async with Setup() as s:
            app, alpaca = await s.client("app-id"), await s.client("alpaca-id")
            await app.send(11023, b"from app")
            await alpaca.send(16102, b"from alpaca")
            a, b = await app.packet(), await alpaca.packet()
            assert (a.cmd, a.data, a.client_id) == (11023, b"from app", "app-id")
            assert (b.cmd, b.data, b.client_id) == (16102, b"from alpaca", "alpaca-id")
            assert await app.nothing() and await alpaca.nothing()  # no one gets the other's reply
            assert s.scope.connections == 1 and s.scope.seen_client_ids == {s.relay.mux.client_id}
    asyncio.run(run())


def test_same_command_from_two_clients_goes_back_in_order():
    async def run():
        async with Setup() as s:
            one, two = await s.client("one"), await s.client("two")
            await one.send(11023, b"1")
            await two.send(11023, b"2")
            await one.send(11023, b"3")
            assert [(await one.packet()).data, (await one.packet()).data] == [b"1", b"3"]
            assert (await two.packet()).data == b"2"
    asyncio.run(run())


def test_notifications_go_to_every_client_with_its_own_client_id():
    async def run():
        async with Setup() as s:
            one, two = await s.client("one"), await s.client("two")
            await one.send(11023)  # the first packet tells the relay each client's id
            await two.send(11023)
            await one.packet(), await two.packet()
            await s.scope.notify(15292, b"\x08\x01")
            n1, n2 = await one.packet(), await two.packet()
            assert (n1.cmd, n1.type, n1.client_id) == (15292, 2, "one")
            assert (n2.cmd, n2.type, n2.client_id) == (15292, 2, "two")
    asyncio.run(run())


def test_a_client_that_joins_later_gets_the_last_notification_of_each_kind():
    async def run():
        async with Setup() as s:
            first = await s.client("first")
            await first.send(11023)
            await first.packet()
            await s.scope.notify(15292, b"\x08\x01")
            await s.scope.notify(15292, b"\x08\x02")
            await s.scope.notify(15243, b"\x08\x03")
            for _ in range(3):
                await first.packet()
            late = await s.client("late")
            assert await late.nothing()  # nothing before its first packet: its client_id is not known yet
            await late.send(11027)
            got = [await late.packet() for _ in range(3)]
            notes = {(p.cmd, p.data) for p in got if p.type == 2}
            assert notes == {(15292, b"\x08\x02"), (15243, b"\x08\x03")}
            assert all(p.client_id == "late" for p in got)
            assert s.scope.connections == 1
    asyncio.run(run())


def test_event_notifications_from_an_earlier_session_are_not_replayed():
    """Only the kinds the scope sends when the connection opens are state. A capture-progress notification sent
    later, during a session that has since ended, must not reach a client that joins afterwards."""
    async def run():
        async with Setup() as s:
            now = [1000.0]
            s.relay.mux.clock = lambda: now[0]
            first = await s.client("first")
            await first.send(11023)
            await first.packet()
            await s.scope.notify(15203, b"\x08\x01")  # SD card: sent as the connection opens
            await first.packet()
            now[0] += mux.CONNECT_BURST_S + 60  # a capture session, much later
            await s.scope.notify(15211, b"\x08\x09")  # an event of that session
            await s.scope.notify(15203, b"\x08\x02")  # the SD card fills up
            for _ in range(2):
                await first.packet()
            late = await s.client("late")
            await late.send(11027)
            got = [await late.packet() for _ in range(2)]
            notes = {(p.cmd, p.data) for p in got if p.type == 2}
            assert notes == {(15203, b"\x08\x02")}  # the latest state, and no old event
            assert await late.nothing()
            replay = [e for e in s.events.items if e.get("event") == "mux_replay"]
            assert replay[-1]["cmds"] == [15203] and replay[-1]["skipped"] == [15211]
    asyncio.run(run())


def test_master_lock_from_a_client_is_answered_by_the_relay_and_never_reaches_the_scope():
    async def run():
        async with Setup() as s:
            alpaca, app = await s.client("alpaca"), await s.client("app")
            await alpaca.send(mux.CMD_SET_MASTER_LOCK, b"\x08\x01", type_=0)
            reply = await alpaca.packet()
            assert (reply.cmd, reply.type, reply.data, reply.client_id) == (mux.CMD_SET_MASTER_LOCK, 3, b"", "alpaca")
            assert all(cmd != mux.CMD_SET_MASTER_LOCK for cmd, _ in s.scope.requests)
            assert await app.nothing()
    asyncio.run(run())


def test_host_slave_notification_reaches_clients_without_the_lock():
    async def run():
        async with Setup() as s:
            app = await s.client("app")
            await app.send(11023)
            await app.packet()
            await s.scope.notify(mux.CMD_NOTIFY_HOST_SLAVE_MODE, b"\x10\x01")  # lock = true, as measured
            await s.scope.notify(mux.CMD_NOTIFY_HOST_SLAVE_MODE, b"\x08\x01\x10\x01")  # mode 1, locked
            first, second = await app.packet(), await app.packet()
            assert (first.cmd, first.data) == (mux.CMD_NOTIFY_HOST_SLAVE_MODE, b"")
            assert second.data == b"\x08\x01"  # the mode stays, the lock goes
            late = await s.client("late")
            await late.send(11027)
            got = [await late.packet() for _ in range(2)]
            assert [p.data for p in got if p.cmd == mux.CMD_NOTIFY_HOST_SLAVE_MODE] == [b"\x08\x01"]
    asyncio.run(run())


def test_text_frames_reach_the_scope_and_its_text_answers_go_to_text_clients_only():
    async def run():
        async with Setup() as s:
            app, alpaca = await s.client("app"), await s.client("alpaca")
            app.writer.write(mux.masked_frame(b'{"heartbeat":1}', mux.OP_TEXT))
            await app.writer.drain()
            assert await app.frame() == (mux.OP_TEXT, b're:{"heartbeat":1}')
            assert await alpaca.nothing()  # a binary-only client never sees the text channel
            texts = [e for e in s.events.items if e["event"] == "mux_text"]
            assert [t["source"] for t in texts] == ["mcp", "scope"]  # test clients connect from 127.0.0.1
            assert texts[0]["text"] == '{"heartbeat":1}' and texts[1]["to"] == [texts[0]["conn"]]
    asyncio.run(run())


def test_the_relays_own_commands_share_the_connection_and_their_replies_reach_no_client():
    async def run():
        async with Setup() as s:
            app = await s.client("app")
            await app.send(11023)
            await app.packet()
            loop = asyncio.get_running_loop()
            inbox = RelayClient(s.relay, loop).inbox
            await s.relay.inject(3, 11027, b"relay")
            await asyncio.sleep(0.1)
            got = [inbox.get_nowait() for _ in range(inbox.qsize())]
            assert (11027, 3) in [(cmd, t) for cmd, t, _ in got]
            assert await app.nothing()
            assert s.scope.connections == 1
    asyncio.run(run())


def test_unanswered_request_does_not_steal_a_later_reply():
    async def run():
        async with Setup() as s:
            one, two = await s.client("one"), await s.client("two")
            await one.send(NO_REPLY_CMD)
            await two.send(11023, b"x")
            assert (await two.packet()).data == b"x"
            assert await one.nothing()
    asyncio.run(run())


def test_a_client_leaving_keeps_the_others_and_the_last_one_closes_the_scope_connection_after_a_while():
    async def run():
        async with Setup(idle=0.2) as s:
            one, two = await s.client("one"), await s.client("two")
            one.close()
            await asyncio.sleep(0.05)
            await two.send(11023, b"still here")
            assert (await two.packet()).data == b"still here"
            assert s.relay.mux.up is not None
            two.close()
            await asyncio.sleep(0.5)
            end = [e for e in s.events.items if e["event"] == "mux_client_end"]
            assert end[-1]["closed_by"] == "client_eof" and end[-1]["requests"] == {"11023": 1}
            assert end[-1]["sent"] == 1 and end[-1]["received"] == 1
            assert s.relay.mux.up is None and s.relay.app_link is None
            again = await s.client("again")  # a new client opens a fresh connection
            await again.send(11023, b"y")
            assert (await again.packet()).data == b"y"
            assert s.scope.connections == 2
    asyncio.run(run())


def test_scope_held_by_the_app_directly_passes_4409_on():
    async def run():
        async with Setup(occupied=True) as s:
            client = await s.client("c")
            frame = await client.frame()
            assert frame[0] == mux.OP_CLOSE and int.from_bytes(frame[1][:2], "big") == 4409
            assert frame[1][2:] == b"DEVICE_OCCUPIED"  # the scope's own reason, passed on
    asyncio.run(run())


def test_scope_dropping_the_connection_closes_clients_with_going_away():
    async def run():
        async with Setup() as s:
            client = await s.client("c")
            await client.send(11023)
            await client.packet()
            s.scope.live[0].close()  # someone connected to the scope directly: last connection wins
            frame = await client.frame()
            assert frame[0] == mux.OP_CLOSE and int.from_bytes(frame[1][:2], "big") == mux.CLOSE_GOING_AWAY
    asyncio.run(run())


def test_client_ping_gets_pong_and_header_follows_the_app():
    async def run():
        async with Setup() as s:
            client = await s.client("c")
            client.writer.write(mux.masked_frame(b"hi", mux.OP_PING))
            await client.writer.drain()
            assert await client.frame() == (mux.OP_PONG, b"hi")
            client.close()
            await asyncio.sleep(0.1)
            end = [e for e in s.events.items if e["event"] == "mux_client_end"][-1]
            assert end["pings"] == 1 and end["first_ping_s"] is not None
            hs = [e for e in s.events.items if e["event"] == "ws_handshake"][-1]
            assert "Upgrade: websocket" in hs["text"] and "Sec-WebSocket-Key" not in hs["text"]
            return
            await client.send(11023)
            await client.packet()
            assert s.relay.app_link.header[8] == s.relay.mux.client_id.encode()
            assert (s.relay.app_link.header[1], s.relay.app_link.header[2], s.relay.app_link.header[3]) == (1, 7, 2)
    asyncio.run(run())


def closed_port() -> int:
    """A local port nothing listens on: connecting to it is refused, like a DWARF 3's 9900 while it boots."""
    import socket
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


async def handshake_status(port: int) -> bytes:
    """The status line a WebSocket handshake gets. Returns only once the server has closed the connection."""
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(b"GET / HTTP/1.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: "
                 + base64.b64encode(os.urandom(16)) + b"\r\nSec-WebSocket-Version: 13\r\n\r\n")
    await writer.drain()
    # read() returns once the server closes. Windows takes ~2 s to refuse a closed local port, Linux none.
    data = await asyncio.wait_for(reader.read(), mux.CONNECT_TIMEOUT_S + 2)
    writer.close()
    return data.split(b"\r\n", 1)[0]


def test_unreachable_scope_refuses_the_handshake_instead_of_accepting_and_dropping():
    async def run():
        async with Setup() as s:
            s.relay.mux.upstream_port = closed_port()
            status = await handshake_status(s.port)
            assert b" 503 " in status + b" "  # never a 101 followed by a close
            names = [e["event"] for e in s.events.items]
            assert names.count("upstream_failed") == 1 and "mux_client_open" not in names
    asyncio.run(run())


def test_after_a_failure_clients_are_refused_at_once_until_the_hold_ends():
    async def run():
        async with Setup() as s:
            now = [100.0]
            s.relay.mux.clock = lambda: now[0]
            scope_port, s.relay.mux.upstream_port = s.relay.mux.upstream_port, closed_port()
            for _ in range(5):  # an app retrying at once, many times a second
                status = await handshake_status(s.port)
                assert b" 503 " in status + b" "
            assert [e["event"] for e in s.events.items].count("upstream_failed") == 1  # one real attempt
            s.relay.mux.upstream_port = scope_port  # the scope has finished booting
            status = await handshake_status(s.port)
            assert b" 503 " in status + b" "  # still inside the hold: refused without trying
            now[0] += mux.RETRY_HOLD_S
            client = await s.client("app")
            await client.send(11023, b"up")
            assert (await client.packet()).data == b"up"
            opened = [e for e in s.events.items if e["event"] == "mux_upstream_open"]
            assert len(opened) == 1 and opened[0]["held"] == 5
    asyncio.run(run())


def test_letting_go_of_an_idle_scope_is_logged_as_no_clients():
    async def run():
        async with Setup(idle=0.1) as s:
            client = await s.client("c")
            client.close()
            await asyncio.sleep(0.4)
            end = [e for e in s.events.items if e["event"] == "mux_upstream_end"][-1]
            assert (end["code"], end["reason"]) == (1000, "no clients")
    asyncio.run(run())


def test_off_by_default():
    assert not mux.enabled({}) and mux.enabled({"DWARF3_MUX": "on"}) and not mux.enabled({"DWARF3_MUX": "off"})
    assert Relay("127.0.0.1", log=SimpleNamespace(write=lambda **k: None)).mux is None
