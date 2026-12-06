"""Multi-client mode for the control port. Off unless DWARF3_MUX=on.

The scope serves one control connection at a time. With the DWARFLAB app connected, it refuses every other
connection with 4409; without it, a new connection silently drops the previous one. And within one
connection, it serves only the client_id of the first message.

In this mode the relay holds the single connection to the scope itself and serves any number of WebSocket
clients on its own port 9900: the app, an ASCOM/Alpaca driver, a planner, the relay's own tools.

- Requests are rewritten with the relay's client_id and sent on the one upstream connection.
- Replies go back only to the client that asked, in the order the requests were sent, with that client's
  own client_id put back.
- Notifications go to every client.
- The relay's own commands (REST, MCP) share the same connection; their replies go to no client.

The upstream connection opens with the first client and closes a while after the last one leaves, so a
client that talks to the scope directly can have it when nobody uses the relay.
"""
import asyncio
import base64
import hashlib
import os
import time
import uuid
from email.utils import formatdate
from collections import deque

from .protocol import base

CONTROL_PORT = 9900
WS_GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
OP_TEXT, OP_BINARY, OP_CLOSE, OP_PING, OP_PONG = 1, 2, 8, 9, 10
TYPE_REQUEST, TYPE_NOTIFICATION = 0, 2
DEFAULT_HEADER = {1: 1, 2: 7, 3: 2}  # major, minor, device_id: what the app sends to a DWARF 3
IDLE_CLOSE_S = 10.0  # keep the scope connection this long after the last client leaves
PENDING_TTL_S = 300.0  # a request with no reply by then is forgotten (a first GOTO can take 60-120 s)
UPSTREAM_PING_S = 15.0
CONNECT_TIMEOUT_S = 10.0
MAX_TEXT_LOG = 300
CONNECT_BURST_S = 5.0  # notifications the scope sends this soon after a connection opens describe its state
# After a failed attempt to reach the scope, new clients are refused at once for this long. While a DWARF 3
# boots, port 9900 refuses connections for a few seconds, and the app retries at once each time: 149 tries
# in 14 s were seen on 06-12-2026.
RETRY_HOLD_S = 2.0
CLOSE_GOING_AWAY = 1001
RELAY_OWNER = 0  # requests the relay itself sent (REST, MCP, inject)
CMD_SET_MASTER_LOCK = 13004  # CMD_SYSTEM_SET_MASTERLOCK: a client claims the scope for itself
CMD_NOTIFY_HOST_SLAVE_MODE = 15223  # HostSlaveMode { int32 mode = 1; bool lock = 2; }
TYPE_REPLY = 3  # how the DWARF 3 answers requests (measured 28-11-2026)


def enabled(env=os.environ) -> bool:
    return env.get("DWARF3_MUX", "off").strip().lower() in ("on", "1", "true", "yes")


def server_frame(payload: bytes, opcode: int = OP_BINARY) -> bytes:
    """One unmasked frame, as a WebSocket server sends it."""
    size = len(payload)
    if size < 126:
        head = bytes([0x80 | opcode, size])
    elif size < 1 << 16:
        head = bytes([0x80 | opcode, 126]) + size.to_bytes(2, "big")
    else:
        head = bytes([0x80 | opcode, 127]) + size.to_bytes(8, "big")
    return head + payload


def masked_frame(payload: bytes, opcode: int = OP_BINARY) -> bytes:
    """One masked frame, as a WebSocket client must send it."""
    size = len(payload)
    if size < 126:
        head = bytes([0x80 | opcode, 0x80 | size])
    elif size < 1 << 16:
        head = bytes([0x80 | opcode, 0x80 | 126]) + size.to_bytes(2, "big")
    else:
        head = bytes([0x80 | opcode, 0x80 | 127]) + size.to_bytes(8, "big")
    mask = os.urandom(4)
    return head + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(payload))


def close_payload(code: int, reason: str = "") -> bytes:
    return code.to_bytes(2, "big") + reason.encode()[:120]


def accept_key(key: str) -> str:
    return base64.b64encode(hashlib.sha1(key.strip().encode() + WS_GUID).digest()).decode()


def varint(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        out.append(b | 0x80 if n else b)
        if not n:
            return bytes(out)


def unlocked_host_mode(data: bytes) -> bytes:
    """A HostSlaveMode body with the lock cleared and the mode kept.

    Every client shares the relay's one connection, so none may be told that another holds the scope locked:
    the DWARFLAB app treats that as being a slave and reconnects every 40 s."""
    from .wire import parse

    try:
        mode = dict(parse(data)).get(1, 0)
    except Exception:  # noqa: BLE001
        mode = 0
    return b"\x08" + varint(mode) if mode else b""


def handshake_key(request: bytes) -> str | None:
    for line in request.split(b"\r\n")[1:]:
        name, _, value = line.partition(b":")
        if name.strip().lower() == b"sec-websocket-key":
            return value.strip().decode("latin-1")
    return None


class Downstream:
    """One client of the relay's control port."""

    def __init__(self, conn: int, peer, writer):
        self.conn, self.peer, self.writer = conn, peer, writer
        self.opened = 0.0
        self.local = bool(peer) and peer[0] == "127.0.0.1"
        self.client_id: str | None = None  # the client's own id, from its first packet
        self.closed = False
        self.closed_by: str | None = None  # "client", "client_eof" or "relay"
        self.close_code: int | None = None
        self.sent = self.received = 0  # packets from and to this client
        self.last_cmd: int | None = None
        self.cmds: dict[int, int] = {}  # requests per cmd, for the log
        self.pings = 0  # WebSocket pings from the client
        self.first_ping_s: float | None = None
        self.other_frames: dict[int, int] = {}  # opcodes other than binary, text, ping and close
        self.texts = 0  # text frames from the client: the app has a text channel next to the binary one

    @property
    def label(self) -> str:
        return "mcp" if self.local else "app"  # the sources the relay's log summary knows

    def send(self, frame: bytes) -> None:
        if not self.closed:
            self.writer.write(frame)
            self.received += 1

    def close(self, code: int, reason: str = "", by: str = "relay") -> None:
        if not self.closed:
            self.closed_by, self.close_code = self.closed_by or by, self.close_code or code
            try:
                self.writer.write(server_frame(close_payload(code, reason), OP_CLOSE))
                self.writer.close()
            except (ConnectionError, OSError, RuntimeError):
                pass
            self.closed = True


class ScopeUnreachable(ConnectionError):
    """The scope could not be reached a moment ago, so this client is refused without trying again."""

    def __init__(self, error: str, held: bool = False):
        super().__init__(error)
        self.held = held


class Upstream:
    """The relay's own connection to the scope."""

    def __init__(self, reader, writer, stream):
        self.reader, self.writer, self.stream = reader, writer, stream
        self.task: asyncio.Task | None = None
        self.ping_task: asyncio.Task | None = None
        self.close_code: int | None = None
        self.close_reason = ""

    def send(self, payload: bytes, opcode: int = OP_BINARY) -> None:
        self.writer.write(masked_frame(payload, opcode))


class Mux:
    def __init__(self, relay, upstream: str, upstream_port: int = CONTROL_PORT, idle_close_s: float = IDLE_CLOSE_S,
                 pending_ttl_s: float = PENDING_TTL_S):
        from .proxy import WsStream  # the relay's frame decoder; imported here because proxy imports this module

        self._WsStream = WsStream
        self.relay, self.upstream_host, self.upstream_port = relay, upstream, upstream_port
        self.idle_close_s, self.pending_ttl_s = idle_close_s, pending_ttl_s
        self.client_id = str(uuid.uuid4())  # the one client_id the scope sees
        self.header = dict(DEFAULT_HEADER)
        self.clients: dict[int, Downstream] = {}
        self.pending: dict[int, deque] = {}
        self.up: Upstream | None = None
        self._connecting = asyncio.Lock()
        self._idle_task: asyncio.Task | None = None
        self._closing = False
        self.last_notifications: dict[int, bytes] = {}  # last packet of each notification, for clients that join later
        # Only the kinds the scope sends when a connection opens (battery, SD, temperatures, device state...) are
        # replayed to a client that joins later. Event notifications (capture progress, a finished stack, a
        # GOTO result) belong to the moment they happened: replaying an old one made the app believe a session
        # that had already ended was still running.
        self.connect_kinds: set[int] = set()
        self._burst_until = 0.0
        self.forwarded = 0
        self.orphan_replies: dict[int, int] = {}  # replies nobody was waiting for, per cmd
        self.clock = time.monotonic
        self._retry_after = 0.0  # after a failed attempt, clients are refused at once until then
        self._last_error = ""
        self._held = 0  # clients refused at once since the last attempt, for the log

    # ---- upstream ----

    async def ensure_upstream(self) -> Upstream:
        async with self._connecting:
            if self.up is not None:
                return self.up
            if self.clock() < self._retry_after:
                self._held += 1
                raise ScopeUnreachable(self._last_error, held=True)
            try:
                return await self._open_upstream()
            except (OSError, ConnectionError, asyncio.TimeoutError) as exc:
                self._retry_after = self.clock() + RETRY_HOLD_S
                self._last_error = str(exc) or type(exc).__name__
                raise

    async def _open_upstream(self) -> Upstream:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(self.upstream_host, self.upstream_port), CONNECT_TIMEOUT_S)
        key = base64.b64encode(os.urandom(16)).decode()
        writer.write((f"GET / HTTP/1.1\r\nHost: {self.upstream_host}:{self.upstream_port}\r\n"
                      "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                      f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n").encode())
        await writer.drain()
        stream = self._WsStream()
        frames = []
        while stream.handshake is None:
            chunk = await asyncio.wait_for(reader.read(65536), CONNECT_TIMEOUT_S)
            if not chunk:
                writer.close()
                raise ConnectionError("scope closed during the handshake")
            frames = stream.feed(chunk)
        status = stream.handshake.split(b"\r\n", 1)[0]
        if b" 101 " not in status + b" ":
            writer.close()
            raise ConnectionError(f"scope refused the connection: {status.decode('latin-1')}")
        up = Upstream(reader, writer, stream)
        self.up = up
        self.connect_kinds = set()
        self._burst_until = self.clock() + CONNECT_BURST_S
        self._set_link(up)
        self._retry_after, self._last_error = 0.0, ""
        self.relay.log.write(event="mux_upstream_open", clients=len(self.clients), **self._take_held())
        up.task = asyncio.create_task(self._read_upstream(up, frames))
        up.ping_task = asyncio.create_task(self._ping_upstream(up))
        return up

    def _take_held(self) -> dict:
        """How many clients were refused at once since the last log line, if any."""
        held, self._held = self._held, 0
        return {"held": held} if held else {}

    def _set_link(self, up: Upstream | None) -> None:
        """Let the relay's inject() and RelayClient use the upstream connection."""
        from .proxy import AppLink

        if up is None:
            if self.relay.app_link is not None and getattr(self.relay.app_link, "mux", False):
                self.relay.app_link = None
            return
        link = AppLink(0, self._WsStream(), up.writer, local=True)
        link.header = {**self.header, 8: self.client_id.encode()}
        link.mux = True
        self.relay.app_link = link

    async def _ping_upstream(self, up: Upstream) -> None:
        while self.up is up:
            await asyncio.sleep(UPSTREAM_PING_S)
            try:
                up.send(b"", OP_PING)
            except (ConnectionError, OSError, RuntimeError):
                return

    async def _read_upstream(self, up: Upstream, first_frames: list) -> None:
        try:
            for opcode, payload in first_frames:
                self._safely(self._from_scope, up, opcode, payload)
            while chunk := await up.reader.read(65536):
                try:
                    frames = up.stream.feed(chunk)
                except (ValueError, IndexError) as exc:
                    self.relay.log.write(event="ws_decode_error", conn=0, source="scope", error=str(exc))
                    break
                for opcode, payload in frames:
                    self._safely(self._from_scope, up, opcode, payload)
                    if up.close_code is not None:
                        break
                await self._drain_clients()
                if up.close_code is not None:
                    break
        except (ConnectionError, OSError):
            pass
        finally:
            self._upstream_gone(up)

    def _upstream_gone(self, up: Upstream) -> None:
        if self.up is not up:
            return
        self.up = None
        self._set_link(None)
        self.pending.clear()
        self.last_notifications.clear()
        self.connect_kinds = set()
        self.relay.capture_running = False
        if up.ping_task:
            up.ping_task.cancel()
        try:
            up.writer.close()
        except (ConnectionError, OSError, RuntimeError):
            pass
        code = up.close_code or CLOSE_GOING_AWAY
        reason = up.close_reason or "scope connection lost"
        self.relay.log.write(event="mux_upstream_end", code=code, reason=reason, clients=len(self.clients))
        # Pass the scope's own close code on (4409 when the app holds the scope directly), so clients
        # see what they would have seen talking to the scope.
        for client in list(self.clients.values()):
            client.close(code, reason)

    def _from_scope(self, up: Upstream, opcode: int, payload: bytes) -> None:
        if opcode == OP_PING:
            up.send(payload, OP_PONG)
            return
        if opcode == OP_CLOSE:
            up.close_code = int.from_bytes(payload[:2], "big") if len(payload) >= 2 else CLOSE_GOING_AWAY
            up.close_reason = payload[2:].decode("utf-8", "replace")
            self.relay.log.write(event="ws_close", conn=0, source="scope", code=up.close_code,
                                 reason=payload[2:].decode("latin-1"))
            return
        if opcode == OP_TEXT:
            # The scope's side of the app's text channel. It carries no client id, so it goes to the clients
            # that use text (the app), not to the binary-only ones.
            talkers = [c for c in self.clients.values() if c.texts]
            self.relay.log.write(event="mux_text", conn=0, source="scope", to=[c.conn for c in talkers],
                                 text=payload[:MAX_TEXT_LOG].decode("utf-8", "replace"))
            for client in talkers:
                client.send(server_frame(payload, OP_TEXT))
            return
        if opcode != OP_BINARY:
            return
        self._log_packet(0, "scope", payload)
        try:
            packet = base.WsPacket.FromString(payload)
        except Exception:  # noqa: BLE001 - an undecodable packet goes to everyone unchanged
            self._broadcast_raw(payload)
            return
        self.relay.note_scope_packet(packet.cmd, self._fields(packet))
        self.relay._publish(payload)  # the relay's own clients (RelayClient) read every scope packet
        if packet.type == TYPE_NOTIFICATION:
            if self.clock() <= self._burst_until:
                self.connect_kinds.add(packet.cmd)
            self.last_notifications[packet.cmd] = payload
        owner = None if packet.type in (TYPE_REQUEST, TYPE_NOTIFICATION) else self._take_owner(packet.cmd)
        if owner is None and packet.type not in (TYPE_REQUEST, TYPE_NOTIFICATION):
            self.orphan_replies[packet.cmd] = self.orphan_replies.get(packet.cmd, 0) + 1
        if owner is None:
            for client in list(self.clients.values()):
                self._send_to(client, packet)
        elif owner != RELAY_OWNER and owner in self.clients:
            self._send_to(self.clients[owner], packet)

    def _safely(self, fn, *args):
        """One bad packet is logged and skipped; it never takes the connection down."""
        try:
            return fn(*args)
        except Exception as exc:  # noqa: BLE001
            self.relay.log.write(event="mux_packet_error", error=f"{type(exc).__name__}: {exc}")
            return True

    @staticmethod
    def _fields(packet) -> list:
        from .wire import parse

        try:
            return parse(packet.data)
        except Exception:  # noqa: BLE001 - the body's schema depends on cmd; not every body is a message
            return []

    def _send_to(self, client: Downstream, packet) -> None:
        if packet.cmd == CMD_NOTIFY_HOST_SLAVE_MODE and packet.type == TYPE_NOTIFICATION:
            packet.data = unlocked_host_mode(packet.data)
        packet.client_id = client.client_id or ""
        client.send(server_frame(packet.SerializeToString()))
        self.forwarded += 1

    def _broadcast_raw(self, payload: bytes) -> None:
        for client in list(self.clients.values()):
            client.send(server_frame(payload))

    async def _drain_clients(self) -> None:
        for client in list(self.clients.values()):
            if client.closed:
                continue
            try:
                await client.writer.drain()
            except (ConnectionError, OSError, RuntimeError):
                client.closed = True

    # ---- pending requests ----

    def expect(self, cmd: int, owner: int = RELAY_OWNER) -> None:
        """Remember who sent a request, so its reply goes back to that client."""
        self.pending.setdefault(cmd, deque()).append((owner, self.clock()))

    def _unanswered(self, owner: int) -> dict:
        """The requests of one client still waiting for a reply, per cmd."""
        found = {}
        for cmd, queue in self.pending.items():
            n = sum(1 for who, _ in queue if who == owner)
            if n:
                found[str(cmd)] = n
        return found

    def _take_owner(self, cmd: int) -> int | None:
        queue = self.pending.get(cmd)
        now = self.clock()
        while queue:
            owner, sent = queue.popleft()
            if now - sent <= self.pending_ttl_s:
                return owner
        return None

    # ---- downstream ----

    async def handle_client(self, conn: int, reader, writer) -> None:
        peer = writer.get_extra_info("peername")
        stream = self._WsStream()
        frames: list = []
        try:
            while stream.handshake is None:
                chunk = await reader.read(65536)
                if not chunk:
                    writer.close()
                    return
                frames = stream.feed(chunk)
        except (ConnectionError, ValueError, IndexError):
            writer.close()
            return
        key = handshake_key(stream.handshake)
        if key is None:
            writer.write(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
            writer.close()
            return
        # Reach the scope before accepting the client. If the relay answered 101 first and then closed, a
        # client would see "connected, then dropped" and retry at once, many times a second while the scope
        # boots. Refusing the handshake looks like the scope itself refusing, as the app expects.
        try:
            await self.ensure_upstream()
        except (OSError, ConnectionError, asyncio.TimeoutError) as exc:
            if not getattr(exc, "held", False):
                self.relay.log.write(event="upstream_failed", conn=conn, port=CONTROL_PORT, peer=str(peer),
                                     error=str(exc) or type(exc).__name__, **self._take_held())
            writer.write(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n"
                         b"Server: libhv/1.3.3\r\n\r\n")
            writer.close()
            return
        # The same headers as the scope's own server (libhv/1.3.3), so a client sees no difference.
        writer.write(("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nContent-Length: 0\r\n"
                      f"Date: {formatdate(usegmt=True)}\r\nSec-WebSocket-Accept: {accept_key(key)}\r\n"
                      "Server: libhv/1.3.3\r\nUpgrade: websocket\r\n\r\n").encode())
        client = Downstream(conn, peer, writer)
        client.opened = self.clock()
        self.relay.log.write(event="mux_client_open", conn=conn, peer=str(peer), clients=len(self.clients) + 1)
        # The client's handshake, without the key: which library it is and what it asks for.
        self.relay.log.write(event="ws_handshake", conn=conn, source=client.label,
                             text="\r\n".join(l for l in stream.handshake.decode("latin-1").split("\r\n")
                                               if not l.lower().startswith("sec-websocket-key")))
        self.clients[conn] = client
        self._cancel_idle()
        self._update_metric()
        started = self.clock()
        try:
            for opcode, payload in frames:
                if not self._safely(self._from_client, client, opcode, payload):
                    return
            while chunk := await reader.read(65536):
                for opcode, payload in stream.feed(chunk):
                    if not self._safely(self._from_client, client, opcode, payload):
                        return
                await writer.drain()
                if self.up is not None:
                    await self.up.writer.drain()
        except (ConnectionError, OSError, ValueError, IndexError):
            pass
        finally:
            self.clients.pop(conn, None)
            if not client.closed:
                client.closed, client.closed_by = True, client.closed_by or "client_eof"
                try:
                    writer.close()
                except (ConnectionError, OSError, RuntimeError):
                    pass
            self._update_metric()
            self.relay.log.write(event="mux_client_end", conn=conn, peer=str(peer),
                                 seconds=round(self.clock() - started, 1), clients=len(self.clients),
                                 closed_by=client.closed_by, code=client.close_code, sent=client.sent,
                                 received=client.received, last_cmd=client.last_cmd,
                                 requests={str(k): v for k, v in sorted(client.cmds.items())},
                                 unanswered=self._unanswered(conn), pings=client.pings, texts=client.texts,
                                 first_ping_s=client.first_ping_s,
                                 other_frames={str(k): v for k, v in client.other_frames.items()},
                                 orphan_replies={str(k): v for k, v in sorted(self.orphan_replies.items())})
            if not self.clients:
                self._schedule_idle()

    def _from_client(self, client: Downstream, opcode: int, payload: bytes) -> bool:
        """Handle one frame from a client. False when the client is done."""
        if opcode == OP_PING:
            client.pings += 1
            if client.first_ping_s is None:
                client.first_ping_s = round(self.clock() - client.opened, 1)
            client.send(server_frame(payload, OP_PONG))
            return True
        if opcode == OP_CLOSE:
            code = int.from_bytes(payload[:2], "big") if len(payload) >= 2 else 1000
            client.close(code, by="client")
            return False
        up = self.up
        if opcode == OP_TEXT and up is not None:
            client.texts += 1
            self.relay.log.write(event="mux_text", conn=client.conn, source=client.label,
                                 text=payload[:MAX_TEXT_LOG].decode("utf-8", "replace"))
            up.send(payload, OP_TEXT)
            return True
        if opcode != OP_BINARY:
            client.other_frames[opcode] = client.other_frames.get(opcode, 0) + 1
            return True
        if up is None:
            client.close(CLOSE_GOING_AWAY, "scope connection lost")
            return False
        try:
            packet = base.WsPacket.FromString(payload)
        except Exception:  # noqa: BLE001
            return True  # not a DWARF packet: nothing the scope would accept
        first = client.client_id is None
        if first:
            client.client_id = packet.client_id
            if not client.local:  # the app knows the header for this model
                self.header = {1: packet.major_version, 2: packet.minor_version, 3: packet.device_id}
                self._set_link(up)
        self._log_packet(client.conn, client.label, payload)
        client.sent += 1
        client.last_cmd = packet.cmd
        if packet.cmd == CMD_SET_MASTER_LOCK and packet.type == TYPE_REQUEST:
            # A client locking the scope would lock out every other client sharing this connection.
            # The relay answers "done" itself and the scope never sees it.
            self.relay.log.write(event="mux_master_lock_absorbed", conn=client.conn, data=packet.data.hex())
            reply = base.WsPacket()
            reply.CopyFrom(packet)
            reply.type, reply.data = TYPE_REPLY, b""  # ComResponse with code 0: success
            self._send_to(client, reply)
            return True
        if packet.type == TYPE_REQUEST:
            self.expect(packet.cmd, client.conn)
            client.cmds[packet.cmd] = client.cmds.get(packet.cmd, 0) + 1
        packet.client_id = self.client_id
        up.send(packet.SerializeToString())
        if first:
            # The scope sends its state notifications when a connection opens. A client that joins an open
            # connection missed them, so it gets the latest of each of those kinds, now that its client_id is
            # known. Other notifications are events, not state, and are not replayed.
            replay = [cmd for cmd in self.last_notifications if cmd in self.connect_kinds]
            for cmd in replay:
                self._send_to(client, base.WsPacket.FromString(self.last_notifications[cmd]))
            self.relay.log.write(event="mux_replay", conn=client.conn, cmds=sorted(replay),
                                 skipped=sorted(c for c in self.last_notifications if c not in self.connect_kinds))
        return True

    def _log_packet(self, conn: int, source: str, payload: bytes) -> None:
        from .proxy import decode_packet

        try:
            decoded = decode_packet(payload)
        except Exception:  # noqa: BLE001
            self.relay.log.write(event="ws_raw", conn=conn, source=source, hex=payload.hex())
            return
        self.relay.log.write(event="ws", conn=conn, source=source, **decoded)
        self.relay.metrics.observe(source, decoded["cmd"], decoded["type"], decoded.get("fields") or [])

    # ---- idle ----

    def _update_metric(self) -> None:
        self.relay.metrics.set("mux_clients", len(self.clients))

    def _cancel_idle(self) -> None:
        if self._idle_task is not None:
            self._idle_task.cancel()
            self._idle_task = None

    def _schedule_idle(self) -> None:
        self._cancel_idle()
        if self._closing:
            return
        self._idle_task = asyncio.create_task(self._close_when_idle())

    async def _close_when_idle(self) -> None:
        await asyncio.sleep(self.idle_close_s)
        up = self.up
        if not self.clients and up is not None:
            try:
                up.send(close_payload(1000, "no clients"), OP_CLOSE)
            except (ConnectionError, OSError, RuntimeError):
                pass
            # The relay let go of the scope on purpose: log it as such, not as a lost connection.
            up.close_code, up.close_reason = up.close_code or 1000, up.close_reason or "no clients"
            self._upstream_gone(up)

    async def close(self) -> None:
        self._closing = True
        self._cancel_idle()
        for client in list(self.clients.values()):
            client.close(CLOSE_GOING_AWAY, "relay stopping")
        if self.up is not None:
            self._upstream_gone(self.up)
