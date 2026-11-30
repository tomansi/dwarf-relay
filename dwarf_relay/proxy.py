"""Logging relay between the DWARFLAB app and the scope.

Traffic passes through unchanged, except the device name in API and discovery
replies. Local tools can add commands to the live app connection, because the
scope accepts only one control client.
"""
import asyncio
import json
import os
import queue
import re
import socket
import struct
import time
from datetime import datetime
from pathlib import Path

from . import __version__, api, ftp, mux, presence
from .client import ConnectionLost
from .endpoints import ensure_token
from .metrics import Metrics, command_name, summary
from .models import relay_name
from .scope import NOTIFY_CAPTURE, STATE_RUNNING
from .protocol import base
from .wire import parse

CONTROL_PORT = 9900
API_PORT = 8082
HTTP_PORTS = (80, API_PORT, 8085, 8092)
TCP_PORTS = (80, 554, CONTROL_PORT, API_PORT, 8085, 8092)
INJECT_PORT = 9901
# A scope name: the model prefix (DWARF3_, DWARF_mini_, DWARF_) and 6 hex digits. The relay swaps in its own name
# of the same length (DWARF3_RELAY1 for a DWARF 3), so Content-Length and protobuf sizes stay valid.
SCOPE_NAME = re.compile(rb"DWARF(?:3|_mini|II|_II|2)?_[0-9A-F]{6}(?![0-9A-Za-z])")
INJECT_WAIT_S = 1.0
EVICT_WAIT_S = 2.0  # How long to wait for a local connection to finish closing when the app arrives.
SLOT_SETTLE_S = 0.3  # A pause after that, so the scope sees its single control slot free.
MAX_API_CAPTURE = 1 << 20
REQUEST_LINE = re.compile(rb"^(GET|POST|PUT|DELETE|PATCH|HEAD) (\S+) HTTP/1\.[01]\r\n", re.MULTILINE)
MAX_BODY_LOG = 300
CAPTURE_ACTIVITY_S = 30.0
CAPTURE_PROGRESS_CMDS = (15209, 15288)
SECRET = re.compile(rb'("[A-Za-z_]*(?:pwd|password|psd)[A-Za-z_]*"\s*:\s*")[^"]*"', re.IGNORECASE)
OPCODE_BINARY, OPCODE_CLOSE = 2, 8


def rename(data: bytes) -> bytes:
    return SCOPE_NAME.sub(lambda m: relay_name(m.group(0)), data)


def http_requests(chunk: bytes) -> list[dict]:
    """Pull the method and path of each request in a chunk. Keep a short body for writes."""
    found = []
    for match in REQUEST_LINE.finditer(chunk):
        method, path = match.group(1).decode(), match.group(2).decode("latin-1")
        entry = {"method": method, "path": path}
        if method != "GET":
            body = chunk[match.end() :].partition(b"\r\n\r\n")[2][:MAX_BODY_LOG]
            if body:
                entry["body"] = redact(body).decode("utf-8", "replace")
        found.append(entry)
    return found


def redact(data: bytes) -> bytes:
    return SECRET.sub(rb'\1<redacted>"', data)


class WsStream:
    """Decode the frames of one direction of a WebSocket connection, in any chunk size."""

    def __init__(self):
        self.buf = bytearray()
        self.handshake: bytes | None = None

    def feed(self, chunk: bytes) -> list[tuple[int, bytes]]:
        self.buf += chunk
        if self.handshake is None:
            end = self.buf.find(b"\r\n\r\n")
            if end < 0:
                return []
            self.handshake = bytes(self.buf[:end])
            del self.buf[: end + 4]
        frames = []
        while (frame := self._next_frame()) is not None:
            frames.append(frame)
        return frames

    def _next_frame(self) -> tuple[int, bytes] | None:
        buf = self.buf
        if len(buf) < 2:
            return None
        opcode, masked, size, pos = buf[0] & 0x0F, buf[1] & 0x80, buf[1] & 0x7F, 2
        if size in (126, 127):
            width = 2 if size == 126 else 8
            if len(buf) < pos + width:
                return None
            size = int.from_bytes(buf[pos : pos + width], "big")
            pos += width
        mask_size = 4 if masked else 0
        if len(buf) < pos + mask_size + size:
            return None
        payload = bytes(buf[pos + mask_size : pos + mask_size + size])
        if masked:
            mask = buf[pos : pos + 4]
            payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        del buf[: pos + mask_size + size]
        return opcode, payload


def client_frame(payload: bytes) -> bytes:
    """Build one masked binary frame, as a WebSocket client must send it."""
    size = len(payload)
    if size < 126:
        head = bytes([0x82, 0x80 | size])
    elif size < 1 << 16:
        head = bytes([0x82, 0x80 | 126]) + size.to_bytes(2, "big")
    else:
        head = bytes([0x82, 0x80 | 127]) + size.to_bytes(8, "big")
    mask = os.urandom(4)
    return head + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(payload))


def _printable(value):
    if isinstance(value, bytes):
        try:
            text = value.decode()
            if text.isprintable():
                return text
        except UnicodeDecodeError:
            pass
        return value.hex()
    return value


def decode_packet(payload: bytes) -> dict:
    """Decode a WsPacket. The body stays as hex, because its schema depends on cmd."""
    packet = dict(parse(payload))
    data = packet.get(7, b"")
    result = {"module": packet.get(4), "cmd": packet.get(5), "type": packet.get(6, 0), "client": _printable(packet.get(8, b"")), "data": data.hex()}
    try:
        result["fields"] = [[field, _printable(value)] for field, value in parse(data)]
    except (ValueError, IndexError, struct.error):
        pass
    return result


MEDIA_PATH = re.compile(r"\.(jpe?g|png|gif|bmp|webp|tiff?|fits?|mp4|mov|avi|mkv|ts|h26[45])(\?|$)", re.IGNORECASE)
MEDIA_BODY = re.compile(rb"content-type:\s*(image|video)/", re.IGNORECASE)
RTSP_PORT = 554
MAX_STDOUT_FIELD = 2000


def is_media(event: dict) -> bool:
    """True for an event about video or images, which stays out of stdout (and so out of Loki)."""
    if event.get("port") == RTSP_PORT:
        return True
    return bool(MEDIA_PATH.search(str(event.get("path", ""))))


def clip(event: dict) -> dict:
    """Shorten long strings, so one event stays on one journal line."""
    return {k: v[:MAX_STDOUT_FIELD] + f"...(+{len(v) - MAX_STDOUT_FIELD})" if isinstance(v, str) and len(v) > MAX_STDOUT_FIELD else v
            for k, v in event.items()}


class Log:
    """Every event goes to the file. Stdout gets the same events, minus video and images, as one JSON line each.

    The add-on's stdout reaches the journal and Loki. Set DWARF3_LOG_FULL=off to print only the short summary."""

    def __init__(self, path: Path, full: bool | None = None):
        path.parent.mkdir(parents=True, exist_ok=True)
        self.path = path
        self.file = path.open("a", buffering=1)
        self.full = os.environ.get("DWARF3_LOG_FULL", "on").lower() not in ("off", "0", "false") if full is None else full

    def write(self, **event) -> None:
        record = {"t": round(time.time(), 3), **event}
        self.file.write(json.dumps(record) + "\n")
        full = self.full and not is_media(record)
        if full:
            print(json.dumps(clip(record)), flush=True)
        line = summary(event)
        # The full line already carries what a summary of the same event would.
        if line and not (full and line.get("event") == event.get("event")):
            print(json.dumps(line), flush=True)


class AppLink:
    """The live app connection, with the packet header that the app uses."""

    def __init__(self, conn: int, ws: WsStream, writer, local: bool = False):
        self.conn, self.ws, self.writer, self.local = conn, ws, writer, local
        self.header: dict[int, object] | None = None

    def packet(self, module: int, cmd: int, data: bytes) -> bytes:
        h = self.header
        return base.WsPacket(
            major_version=h.get(1, 0), minor_version=h.get(2, 0), device_id=h.get(3, 0),
            module_id=module, cmd=cmd, data=data, client_id=h.get(8, b"").decode(errors="replace"),
        ).SerializeToString()


class Relay:
    def __init__(self, upstream: str, log: Log, ports=TCP_PORTS):
        self.upstream = upstream
        self.log = log
        self.ports = ports
        self.connection_id = 0
        self.app_link: AppLink | None = None
        self.local_control: dict[int, tuple] = {}  # The relay's own control connections: conn -> (writers, finished).
        self.subscribers: list[queue.Queue] = []
        self.metrics = Metrics()
        self._capture_flag = False
        self._capture_seen = float("-inf")
        self.clock = time.monotonic
        self.mux = None  # the multi-client mode, when DWARF3_MUX=on

    @property
    def capture_running(self) -> bool:
        """True while the scope reports a capture, or sent capture progress in the last 30 s.

        The progress rule covers a capture that began before this relay connected."""
        return self._capture_flag or self.clock() - self._capture_seen < CAPTURE_ACTIVITY_S

    @capture_running.setter
    def capture_running(self, value: bool) -> None:
        self._capture_flag = value
        if not value:
            self._capture_seen = float("-inf")

    def note_scope_packet(self, cmd: int, fields: list) -> None:
        """Track whether the scope reports a running capture, whoever started it."""
        if cmd == NOTIFY_CAPTURE:
            self.capture_running = dict(fields).get(1) == STATE_RUNNING
        elif cmd in CAPTURE_PROGRESS_CMDS:
            self._capture_seen = self.clock()

    def render_metrics(self) -> str:
        self.metrics.set("app_connected", 1 if self.app_connected else 0)
        return self.metrics.render()

    def claim_app_link(self, link: AppLink) -> None:
        """Make this the live connection. A local one (the relay's own client) never displaces the app's."""
        current = self.app_link
        if not link.local or current is None or current.local:
            self.app_link = link

    @property
    def app_connected(self) -> bool:
        """True while the DWARFLAB app, not a local tool, holds a control connection."""
        if self.mux is not None:  # multi-client mode: any client from another host
            return any(not client.local for client in self.mux.clients.values())
        return self.app_link is not None and not self.app_link.local

    def _upstream_port(self, port: int) -> int:
        return port

    async def serve(self, host: str):
        servers = []
        for port in self.ports:
            handler = lambda r, w, p=port: self.handle(p, r, w)
            servers.append(await asyncio.start_server(handler, host, port))
        return servers

    @staticmethod
    def is_local(peer) -> bool:
        return bool(peer) and peer[0] == "127.0.0.1"

    async def make_room_for_app(self, conn: int) -> None:
        """Close the relay's own control connections, so the app gets the scope's one control slot.

        The tools reconnect on their own, and then share the app's connection."""
        held = list(self.local_control.items())
        if not held:
            return
        self.log.write(event="local_evicted", conn=conn, closed=[c for c, _ in held])
        for _, (writers, _) in held:
            for w in writers:
                w.close()
        await asyncio.wait([asyncio.ensure_future(finished.wait()) for _, (_, finished) in held], timeout=EVICT_WAIT_S)
        await asyncio.sleep(SLOT_SETTLE_S)

    async def handle(self, port: int, reader, writer) -> None:
        self.connection_id += 1
        conn = self.connection_id
        if port == CONTROL_PORT and self.mux is not None:
            # Multi-client mode: the relay holds the one scope connection and serves every client on it.
            await self.mux.handle_client(conn, reader, writer)
            return
        peer = writer.get_extra_info("peername")
        local = self.is_local(peer)
        self.log.write(event="open", conn=conn, port=port, peer=str(peer))
        if port == CONTROL_PORT and not local:
            await self.make_room_for_app(conn)
        try:
            up_reader, up_writer = await asyncio.open_connection(self.upstream, self._upstream_port(port))
        except OSError as exc:
            self.log.write(event="upstream_failed", conn=conn, port=port, error=str(exc))
            writer.close()
            return
        started = time.monotonic()
        totals: dict[str, int] = {}
        finished = asyncio.Event()
        if port == CONTROL_PORT and local:
            self.local_control[conn] = ((writer, up_writer), finished)
        try:
            await asyncio.gather(
                self._pump(conn, port, "app", reader, up_writer, local=local, totals=totals),
                self._pump(conn, port, "scope", up_reader, writer, totals=totals),
                return_exceptions=True,
            )
        finally:
            self.local_control.pop(conn, None)
            finished.set()
        self.log.write(event="conn_end", conn=conn, port=port, peer=str(peer), seconds=round(time.monotonic() - started, 1),
                       closed_by=totals.get("first"), app_bytes=totals.get("app", 0), scope_bytes=totals.get("scope", 0))

    async def _pump(self, conn: int, port: int, source: str, reader, writer, local: bool = False,
                    totals: dict | None = None) -> None:
        ws = WsStream() if port == CONTROL_PORT else None
        api = bytearray() if port == API_PORT else None
        link = AppLink(conn, ws, writer, local) if ws is not None and source == "app" else None
        total = 0
        if link:
            self.claim_app_link(link)
        try:
            while chunk := await reader.read(65536):
                # Decode before the write, so ws.buf shows a partial frame at each await.
                if ws is not None:
                    self._log_ws(conn, source, ws, chunk, link)
                if port in HTTP_PORTS and source == "app":
                    for request in http_requests(chunk):
                        self.log.write(event="http_request", conn=conn, port=port, **request)
                if api is not None and len(api) < MAX_API_CAPTURE:
                    api += chunk
                self.metrics.add("relay_bytes_total", len(chunk), port=port, source=source)
                writer.write(rename(chunk) if api is not None and source == "scope" else chunk)
                await writer.drain()
                total += len(chunk)
        except (ConnectionError, asyncio.CancelledError):
            pass
        finally:
            if totals is not None:
                totals.setdefault("first", source)  # Whichever side stopped sending first.
                totals[source] = total
            if source == "scope" and port == CONTROL_PORT:
                self.capture_running = False
            if link and self.app_link is link:
                self.app_link = None
            if api and not MEDIA_BODY.search(bytes(api[:4096])):
                self.log.write(event="http", conn=conn, source=source, text=redact(bytes(api)).decode("utf-8", "replace"))
            self.log.write(event="close", conn=conn, port=port, source=source, bytes=total)
            writer.close()

    def _log_ws(self, conn: int, source: str, ws: WsStream, chunk: bytes, link: AppLink | None = None) -> None:
        had_handshake = ws.handshake is not None
        try:
            frames = ws.feed(chunk)
        except (ValueError, IndexError) as exc:
            self.log.write(event="ws_decode_error", conn=conn, source=source, error=str(exc))
            return
        if ws.handshake is not None and not had_handshake:
            self.log.write(event="ws_handshake", conn=conn, source=source, text=ws.handshake.decode("latin-1"))
        for opcode, payload in frames:
            if opcode == OPCODE_CLOSE:
                code = int.from_bytes(payload[:2], "big") if len(payload) >= 2 else None
                self.log.write(event="ws_close", conn=conn, source=source, code=code, reason=payload[2:].decode("latin-1"))
            elif opcode == OPCODE_BINARY:
                try:
                    if link:
                        link.header = {k: v for k, v in parse(payload) if k in (1, 2, 3, 8)}
                    decoded = decode_packet(payload)
                    label = "mcp" if link and link.local else source
                    self.log.write(event="ws", conn=conn, source=label, **decoded)
                    self.metrics.observe(label, decoded["cmd"], decoded["type"], decoded.get("fields") or [])
                    if source == "scope":
                        self.note_scope_packet(decoded["cmd"], decoded.get("fields") or [])
                        self._publish(payload)
                except (ValueError, IndexError, struct.error):
                    self.log.write(event="ws_raw", conn=conn, source=source, hex=payload.hex())


    def _publish(self, payload: bytes) -> None:
        if self.subscribers:
            packet = dict(parse(payload))
            item = (packet.get(5), packet.get(6, 0), parse(packet.get(7, b"")))
            for subscriber in self.subscribers:
                subscriber.put(item)

    async def inject(self, module: int, cmd: int, data: bytes) -> None:
        link = self.app_link
        if link is None or link.header is None:
            # A ConnectionLost, so a Scope reconnects, which picks the relay's own connection now the app has gone.
            raise ConnectionLost("no app connection to carry the command")
        end = time.monotonic() + INJECT_WAIT_S
        while link.ws.buf:
            if time.monotonic() > end:
                raise RuntimeError("app frame still in progress")
            await asyncio.sleep(0.005)
        if self.mux is not None:
            self.mux.expect(cmd)  # its reply is the relay's, not a client's
        link.writer.write(client_frame(link.packet(module, cmd, data)))
        await link.writer.drain()
        self.log.write(event="inject", conn=link.conn, module=module, cmd=cmd, data=data.hex())
        self.metrics.add("commands_total", source="inject", command=command_name(cmd))

    async def handle_inject(self, reader, writer) -> None:
        while line := await reader.readline():
            try:
                request = json.loads(line)
                await self.inject(request["module"], request["cmd"], bytes.fromhex(request.get("data", "")))
                reply = {"ok": True}
            except (RuntimeError, ValueError, KeyError) as exc:
                reply = {"ok": False, "error": str(exc)}
            writer.write(json.dumps(reply).encode() + b"\n")
            await writer.drain()
        writer.close()


class RelayClient:
    """Scope client that shares the live app connection, for use from worker threads."""

    def __init__(self, relay: Relay, loop: asyncio.AbstractEventLoop, recv_timeout: float = 2.0):
        self.relay, self.loop, self.recv_timeout = relay, loop, recv_timeout
        self.inbox: queue.Queue = queue.Queue()
        relay.subscribers.append(self.inbox)

    def send(self, module: int, cmd: int, data: bytes = b"") -> None:
        asyncio.run_coroutine_threadsafe(self.relay.inject(module, cmd, data), self.loop).result(5)

    def recv(self):
        try:
            return self.inbox.get(timeout=self.recv_timeout)
        except queue.Empty:
            return None

    def call(self, module: int, cmd: int, data: bytes = b"", timeout: float = 20.0):
        self.send(module, cmd, data)
        end = time.time() + timeout
        while time.time() < end:
            packet = self.recv()
            if packet and packet[0] == cmd and packet[1] != 0:
                return packet[2]
        return None

    def close(self) -> None:
        self.relay.subscribers.remove(self.inbox)


class InjectClient:
    """Send commands through a relay that runs on this host."""

    def __init__(self):
        self.sock = socket.create_connection(("127.0.0.1", INJECT_PORT), timeout=5)
        self.reader = self.sock.makefile("rb")

    def send(self, module: int, cmd: int, data: bytes = b"") -> None:
        self.sock.sendall(json.dumps({"module": module, "cmd": cmd, "data": data.hex()}).encode() + b"\n")
        reply = json.loads(self.reader.readline())
        if not reply["ok"]:
            raise RuntimeError(reply["error"])

    def close(self) -> None:
        self.sock.close()


class UdpRelay(asyncio.DatagramProtocol):
    """Forward discovery datagrams to the scope, and return replies to each sender."""

    def __init__(self, upstream: str, port: int, log: Log):
        self.upstream, self.port, self.log = upstream, port, log
        self.clients: dict[tuple, asyncio.DatagramTransport] = {}

    def connection_made(self, transport) -> None:
        self.transport = transport

    def datagram_received(self, data: bytes, addr) -> None:
        self.log.write(event="udp", source="app", peer=str(addr), hex=data.hex())
        asyncio.get_running_loop().create_task(self._forward(data, addr))

    async def _forward(self, data: bytes, addr) -> None:
        if addr not in self.clients:
            relay = self

            class Reply(asyncio.DatagramProtocol):
                def datagram_received(self, reply: bytes, _):
                    relay.log.write(event="udp", source="scope", peer=str(addr), hex=reply.hex())
                    relay.transport.sendto(rename(reply), addr)

            self.clients[addr], _ = await asyncio.get_running_loop().create_datagram_endpoint(
                Reply, remote_addr=(self.upstream, self.port)
            )
        self.clients[addr].sendto(data)


def local_ip(upstream: str) -> str:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.connect((upstream, 9))
        return s.getsockname()[0]


async def probe_scope(relay: Relay, upstream: str, down_interval: float = 2.0, up_interval: float = 10.0) -> None:
    """Track scope reachability on the API port, which holds no control slot.

    Looks often while the scope is away, so it is noticed within seconds of coming online, and seldom
    while it is up. It logs only when the answer changes."""
    up = None
    while True:
        try:
            _, writer = await asyncio.wait_for(asyncio.open_connection(upstream, API_PORT), 5)
            writer.close()
            now = True
        except (OSError, asyncio.TimeoutError):
            now = False
        relay.metrics.set("scope_up", 1 if now else 0)
        if now != up:
            relay.log.write(event="scope_up" if now else "scope_down")
            up = now
        await asyncio.sleep(up_interval if now else down_interval)


async def run(upstream: str, listen: str, log_dir: Path, mcp_port: int = 9902) -> None:
    log = Log(log_dir / f"proxy-{datetime.now():%Y%m%d-%H%M%S}.jsonl")
    relay = Relay(upstream, log)
    own_id = presence.new_id()
    check_presence = mux.enabled() and presence.enabled()
    if check_presence:
        # One relay per scope: two would keep dropping each other's connection to it.
        others = await presence.find_relays(upstream, own_id=own_id)
        if others:
            log.write(event="relay_conflict", others=[{"host": r["host"], "version": r.get("version")} for r in others])
            print(presence.conflict_message(upstream, others), flush=True)
            raise SystemExit(2)
    if mux.enabled():
        relay.mux = mux.Mux(relay, upstream)
        print("Multi-client mode: the relay holds the scope connection and shares it between all clients.", flush=True)
    await relay.serve(listen)
    await asyncio.start_server(relay.handle_inject, "127.0.0.1", INJECT_PORT)
    await asyncio.get_running_loop().create_datagram_endpoint(
        lambda: UdpRelay(upstream, CONTROL_PORT, log), local_addr=(listen, CONTROL_PORT)
    )
    if ftp.enabled():
        # Opt-in: tools that read files over FTP can then use the relay's address for files too.
        await ftp.FtpRelay(upstream, log=log, data_ports=ftp.pasv_ports()).serve(listen, ftp.port())
        print(f"FTP passthrough on port {ftp.port()}, passive data through the relay.", flush=True)
    token_file = ensure_token(log_dir)
    await api.serve(relay, upstream, listen, mcp_port)
    if token_file:
        print(f"API token is in {token_file}. Control endpoints need it. Set DWARF3_AUTH=off to turn that off.", flush=True)
    if check_presence:
        info = {"id": own_id, "scope": presence.scope_key(upstream), "version": __version__,
                "ws_port": CONTROL_PORT, "ftp": ftp.port() if ftp.enabled() else None}
        await presence.serve(info, listen)
        relay.presence_watch = asyncio.create_task(presence.watch(upstream, own_id, log))
        print(f"One relay per scope: answering on UDP {presence.port()}.", flush=True)
    probe = asyncio.create_task(probe_scope(relay, upstream))
    print(f"relay ready. Enter {os.environ.get('DWARF3_RELAY_IP') or local_ip(upstream)} in the app. MCP port {mcp_port}. Log: {log.path}", flush=True)
    await probe
