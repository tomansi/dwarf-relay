"""One relay per scope. On with the multi-client mode; DWARF3_PRESENCE=off turns it off.

Two relays in front of one scope fight over it: the scope serves one control connection, and a new one
silently drops the previous one. So a relay in multi-client mode answers a small UDP question on its own
port (9903), and asks it before it starts:

- query: ``DWARF-RELAY?`` followed by JSON ``{"id": ...}``, sent to the broadcast address;
- answer: ``DWARF-RELAY!`` followed by JSON ``{"id", "scope", "version", "ws_port", "ftp"}``, sent back
  to whoever asked. The asker adds ``host``, the address the answer came from.

If another relay already answers for the same scope, the new one does not start. Other programs (an
ASCOM/Alpaca driver that can host a relay itself, say) can call ``find_relays()`` and connect to the relay
they find instead of hosting a second one. Nothing here talks to the scope.

Broadcasts stay in one subnet, and a container on a bridge network does not see them: run the relay with
host networking, or list the hosts to ask in DWARF3_PRESENCE_TARGETS (comma-separated).
"""
import asyncio
import json
import os
import socket
import sys
import uuid

PRESENCE_PORT = 9903
QUERY, ANSWER = b"DWARF-RELAY?", b"DWARF-RELAY!"
ASK_TIMEOUT_S = 1.5
RECHECK_S = 60.0


def enabled(env=os.environ) -> bool:
    return env.get("DWARF3_PRESENCE", "on").strip().lower() not in ("off", "0", "false", "no")


def port(env=os.environ) -> int:
    return int(env.get("DWARF3_PRESENCE_PORT", PRESENCE_PORT))


def targets(env=os.environ) -> list[str]:
    """Where to ask: the broadcast address, plus any hosts listed in DWARF3_PRESENCE_TARGETS."""
    extra = [t.strip() for t in env.get("DWARF3_PRESENCE_TARGETS", "").split(",") if t.strip()]
    return ["255.255.255.255", *extra]


def scope_key(host: str | None) -> str | None:
    """The scope's address in one form, so a hostname and its IP compare equal."""
    if not host:
        return None
    try:
        return socket.gethostbyname(host)
    except OSError:
        return host


def new_id() -> str:
    return uuid.uuid4().hex[:12]


def _parse(prefix: bytes, data: bytes) -> dict | None:
    if not data.startswith(prefix):
        return None
    try:
        body = json.loads(data[len(prefix):] or b"{}")
    except ValueError:
        return None
    return body if isinstance(body, dict) else None


class Responder(asyncio.DatagramProtocol):
    """Answer the question for this relay."""

    def __init__(self, info: dict):
        self.info = info

    def connection_made(self, transport) -> None:
        self.transport = transport

    def datagram_received(self, data: bytes, addr) -> None:
        query = _parse(QUERY, data)
        if query is None or query.get("id") == self.info.get("id"):
            return
        self.transport.sendto(ANSWER + json.dumps(self.info).encode(), addr)


class _Collector(asyncio.DatagramProtocol):
    def __init__(self, own_id: str | None):
        self.own_id = own_id
        self.found: dict[str, dict] = {}

    def datagram_received(self, data: bytes, addr) -> None:
        answer = _parse(ANSWER, data)
        if answer is None or not answer.get("id") or answer.get("id") == self.own_id:
            return
        self.found.setdefault(answer["id"], {**answer, "host": addr[0]})


async def find_relays(scope: str | None = None, timeout: float = ASK_TIMEOUT_S, to: list[str] | None = None,
                      ask_port: int | None = None, own_id: str | None = None) -> list[dict]:
    """Relays that answer within the timeout. With a scope, only those in front of that scope."""
    loop = asyncio.get_running_loop()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    sock.bind(("0.0.0.0", 0))
    sock.setblocking(False)
    transport, collector = await loop.create_datagram_endpoint(lambda: _Collector(own_id), sock=sock)
    try:
        query = QUERY + json.dumps({"id": own_id or new_id()}).encode()
        for target in (to if to is not None else targets()):
            try:
                transport.sendto(query, (target, ask_port or port()))
            except OSError:
                pass  # no route to that target; the others may still answer
        await asyncio.sleep(timeout)
    finally:
        transport.close()
    relays = list(collector.found.values())
    if scope is not None:
        key = scope_key(scope)
        relays = [r for r in relays if scope_key(r.get("scope")) == key]
    return relays


def find_relays_sync(scope: str | None = None, timeout: float = ASK_TIMEOUT_S, **kw) -> list[dict]:
    """The same, for code that has no event loop running."""
    return asyncio.run(find_relays(scope, timeout, **kw))


async def serve(info: dict, host: str = "0.0.0.0", listen_port: int | None = None) -> asyncio.DatagramTransport:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((host, listen_port if listen_port is not None else port()))
    sock.setblocking(False)
    transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(lambda: Responder(info), sock=sock)
    return transport


def conflict_message(scope: str, others: list[dict]) -> str:
    where = ", ".join(f"{r['host']} (relay {r.get('version', '?')})" for r in others)
    return (f"Another relay already serves the scope {scope}: {where}. Two relays would drop each other's "
            f"connection to the scope. Stop that one, or point your clients at it. "
            f"DWARF3_PRESENCE=off skips this check.")


async def watch(scope: str, own_id: str, log, interval: float = RECHECK_S, **kw) -> None:
    """Keep asking now and then, and log a relay that appears for the same scope (two that started at
    the same moment both miss each other at start)."""
    seen: set[str] = set()
    while True:
        await asyncio.sleep(interval)
        try:
            others = await find_relays(scope, own_id=own_id, **kw)
        except OSError:
            continue
        new = [r for r in others if r["id"] not in seen]
        if new:
            seen.update(r["id"] for r in new)
            log.write(event="relay_conflict", others=[{"host": r["host"], "version": r.get("version")} for r in new])
            print(conflict_message(scope, new), flush=True)


def main(argv: list[str] | None = None) -> int:
    """python -m dwarf_relay.presence [scope]: list the relays that answer, one JSON line each."""
    args = sys.argv[1:] if argv is None else argv
    relays = find_relays_sync(args[0] if args else None)
    for relay in relays:
        print(json.dumps(relay))
    if not relays:
        print("No relay answered.", file=sys.stderr)
    return 0 if relays else 1


if __name__ == "__main__":
    raise SystemExit(main())
