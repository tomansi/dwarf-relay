import asyncio
import json
import socket

import pytest

from dwarf_relay import presence, proxy


def free_udp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def info(id_="relay-a", scope="192.168.7.81"):
    return {"id": id_, "scope": scope, "version": "test", "ws_port": 9900, "ftp": None}


def test_a_relay_for_the_same_scope_is_found():
    async def run():
        port = free_udp_port()
        server = await presence.serve(info(), "127.0.0.1", port)
        try:
            return await presence.find_relays("192.168.7.81", 0.3, to=["127.0.0.1"], ask_port=port)
        finally:
            server.close()
    found = asyncio.run(run())
    assert len(found) == 1
    assert found[0]["id"] == "relay-a" and found[0]["host"] == "127.0.0.1" and found[0]["ws_port"] == 9900


def test_a_relay_for_another_scope_is_ignored():
    async def run():
        port = free_udp_port()
        server = await presence.serve(info(scope="192.168.7.99"), "127.0.0.1", port)
        try:
            same = await presence.find_relays("192.168.7.81", 0.3, to=["127.0.0.1"], ask_port=port)
            every = await presence.find_relays(None, 0.3, to=["127.0.0.1"], ask_port=port)
            return same, every
        finally:
            server.close()
    same, every = asyncio.run(run())
    assert same == [] and len(every) == 1


def test_a_relay_does_not_find_itself():
    async def run():
        port = free_udp_port()
        server = await presence.serve(info("me"), "127.0.0.1", port)
        try:
            return await presence.find_relays("192.168.7.81", 0.3, to=["127.0.0.1"], ask_port=port, own_id="me")
        finally:
            server.close()
    assert asyncio.run(run()) == []


def test_nothing_answers_when_no_relay_runs():
    port = free_udp_port()
    assert asyncio.run(presence.find_relays(None, 0.2, to=["127.0.0.1"], ask_port=port)) == []


def test_other_datagrams_get_no_answer():
    async def run():
        port = free_udp_port()
        server = await presence.serve(info(), "127.0.0.1", port)
        loop = asyncio.get_running_loop()
        answers = []

        class Ear(asyncio.DatagramProtocol):
            def datagram_received(self, data, addr):
                answers.append(data)
        ear, _ = await loop.create_datagram_endpoint(Ear, local_addr=("127.0.0.1", 0))
        try:
            for junk in (b"hello", b"DWARF-RELAY?not json", presence.ANSWER + b"{}"):
                ear.sendto(junk, ("127.0.0.1", port))
            await asyncio.sleep(0.2)
            return answers
        finally:
            ear.close()
            server.close()
    assert asyncio.run(run()) == []


def test_hostname_and_ip_of_the_scope_compare_equal():
    assert presence.scope_key("localhost") == presence.scope_key("127.0.0.1")


def test_switches_and_targets(monkeypatch):
    assert presence.enabled({}) is True
    assert presence.enabled({"DWARF3_PRESENCE": "off"}) is False
    assert presence.port({"DWARF3_PRESENCE_PORT": "9999"}) == 9999
    assert presence.targets({"DWARF3_PRESENCE_TARGETS": "192.168.3.8, 10.0.0.2"}) == [
        "255.255.255.255", "192.168.3.8", "10.0.0.2"]


def test_the_relay_refuses_to_start_beside_another(monkeypatch, tmp_path, capsys):
    port = free_udp_port()
    monkeypatch.setenv("DWARF3_MUX", "on")
    monkeypatch.setenv("DWARF3_PRESENCE_PORT", str(port))
    monkeypatch.setenv("DWARF3_PRESENCE_TARGETS", "127.0.0.1")

    async def run():
        server = await presence.serve(info(scope="127.0.0.1"), "127.0.0.1", port)
        try:
            await proxy.run("127.0.0.1", "127.0.0.1", tmp_path)
        finally:
            server.close()
    with pytest.raises(SystemExit) as stop:
        asyncio.run(run())
    assert stop.value.code == 2
    assert "Another relay already serves the scope 127.0.0.1" in capsys.readouterr().out
    events = [json.loads(line) for f in tmp_path.glob("proxy-*.jsonl") for line in f.read_text().splitlines()]
    assert any(e.get("event") == "relay_conflict" for e in events)


def test_the_cli_lists_what_answers(monkeypatch, capsys):
    port = free_udp_port()
    monkeypatch.setenv("DWARF3_PRESENCE_PORT", str(port))
    monkeypatch.setenv("DWARF3_PRESENCE_TARGETS", "127.0.0.1")

    async def serve_while_asking():
        server = await presence.serve(info(), "127.0.0.1", port)
        try:
            return await asyncio.to_thread(presence.main, [])
        finally:
            server.close()
    assert asyncio.run(serve_while_asking()) == 0
    assert json.loads(capsys.readouterr().out.splitlines()[0])["id"] == "relay-a"
