"""정찰(recon) 시험 - 핵심은 "범위 밖이면 패킷을 한 개도 보내지 않는다"."""
import pytest

from app import recon, respond


class FakeStore:
    def __init__(self):
        self.responses, self.blocks = [], []

    def add_block(self, site, ip, until, why):
        self.blocks.append(ip)

    def set_safe_mode(self, site, until, why):
        pass

    def add_response(self, site, action, target, detail):
        self.responses.append((action, target, detail))


def test_default_scope_is_loopback_only(monkeypatch):
    monkeypatch.delenv("RECON_SCOPE", raising=False)
    assert recon.in_scope("127.0.0.1") and recon.in_scope("127.5.5.5")
    for bad in ["8.8.8.8", "10.0.0.9", "192.168.0.5", "?", "unknown", "example.com", "", "::2"]:
        assert not recon.in_scope(bad), bad


def test_scope_env_widens_to_lab_network(monkeypatch):
    monkeypatch.setenv("RECON_SCOPE", "127.0.0.0/8, 172.28.0.0/24")
    assert recon.in_scope("172.28.0.7") and not recon.in_scope("172.28.1.7")


def test_out_of_scope_sends_no_packets():
    calls = []
    r = recon.run("8.8.8.8", nets=recon.scope(), probe=lambda ip, p: calls.append((ip, p)) or True)
    assert r["action"] == "RECON_REFUSED" and calls == []                     # 스캔 함수가 한 번도 불리지 않았다


def test_in_scope_scan_reports_open_ports():
    r = recon.run("127.0.0.1", nets=recon.scope(), probe=lambda ip, p: p in (502, 5020))
    assert r["action"] == "RECON_SCAN" and "502/modbus" in r["detail"] and "5020/modbus(시연)" in r["detail"] and "2/" in r["detail"]


def test_real_probe_finds_a_local_listener():
    import socket
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen()
    port = s.getsockname()[1]
    try:
        assert recon.scan("127.0.0.1", ports={port: "t", 1: "closed"}) == [port]
    finally:
        s.close()


DET = {"kind": "MODBUS_UNAUTH_WRITE", "src_ip": "127.0.0.1", "count": 1}


def test_respond_skips_recon_when_disabled(monkeypatch):
    monkeypatch.delenv("RECON_ENABLED", raising=False)
    st = FakeStore()
    acts = [a["action"] for a in respond.apply(st, "s", DET, 0, protected=set(), probe=lambda ip, p: True)]
    assert acts == ["BLOCK_SOURCE", "SAFE_MODE"]


def test_respond_recon_when_enabled_in_and_out_of_scope(monkeypatch):
    monkeypatch.setenv("RECON_ENABLED", "1")
    st = FakeStore()
    acts = [a["action"] for a in respond.apply(st, "s", DET, 0, protected=set(), probe=lambda ip, p: p == 502)]
    assert acts == ["BLOCK_SOURCE", "SAFE_MODE", "RECON_SCAN"]
    st2 = FakeStore()
    out = {**DET, "src_ip": "203.0.113.9"}
    acts = [a["action"] for a in respond.apply(st2, "s", out, 0, protected=set(), probe=lambda ip, p: pytest.fail("스캔하면 안 됨"))]
    assert acts == ["BLOCK_SOURCE", "SAFE_MODE", "RECON_REFUSED"]             # 차단은 하지만 스캔은 거부
