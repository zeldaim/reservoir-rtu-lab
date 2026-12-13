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


# ── 읽기 정찰 · 폭주 탐지 (3.18 평가가 가리킨 두 규칙) ──
def test_detect_recon_and_flood_from_gateway_events():
    import time
    from app import modbus_detect as md
    now = time.time()
    evs = [{"type": "MB_OOB", "device_t": now - 5, "detail": "oob n=3 ip=10.0.0.7"},
           {"type": "MB_OOB", "device_t": now - 2, "detail": "oob n=9 ip=10.0.0.7"},
           {"type": "MB_RATE", "device_t": now - 1, "detail": "rate n=412 ip=10.0.0.8"},
           {"type": "MB_OOB", "device_t": now - 5000, "detail": "oob n=1 ip=10.0.0.9"}]      # 오래된 사건은 제외
    r = md.recon_reads(evs, now)
    assert [(d["kind"], d["src_ip"], d["count"]) for d in r] == [("MODBUS_RECON", "10.0.0.7", 9)]
    f = md.flood(evs, now)
    assert [(d["kind"], d["src_ip"], d["count"]) for d in f] == [("MODBUS_FLOOD", "10.0.0.8", 412)]
    assert md.recon_reads([{"type": "MB_OOB", "device_t": now, "detail": "형식 틀림"}], now) == []


def test_new_detections_only_notify_never_block():
    from app.respond import plan
    for kind in ("MODBUS_RECON", "MODBUS_FLOOD"):
        assert [a["action"] for a in plan({"kind": kind, "src_ip": "10.0.0.7"})] == ["NOTIFY"]          # 읽기는 막지 않는다


# ── 허니팟(decoy) — 스캐닝 단계에서 공격 전에 선제 차단 (3.20) ──
def test_honeypot_hits_detected_from_gateway_events_and_ports_deduplicated():
    import time
    from app import modbus_detect as md
    now = time.time()
    evs = [{"type": "HP_HIT", "device_t": now - 5, "detail": "port=2323 ip=10.0.0.9"},
           {"type": "HP_HIT", "device_t": now - 2, "detail": "port=2404 ip=10.0.0.9"},    # 같은 출발지, 다른 허니팟 포트
           {"type": "HP_HIT", "device_t": now - 5000, "detail": "port=23 ip=10.0.0.5"}]   # 오래된 사건은 제외
    r = md.honeypot_hits(evs, now)
    assert [(d["kind"], d["src_ip"], d["count"]) for d in r] == [("HONEYPOT_HIT", "10.0.0.9", 2)]
    assert md.honeypot_hits([{"type": "HP_HIT", "device_t": now, "detail": "형식 틀림"}], now) == []


def test_honeypot_hit_blocks_source_and_sets_safe_mode_before_any_write():
    """쓰기 탐지(MODBUS_UNAUTH_WRITE)와 같은 대응이지만, 실제로는 Modbus 쓰기가 한 번도 없었어도 바로 걸린다."""
    from app.respond import plan
    acts = plan({"kind": "HONEYPOT_HIT", "src_ip": "10.0.0.9", "count": 2})
    assert [a["action"] for a in acts] == ["BLOCK_SOURCE", "SAFE_MODE"]
    assert acts[0]["target"] == "10.0.0.9"


def test_never_block_accepts_cidr_ranges():
    """12-13 (외부 검증 2-7): 운전원 · 게이트웨이 대역을 통째로 보호한다. 형식이 잘못된 항목은 무시하고 나머지는 그대로 쓴다."""
    prot = {"10.0.0.9", "10.0.1.0/24", "not-a-net/99", "fd00::/8"}
    assert respond.is_protected("10.0.0.9", prot)
    assert respond.is_protected("10.0.1.77", prot)
    assert respond.is_protected("fd00::5", prot)
    assert not respond.is_protected("10.0.2.1", prot)
    assert not respond.is_protected("garbage", prot)
    st = FakeStore()
    det = {"kind": "MODBUS_UNAUTH_WRITE", "src_ip": "10.0.1.50", "count": 1}
    acts = [a["action"] for a in respond.apply(st, "s", det, 0, protected=prot, probe=lambda ip, p: False)]
    assert "BLOCK_SKIPPED" in acts and "BLOCK_SOURCE" not in acts
