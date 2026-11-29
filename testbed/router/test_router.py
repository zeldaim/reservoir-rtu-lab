"""라우터 센서 · 방화벽 동기화 시험 - 손으로 만든 패킷으로 IDS 를 시험한다 (도커 없이)."""
import socket
import struct

import fw
import ids

OT, IT = "192.168.10.0/24", "192.168.20.0/24"


def frame(src, dst, dport, payload=b"", syn=False, sport=40000):
    """이더넷 + IPv4 + TCP 프레임을 만든다 (체크섬은 센서가 보지 않으므로 0)."""
    flags = 0x02 if syn else 0x18
    tcp = struct.pack("!HHIIBBHHH", sport, dport, 0, 0, 5 << 4, flags, 8192, 0, 0) + payload
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 0, 0, 64, 6, 0, socket.inet_aton(src), socket.inet_aton(dst))
    return b"\x00" * 12 + b"\x08\x00" + ip + tcp


def mbap(fc, addr, val, tid=1):
    pdu = bytes([fc]) + struct.pack("!HH", addr, val)
    return struct.pack("!HHHB", tid, 0, len(pdu) + 1, 1) + pdu


def sensor(allowed=("192.168.20.20",)):
    return ids.Sensor(OT, IT, set(allowed))


def test_modbus_write_fc5_reported_with_source_and_value():
    s = sensor()
    ev = s.feed(frame("192.168.30.10", "192.168.10.10", 502, mbap(5, 1, 0xFF00)), 100.0)
    assert ev == [{"type": "MB_WRITE", "detail": "fc5 a1 v1 ip=192.168.30.10"}]
    ev = s.feed(frame("192.168.30.10", "192.168.10.10", 502, mbap(6, 0, 120)), 100.1)
    assert ev[0]["detail"] == "fc6 a0 v120 ip=192.168.30.10"                  # 설정값(홀딩 레지스터) 쓰기


def test_modbus_reads_and_other_traffic_are_not_reported():
    s = sensor()
    assert s.feed(frame("192.168.20.20", "192.168.10.10", 502, mbap(4, 0, 3)), 1.0) == []        # FC04 읽기
    assert s.feed(frame("192.168.20.20", "192.168.10.10", 8000, b"GET / HTTP/1.1\r\n"), 1.0) == []
    assert s.feed(b"\x00" * 60, 1.0) == []                                                          # IPv4 아님 · 쓰레기
    assert s.feed(frame("192.168.20.20", "192.168.10.10", 502, b"\x00\x01\x00\x01\x00\x02\x01\x05"), 1.0) == []   # 잘린 PDU


def test_port_scan_reported_once_per_window_with_port_count():
    s = sensor()
    evs = []
    for i, port in enumerate(range(20, 40)):
        evs += s.feed(frame("192.168.30.10", "192.168.10.10", port, syn=True), 10.0 + i * 0.1)
    scans = [e for e in evs if e["type"] == "NET_SCAN"]
    assert len(scans) == 1 and scans[0]["detail"].startswith("ports=8 ") and scans[0]["detail"].endswith("ip=192.168.30.10")
    assert not [e for e in evs if e["type"] == "NET_LATERAL"]                                       # 공격망 출발은 '이동'이 아니라 스캔
    later = []
    for i, port in enumerate(range(100, 110)):                                                      # 30초 뒤 또 훑으면 다시 보고
        later += s.feed(frame("192.168.30.10", "192.168.10.10", port, syn=True), 45.0 + i * 0.1)
    assert any(e["type"] == "NET_SCAN" for e in later)


def test_few_ports_are_not_a_scan_and_old_ports_expire():
    s = sensor()
    for i, port in enumerate((80, 443, 502, 22)):
        assert s.feed(frame("192.168.30.10", "192.168.10.10", port, syn=True), 5.0 + i) == []
    s2 = sensor()
    for i in range(6):                                                                              # 6개 보고 15초 쉬고 6개 더 = 창 안에는 6개뿐
        s2.feed(frame("1.1.1.1", "192.168.10.10", 1000 + i, syn=True), 1.0)
    out = []
    for i in range(6):
        out += s2.feed(frame("1.1.1.1", "192.168.10.10", 2000 + i, syn=True), 20.0)
    assert out == []


def test_lateral_movement_from_it_to_ot_is_reported_but_allowed_scada_is_not():
    s = sensor()
    ev = s.feed(frame("192.168.20.66", "192.168.10.10", 502, syn=True), 50.0)                       # 침해된 IT PC 가 OT 로
    assert ev == [{"type": "NET_LATERAL", "detail": "ip=192.168.20.66 dst=192.168.10.10:502"}]
    assert s.feed(frame("192.168.20.66", "192.168.10.10", 502, syn=True), 51.0) == []               # 같은 출발지는 30초에 한 번
    assert s.feed(frame("192.168.20.20", "192.168.10.10", 502, syn=True), 52.0) == []               # 허용된 SCADA 는 정상
    assert s.feed(frame("192.168.10.10", "192.168.20.10", 8000, syn=True), 53.0) == []              # OT -> IT 방향은 이동이 아니다


# ── 방화벽 동기화 ──
def test_sync_commands_replace_set_and_drop_malformed_addresses():
    cmds = fw.sync_cmds(["192.168.30.10", "192.168.30.10", "not-an-ip", "1.2.3.4; flush ruleset", "10.0.0.1"])
    assert cmds.splitlines()[0] == "flush set inet fw blocked"
    assert "{ 10.0.0.1, 192.168.30.10 }" in cmds and "flush ruleset" not in cmds and "not-an-ip" not in cmds     # 서버 응답이 오염돼도 규칙 주입 불가
    assert fw.sync_cmds([]) == "flush set inet fw blocked\n"                                                    # 비어 있으면 집합을 비움 (차단 해제 반영)


def test_static_rules_are_default_deny_and_block_before_established():
    text = open(__file__.replace("test_router.py", "rules.nft"), encoding="utf-8").read()
    assert "policy drop" in text
    assert text.index("@blocked") < text.index("ct state established")                                          # 차단된 출발지는 기존 연결도 끊는다
    assert "192.168.20.20 ip daddr 192.168.10.10 tcp dport 502 accept" in text                                  # 허용 통로는 SCADA -> RTU 하나
    assert "ip saddr 192.168.30" not in text                                                                   # 공격망 주소를 허용하는 규칙이 없다
