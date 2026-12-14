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
    # 잘린 PDU · 프로토콜 번호 1: 쓰기로는 안 보지만 형식 위반으로는 보고한다 (12-08 2차, 명령 주입 C4 - 예전엔 아무것도 안 보고)
    assert s.feed(frame("192.168.20.20", "192.168.10.10", 502, b"\x00\x01\x00\x01\x00\x02\x01\x05"), 1.0) == [
        {"type": "MB_BAD", "detail": "proto ip=192.168.20.20"}]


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


# ── 2026-12-08: 비정상 폴링 · 통신 품질 · 물질수지 ──
SCADA_IP, RTU_IP, ATK_IP = "192.168.20.20", "192.168.10.10", "192.168.30.10"


def read_req(src, tid, count=5, sport=40000):
    return frame(src, RTU_IP, 502, struct.pack("!HHHBBHH", tid, 0, 6, 1, 4, 0, count), sport=sport)


def read_resp(dst, tid, regs, sport=40000):
    body = struct.pack(f"!{len(regs)}H", *regs)
    pdu = bytes([4, len(body)]) + body
    return frame(RTU_IP, dst, sport, struct.pack("!HHHB", tid, 0, len(pdu) + 1, 1) + pdu, sport=502)


def types(evs):
    return [e["type"] for e in evs]


def test_unknown_poller_reported_once_but_allowed_scada_reads_are_silent():
    s = sensor()
    assert s.feed(read_req(SCADA_IP, 1), 1.0) == []
    ev = s.feed(read_req(ATK_IP, 1), 1.0)
    assert ev == [{"type": "NET_POLL", "detail": f"fc4 ip={ATK_IP} dst={RTU_IP}"}]
    assert s.feed(read_req(ATK_IP, 2), 2.0) == []                             # 30초에 한 번


def test_poll_rate_over_limit_reported_as_mb_rate():
    s = sensor()
    evs = []
    for i in range(101):                                                     # 10초 안에 101건
        evs += s.feed(read_req(SCADA_IP, i), 1.0 + i * 0.09)
    rate = [e for e in evs if e["type"] == "MB_RATE"]                          # (응답을 안 줘서 MB_NO_RESP 도 나온다 - 여기서는 안 본다)
    assert len(rate) == 1 and rate[0]["detail"] == f"rate n=101 ip={SCADA_IP}"
    s2 = sensor()
    assert not any(e["type"] == "MB_RATE" for i in range(200) for e in s2.feed(read_req(SCADA_IP, i), i * 0.2))  # 초당 5건 - 정상 + 확인 읽기


def test_slow_response_and_no_response_are_measured_per_transaction():
    s = sensor()
    s.feed(read_req(SCADA_IP, 7), 10.0)
    assert s.feed(read_resp(SCADA_IP, 7, [100, 300, 0, 0, 20]), 10.1) == []     # 100ms - 정상
    s.feed(read_req(SCADA_IP, 8), 11.0)
    ev = s.feed(read_resp(SCADA_IP, 8, [100, 300, 0, 0, 20]), 11.8)
    assert ev == [{"type": "MB_RESP_SLOW", "detail": f"ms=800 rtu={RTU_IP}"}]
    s.feed(read_req(SCADA_IP, 9), 20.0)
    s.feed(read_req(SCADA_IP, 9), 21.0)                                      # 재전송 (같은 거래 번호)
    assert s.feed(b"", 22.9) == []
    assert s.feed(b"", 23.1) == [{"type": "MB_NO_RESP", "detail": f"n=1 rtu={RTU_IP}"}]


def test_blocked_attacker_requests_do_not_look_like_a_comm_failure():
    s = sensor()
    s.feed(read_req(ATK_IP, 1), 1.0)
    assert not any(e["type"] == "MB_NO_RESP" for e in s.feed(b"", 10.0))


def feed_plant(s, levels, q_in, q_out, t0=100.0):
    evs = []
    for i, lv in enumerate(levels):
        t = t0 + i
        s.feed(read_req(SCADA_IP, i), t)
        evs += s.feed(read_resp(SCADA_IP, i, [lv, 300, 0, q_in, q_out]), t + 0.05)
    return evs


def test_mass_balance_holds_for_a_consistent_tank():
    s = sensor()
    # 유입 17 L/s · 유출 2 L/s -> 1.5 cm/s 상승. 정수 cm 로 반올림된 수위
    assert feed_plant(s, [int(60 + 1.5 * i) for i in range(30)], 170, 20) == []


def test_stuck_level_sensor_breaks_the_mass_balance():
    s = sensor()
    evs = feed_plant(s, [60] * 30, 170, 20)                                  # 펌프가 도는데 수위가 그대로
    bal = [e for e in evs if e["type"] == "PROC_BALANCE"]
    assert len(bal) == 1 and bal[0]["detail"].startswith("res=-2")           # 15초 x 1.5cm/s = 약 -22cm
    assert len(bal[0]["detail"]) <= 64


def test_pcap_writer_produces_a_readable_capture_and_stops_at_the_cap(tmp_path):
    f = read_req(SCADA_IP, 1)
    assert ids.is_modbus(f) and not ids.is_modbus(frame(SCADA_IP, RTU_IP, 8000, b"x"))
    cap = ids.Pcap(tmp_path / "m.pcap", max_bytes=24 + 2 * (16 + len(f)))
    for i in range(5):
        cap.write(f, 100.0 + i)
    raw = (tmp_path / "m.pcap").read_bytes()
    magic, vmaj, vmin, _, _, snap, link = struct.unpack("<IHHiIII", raw[:24])
    assert (magic, vmaj, vmin, link) == (0xA1B2C3D4, 2, 4, 1) and cap.n == 2
    ts, us, incl, orig = struct.unpack("<IIII", raw[24:40])
    assert ts == 100 and incl == orig == len(f) and raw[40:40 + incl] == f and len(raw) == 24 + 2 * (16 + len(f))


def test_mass_balance_is_not_judged_across_a_polling_gap():
    """폴링이 5초 밀린 사이 펌프 → 밸브로 바뀌면 적분이 틀린다 - 그 창은 판정하지 않는다 (12-08 테스트베드 오탐 res=-9)."""
    s = sensor()
    t, lv, evs = 100.0, 160.0, []
    for i in range(12):                                                      # 채우는 중 (유입 15 · 유출 2)
        s.feed(read_req(SCADA_IP, i), t)
        evs += s.feed(read_resp(SCADA_IP, i, [int(lv), 300, 0, 150, 20]), t)
        t, lv = t + 1, lv + 1.3
    lv += 3 * 1.3 - 2 * 2.0                                                  # 5초 공백: 3초 더 채우고 2초 비움 (유출 22)
    t += 4
    for i in range(12, 30):                                                  # 비우는 중
        s.feed(read_req(SCADA_IP, i), t)
        evs += s.feed(read_resp(SCADA_IP, i, [int(lv), 300, 0, 0, 220]), t)
        t, lv = t + 1, lv - 2.0
    assert not any(e["type"] == "PROC_BALANCE" for e in evs)


def test_mass_balance_uses_the_process_time_scale():
    """RTU 가 3배 빠르게 돌면 벽시계 1초에 공정 3초 분량이 흐른다 - 배율을 모르면 정상 탱크가 위반으로 보인다 (12-08 테스트베드 오탐)."""
    fast = [round(150 - 1.5 * i) for i in range(30)]                         # 유출 5 L/s = 0.5 cm/s, x3 = 1.5 cm/s
    assert any(e["type"] == "PROC_BALANCE" for e in feed_plant(sensor(), fast, 0, 50))
    s3 = ids.Sensor(OT, IT, {SCADA_IP}, time_scale=3)
    assert feed_plant(s3, fast, 0, 50) == []
    assert any(e["type"] == "PROC_BALANCE" for e in feed_plant(ids.Sensor(OT, IT, {SCADA_IP}, time_scale=3), [100] * 30, 170, 20))


# ── 2026-12-08 2차: 예측 모델 (펌프 · 밸브 상태만으로 수위 예측, 유량계와 독립) ──
def coil_req(tid, sport=40000):
    return frame(SCADA_IP, RTU_IP, 502, struct.pack("!HHHBBHH", tid, 0, 6, 1, 1, 0, 3), sport=sport)


def coil_resp(tid, valve, pump, sport=40000):
    pdu = bytes([1, 1, int(valve) | int(pump) << 1])
    return frame(RTU_IP, SCADA_IP, sport, struct.pack("!HHHB", tid, 0, len(pdu) + 1, 1) + pdu, sport=502)


def plant_run(s, samples, t0=100.0):
    """samples: [(수위, 유입×10, 유출×10, 밸브, 펌프)] 1초 간격 (SCADA 처럼 코일 → 입력 레지스터 순으로 읽는다)."""
    evs = []
    for i, (lv, qi, qo, valve, pump) in enumerate(samples):
        t = t0 + i
        s.feed(coil_req(2 * i), t)
        evs += s.feed(coil_resp(2 * i, valve, pump), t + 0.01)
        s.feed(read_req(SCADA_IP, 2 * i + 1), t + 0.02)
        evs += s.feed(read_resp(SCADA_IP, 2 * i + 1, [lv, 300, 0, qi, qo]), t + 0.03)
    return evs


def true_plant(n, level, pump, valve, scale=3, seed=5):
    import physics
    tk, out = physics.Tank(200, level, seed=seed), []
    for _ in range(n):
        out.append((round(tk.level), round(tk.q_in * 10), round(tk.q_out * 10), valve, pump))
        tk.step(float(scale), pump, valve)
    return out


def test_model_prediction_is_quiet_for_the_real_plant():
    for pump, valve, lv in [(True, False, 60), (False, True, 160), (False, False, 120), (True, True, 100)]:
        evs = plant_run(ids.Sensor(OT, IT, {SCADA_IP}, time_scale=3), true_plant(30, lv, pump, valve))
        assert not any(e["type"] in ("PROC_MODEL", "PROC_BALANCE") for e in evs), (pump, valve, evs)


def test_spoofed_level_with_matching_fake_flows_fools_the_balance_but_not_the_model():
    """RTU 가 수위와 유량을 서로 맞게 함께 위조(재생)하면 물질수지는 통과한다. 코일(펌프 켬)로 예측한 상승과 안 맞아서 모델이 잡는다."""
    fake = [(120 - i // 3, 0, 11, False, True) for i in range(30)]          # 벽시계 1초에 1/3 cm 하강 = 1.1 L/s x 0.1 x 3배속 (유량도 맞춤), 실제 펌프는 켜짐
    evs = plant_run(ids.Sensor(OT, IT, {SCADA_IP}, time_scale=3), fake)
    assert not any(e["type"] == "PROC_BALANCE" for e in evs)
    model = [e for e in evs if e["type"] == "PROC_MODEL"]
    assert len(model) == 1 and len(model[0]["detail"]) <= 64


def test_model_tolerates_coil_read_one_sample_behind_the_level():
    """12-08 시연 녹화 오탐 재현: 배수(밸브 열림)가 50cm 에서 급수(펌프 켬)로 바뀔 때 코일은 옛 상태, 수위 · 유량은 새 상태로 읽힌
    표본이 하나 있다 (실제 pcap: L53 '밸브 열림 · 펌프 꺼짐' 인데 유입 18.5). 예전 계산은 res=10 으로 탐지했다."""
    import physics
    tk, rows, prev, on = physics.Tank(200, 111, seed=5), [], None, False
    for i in range(20):
        on = on or tk.level <= 53                                   # 하한 근처에서 급수로 전환 (그 뒤 유지)
        true = (not on, on)                                         # (밸브, 펌프)
        coil = prev if prev and prev != true else true              # 바뀐 첫 표본은 코일이 한 박자 늦다
        tk.step(3.0, true[1], true[0])                              # 이번 표본의 수위 · 유량은 새 상태로 움직인 값
        rows.append((round(tk.level), round(tk.q_in * 10), round(tk.q_out * 10), coil[0], coil[1]))
        prev = true
    assert any(r[3] and r[1] > 0 for r in rows), "어긋난 표본이 만들어지지 않았다"
    evs = plant_run(ids.Sensor(OT, IT, {SCADA_IP}, time_scale=3), rows)
    assert not any(e["type"] == "PROC_MODEL" for e in evs), evs


def test_model_is_skipped_until_coil_states_are_known():
    s = ids.Sensor(OT, IT, {SCADA_IP}, time_scale=3)
    assert not any(e["type"] == "PROC_MODEL" for e in feed_plant(s, [120] * 30, 0, 0))   # 코일을 한 번도 못 봄


# ── 2차: 명령 주입 (형식이 잘못된 Modbus) ──
def test_malformed_modbus_requests_are_reported_and_normal_ones_are_not():
    s = sensor()
    good = mbap(6, 0, 170)
    assert ids.malformed(good) is None and not any(e["type"] == "MB_BAD" for e in s.feed(frame(SCADA_IP, RTU_IP, 502, good), 1.0))
    bad_proto = good[:2] + b"\x00\x07" + good[4:]
    bad_len = good[:4] + b"\x00\x40" + good[6:]
    bad_fc = good[:7] + bytes([90]) + good[8:]
    got = []
    for i, p in enumerate((bad_proto, bad_len, bad_fc)):
        got += [e["detail"] for e in s.feed(frame(ATK_IP, RTU_IP, 502, p, sport=41000 + i), 2.0 + i) if e["type"] == "MB_BAD"]
    assert got == [f"proto ip={ATK_IP}", f"len ip={ATK_IP}", f"fc90 ip={ATK_IP}"]
