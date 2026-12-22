"""게이트웨이 시험 — 실제 TCP 소켓으로 Modbus 클라이언트가 읽고 쓴다 (127.0.0.1, 빈 포트)."""
import asyncio
import socket
import sys
import threading
import time
from pathlib import Path

import pytest
from pymodbus.client import ModbusTcpClient

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gateway import Gateway, derive_state  # noqa: E402


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _serve(**kw):
    seen = []
    g = Gateway(on_event=seen.append, **kw)
    port = free_port()
    loop = asyncio.new_event_loop()
    t = threading.Thread(target=lambda: loop.run_until_complete(g.serve("127.0.0.1", port)), daemon=True)
    t.start()
    for _ in range(50):                                   # 서버가 뜰 때까지
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            break
        except OSError:
            time.sleep(0.1)
    c = ModbusTcpClient("127.0.0.1", port=port)
    assert c.connect()
    try:
        yield g, c, seen
    finally:
        c.close()
        loop.call_soon_threadsafe(lambda: asyncio.ensure_future(g.server.shutdown()))


@pytest.fixture
def gw():
    """시연 · 평가용 열린 모드(무인증 쓰기 통과 - 3.13 의 예전 동작). 기본 거부 시험은 gw_closed 를 쓴다."""
    yield from _serve(writers=set(), open_writes=True)


@pytest.fixture
def gw_closed():
    """운영 기본값: 쓰기 허용 목록이 비어 있음 = 쓰기 전부 거부."""
    yield from _serve(writers=set(), open_writes=False)


@pytest.fixture
def gw_allow():
    """쓰기 허용 목록에 127.0.0.1 만 있다 (예: 관제 PC)."""
    yield from _serve(writers={"127.0.0.1"}, open_writes=False)


EV = [{"device_t": 1, "type": "CONTROL", "detail": "L172 valve open pump off"},
      {"device_t": 2, "type": "METER", "detail": "gen=13.4kW pump=0.0kW"}]


def test_derive_state_from_events():
    st = derive_state(EV)
    assert st == {"known": True, "level": 172, "valve": True, "pump": False, "gen": 13.4, "pump_kw": 0.0}
    calc = derive_state(EV[:1])                                      # 계량이 없으면 계산값
    assert 13.3 < calc["gen"] < 13.5 and calc["pump_kw"] == 0.0
    assert derive_state([])["known"] is False


def test_scada_reads_published_state_and_reads_are_not_reported(gw):
    g, c, seen = gw
    g.publish(derive_state(EV))
    ir = c.read_input_registers(0, 3, slave=1)
    assert list(ir.registers) == [172, 134, 0]                       # 수위 172cm · 발전 13.4kW×10 · 양수 0
    co = c.read_coils(0, 2, slave=1)
    assert list(co.bits[:2]) == [True, False]                        # 밸브 열림 · 펌프 꺼짐
    time.sleep(0.2)
    assert seen == []                                                # 읽기는 보고하지 않는다


def test_unauthenticated_write_succeeds_and_is_reported(gw):
    g, c, seen = gw
    g.publish(derive_state(EV))
    r = c.write_coil(1, True, slave=1)                               # 인증 없이 펌프 켜기 — Modbus 라서 그냥 된다
    assert not r.isError()
    assert list(c.read_coils(0, 2, slave=1).bits[:2]) == [True, True]
    time.sleep(0.2)
    assert len(seen) == 1 and seen[0]["type"] == "MB_WRITE"
    assert seen[0]["detail"] == "fc5 a1 v1 ip=127.0.0.1" and len(seen[0]["detail"]) <= 64


def test_multiple_write_function_codes_reported(gw):
    g, c, seen = gw
    c.write_register(0, 7, slave=1)                                  # FC06
    c.write_coils(0, [False, False], slave=1)                        # FC15
    time.sleep(0.3)
    fcs = sorted(e["detail"].split()[0] for e in seen)
    assert fcs == ["fc15", "fc6"]


def test_blocked_source_write_rejected_reads_still_work(gw):
    g, c, seen = gw
    g.publish(derive_state(EV))
    g.update_policy({"127.0.0.1"}, False)                            # 서버가 이 출발지를 차단했다
    r = c.write_coil(1, True, slave=1)
    assert r.isError()                                               # 거부 (Modbus 예외 응답)
    assert list(c.read_coils(0, 2, slave=1).bits[:2]) == [True, False]   # 값은 안 바뀌었다 · 읽기는 된다
    time.sleep(0.2)
    assert [e["type"] for e in seen] == ["MB_BLOCK"] and seen[0]["detail"] == "fc5 a1 v1 ip=127.0.0.1"


def test_safe_mode_rejects_all_writes_even_unlisted_source(gw):
    g, c, seen = gw
    g.publish(derive_state(EV))
    g.update_policy(set(), True)                                     # 차단 목록은 비었지만 안전 모드
    assert c.write_coil(1, True, slave=1).isError()
    assert not c.read_input_registers(0, 3, slave=1).isError()


def test_unblock_restores_writes(gw):
    g, c, seen = gw
    g.update_policy({"127.0.0.1"}, False)
    assert c.write_coil(1, True, slave=1).isError()
    g.update_policy(set(), False)                                    # 운전원이 풀었다 / TTL 만료
    assert not c.write_coil(1, True, slave=1).isError()
    assert list(c.read_coils(0, 2, slave=1).bits[:2])[1] is True


def test_read_watch_reports_out_of_map_reads_throttled_and_flood_once_per_minute():
    from gateway import ReadWatch, RATE_MAX
    w = ReadWatch()
    assert w.observe("1.1.1.1", 100.0, False) == []                              # 정상 읽기는 조용하다
    first = w.observe("1.1.1.1", 101.0, True)
    assert [e["type"] for e in first] == ["MB_OOB"] and "ip=1.1.1.1" in first[0]["detail"]
    assert w.observe("1.1.1.1", 103.0, True) == []                               # 10초 안의 반복은 보고하지 않는다 (서버를 덮지 않게)
    assert w.observe("1.1.1.1", 112.0, True)[0]["detail"].startswith("oob n=3")  # 누적 건수는 올라간다
    evs = []
    for i in range(RATE_MAX + 5):                                                # 한 출발지가 1분에 임계 초과
        evs += w.observe("2.2.2.2", 200.0 + i * 0.1, False)
    assert [e["type"] for e in evs] == ["MB_RATE"]                               # 한 번만 보고


def test_gateway_reports_oob_read_event_over_real_socket(gw):
    g, c, seen = gw
    c.read_input_registers(40, 1, slave=1)                                       # 지도 밖 주소 읽기 (예외 응답)
    for _ in range(20):
        if any(e["type"] == "MB_OOB" for e in seen):
            break
        time.sleep(0.1)
    assert any(e["type"] == "MB_OOB" and "ip=127.0.0.1" in e["detail"] for e in seen)


# ── 레드팀 관점: IP 차단은 출발지를 바꾸면(스푸핑) 그냥 통과된다 — 그래서 안전 모드를 같이 쓴다 ──
def test_ip_block_alone_is_spoofable_but_safe_mode_still_stops_the_write(gw):
    """respond.py 문서의 한계("출발지 IP 는 위조될 수 있다")를 실제 소켓으로 증명한다.
    1) 127.0.0.1 을 차단해도 127.0.0.2(루프백 별칭 - 같은 공격자가 IP 만 바꾼 상황)로는 쓰기가 그냥 통과된다.
    2) 서버가 플레이북대로 안전 모드까지 걸면, 출발지가 뭐든 상관없이 막힌다 - 2중 방어가 실제로 작동한다."""
    g, c, seen = gw
    g.publish(derive_state(EV))
    g.update_policy({"127.0.0.1"}, False)                                       # 서버가 127.0.0.1 "만" 차단 (안전 모드 아직 없음)
    spoof = ModbusTcpClient("127.0.0.1", port=c.comm_params.port, source_address=("127.0.0.2", 0))
    assert spoof.connect()
    try:
        r = spoof.write_coil(1, True, slave=1)
        assert not r.isError()                                                   # 차단 우회 성공 - IP 만 바꾸면 통과 (알려진 한계)
        assert list(c.read_coils(0, 2, slave=1).bits[:2])[1] is True             # 실제로 펌프가 켜졌다
        g.update_policy({"127.0.0.1"}, True)                                     # 서버가 안전 모드까지 걸었다 (실제 플레이북 2단계)
        r2 = spoof.write_coil(1, False, slave=1)
        assert r2.isError()                                                      # 이번엔 출발지와 상관없이 막힌다
    finally:
        spoof.close()
    assert any(e["type"] == "MB_BLOCK" and "ip=127.0.0.2" in e["detail"] for e in seen)  # 안전 모드 적용 뒤 거부는 기록된다


# ── 3.21: 쓰기 기본 거부 - 첫 번째 무인증 쓰기부터 막는다 ──
def test_first_unauthenticated_write_is_denied_before_execution(gw_closed):
    g, c, seen = gw_closed
    g.publish(derive_state(EV))
    r = c.write_coil(1, True, slave=1)                               # 서버가 아직 아무것도 탐지하기 전의 "첫 번째" 쓰기
    assert r.isError()                                               # 거부 - 예전에는 여기서 통과했다
    assert list(c.read_coils(0, 2, slave=1).bits[:2]) == [True, False]   # 코일은 그대로 (펌프 꺼짐 유지)
    time.sleep(0.2)
    assert [e["type"] for e in seen] == ["MB_WRITE"]                 # 서버가 탐지할 수 있게 보고는 한다
    assert seen[0]["detail"] == "fc5 a1 v1 ip=127.0.0.1 denied" and len(seen[0]["detail"]) <= 64


def test_every_write_function_code_denied_by_default(gw_closed):
    g, c, seen = gw_closed
    assert c.write_coil(0, True, slave=1).isError()                  # FC05
    assert c.write_coils(0, [True, True], slave=1).isError()         # FC15
    assert c.write_register(0, 9, slave=1).isError()                 # FC06
    assert c.write_registers(0, [1, 2], slave=1).isError()           # FC16
    assert list(c.read_coils(0, 2, slave=1).bits[:2]) == [False, False]
    time.sleep(0.3)
    assert len(seen) == 1 and seen[0]["detail"].endswith(" denied") and g.suppressed == 3     # 같은 출발지 · 같은 종류는 2초에 한 번만 보고 (3.25)


def test_reads_work_in_default_deny_and_are_not_reported(gw_closed):
    g, c, seen = gw_closed
    g.publish(derive_state(EV))
    assert list(c.read_input_registers(0, 3, slave=1).registers) == [172, 134, 0]
    assert not c.read_coils(0, 2, slave=1).isError()
    time.sleep(0.2)
    assert seen == []


def test_allowlisted_writer_passes_and_others_do_not(gw_allow):
    g, c, seen = gw_allow
    assert not c.write_coil(1, True, slave=1).isError()              # 허용 목록의 관제 PC 는 쓸 수 있다
    assert list(c.read_coils(0, 2, slave=1).bits[:2])[1] is True
    spoof = ModbusTcpClient("127.0.0.1", port=c.comm_params.port, source_address=("127.0.0.2", 0))
    assert spoof.connect()
    try:
        assert spoof.write_coil(1, False, slave=1).isError()         # 목록 밖 출발지는 처음부터 거부
    finally:
        spoof.close()
    assert list(c.read_coils(0, 2, slave=1).bits[:2])[1] is True     # 펌프는 그대로 켜져 있다
    time.sleep(0.2)
    assert any(e["detail"] == "fc5 a1 v0 ip=127.0.0.2 denied" for e in seen)


def test_denied_attempts_are_in_request_log_for_traffic_analysis(gw_closed):
    g, c, seen = gw_closed
    c.write_coil(1, True, slave=1)
    time.sleep(0.1)
    assert any(r[2] == 5 for r in g.requests)                        # 거부한 쓰기도 요청 기록에 남는다


def test_denied_write_event_makes_server_detection_and_marks_it_denied():
    from app import modbus_detect                                    # 서버 쪽: denied 꼬리표가 탐지에 반영되는지
    import time as _t
    now = _t.time()
    ev = lambda d: {"type": "MB_WRITE", "detail": d, "device_t": int(now), "received_at": now}
    only_denied = modbus_detect.unauthorized_writes([ev("fc5 a1 v0 ip=9.9.9.9 denied")], now, set())
    assert only_denied and only_denied[0]["denied"] is True and "거부" in only_denied[0]["detail"]
    mixed = modbus_detect.unauthorized_writes([ev("fc5 a1 v0 ip=9.9.9.9"), ev("fc5 a1 v0 ip=9.9.9.9 denied")], now, set())
    assert mixed[0]["denied"] is False                               # 하나라도 통과했으면 "거부됨" 이라고 말하지 않는다


# ── 보고 유실 방지 (3.25): 거부 폭주가 게이트웨이 자신의 보고를 서버 레이트 리밋에 걸리게 하지 않는다 ──
def test_denied_write_flood_is_reported_once_per_source_per_window(gw_closed):
    g, c, seen = gw_closed
    for _ in range(60):
        c.write_coil(1, True, slave=1)                               # 한 출발지가 거부될 쓰기를 쏟아낸다
    time.sleep(0.3)
    assert len([e for e in seen if e["type"] == "MB_WRITE"]) == 1    # 서버에는 한 건 (탐지에는 충분)
    assert g.suppressed >= 55                                        # 나머지는 묶음 처리
    assert sum(1 for r in g.requests if r[2] == 5) == 60             # 요청 기록에는 전부 남는다


def test_post_with_retry_retries_rate_limit_and_gives_up_on_real_rejection():
    import urllib.error
    from gateway import post_with_retry
    calls = []

    def flaky(ev):
        calls.append(1)
        if len(calls) < 3:
            raise urllib.error.HTTPError("u", 429, "rate", {}, None)   # 서버 레이트 리밋
    assert post_with_retry(flaky, {}, sleep=lambda s: None) is True and len(calls) == 3

    calls.clear()

    def rejected(ev):
        calls.append(1)
        raise urllib.error.HTTPError("u", 403, "forbidden", {}, None)  # 다시 보내도 소용없는 거절
    assert post_with_retry(rejected, {}, sleep=lambda s: None) is False and len(calls) == 1

    calls.clear()

    def down(ev):
        calls.append(1)
        raise OSError("연결 실패")
    assert post_with_retry(down, {}, tries=3, sleep=lambda s: None) is False and len(calls) == 3


def test_unknown_level_is_published_as_unknown_not_zero(gw):
    """서버에 수위 사건이 없으면 지표는 NaN(모름)이어야 한다 - 0.0 이면 '수위 고갈' 경보와 구분되지 않는다."""
    g, c, seen = gw
    g.publish(derive_state([]))
    assert g.level is None and g.metrics.level is None
    assert "rtu_level_cm NaN" in g.metrics.render()
    g.publish(derive_state(EV))                                     # 수위를 알게 되면 다시 숫자로 돌아온다
    assert g.level == 172.0 and "rtu_level_cm 172.0" in g.metrics.render()
