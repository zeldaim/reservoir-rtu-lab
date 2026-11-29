"""SCADA 화면 시험 - 실제 게이트웨이(Modbus TCP 소켓)를 읽고, 서버 쪽은 가짜 조회 함수로 대신한다. HTTP 로 화면과 /state 를 실제로 받아 본다."""
import json
import threading
import time
import urllib.request
from http.server import ThreadingHTTPServer

import pytest
from pymodbus.client import ModbusTcpClient

from gateway import derive_state
from scada_hmi import build_state, compare, make_handler, read_scada
from test_gateway import EV, _serve, free_port  # noqa: F401  (픽스처 도우미 재사용)

RTU = {"known": True, "level": 172, "valve": True, "pump": False, "gen": 13.4, "pump_kw": 0.0}


def test_compare_matches_and_flags_each_field():
    scada = {"level": 172, "valve": True, "pump": False, "gen": 13.4, "pump_kw": 0.0}
    assert compare(scada, RTU) == []
    assert compare({**scada, "level": 170}, RTU) == []                       # 허용 오차 안
    bad = compare({**scada, "level": 90, "pump": True, "valve": False, "gen": 0.0}, RTU)
    assert len(bad) == 4 and any("펌프" in d for d in bad)
    assert compare(scada, {"known": False}) == []                            # 서버가 모르면 '불일치'라고 하지 않는다


def _state(g_port, rtu=RTU, policy=((), False)):
    c = ModbusTcpClient("127.0.0.1", port=g_port)
    assert c.connect()
    try:
        return build_state(lambda: read_scada(c), lambda: rtu, lambda: (set(policy[0]), policy[1]), lambda: ["12:00:00  MODBUS_UNAUTH_WRITE  테스트"])
    finally:
        c.close()


@pytest.fixture
def gate():
    yield from _serve(writers=set(), open_writes=True)


def test_hmi_reads_real_gateway_and_detects_tamper_mismatch(gate):
    g, c, seen = gate
    g.publish(derive_state(EV))
    port = c.comm_params.port
    s = _state(port)
    assert s["scada"]["level"] == 172 and s["status"] == "ok" and s["mismatch"] == []
    c.write_coil(1, True, slave=1)                                           # 공격: 펌프 코일을 바꿈 (열린 모드) -> SCADA 가 읽는 값만 바뀐다
    s = _state(port)
    assert s["status"] == "mismatch" and any("펌프" in m for m in s["mismatch"])
    s = _state(port, policy=(["127.0.0.9"], True))
    assert s["status"] == "defense" and s["safe_mode"] and s["blocked"] == ["127.0.0.9"]


def test_hmi_survives_unreachable_sources():
    def boom():
        raise OSError("끊김")
    s = build_state(boom, boom, boom, boom)
    assert s["status"] == "offline" and len(s["errors"]) == 4 and s["scada"] is None


def test_hmi_serves_page_and_state_over_http(gate):
    g, c, seen = gate
    g.publish(derive_state(EV))
    port = c.comm_params.port
    hp = free_port()
    srv = ThreadingHTTPServer(("127.0.0.1", hp), make_handler(lambda: _state(port)))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        page = urllib.request.urlopen(f"http://127.0.0.1:{hp}/", timeout=5).read().decode()
        assert "SCADA 감시 화면" in page and "/state" in page
        st = json.loads(urllib.request.urlopen(f"http://127.0.0.1:{hp}/state", timeout=5).read())
        assert st["scada"]["level"] == 172 and st["status"] == "ok"
        with pytest.raises(urllib.error.HTTPError):
            urllib.request.urlopen(f"http://127.0.0.1:{hp}/nope", timeout=5)
    finally:
        srv.shutdown()


def test_rtu_map_manual_mode_is_flagged_as_command_integrity_problem():
    from scada_hmi import compare
    scada = {"level": 114, "valve": True, "pump": False, "motor": 30.0, "manual": True, "gen": None, "pump_kw": None}
    rtu = {"known": True, "level": 170, "valve": False, "pump": False, "gen": 0.0, "pump_kw": 0.0}
    d = compare(scada, rtu)
    assert any("수동 모드" in m for m in d) and any("밸브" in m for m in d)          # 수동 + 로직 판단(닫힘) ≠ 실제(열림)
    assert not any("수위" in m or "발전" in m for m in d)                          # RTU 지도에서는 수위 · 발전을 비교하지 않는다
    assert compare({**scada, "manual": False, "valve": False}, rtu) == []


def test_parse_metrics_reads_sidecar_text():
    from scada_hmi import parse_metrics
    text = chr(10).join(['# HELP x y', 'rtu_modbus_requests_total{fc="4"} 125', 'rtu_modbus_requests_total{fc="5"} 3',
                       'rtu_modbus_denied_total{reason="unsafe:valve_close_at_overflow"} 2', 'rtu_level_cm 195.0', 'rtu_safe_mode 1',
                       'rtu_blocked_sources 0', 'garbage line'])
    m = parse_metrics(text)
    assert m["requests"] == {"4": 125, "5": 3} and m["denied"] == {"unsafe:valve_close_at_overflow": 2}
    assert m["level"] == 195.0 and m["safe_mode"] == 1 and m["blocked"] == 0


def test_parse_metrics_nan_level_becomes_none():
    from scada_hmi import parse_metrics
    assert parse_metrics("rtu_level_cm NaN")["level"] is None


def test_build_state_sidecar_is_optional_and_errors_do_not_break_the_screen():
    from scada_hmi import build_state
    ok = lambda: {"level": 100, "valve": False, "pump": False, "gen": None, "pump_kw": None, "motor": 40.0, "manual": False, "interlock": False, "suspect": False, "rtu_safe": False}
    rtu = lambda: {"known": False}
    pol = lambda: (set(), False)
    det = lambda: []
    assert build_state(ok, rtu, pol, det)["sidecar"] is None                           # 안 주면 None (카드 숨김)
    assert build_state(ok, rtu, pol, det, fetch_sidecar=lambda: {"requests": {}, "denied": {}})["sidecar"] == {"requests": {}, "denied": {}}
    def boom():
        raise OSError("연결 거부")
    st = build_state(ok, rtu, pol, det, fetch_sidecar=boom)
    assert st["sidecar"] is None and any("사이드카 지표" in e for e in st["errors"])    # 실패해도 화면 데이터는 그대로
