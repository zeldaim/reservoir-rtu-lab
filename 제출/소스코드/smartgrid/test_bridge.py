import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from bridge import build_payload, run_once  # noqa: E402

EV = [{"device_t": 1, "type": "CONTROL", "detail": "L172 valve open pump off"},
      {"device_t": 2, "type": "METER", "detail": "gen=13.4kW pump=0.0kW"}]


def test_payload_from_events():
    sent = []
    p = run_once(lambda: EV, sent.append, "site-a")
    assert p == {"source": "rtu-bridge", "site": "site-a", "level_cm": 172, "valve_open": True, "pump_on": False,
                 "gen_kw": 13.4, "pump_kw": 0.0}
    assert sent == [p]


def test_unknown_state_is_not_sent():
    sent = []
    assert run_once(lambda: [{"device_t": 1, "type": "FAIL", "detail": "1/5 in 60s"}], sent.append, "site-a") is None
    assert sent == []                                              # 상태를 모르면 0 으로 채워 보내지 않는다 (가짜 정상값 방지)


def test_calculated_power_when_no_meter():
    p = run_once(lambda: EV[:1], lambda _: None, "site-a")
    assert 13.3 < p["gen_kw"] < 13.5 and p["pump_kw"] == 0.0


def test_post_failure_propagates():
    import pytest

    def boom(_):
        raise RuntimeError("smartgrid 저장 실패: x")
    with pytest.raises(RuntimeError):
        run_once(lambda: EV, boom, "site-a")                       # 호출자(main)가 잡아서 알린다
