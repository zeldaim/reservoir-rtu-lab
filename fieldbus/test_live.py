"""fieldbus/live/server.py 의 Live (실시간 관제 화면 뒤 시뮬레이션) - 화면에 보이는 판정이 attack.py 체인과 같은지."""
import importlib.util
from pathlib import Path

import pytest

_spec = importlib.util.spec_from_file_location("fb_live_server", Path(__file__).parent / "live" / "server.py")
server = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(server)


def run(live, name, seconds):
    live.start(name)
    for _ in range(int(seconds / server.STEP_S)):
        live.tick()
    return live.snapshot(0)


def test_normal_running_no_alerts():
    s = server.Live("shared").snapshot(0)
    assert s["pump_running"] and s["seen_level"] == pytest.approx(s["real_level"], abs=0.02)
    assert [e for e in s["events"] if e["kind"] == "alert"] == []


def test_busoff_sensor_drops_and_pump_stops():
    s = run(server.Live("shared"), "busoff", 3)
    assert s["sensor_state"] == "bus_off" and s["sensor_tec"] == 256
    assert not s["pump_running"] and "SENSOR_STALE" in s["reasons"]
    assert any("CAN_BUS_ERROR" in e["text"] for e in s["events"])


def test_masquerade_no_auth_lies_and_mass_balance_sees_it():
    s = run(server.Live("none"), "masquerade", 15)
    assert s["real_level"] - s["seen_level"] > 0.1          # 게이트웨이가 거짓 값을 받음
    assert s["residual"] < -s["mb_limit"]


def test_masquerade_per_ecu_rejected():
    s = run(server.Live("per_ecu"), "masquerade", 15)
    assert s["seen_level"] is None and s["gw_rejected"] > 0 and not s["pump_running"]


def test_insider_drift_passes_auth_only_mass_balance():
    s = run(server.Live("per_ecu"), "drift", 15)
    assert s["gw_rejected"] == 0 and s["real_level"] - s["seen_level"] > 0.1
    assert s["residual"] < -s["mb_limit"]


@pytest.mark.parametrize("mode,accepted", [("none", True), ("shared", True), ("per_ecu", False)])
def test_insider_command(mode, accepted):
    live = server.Live(mode)
    live.start("cmd")
    assert ("받아들임" in live.events[-1]["text"]) is accepted


def test_repeated_alerts_are_grouped():
    s = run(server.Live("shared"), "busoff", 6)
    errs = [e for e in s["events"] if e["text"].startswith("CAN_BUS_ERROR")]
    assert len(errs) == 1 and errs[0]["n"] > 1


def test_unknown_attack_rejected():
    with pytest.raises(ValueError):
        server.Live("shared").start("nope")
