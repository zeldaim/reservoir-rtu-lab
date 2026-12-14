"""필드버스 3단계 시험: 안전 로직 · 인터락 · 와치독 · 비상정지 (시뮬레이션, IDS 와 독립)."""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from fieldbus import codec, secoc  # noqa: E402
from fieldbus.bus import Frame  # noqa: E402
from fieldbus.safety import Limits, SafetyLogic  # noqa: E402
from fieldbus.zone import FieldZone  # noqa: E402

KEY = b"k" * 16


def _healthy(s: SafetyLogic, t: int, level=3.6, press=3.2, amps=10.0):
    s.on_command_ok(t)
    s.feed(t, level_m=level, pressure_bar=press)
    s.feed(t, amps=amps)


# ── 안전 로직 단위 ──
def test_normal_operation_allows_pump_without_trips():
    s = SafetyLogic()
    for t in range(0, 5000, 100):
        _healthy(s, t)
    r = s.evaluate(5000)
    assert r["pump_allowed"] and r["reasons"] == [] and s.trips == 0


@pytest.mark.parametrize("kw,reason", [({"amps": 20.0}, "OVERCURRENT"), ({"press": 7.5}, "OVERPRESSURE"), ({"level": 4.9}, "LEVEL_HH")])
def test_hazard_latches_and_stays_tripped_after_the_hazard_clears(kw, reason):
    s = SafetyLogic()
    for t in range(0, 1000, 100):
        _healthy(s, t)
    t = 1000
    if "level" in kw:                                      # 수위는 한 번에 못 뛴다 - 현실적인 속도로 올린다
        lv = 3.6
        while lv < kw["level"]:
            lv, t = lv + 0.004, t + 100
            _healthy(s, t, level=lv)
        _healthy(s, t + 100, level=kw["level"])
        t += 100
    else:
        _healthy(s, t, **kw)
    assert reason in s.evaluate(t)["reasons"]
    for t in range(t + 100, t + 2100, 100):                # 위험 조건이 사라져도
        _healthy(s, t)
    assert reason in s.evaluate(t)["reasons"] and not s.evaluate(t)["pump_allowed"]           # 래치는 남는다
    assert s.reset() is True and s.evaluate(t)["pump_allowed"]                              # 현장 리셋으로만 풀린다


def test_reset_refused_while_hazard_persists():
    s = SafetyLogic()
    for t in range(0, 1000, 100):
        _healthy(s, t)
    _healthy(s, 1000, amps=20.0)
    _healthy(s, 1100, amps=20.0)
    assert s.reset() is False and "OVERCURRENT" in s.evaluate(1100)["reasons"]


def test_estop_latches_and_cannot_be_reset_while_pressed():
    s = SafetyLogic()
    _healthy(s, 0)
    s.estop()
    assert not s.evaluate(100)["pump_allowed"] and not s.evaluate(100)["valve_allowed"]
    assert s.reset() is False                              # 버튼이 눌려 있는 동안은 리셋 불가
    s.release_estop()
    _healthy(s, 200)
    assert s.reset() is True


def test_watchdog_trips_when_commands_stop_and_recovers_when_they_return():
    s = SafetyLogic()
    for t in range(0, 4000, 100):
        s.feed(t, level_m=3.6, pressure_bar=3.2)
        s.feed(t, amps=10.0)
        if t < 1000:
            s.on_command_ok(t)
    assert "WATCHDOG" in s.evaluate(4000)["reasons"]       # 3초 넘게 명령 없음
    s.on_command_ok(4000)
    s.feed(4000, level_m=3.6, pressure_bar=3.2)
    s.feed(4000, amps=10.0)
    assert s.evaluate(4000)["pump_allowed"]                # 비래치: 복구된다


def test_stale_sensor_frames_fail_safe():
    s = SafetyLogic()
    for t in range(0, 2000, 100):
        _healthy(s, t)
    s.on_command_ok(3500)
    assert "SENSOR_STALE" in s.evaluate(3500)["reasons"]


def test_sudden_level_jump_is_invalid_input_and_fails_safe():
    s = SafetyLogic()
    for t in range(0, 1000, 100):
        _healthy(s, t)
    _healthy(s, 1100, level=2.0)                           # 0.1초에 1.6 m = 불가능
    assert "SENSOR_INVALID" in s.evaluate(1100)["reasons"]


def test_out_of_range_input_is_invalid():
    s = SafetyLogic()
    _healthy(s, 0)
    _healthy(s, 100, level=9.0)
    assert "SENSOR_INVALID" in s.evaluate(100)["reasons"]


def test_known_limit_slow_drift_spoof_evades_the_rate_check():
    """인터락은 입력의 신뢰도까지만 안전하다: 천천히 조금씩 바꾼 위조(drift)는 변화율 검사를 통과한다. 문서의 한계 항목."""
    s = SafetyLogic()
    lvl, t = 3.6, 0
    for _ in range(300):
        t += 100
        lvl -= 0.001                                        # 초당 0.01 m: 한계(0.05)보다 느리게 '낮아 보이게'
        _healthy(s, t, level=lvl)
    assert s.evaluate(t)["pump_allowed"] and s.trips == 0


def test_trip_is_reported_once_per_event():
    ev = []
    s = SafetyLogic(report=lambda k, d: ev.append((k, d)))
    for t in range(0, 500, 100):
        _healthy(s, t)
    for t in range(500, 1500, 100):
        _healthy(s, t, amps=20.0)
    assert ev == [("SAFETY_TRIP", "OVERCURRENT 20.0A")]


def test_instances_do_not_share_state():
    a, b = SafetyLogic(), SafetyLogic()
    _healthy(a, 0, amps=20.0)
    assert b._hz["amps"] is None and not b.latched


# ── 구역 통합: 설비가 실제로 안전 상태로 간다 ──
def test_zone_normal_run_with_safety_has_no_trip_and_pump_runs():
    z = FieldZone(safety=True, ids=True, tel_every_ms=0)
    z.tick(60.0)
    assert z.safety.trips == 0 and z.actuator.pump_allowed and z.ids.alerts == []


def test_zone_overcurrent_stops_the_pump_in_the_plant():
    z = FieldZone(safety=True, tel_every_ms=0)
    z.tick(5.0)
    assert z.plant.pump_a_run
    z.plant.clear_level = 2.0                              # 펌프가 돌아야 하는 수위
    z.bus.send(Frame(codec.ID_POWER, codec.enc_power(400, 20.0, 9000), z.now_ms, "sensor_ecu"))   # 과전류 프레임 (센서 ECU 가 보낸 것으로)
    z.tick(3.0)
    assert "OVERCURRENT" in z.safety.latched
    assert z.plant.pump_inhibit and not z.plant.pump_a_run
    assert z.plant.flow < 70                                # 유량이 줄어든다 (시간 상수 5초: 3초 뒤 약 57)


def test_zone_watchdog_stops_pump_when_gateway_goes_silent_even_if_ids_is_off():
    z = FieldZone(safety=True, ids=False, tel_every_ms=0)
    z.tick(3.0)
    z.gateway.keepalive_ms = 0                              # 게이트웨이 정지 (공격 · 고장)
    z.tick(6.0)
    assert "WATCHDOG" in z.safety.evaluate(z.now_ms)["reasons"] and not z.actuator.pump_allowed
    assert z.plant.pump_inhibit


def test_zone_fail_safe_does_not_depend_on_the_ids():
    """IDS 가 없거나 죽어도 안전 로직은 같은 결과를 낸다."""
    for ids in (False, True):
        z = FieldZone(safety=True, ids=ids, tel_every_ms=0)
        z.tick(2.0)
        z.safety.estop()
        z.tick(1.0)
        assert not z.actuator.pump_allowed and z.plant.pump_inhibit


def test_zone_spoofed_level_jump_without_auth_triggers_a_failsafe_blip_then_recovers():
    """위조가 가용성 공격이 되는 경우: 거짓 값이 변화율 검사에 걸려 순간 안전 상태로 간다(fail-safe). 다음 정상 프레임이 오면 비래치라 복구된다."""
    z = FieldZone(safety=True, tel_every_ms=0)
    z.tick(3.0)
    z.bus.send(Frame(codec.ID_LEVEL, codec.enc_level(5.5, 104.0, 3.2), z.now_ms, "attacker"))
    assert not z.safety.evaluate(z.now_ms)["pump_allowed"] and "SENSOR_INVALID" in z.safety.evaluate(z.now_ms)["reasons"]
    z.tick(1.0)
    assert z.actuator.pump_allowed and not z.safety.latched         # 래치되지 않는다 - 값이 정상으로 돌아오면 복구


def test_zone_spoofed_level_with_auth_is_ignored_by_safety():
    z = FieldZone(key=KEY, safety=True, tel_every_ms=0)
    z.tick(3.0)
    bad = codec.enc_level(5.5, 104.0, 3.2) + b"\x00\x01" + b"\x00" * secoc.MAC_LEN
    z.bus.send(Frame(codec.ID_LEVEL, bad, z.now_ms, "attacker"))
    z.tick(2.0)
    assert z.actuator.pump_allowed and z.safety.trips == 0


def test_valve_command_cannot_reopen_after_estop():
    z = FieldZone(safety=True, tel_every_ms=0)
    z.tick(1.0)
    z.safety.estop()
    z.gateway.command(True, True, z.now_ms)                 # 버스로 열라고 해도
    z.tick(1.0)
    assert not z.actuator.valve and not z.actuator.pump
