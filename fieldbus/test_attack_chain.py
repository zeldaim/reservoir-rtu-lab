"""필드버스 확장 시험 (2026-12-13): 버스오프 · 사칭, 천천히 바꾼 위조와 물질수지, ECU 별 키. 전부 시뮬레이션."""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from fieldbus import attack, codec, keys, secoc  # noqa: E402
from fieldbus.bus import RECOVERY_MS, TEC_BUS_OFF, Frame, VirtualBus  # noqa: E402
from fieldbus.mass_balance import inflow_from_amps  # noqa: E402
from fieldbus.zone import FieldZone  # noqa: E402

MASTER = b"m" * 16


# ── 오류 격리 모델 (bus.py) ──
class _Sink:
    name = "rx"

    def __init__(self):
        self.got = []

    def on_frame(self, f):
        self.got.append(f)


def test_without_jamming_the_bus_behaves_exactly_as_before():
    bus, rx = VirtualBus(), _Sink()
    bus.attach(rx)
    assert bus.send(Frame(0x100, b"x", 0, "a")) is True
    assert len(rx.got) == 1 and bus.tec == {} and bus.errors == []


def test_jammed_sender_goes_bus_off_after_32_errors_and_recovers_after_recovery_time():
    bus, rx, errs = VirtualBus(), _Sink(), []
    bus.attach(rx)
    bus.tap(lambda f: errs.append(f) if f.error else None)
    bus.jam(lambda f: f.src == "victim")
    assert bus.send(Frame(0x100, b"x", 1000, "victim")) is False
    assert len(errs) == TEC_BUS_OFF // 8 == 32                          # 자동 재전송마다 +8 -> 32번째에 256
    assert bus.state("victim", 1000) == "bus_off" and rx.got == []
    assert bus.send(Frame(0x100, b"x", 1500, "victim")) is False and bus.dropped["victim"] == 1
    assert bus.send(Frame(0x100, b"y", 1000, "other")) is True          # 다른 노드는 영향 없음
    bus._jammers.clear()
    assert bus.send(Frame(0x100, b"z", 1000 + RECOVERY_MS, "victim")) is True and bus.tec["victim"] == 0


def test_error_frames_reach_taps_only_not_nodes():
    bus, rx = VirtualBus(), _Sink()
    bus.attach(rx)
    seen = []
    bus.tap(seen.append)
    bus.jam(lambda f: True)
    bus.send(Frame(0x100, b"x", 0, "v"))
    assert rx.got == [] and seen and all(f.error and f.data == b"" for f in seen)


# ── 1. 버스오프 · 사칭 ──
@pytest.mark.parametrize("auth", [False, True])
def test_busoff_is_detected_and_safety_stops_the_pump(auth):
    r = attack.run("busoff", auth)
    assert r["victim_bus_off"] is True
    assert "CAN_BUS_ERROR" in r["alerts"]                                 # 오류 집중
    assert r["pump_allowed"] is False and r["safety_reasons"] == ["SENSOR_STALE"]     # 센서가 끊기면 안전 쪽으로
    assert r["gateway_polluted"] is False


def test_busoff_masquerade_without_auth_fools_gateway_and_safety_but_bus_error_and_mass_balance_see_it():
    """인증이 없으면: 사칭 프레임은 주기도 맞아서 주기 규칙은 조용하고, 안전 로직은 천천히 바뀐 값에 속는다.
    잡는 것은 버스오프 순간의 오류 집중(CAN_BUS_ERROR)과 물질수지(FIELD_MASS_BALANCE) 둘이다."""
    r = attack.run("busoff_masquerade", auth=False)
    assert r["victim_bus_off"] and r["gateway_polluted"] and r["pump_allowed"]
    assert r["alerts"] == ["CAN_BUS_ERROR"]
    assert "FIELD_MASS_BALANCE" in r["field_reports"] and r["mass_balance_alerts"] >= 1


@pytest.mark.parametrize("keying", ["shared", "per_ecu"])
def test_busoff_masquerade_with_auth_is_rejected_and_ends_in_safe_stop(keying):
    r = attack.run("busoff_masquerade", auth=True, keying=keying)
    assert r["gateway_polluted"] is False and r["gateway_rejected"] > 0
    assert {"CAN_BUS_ERROR", "CAN_AUTH_FAIL"} <= set(r["alerts"])
    assert r["pump_allowed"] is False and r["safety_reasons"] == ["SENSOR_STALE"]


def test_bus_error_rule_is_silent_in_a_normal_minute_with_every_check_on():
    z = FieldZone(key=keys.Keyring(MASTER), ids=True, safety=True, mass_balance=True, tel_every_ms=0)
    z.tick(60.0)
    assert z.ids.alerts == [] and z.bus.errors == [] and z.mass.alerts == []


# ── 2. 천천히 바꾼 위조 · 물질수지 ──
@pytest.mark.parametrize("keying", ["shared", "per_ecu"])
def test_insider_drift_passes_authentication_and_safety_but_mass_balance_catches_it(keying):
    """털린 센서 ECU 는 자기 키로 서명하므로 인증 · IDS 는 못 본다. 안전 로직 변화율 검사도 통과한다 (S1 한계).
    물질수지는 '수위가 내려갈 이유가 없다'로 잡는다."""
    r = attack.run("drift_insider", auth=True, keying=keying)
    assert r["alerts"] == [] and r["gateway_polluted"] and r["pump_allowed"]
    assert r["mass_balance_alerts"] >= 1


def test_mass_balance_has_no_alert_in_15_minutes_of_normal_run_or_while_pump_is_stopped():
    z = FieldZone(ids=True, mass_balance=True, tel_every_ms=0)             # 안전 로직 없이 (안전 로직은 매초 inhibit 를 다시 쓴다)
    z.tick(900.0)
    assert z.mass.alerts == []
    z.plant.pump_inhibit = True                                            # 펌프 정지 -> 수위가 실제로 내려간다
    lv0 = z.plant.clear_level
    z.tick(600.0)
    assert z.plant.clear_level < lv0 - 0.3 and z.mass.alerts == []         # 진짜 변화는 예측과 맞는다


def test_mass_balance_long_window_catches_a_drift_too_slow_for_the_short_window():
    z = FieldZone(mass_balance=True, tel_every_ms=0)
    z.tick(5.0)
    z.sensor.plant = attack._DriftingPlant(z.plant, z, z.now_ms, 0.0003)  # 60초에 0.018 m (짧은 창 0.05 아래)
    z.tick(700.0)
    assert z.mass.alerts and all(a["window_s"] == 600 for a in z.mass.alerts)


def test_known_limit_consistent_forgery_of_level_and_outflow_evades_mass_balance():
    """한계: 수위와 송수 유량은 같은 ECU · 같은 프레임이다. 물리를 아는 공격자가 둘을 맞춰 바꾸면 물질수지는 못 잡는다."""
    z = FieldZone(mass_balance=True, tel_every_ms=0)
    z.tick(5.0)
    z.sensor.plant = attack._DriftingPlant(z.plant, z, z.now_ms, 0.0003, consistent=True)
    z.tick(700.0)
    assert z.mass.alerts == []
    assert z.gateway.values[codec.ID_LEVEL]["level_m"] < z.plant.clear_level - 0.15      # 그래도 거짓 값은 들어가 있다


def test_inflow_estimate_inverts_the_pump_load_model_and_matches_the_plant_design_flow():
    from fieldbus import electrical, mass_balance
    from plant.model import DESIGN_M3H
    assert mass_balance.DESIGN_M3H == DESIGN_M3H
    for q in (0.0, 50.0, 104.0):
        _v, a, _w = electrical.pump_power(q > 0, q, DESIGN_M3H)
        assert inflow_from_amps(a) == pytest.approx(q, abs=0.5)


# ── 3. ECU 별 키 ──
def test_per_ecu_keys_differ_and_each_ecu_holds_only_what_it_receives():
    kr = keys.Keyring(MASTER)
    assert len({kr.ecu_key(e) for e in ("sensor_ecu", "gateway", "actuator_ecu")}) == 3
    assert set(kr.held_by("sensor_ecu")) == {"sensor_ecu"}
    assert set(kr.held_by("gateway")) == {"gateway", "sensor_ecu", "actuator_ecu"}
    assert set(kr.held_by("actuator_ecu")) == {"actuator_ecu", "sensor_ecu", "gateway"}


def test_compromised_sensor_cannot_sign_commands_with_per_ecu_keys():
    kr = keys.Keyring(MASTER)
    assert kr.can_sign("sensor_ecu", codec.ID_LEVEL) and not kr.can_sign("sensor_ecu", codec.ID_CMD)


def test_known_limit_receivers_hold_other_ecus_keys_so_a_compromised_actuator_can_forge_sensor_frames():
    """대칭키의 한계: 액추에이터는 안전 로직 입력을 확인하려고 센서 키를, 명령을 확인하려고 게이트웨이 키를 갖는다."""
    kr = keys.Keyring(MASTER)
    assert kr.can_sign("actuator_ecu", codec.ID_LEVEL) and kr.can_sign("actuator_ecu", codec.ID_CMD)
    z = FieldZone(key=kr, ids=True, tel_every_ms=0)
    z.tick(2.0)
    k = kr.held_by("actuator_ecu")["sensor_ecu"]
    ctr = z.sensor.tx.ctr[codec.ID_LEVEL] + 1
    z.bus.send(Frame(codec.ID_LEVEL, secoc.sign(k, codec.ID_LEVEL, codec.enc_level(5.5, 104.0, 3.2), ctr), z.now_ms, "actuator_ecu"))
    assert z.gateway.values[codec.ID_LEVEL]["level_m"] == 5.5


def test_keyed_receiver_refuses_ids_whose_owner_key_it_does_not_hold():
    kr = keys.Keyring(MASTER)
    rx = keys.KeyedReceiver(kr.held_by("sensor_ecu"))
    f = secoc.sign(kr.ecu_key("gateway"), codec.ID_CMD, b"\x01\x01", 1)
    assert rx.verify(codec.ID_CMD, f) == (None, "nokey")


def test_per_ecu_keyed_zone_runs_normally_without_rejections_or_alerts():
    z = FieldZone(key=keys.Keyring(MASTER), ids=True, safety=True, tel_every_ms=0)
    z.tick(60.0)
    assert z.gateway.rejected == 0 and z.actuator.rejected == 0 and z.ids.alerts == [] and z.actuator.pump_allowed


def test_insider_command_shared_key_is_obeyed_but_per_ecu_key_is_refused_and_detected():
    assert attack.run("insider_cmd", auth=False)["actuator_obeyed"] is True
    assert attack.run("insider_cmd", auth=True, keying="shared")["actuator_obeyed"] is True        # 공유키 한계
    r = attack.run("insider_cmd", auth=True, keying="per_ecu")
    assert r["actuator_obeyed"] is False and r["actuator_rejected"] == 1 and r["alerts"] == ["CAN_AUTH_FAIL"]


# ── 공격 묶음 앞단 (tools/attack_suite.py) ──
def test_attack_suite_fieldbus_rows_all_match_their_expected_outcome_including_known_limits():
    sys.path.insert(0, str(ROOT / "tools"))
    import attack_suite
    rows = attack_suite.run_fieldbus()
    assert len(rows) == len(attack_suite.FIELDBUS) == 15
    assert [r["id"] for r in rows if not r["as_expected"]] == []
    assert {r["verdict"] for r in rows} == {"탐지", "차단", "한계", "안전정지"}
