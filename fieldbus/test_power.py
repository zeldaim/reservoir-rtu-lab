"""필드버스 E6 시험: 전력 · 부하 이상 탐지 (명령 vs 실제 전력 상태, 물리 일관성, 과부하 징후). 시뮬레이션."""
import json
import math
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from fieldbus import codec, electrical  # noqa: E402
from fieldbus.bus import Frame  # noqa: E402
from fieldbus.zone import FieldZone  # noqa: E402


def _why(z):
    return {a["why"] for a in z.power.alerts}


def test_no_alerts_in_a_minute_of_normal_operation():
    z = FieldZone(safety=True, ids=True, power_check=True, tel_every_ms=0)
    z.tick(60.0)
    assert z.power.alerts == []


def test_inconsistent_power_frame_is_flagged_current_only_forgery():
    z = FieldZone(power_check=True, tel_every_ms=0)
    z.tick(2.0)
    z.bus.send(Frame(codec.ID_POWER, codec.enc_power(400.0, 3.0, 9000), z.now_ms, "attacker"))      # 전류 3 A 인데 전력 9 kW
    z.tick(0.05)
    assert "P_INCONSISTENT" in _why(z)


def test_consistent_forgery_is_NOT_caught_known_limit():
    """한계: 전압 · 전류 · 전력을 서로 맞게 위조하면 이 검사는 못 잡는다 (독립 계측기가 필요하다)."""
    z = FieldZone(power_check=True, tel_every_ms=0)
    z.tick(2.0)
    w = math.sqrt(3) * 400.0 * 5.0 * electrical.PF
    z.bus.send(Frame(codec.ID_POWER, codec.enc_power(400.0, 5.0, w), z.now_ms, "attacker"))
    z.tick(0.05)
    assert _why(z) == set()


def test_current_still_flowing_after_the_safety_stop_is_flagged(monkeypatch):
    """명령(안전 로직이 펌프 정지) 과 실제(전류가 계속 흐름)의 불일치: 접촉기가 붙었거나 전류 보고가 거짓."""
    z = FieldZone(safety=True, power_check=True, tel_every_ms=0)
    z.tick(3.0)
    orig = electrical.pump_power                                                 # 같은 모듈 객체라 패치 전에 원본을 잡아 둔다
    monkeypatch.setattr("fieldbus.ecu_sensor.electrical.pump_power", lambda running, flow, design, rng=None: orig(True, design, design, rng))
    z.safety.estop()
    z.tick(6.0)
    assert "P_STOP_DRAW" in _why(z)


def test_honest_stop_is_not_flagged():
    z = FieldZone(safety=True, power_check=True, tel_every_ms=0)
    z.tick(3.0)
    z.safety.estop()
    z.tick(10.0)
    assert z.power.alerts == [] and z.gateway.values[codec.ID_POWER]["amps"] == 0.0


def test_sustained_overload_warns_before_the_overcurrent_trip(monkeypatch):
    z = FieldZone(safety=True, power_check=True, tel_every_ms=0)
    z.tick(2.0)
    monkeypatch.setattr("fieldbus.ecu_sensor.electrical.pump_power", lambda running, flow, design, rng=None: (400.0, 13.0, math.sqrt(3) * 400.0 * 13.0 * electrical.PF))
    z.tick(8.0)
    assert "P_OVERLOAD" in _why(z) and not z.safety.latched                    # 13 A 는 경고(12.65)만, 트립(14.3)은 아님


def test_short_overload_spike_does_not_warn(monkeypatch):
    z = FieldZone(power_check=True, tel_every_ms=0)
    z.tick(2.0)
    monkeypatch.setattr("fieldbus.ecu_sensor.electrical.pump_power", lambda running, flow, design, rng=None: (400.0, 13.0, math.sqrt(3) * 400.0 * 13.0 * electrical.PF))
    z.tick(2.0)
    monkeypatch.undo()
    z.tick(8.0)
    assert z.power.alerts == []


def test_alerts_are_rate_limited_and_reach_the_report_path():
    out = []
    z = FieldZone(power_check=True, tel_every_ms=0)
    z.gateway.report = lambda t, d: out.append((t, d))
    z.tick(2.0)
    for _ in range(20):
        z.bus.send(Frame(codec.ID_POWER, codec.enc_power(400.0, 3.0, 9000), z.now_ms, "attacker"))
        z.tick(0.05)
    assert len(out) == 1 and out[0][0] == "FIELD_POWER_ANOMALY" and out[0][1].startswith("P_INCONSISTENT")


def test_catalog_and_wazuh_have_the_power_anomaly_event():
    import xml.etree.ElementTree as ET
    cat = json.loads((ROOT / "rules" / "catalog.json").read_text(encoding="utf-8"))
    ev = [s for s in cat["sensor_events"] if s["type"] == "FIELD_POWER_ANOMALY"]
    assert len(ev) == 1 and ev[0]["source"] == "field-gw" and ev[0]["maps_to"] is None
    assert '"FIELD_POWER_ANOMALY"' in (ROOT / ev[0]["emitted_in"]).read_text(encoding="utf-8")
    xml = ET.fromstring((ROOT / "wazuh" / "rules" / "rtu_rules.xml").read_text(encoding="utf-8"))
    assert sum(1 for r in xml.iter("rule") if any(f.get("name") == "type" and f.text == "(?-i)^FIELD_POWER_ANOMALY$" for f in r.findall("field"))) == 1
