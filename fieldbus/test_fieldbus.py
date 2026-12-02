"""필드버스 1단계 시험: 버스 · 코덱 · ADC/전력 모델 · ECU · 게이트웨이 · RTU 에뮬레이터 연동 (시뮬레이션)."""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "testbed" / "rtu_emulator"))

from fieldbus import codec, electrical  # noqa: E402
from fieldbus.bus import Frame, VirtualBus  # noqa: E402
from fieldbus.zone import FieldZone  # noqa: E402


def test_frame_rejects_bad_id_and_length():
    with pytest.raises(ValueError):
        Frame(0x800, b"")
    with pytest.raises(ValueError):
        Frame(0x100, bytes(65))


def test_bus_delivers_to_others_not_sender_and_taps_are_receive_only():
    class N:
        def __init__(self, name): self.name, self.got = name, []
        def on_frame(self, f): self.got.append(f)
    bus, a, b, seen = VirtualBus(), N("a"), N("b"), []
    bus.attach(a); bus.attach(b); bus.tap(seen.append)
    bus.send(Frame(0x100, b"\x01", 5, "a"))
    assert a.got == [] and len(b.got) == 1 and len(seen) == 1


def test_codec_roundtrip():
    d = codec.dec_level(codec.enc_level(3.62, 104.2, 3.21))
    assert d == {"level_m": 3.62, "flow_m3h": 104.2, "pressure_bar": 3.21}
    assert codec.dec_power(codec.enc_power(400.0, 11.0, 6500)) == {"volts": 400.0, "amps": 11.0, "watts": 6500}
    assert codec.dec_onoff(codec.enc_onoff(True, False)) == {"valve": True, "pump": False}


def test_adc_quantization_error_is_within_one_lsb_and_clamps():
    step = 6 / electrical.ADC_FULL
    for v in (0.0, 1.234, 3.6, 5.99):
        assert abs(electrical.adc_quantize(v, 0, 6) - v) <= step / 2 + 1e-9
    assert electrical.adc_quantize(99, 0, 6) == pytest.approx(6)          # 범위를 넘으면 포화
    assert electrical.adc_quantize(-1, 0, 6) == 0


def test_pump_power_zero_when_stopped_and_physical_when_running():
    assert electrical.pump_power(False, 100, 104) == (electrical.LINE_V, 0.0, 0.0)
    v, a, w = electrical.pump_power(True, 104, 104)
    assert a == pytest.approx(electrical.RATED_A) and w == pytest.approx(3 ** 0.5 * v * a * electrical.PF)
    assert electrical.pump_power(True, 50, 104)[1] < a                    # 부하가 작으면 전류도 작다


def test_sensor_ecu_publishes_at_nominal_period():
    z = FieldZone()
    z.tick(2.0)
    lv = [f for f in z.bus.log if f.can_id == codec.ID_LEVEL]
    gaps = {b.t_ms - a.t_ms for a, b in zip(lv, lv[1:])}
    assert gaps == {100} and len(lv) >= 19
    assert {f.src for f in z.bus.log if f.can_id in (codec.ID_LEVEL, codec.ID_POWER)} == {"sensor_ecu"}


def test_gateway_values_match_plant_within_adc_resolution():
    z = FieldZone()
    z.tick(5.0)
    lv = z.gateway.values[codec.ID_LEVEL]
    assert lv["level_m"] == pytest.approx(z.plant.clear_level, abs=0.05)
    assert lv["pressure_bar"] == pytest.approx(z.plant.discharge_pressure, abs=0.05)


def test_power_follows_pump_state():
    z = FieldZone()
    z.plant.pump_a_run = False
    z.plant.flow = 0.0
    z.tick(1.0)
    z.plant.clear_level = 3.5                       # 히스테리시스 구간: 펌프 상태 유지
    assert z.gateway.values[codec.ID_POWER]["amps"] == 0.0
    z.plant.pump_a_run = True
    z.plant.flow = 104.0
    z.tick(1.0)
    assert z.gateway.values[codec.ID_POWER]["amps"] > 5


def test_actuator_ecu_follows_gateway_command_and_reports_status():
    z = FieldZone()
    z.gateway.command(True, True, 0)
    assert (z.actuator.valve, z.actuator.pump) == (True, True)
    z.tick(1.0)
    assert z.gateway.values[codec.ID_ACT] == {"valve": True, "pump": True}


def test_gateway_telemetry_marks_stale_values():
    z = FieldZone()
    z.tick(1.0)
    assert z.gateway.telemetry(z.now_ms).startswith("L") and "L-" not in z.gateway.telemetry(z.now_ms)
    assert z.gateway.telemetry(z.now_ms + 60000) == "L- I-"               # 센서 ECU 가 끊기면 낡은 값을 쓰지 않는다


def test_rtu_emulator_reports_field_tel_event_with_31_char_limit():
    import rtu_emulator as em
    events = []
    rtu = em.make_rtu(report=lambda t, d: events.append((t, d)))
    rtu.attach_field(FieldZone(tel_every_ms=10000))
    for i in range(1, 31):
        rtu.tick(1.0, i * 1000)
    tel = [d for t, d in events if t == "FIELD_TEL"]
    assert len(tel) == 3 and all(len(d) <= 31 and d.startswith("L") for d in tel)
    assert "I-" not in tel[-1]
