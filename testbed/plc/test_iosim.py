"""원격 I/O 시뮬레이터 시험 - 물리 · 레지스터 변환 · 장애 주입 (Modbus 서버는 띄우지 않는다)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import iosim  # noqa: E402


def test_inputs_are_scaled_registers():
    f = iosim.Field(level0=120.0, motor0=30.0)
    level, motor, q_in, q_out = f.inputs()
    assert level == 120 and motor == 300 and q_in == 0 and q_out == 0


def test_pump_fills_and_valve_drains():
    up, down = iosim.Field(100.0), iosim.Field(100.0)
    for _ in range(50):
        up.step(0.6, pump=True, valve=False)
        down.step(0.6, pump=False, valve=True)
    assert up.tank.level > 110 and down.tank.level < 90
    assert up.inputs()[2] > 0 and down.inputs()[3] > 0                  # 유량계가 실제 흐름을 보여 준다


def test_motor_heats_when_pump_runs_and_cools_after():
    f = iosim.Field(100.0, motor0=25.0)
    for _ in range(200):
        f.step(0.6, pump=True, valve=True)
    hot = f.motor
    for _ in range(200):
        f.step(0.6, pump=False, valve=True)
    assert 50 < hot <= 55 and f.motor < hot - 15                         # 55도 쪽으로 오르고 25도 쪽으로 식는다 (인터록 70도 아래)


def test_faults_only_change_what_the_plc_sees():
    f = iosim.Field(100.0, motor0=30.0)
    f.fault = "motor_hot"
    assert f.inputs()[1] == 850 and f.motor == 30.0                      # 센서 값만 85도, 실제 모터는 그대로
    f.fault = "level_jump"
    assert f.inputs()[0] == 220 and f.tank.level == 100.0                # 수위 +120cm (PLC 의 급변 래치 시험용)
    f.fault = None
    assert f.inputs()[:2] == [100, 300]
