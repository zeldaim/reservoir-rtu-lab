"""탱크 물리 모델(physics.py)과 에뮬레이터의 유량 레지스터 · 센서 고장 주입 시험 (2026-12-08)."""
import physics as P
import rtu_emulator as E
from test_rtu_emulator import new, run


def test_level_change_is_explained_by_the_two_flow_meters():
    """물질수지: 한 걸음의 수위 변화 = (유입 - 유출) x 0.1 cm/(L/s) x dt. 유량계 두 개로 수위가 설명돼야 한다."""
    t = P.Tank(200, 100, seed=1)
    for pump, valve in [(True, False), (False, True), (True, True), (False, False)]:
        before = t.level
        t.step(1.0, pump, valve)
        assert abs((t.level - before) - (t.q_in - t.q_out) * 0.1) < 1e-9


def test_valve_outflow_follows_torricelli_and_pump_weakens_with_head():
    t = P.Tank(200, 100)
    q100 = t.valve_flow(True)
    t.level = 25
    assert abs(q100 - 15.0) < 1e-9 and abs(t.valve_flow(True) - q100 / 2) < 1e-9      # 수두 1/4 -> 유량 1/2
    low, t.level = t.pump_flow(True), 190
    assert t.pump_flow(True) < low and t.pump_flow(False) == 0.0


def test_magnitudes_match_the_old_fixed_rates_near_mid_level():
    """예전 고정 속도(펌프 +2.0 · 밸브 -1.5 · 소비 -0.2 cm/s)와 수위 100cm 근처에서 크기가 비슷하다 - 기존 시나리오 시간 감각 유지."""
    t = P.Tank(200, 100)
    assert 1.5 <= t.pump_flow(True) * 0.1 <= 2.0
    assert abs(t.valve_flow(True) * 0.1 - 1.5) < 1e-9
    assert abs(P.DEMAND_MEAN * 0.1 - 0.2) < 1e-9


def test_demand_is_never_negative_and_cannot_drain_an_empty_tank():
    t = P.Tank(200, 0.0, seed=3)
    for _ in range(100):
        t.step(1.0, False, True)
        assert t.level >= 0.0 and t.q_out >= 0.0


def test_flow_registers_show_inflow_and_outflow():
    rtu, _ = new(level0=40.0)
    run(rtu, 3)
    ir = rtu.slave.getValues(4, 0, 5)
    assert rtu.pump and ir[3] > 100 and ir[4] < 50            # 펌프 켬: 유입 10 L/s 넘게, 유출은 수요뿐 (0.1 L/s 단위)


def test_stuck_level_sensor_freezes_the_register_while_the_tank_keeps_moving():
    rtu, ev = new(level0=40.0)                                  # 하한 아래: 펌프가 돌아 참 수위가 빠르게 오른다
    run(rtu, 3)
    rtu.set_fault("level_stuck")
    frozen = rtu.slave.getValues(4, 0, 1)[0]
    run(rtu, 20)
    assert rtu.slave.getValues(4, 0, 1)[0] == frozen            # 레지스터(센서)는 멈춤
    assert abs(rtu.level - frozen) > 10                         # 참 수위는 움직였다 = 유량계와 어긋난다
    assert ("FAULT_SIM", "level_stuck") in ev
    rtu.set_fault(None)
    run(rtu, 1)
    assert abs(rtu.slave.getValues(4, 0, 1)[0] - rtu.level) <= 1 and ("FAULT_SIM", "cleared") in ev


def test_overflow_switch_uses_the_true_level_even_when_the_sensor_is_stuck():
    """센서가 낮은 값에 멈춰 로직이 펌프를 계속 돌려도, 따로 있는 고수위 스위치가 넘침을 막는다."""
    rtu, _ = new(level0=60.0)
    rtu.set_fault("level_stuck")
    run(rtu, 300)
    assert rtu.level < rtu.cfg.LEVEL_HH + 3


def test_unknown_fault_names_are_ignored():
    rtu, ev = new()
    rtu.set_fault("rm -rf")
    assert rtu.fault is None and not any(t == "FAULT_SIM" for t, _ in ev)
    assert E.FAULTS == ("level_stuck",)


def test_sensor_recovery_jump_latches_suspect_and_only_the_panel_ack_clears_it():
    """고장 해제 순간 센서 값이 멈춘 값 → 참 수위로 뛴다 → 펌웨어 로직이 '불가능한 급변'으로 래치하고 펌프를 끈다.
    Modbus 쓰기(수동 모드 · 펌프 켬)로는 못 풀고, 현장 조작반 확인(panel_ack)으로만 풀린다 (2026-12-08 테스트베드에서 발견: 확인 없이 탱크가 비었다)."""
    rtu, ev = new(level0=40.0)
    run(rtu, 2)
    rtu.set_fault("level_stuck")
    t = run(rtu, 90, start_ms=2000)                              # 펌프가 90초 돌아 참 수위가 100cm 넘게 오른다 (래치 기준 JUMP_LATCH_CM 100)
    assert rtu.level - 40 >= 100
    rtu.set_fault(None)
    t = run(rtu, 2, start_ms=t)
    assert rtu.process.suspect is not None and not rtu.pump and any(k == "SENSOR_SUSPECT" for k, _ in ev)
    rtu.slave.setValues(1, 0, [False, True, True])                  # 원격: 수동 모드 + 펌프 켬
    t = run(rtu, 2, start_ms=t)
    assert rtu.process.suspect is not None and not rtu.pump
    rtu.slave.setValues(1, 0, [False, False, False])
    rtu.panel_ack()
    run(rtu, 2, start_ms=t)
    assert rtu.process.suspect is None and any(k == "SUSPECT_CLR" for k, _ in ev)
