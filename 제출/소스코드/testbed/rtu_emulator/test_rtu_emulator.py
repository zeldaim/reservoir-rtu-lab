"""RTU 에뮬레이터 시험 - 물리 모델 · 판단 로직 재사용 · 실제 Modbus TCP 소켓 · 공격에도 유지되는 로컬 인터록 · 안전 모드."""
import asyncio
import socket
import threading
import time

import pytest
from pymodbus.client import ModbusTcpClient

import rtu_emulator as E


def run(rtu, seconds, dt=0.2, start_ms=0):
    t = start_ms
    for _ in range(int(seconds / dt)):
        t += int(dt * 1000)
        rtu.tick(dt, t)
    return t


def new(level0=120.0, **kw):
    ev = []
    rtu = E.make_rtu(report=lambda t, d: ev.append((t, d)), level0=level0, **kw)
    return rtu, ev


# ── 물리 + 판단 로직 (펌웨어와 같은 logic.py) ──
def test_uses_the_same_firmware_logic_file():
    import logic
    assert E.logic is logic and logic.__file__.replace("\\", "/").endswith("firmware/rtu_py/logic.py")


def test_auto_control_fills_when_low_and_drains_when_high():
    rtu, ev = new(level0=40.0)
    t = run(rtu, 5)
    assert rtu.pump and not rtu.valve                                 # 수위 50 아래 -> 펌프 켬 (히스테리시스)
    peak = 0.0
    for _ in range(600):                                              # 120초 (12-08 물질수지: 수위가 오를수록 펌프 유량이 줄어 80초로는 상한에 못 닿는다)
        t += 200
        rtu.tick(0.2, t)
        peak = max(peak, rtu.level)
    assert 168 <= peak <= 176                                         # 상한(170)에서 방향을 바꿨다
    assert rtu.valve and not rtu.pump                                 # 상한 도달 뒤에는 밸브 열고 펌프 끔 (하한 50 까지 이 상태 유지)
    assert any(t == "CONTROL" for t, _ in ev)


def test_registers_reflect_real_state():
    rtu, _ = new(level0=100.0)
    run(rtu, 1)
    assert rtu.slave.getValues(4, 0, 1)[0] == int(round(rtu.level))
    assert rtu.slave.getValues(3, 0, 2) == [170, 50]


# ── 공격: 수동 모드 + 밸브 개방 (인증 없는 코일 쓰기) ──
def test_attacker_manual_mode_opens_valve_and_drains_tank():
    rtu, ev = new(level0=120.0)
    rtu.slave.setValues(1, 2, [1])                                    # 수동 모드 켬 (코일 2)
    rtu.slave.setValues(1, 0, [1])                                    # 밸브 열기 명령
    run(rtu, 2)
    assert rtu.manual and rtu.valve                                   # 자동 로직이 닫으려 해도 수동이 이긴다 (취약점)
    lvl = rtu.level
    run(rtu, 30, start_ms=2000)
    assert rtu.level < lvl - 30                                       # 실제로 물이 빠진다 = 공격의 물리적 결과
    assert ("MODE", "manual by ?") in ev


def test_server_state_diverges_from_actual_valve_during_manual_attack():
    """로직이 결정한 상태(자동 판단)와 실제 밸브가 어긋난다 - SCADA ↔ RTU 불일치 시나리오(4단계)의 근거."""
    rtu, _ = new(level0=100.0)
    rtu.slave.setValues(1, 2, [1])
    rtu.slave.setValues(1, 0, [1])
    run(rtu, 2)
    assert rtu.valve is True and rtu.process.valve_open is False      # 실제 열림 ≠ 로직 판단(닫힘)


# ── 로컬 인터록은 Modbus 로 못 푼다 ──
def test_manual_pump_on_cannot_override_motor_interlock():
    rtu, ev = new(level0=100.0, motor0=75.0)                          # 모터 이미 뜨겁다
    rtu.slave.setValues(1, 2, [1])
    rtu.slave.setValues(1, 1, [1])                                    # 펌프 켜라는 명령
    run(rtu, 2)
    assert rtu.process.interlock and rtu.pump is False
    assert any(t == "INTERLOCK" for t, _ in ev)


def test_manual_pump_cannot_overflow_the_tank():
    rtu, _ = new(level0=185.0)
    rtu.slave.setValues(1, 2, [1])
    rtu.slave.setValues(1, 1, [1])
    run(rtu, 20)
    assert rtu.level < rtu.cfg.LEVEL_HH + 3 and rtu.pump is False     # 넘침(HH 190) 보호는 수동 명령보다 우선


# ── 설정값(홀딩 레지스터) 변조 ──
def test_in_range_setpoint_change_is_accepted_and_reported_out_of_range_rejected():
    rtu, ev = new(level0=100.0)
    rtu.last_writer = "192.168.30.10"
    rtu.slave.setValues(3, 0, [150])                                  # 상한 170 -> 150 (범위 안: 받아들임 = 조작 가능한 설정)
    run(rtu, 1)
    assert rtu.cfg.LEVEL_HIGH == 150 and any(t == "CFG_CHANGE" for t, _ in ev)
    rtu.slave.setValues(3, 1, [10])                                   # 하한 10 (범위 밖 < 20)
    run(rtu, 1, start_ms=1000)
    assert rtu.cfg.LEVEL_LOW == 50 and rtu.slave.getValues(3, 1, 1)[0] == 50   # 거부하고 되돌림
    assert any(t == "CFG_REJECT" for t, _ in ev)
    rtu.slave.setValues(3, 0, [40])                                   # 상한 <= 하한 (논리 모순)
    run(rtu, 1, start_ms=2000)
    assert rtu.cfg.LEVEL_HIGH == 150


# ── 서버가 내린 안전 모드 ──
def test_safe_mode_reverts_to_auto_and_default_setpoints():
    rtu, ev = new(level0=100.0)
    rtu.slave.setValues(1, 2, [1])
    rtu.slave.setValues(3, 0, [120])
    run(rtu, 1)
    assert rtu.manual and rtu.cfg.LEVEL_HIGH == 120
    rtu.set_safe_mode(True)
    run(rtu, 1, start_ms=1000)
    assert not rtu.manual and rtu.cfg.LEVEL_HIGH == 170 and rtu.slave.getValues(3, 0, 2) == [170, 50]
    assert ("SAFE_MODE", "on: auto + default setpoints") in ev
    assert rtu.slave.getValues(4, 2, 1)[0] & 8                        # 상태 비트에 안전 모드 표시


# ── 실제 Modbus TCP 소켓 ──
def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def drain(svc):
    """Service 가 서버로 보낼 사건 대기열을 비워서 (종류, 상세) 목록으로."""
    out = []
    while not svc.outq.empty():
        e = svc.outq.get()
        out.append((e["type"], e["detail"]))
    return out


@pytest.fixture
def live():
    rtu, ev = new(level0=100.0)
    svc = E.Service(rtu, "127.0.0.1", free_port(), None, {})
    loop = asyncio.new_event_loop()
    threading.Thread(target=lambda: loop.run_until_complete(svc._serve()), daemon=True).start()
    threading.Thread(target=svc._loop, daemon=True).start()
    for _ in range(50):
        try:
            socket.create_connection(("127.0.0.1", svc.port), timeout=0.2).close()
            break
        except OSError:
            time.sleep(0.1)
    c = ModbusTcpClient("127.0.0.1", port=svc.port)
    assert c.connect()
    yield rtu, c, ev, svc
    svc.stop.set()
    c.close()


def test_scada_reads_over_real_tcp(live):
    rtu, c, ev, svc = live
    time.sleep(0.5)
    ir = c.read_input_registers(0, 3, slave=1)
    assert not ir.isError() and 95 <= ir.registers[0] <= 105 and ir.registers[1] >= 250   # 수위 ≈100cm · 모터 ≥25.0도
    assert list(c.read_holding_registers(0, 2, slave=1).registers) == [170, 50]


def test_unauthenticated_attack_over_tcp_changes_the_plant_and_safe_mode_blocks_it(live):
    rtu, c, ev, svc = live
    assert not c.write_coil(2, True, slave=1).isError()               # 수동 모드 (인증 없음)
    assert not c.write_coil(0, True, slave=1).isError()               # 밸브 열기
    time.sleep(0.8)
    assert rtu.manual and rtu.valve
    ev = drain(svc)
    assert any(t == "MB_RX" and d.endswith("ok") for t, d in ev)      # 수신 기록 (출발지 포함)
    rtu.set_safe_mode(True)                                           # 서버가 안전 모드를 내림
    time.sleep(0.5)
    assert not rtu.manual                                             # 자동으로 복귀 -> 밸브는 로직 판단(닫힘)으로
    assert c.write_coil(2, True, slave=1).isError()                   # 안전 모드: 쓰기 거부
    assert c.write_register(0, 100, slave=1).isError()
    assert not c.read_input_registers(0, 3, slave=1).isError()        # 읽기(감시)는 계속 된다
    assert any(t == "MB_RX" and d.endswith("rej") for t, d in drain(svc))


def test_periodic_state_report_lets_server_know_the_logic_decision():
    rtu, ev = new(level0=100.0)
    run(rtu, 1)
    import re
    first = [d for t, d in ev if t == "CONTROL"]
    assert first and re.fullmatch(r"L\d+ valve shut pump off", first[0])        # 부팅 직후 한 번 (서버가 RTU 상태를 알게)
    n = len([1 for t, _ in ev if t == "CONTROL"])
    run(rtu, 65, start_ms=1000)                                                # 시뮬레이션 65초 -> 30초 주기로 두 번 더
    assert len([1 for t, _ in ev if t == "CONTROL"]) >= n + 2
