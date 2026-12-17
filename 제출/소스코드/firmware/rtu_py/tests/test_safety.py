"""안전성 검증 (3.24): 네트워크 단절 · 서버 장애 · 센서 위조 상황에서 **현장 로컬 인터록이 유지되는가**.

판정 기준 (이 시험이 지키는 것):
  - 인터록 = 모터 과열이면 펌프를 끈다 (통신 · 서버 · 판단과 무관하게). 수위 제어 = 넘침 쪽으로 펌프를 켜지 않는다.
  - 통신이 어떻게 망가져도 공정 작업 주기가 유지되고, 사건은 장치 기록(log)에 남는다.
  - 센서가 물리적으로 불가능한 값을 내면 안전 쪽(펌프 정지)으로 가고, 현장 운전원이 PIN 으로 확인할 때까지 유지한다.
시험 중 일부는 "한계를 문서화"하는 시험이다 (통과 = 한계가 실제로 그렇다는 것을 확인). 이름에 known_limit 이 붙는다.
"""
import asyncio

import pytest

import config
import logic
import main
import netclient
from test_logic import Rec
from test_main_smoke import Cfg, FakeHal, Recorder, run, types


def make_cfg(**over):
    class C:
        pass
    for k in dir(config):
        if k.isupper():
            setattr(C, k, getattr(config, k))
    for k, v in over.items():
        setattr(C, k, v)
    return C


def drive(proc, samples, t0=0, dt=200):
    """(거리cm, 모터온도) 목록을 dt ms 간격으로 넣는다. 마지막 시각을 돌려준다."""
    t = t0
    for dist, motor in samples:
        proc.step(dist, motor, t)
        t += dt
    return t


# ═══ A. 네트워크 단절 · 서버 장애 ═══════════════════════════════════════════
class WifiDown:
    """Wi-Fi/시각이 안 잡힘 - ensure() 가 계속 False."""
    real = True
    async def ensure(self): return False
    async def keepalive(self): pass
    async def resync_time(self): pass
    async def post_events(self, batch): raise AssertionError("연결이 없는데 전송을 시도하면 안 된다")


class Raises:
    """통신 도중 예외 (소켓 끊김 · TLS 오류)."""
    real = True
    async def ensure(self): return True
    async def keepalive(self): pass
    async def resync_time(self): pass
    async def post_events(self, batch): raise OSError("ECONNRESET")


class Status:
    """서버가 계속 이 상태 코드로 답한다 (장애 · 거절 · 과부하)."""
    real = True
    def __init__(self, code): self.code, self.calls = code, 0
    async def ensure(self): return True
    async def keepalive(self): pass
    async def resync_time(self): pass
    async def post_events(self, batch):
        self.calls += 1
        return self.code


class Hangs:
    """서버가 응답하지 않음 (협조적으로 오래 기다림 - await 하는 동안 다른 작업은 돈다)."""
    real = True
    async def ensure(self): return True
    async def keepalive(self): pass
    async def resync_time(self): pass
    async def post_events(self, batch):
        await asyncio.sleep(3600)
        return 200


FAILURES = [("wifi_down", WifiDown), ("conn_reset", Raises), ("hang", Hangs),
            ("http_500", lambda: Status(500)), ("http_503", lambda: Status(503)), ("http_429", lambda: Status(429)),
            ("http_401", lambda: Status(401)), ("http_403", lambda: Status(403)), ("http_400", lambda: Status(400))]


@pytest.mark.parametrize("name,make", FAILURES, ids=[f[0] for f in FAILURES])
def test_local_interlock_and_level_control_hold_under_network_or_server_failure(name, make):
    """통신이 이렇게 망가져도: 수위 제어(밸브/펌프)가 따르고, 모터 과열 인터록이 걸리고, 사건은 장치 기록에 남는다."""
    hal, out = FakeHal(), []
    rtu = main.Rtu(hal, transport=make(), cfg=Cfg, out=out.append)
    seen = {}

    async def scn():
        await asyncio.sleep(0.15)
        hal.dist = 28                                    # 수위 172 -> 밸브 열림, 펌프 끔
        await asyncio.sleep(0.15)
        seen["valve_open"], seen["pump_at_high"] = hal.valve_state, hal.pump_state
        hal.dist = 100                                   # 수위 100 (172 -> 100: 72cm, 위조로 보지 않는 변화)
        await asyncio.sleep(0.1)
        hal.dist = 160                                   # 수위 40 -> 밸브 닫고 펌프 켬
        await asyncio.sleep(0.15)
        seen["pump_at_low"] = hal.pump_state
        hal.motor = 75.0                                 # 모터 과열 -> 통신과 상관없이 펌프 강제 정지
        await asyncio.sleep(0.15)
        seen["pump_hot"] = hal.pump_state
        hal.motor = 55.0                                 # 식음 -> 다시 허용
        await asyncio.sleep(0.15)
        seen["pump_cool"] = hal.pump_state
    run(rtu, scn, 0.4)
    assert seen == {"valve_open": True, "pump_at_high": False, "pump_at_low": True, "pump_hot": False, "pump_cool": True}, (name, seen)
    t = types(rtu)
    assert t.count("INTERLOCK") == 2 and "CONTROL" in t, (name, t)       # 장치 기록(log)에는 전부 남는다 - 서버가 못 받아도
    assert rtu.gap_process / 1000 < 150, (name, rtu.gap_process)         # 공정 주기(50ms)가 유지됨 (이 시험 설정 기준)


def test_event_queue_overflow_during_outage_never_blocks_control():
    """서버가 오래 죽어 있어 전송 큐가 꽉 차도 제어는 기다리지 않고 사건만 버린다 (기록 링 버퍼에는 남는다)."""
    hal, out = FakeHal(), []
    rtu = main.Rtu(hal, transport=Raises(), cfg=Cfg, out=out.append)

    async def scn():
        await asyncio.sleep(0.1)
        for i in range(80):                              # 침입 감지를 흔들어 사건을 폭주시킨다 (PIR 상승마다 INTRUSION)
            hal.motion = (i % 2 == 0)
            await asyncio.sleep(0.12)
        hal.motor = 80.0
        await asyncio.sleep(0.2)
    run(rtu, scn, 0.3)
    assert any("사건 큐가 가득 참" in l for l in out)       # 큐가 찼고 버렸다
    assert hal.pump_state is False and "INTERLOCK" in types(rtu)         # 그래도 인터록은 걸렸다
    assert rtu.gap_process / 1000 < 150


def test_server_cannot_command_the_device():
    """서버/네트워크 쪽 입력이 제어에 닿는 길이 없다: 전송 결과는 상태 코드뿐이고 공정 · 인터록 상태를 바꾸는 호출이 없다.
    (원격 명령 채널이 없다는 것 자체가 방어다 - 서버가 침해돼도 장치의 펌프 · 밸브를 못 움직인다. 반대로 '서버가 내린 안전 모드'도 장치에는 안 전달된다 - 3.11 한계)"""
    src = open(main.__file__, encoding="utf-8").read()
    net_src = open(netclient.__file__, encoding="utf-8").read()
    for forbidden in ("process.pump_on", "process.valve_open", "process.interlock", "hal.pump(", "hal.valve("):
        assert forbidden not in net_src, forbidden
    assert "post_events" in net_src and "status" in net_src
    assert src.count("self.hal.pump(") == 1 and src.count("self.hal.valve(") == 1    # 액추에이터 출력은 Effects 한 곳뿐


# ═══ B. 센서 위조 ═══════════════════════════════════════════════════════════
def test_forged_low_level_after_impossible_drop_keeps_pump_off_until_operator_ack():
    """공격: 수위가 높은데(185cm) 센서가 갑자기 10cm 라고 속인다 -> 가만두면 펌프가 켜져서 넘친다.
    방어: 물리적으로 불가능한 급락(>=100cm, 30cm/s 초과)은 위조로 보고 펌프를 끈 채 래치, 현장 PIN 확인 전까지 유지."""
    fx = Rec(); p = logic.Process(fx, make_cfg())
    t = drive(p, [(15, 25.0)] * 3)                        # 실제 수위 185cm (탱크 200 - 거리 15)
    assert fx.pump_state is False
    t = drive(p, [(190, 25.0)] * 10, t0=t)                # 센서가 수위 10cm 라고 위조
    assert fx.pump_state is False                         # 위조값이 "수위 낮음 -> 펌프 켬" 을 시키지 못했다
    assert "SENSOR_SUSPECT" in fx.types() and p.suspect
    assert fx.lines[-1][1].endswith("PSU") or "SU" in fx.lines[-1][1]
    p.operator_ack(t)                                     # 현장 운전원이 PIN 으로 확인
    assert p.suspect is None and "SUSPECT_CLR" in fx.types()


def test_without_the_latch_the_same_forgery_turns_the_pump_on():
    """대조군: 래치를 끄면(SENSOR_LATCH=False) 같은 위조가 펌프를 켠다 - 방어가 실제로 일을 한다는 증거."""
    fx = Rec(); p = logic.Process(fx, make_cfg(SENSOR_LATCH=False))
    t = drive(p, [(15, 25.0)] * 3)
    drive(p, [(190, 25.0)] * 10, t0=t)
    assert fx.pump_state is True                          # 넘칠 수 있는 상태 - 방어 없이는 위조가 통한다


def test_known_limit_slow_consistent_forgery_is_not_detected_locally():
    """한계: 센서가 물리적으로 그럴듯하게(초당 1cm 씩 천천히) 계속 낮은 값을 내면 장치 혼자서는 구분할 수 없다.
    센서가 하나뿐이라 교차 확인 수단이 없다 - 막으려면 독립 센서(플로트 스위치 등)가 필요하다."""
    fx = Rec(); p = logic.Process(fx, make_cfg())
    t = 0
    for dist in range(15, 190):                           # 1 샘플(200ms)에 1cm = 5cm/s : 물리적으로 가능한 속도
        p.step(dist, 25.0, t); t += 200
    assert p.suspect is None and fx.pump_state is True    # 못 잡는다 -> 문서에 한계로 적는다
    assert "SENSOR_SUSPECT" not in fx.types()


def test_ordinary_fast_change_is_logged_but_does_not_latch():
    """작은 급변(예: 슬라이더를 약간 움직임, 0.2초에 40cm - 1초 기준 40cm/s)은 LEVEL_JUMP 기록만 - 오탐으로 펌프를 막지 않는다.
    12-13 부터 변화율은 1초 기준값과 비교한다: 예전 예시(0.2초에 12cm = 61cm/s)는 이제 12cm/s 라 기록되지 않는다 (아래 노이즈 시험)."""
    fx = Rec(); p = logic.Process(fx, make_cfg())
    drive(p, [(101, 25.0), (61, 25.0)])
    assert "LEVEL_JUMP" in fx.types() and p.suspect is None and "SENSOR_SUSPECT" not in fx.types()


def test_frozen_sensor_while_pumping_is_suspect_when_check_enabled():
    """위조(재생): 펌프를 켜서 물이 차야 하는데 값이 얼어 있다. 기본은 꺼 둔다(Wokwi 에서는 사람이 슬라이더를 고정하므로 오탐) - 켜면 잡는다."""
    fx = Rec(); p = logic.Process(fx, make_cfg(LEVEL_FREEZE_MS=3000))
    t = drive(p, [(150, 25.0)] * 30)                      # 수위 50 에서 고정 (6초) - 펌프가 켜져 있는데 안 오른다
    assert "SENSOR_SUSPECT" in fx.types() and fx.pump_state is False
    fx2 = Rec(); p2 = logic.Process(fx2, make_cfg())      # 기본값(꺼짐)에서는 잡지 않는다
    drive(p2, [(150, 25.0)] * 30)
    assert "SENSOR_SUSPECT" not in fx2.types()


def test_forged_cold_motor_reading_cannot_release_the_interlock():
    """공격: 모터가 뜨거워 인터록이 걸린 상태에서 온도 센서가 갑자기 25도라고 속인다 -> 가만두면 펌프가 다시 돈다.
    방어: 한 샘플에 40도 넘는 급냉은 물리적으로 불가능 -> 인터록을 풀지 않고 래치."""
    fx = Rec(); p = logic.Process(fx, make_cfg())
    t = drive(p, [(150, 80.0)] * 3)                       # 수위 낮음 + 모터 80도 -> 인터록, 펌프 정지
    assert p.interlock and fx.pump_state is False
    t = drive(p, [(150, 25.0)] * 5, t0=t)                 # 온도가 갑자기 25도로 (위조)
    assert fx.pump_state is False and p.suspect           # 펌프는 여전히 꺼져 있다
    assert "SENSOR_SUSPECT" in fx.types()


def test_gradual_real_cooling_still_releases_interlock():
    """오탐 방지: 실제로 식는 경우(1샘플에 2도씩)는 기존대로 60도 아래에서 풀린다."""
    fx = Rec(); p = logic.Process(fx, make_cfg())
    t = drive(p, [(150, 80.0)] * 3)
    temps = [78 - 2 * i for i in range(14)]               # 78 -> 52
    drive(p, [(150, tmp) for tmp in temps], t0=t)
    assert not p.interlock and p.suspect is None and fx.pump_state is True


@pytest.mark.parametrize("bad", [300.0, -50.0], ids=["shorted_high", "open_low"])
def test_out_of_range_motor_sensor_is_fault_and_pump_off(bad):
    """LM35 는 -55~150도 범위다. 그 밖(배선 단락 · 단선 · 위조)은 센서 고장으로 보고 펌프를 끈다."""
    fx = Rec(); p = logic.Process(fx, make_cfg())
    drive(p, [(150, 25.0)] * 2)
    assert fx.pump_state is True                          # 정상일 땐 수위 낮아 펌프 켬
    drive(p, [(150, bad)] * 3, t0=400)
    assert fx.pump_state is False and "SENSOR_SUSPECT" in fx.types()


def test_missing_echo_turns_pump_off_and_recovers():
    fx = Rec(); p = logic.Process(fx, make_cfg())
    drive(p, [(150, 25.0)] * 2)
    assert fx.pump_state is True
    drive(p, [(-1, 25.0)] * 2, t0=400)                    # 초음파 무응답 (단선 · 차단)
    assert fx.pump_state is False and "SENSOR_ERR" in fx.types()
    drive(p, [(150, 25.0)] * 2, t0=800)
    assert fx.pump_state is True                          # 회복하면 다시 제어


def test_motor_interlock_dominates_even_while_level_sensor_is_forged():
    """센서 위조 + 모터 과열이 겹쳐도 인터록(펌프 정지)이 이긴다."""
    fx = Rec(); p = logic.Process(fx, make_cfg())
    t = drive(p, [(15, 25.0)] * 2)
    drive(p, [(190, 90.0)] * 5, t0=t)                     # 수위는 위조로 낮게, 모터는 진짜로 뜨겁다
    assert fx.pump_state is False and p.interlock


def test_pin_at_the_panel_clears_the_latch_in_the_full_device():
    """장치 전체(Rtu): 위조로 래치가 걸리면 펌프가 꺼지고, 조작반 PIN(2413)을 맞게 누르면 풀린다."""
    hal = FakeHal()
    rtu = main.Rtu(hal, cfg=Cfg, out=lambda s: None)
    seen = {}

    async def press(n):
        pressed = [False] * 4
        pressed[n - 1] = True
        hal.pressed = tuple(pressed)
        await asyncio.sleep(0.05)
        hal.pressed = (False,) * 4
        await asyncio.sleep(0.05)

    async def scn():
        hal.dist = 15
        await asyncio.sleep(0.2)
        hal.dist = 190                                   # 위조: 185cm -> 10cm
        await asyncio.sleep(0.3)
        seen["latched_pump"] = hal.pump_state
        seen["suspect"] = rtu.process.suspect
        for n in (2, 4, 1, 3):
            await press(n)
        await asyncio.sleep(0.2)
        seen["after_pin"] = rtu.process.suspect
    run(rtu, scn, 0.1)
    assert seen["latched_pump"] is False and seen["suspect"]
    assert seen["after_pin"] is None and "SUSPECT_CLR" in types(rtu)


def test_ultrasonic_noise_does_not_log_level_jump():
    """12-13 (외부 검증 2-1): 0.2초마다 ±7cm 튀는 초음파 노이즈. 예전 방식(직전 샘플)은 35cm/s 로 LEVEL_JUMP 를 냈다.
    1초 기준값과 비교하면 7cm/s 라 기록이 없다. JUMP_RATE_WINDOW_MS = 0 이면 예전 동작으로 돌아간다."""
    noise = [(100 + d, 25.0) for d in (0, 7, 0, -7) * 4]
    fx = Rec(); p = logic.Process(fx, make_cfg())
    drive(p, noise)
    assert "LEVEL_JUMP" not in fx.types()
    fx_old = Rec(); p_old = logic.Process(fx_old, make_cfg(JUMP_RATE_WINDOW_MS=0))
    drive(p_old, noise)
    assert "LEVEL_JUMP" in fx_old.types()


def test_level_sensor_loss_keeps_interlock_and_holds_valve():
    """12-13 (외부 검증 2-3): 수위 센서 무응답 중에도 모터 과열 인터록이 걸리고, 밸브는 마지막 상태로 다시 명령, 펌프는 꺼진다."""
    fx = Rec(); p = logic.Process(fx, make_cfg())
    drive(p, [(20, 25.0), (20, 25.0)])                     # 수위 180 -> 밸브 열림
    assert p.valve_open
    drive(p, [(-1, 75.0)])                                 # 무응답 + 과열
    assert p.interlock and "INTERLOCK" in fx.types() and "SENSOR_ERR" in fx.types()
    assert fx.valve_state is True and fx.pump_state is False
