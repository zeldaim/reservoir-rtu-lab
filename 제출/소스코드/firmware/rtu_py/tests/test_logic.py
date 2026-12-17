"""순수 로직 시험 - 하드웨어 없이 now(ms)를 직접 넣어서 돌린다. 기대값은 rtu.ino 의 동작과 같다."""
import config
import logic


class Rec(logic.Effects):
    """로직이 시킨 일을 전부 기록하는 가짜 바깥 세상."""

    def __init__(self):
        self.events, self.sounds, self.lines = [], [], []
        self.door_state = self.valve_state = self.pump_state = None
        self.ok = self.ng = False

    def log(self, etype, detail): self.events.append((etype, detail))
    def sound(self, freq, ms, count): self.sounds.append((freq, ms, count))
    def door(self, is_open): self.door_state = is_open
    def valve(self, is_open): self.valve_state = is_open
    def pump(self, on): self.pump_state = on
    def led_ok(self, on): self.ok = on
    def led_ng(self, on): self.ng = on
    def line(self, row, text): self.lines.append((row, text))

    def types(self): return [e[0] for e in self.events]


def enter(ac, digits, t):
    for i, d in enumerate(digits):
        ac.key(int(d), t + i)


# ── 출입통제 ──
def test_correct_pin_opens_door_then_auto_locks():
    fx = Rec(); ac = logic.AccessControl(fx)
    enter(ac, "2413", 1000)
    assert fx.types() == ["OPEN"] and fx.door_state is True and fx.ok is True and ac.door_open
    assert fx.lines[-1] == (0, "DOOR OPEN")
    ac.tick(1000 + config.OPEN_MS - 1)
    assert ac.door_open                                        # 5초가 안 지났다
    ac.tick(1000 + config.OPEN_MS + 10)
    assert not ac.door_open and fx.door_state is False and fx.types() == ["OPEN", "CLOSE"]


def test_pin_is_masked_on_lcd():
    fx = Rec(); ac = logic.AccessControl(fx)
    ac.key(2, 0); ac.key(4, 1)
    assert fx.lines[-1] == (0, "PIN **__")                     # 값은 안 보이고 자릿수만


def test_five_wrong_pins_lock_out_and_lockout_doubles():
    fx = Rec(); ac = logic.AccessControl(fx)
    for n in range(5):
        enter(ac, "1111", 1000 + n * 100)
    assert fx.types().count("FAIL") == 5 and fx.types()[-1] == "LOCKOUT"
    assert ("LOCKOUT", "#1 30s") in fx.events and ac.state == ac.LOCKOUT
    ac.key(1, 3000)                                            # 잠금 중 입력은 무시하고 기록만
    assert fx.types()[-1] == "KEY_LOCKED" and ac.entered == ""
    ac.tick(ac.state_until - 1)
    assert ac.state == ac.LOCKOUT                              # 30초가 아직 안 끝났다
    ac.tick(ac.state_until)
    assert ac.state == ac.LOCKED and fx.types()[-1] == "UNLOCK"
    for n in range(5):
        enter(ac, "1111", 40000 + n * 100)
    assert ("LOCKOUT", "#2 60s") in fx.events                  # 두 번째는 60초


def test_lockout_capped_at_16x():
    fx = Rec(); ac = logic.AccessControl(fx)
    t = 0
    for i in range(7):
        for n in range(5):
            enter(ac, "1111", t + n * 100)
        ac.tick(ac.state_until + 1)
        t = ac.state_until + 1000
    durs = [int(d.split()[1][:-1]) for (ty, d) in fx.events if ty == "LOCKOUT"]
    assert durs == [30, 60, 120, 240, 480, 480, 480]           # 최대 480초 = 30초 x 16


def test_slow_wrong_pins_do_not_lock():
    """장치 레이트 리밋은 60초 안의 5번만 센다 - 천천히 하면 잠기지 않는다 (서버가 따로 탐지하는 이유)."""
    fx = Rec(); ac = logic.AccessControl(fx)
    for n in range(40):
        enter(ac, "1111", n * 16000)                           # 16초마다 한 번 = 60초 안에 4번
    assert "LOCKOUT" not in fx.types() and fx.types().count("FAIL") == 40


def test_boundary_exactly_15s_spacing_locks_on_fifth():
    """경계 조건: 15초 간격이면 5번째 시도가 첫 실패로부터 정확히 60초 뒤다. 창 비교가 '이하(<=)'라서
    첫 실패가 아직 창 안에 있어 5번으로 센다 -> 잠금. (기존 C++ 펌웨어와 같은 동작. '1분에 4번'은 15초보다 조금 더 느려야 안전하다)"""
    fx = Rec(); ac = logic.AccessControl(fx)
    for n in range(5):
        enter(ac, "1111", n * 15000)
    assert fx.types().count("FAIL") == 5 and fx.types()[-1] == "LOCKOUT"


def test_denied_message_clears_after_msg_ms():
    fx = Rec(); ac = logic.AccessControl(fx)
    enter(ac, "1111", 100)
    assert fx.ng is True and (0, "DENIED 1/5") in fx.lines
    ac.tick(100 + 3 + config.MSG_MS)
    assert fx.ng is False and fx.lines[-1] == (0, "PIN ____")


# ── 침입 ──
def test_intrusion_vs_authorized_motion():
    fx = Rec(); ac = logic.AccessControl(fx); intr = logic.Intrusion(fx, ac)
    intr.poll(True, 500)
    assert fx.events[-1] == ("INTRUSION", "motion without pin auth") and fx.sounds[-1] == (2500, 200, 5)
    intr.poll(True, 600)                                       # 같은 움직임이 이어지면 다시 안 울린다
    assert fx.types() == ["INTRUSION"]
    intr.poll(False, 700)
    enter(ac, "2413", 1000)
    intr.poll(True, 2000)
    assert fx.events[-1] == ("MOTION", "after pin auth")
    intr.poll(False, 2100)
    ac.tick(1000 + config.OPEN_MS + 10)                        # 문 닫힘, 하지만 인증 직후 60초 안
    intr.poll(True, 30000)
    assert fx.events[-1] == ("MOTION", "after pin auth")
    intr.poll(False, 30100)
    intr.poll(True, 1000 + config.AUTH_GRACE_MS + 1000)        # 유예 시간이 지나면 다시 침입
    assert fx.events[-1][0] == "INTRUSION"


# ── 공정 ──
def test_hysteresis_control_and_lcd_line(monkeypatch):
    monkeypatch.setattr(config, "LEVEL_TEL_MS", 0)             # 주기 보고는 아래 시험에서 따로 - 여기서는 제어 사건만
    fx = Rec(); p = logic.Process(fx)
    p.step(30, 25.0, 1000)                                     # 거리 30 -> 수위 170
    assert fx.events[-1] == ("CONTROL", "L170 valve open pump off") and fx.valve_state is True and fx.pump_state is False
    assert fx.lines[-1] == (1, "L170 VOPN POF")
    n = len(fx.events)
    p.step(60, 25.0, 3000); p.step(80, 25.0, 5000)             # 수위 140 -> 120: 중간에서는 상태 유지, 새 사건 없음 (변화가 천천히)
    assert len(fx.events) == n and fx.valve_state is True
    p.step(130, 25.0, 9000); p.step(150, 25.0, 11000)          # 수위 70 -> 50 (천천히 내려감)
    assert fx.events[-1] == ("CONTROL", "L50 valve shut pump on") and fx.valve_state is False and fx.pump_state is True

def test_level_telemetry_every_interval():
    """CONTROL 은 제어가 바뀔 때만 나가서 관제 수위가 낡는다 -> LEVEL_TEL 을 주기적으로 보낸다 (12-10)."""
    fx = Rec(); p = logic.Process(fx)
    p.step(100, 25.0, 1000)                                    # 수위 100: 첫 읽기에 바로 한 번
    assert ("LEVEL_TEL", "L100 valve shut pump off") in fx.events
    n = fx.types().count("LEVEL_TEL")
    p.step(100, 25.0, 1000 + config.LEVEL_TEL_MS - 1)          # 간격 전에는 안 보냄
    assert fx.types().count("LEVEL_TEL") == n
    p.step(100, 25.0, 1000 + config.LEVEL_TEL_MS)              # 간격이 되면 다시
    assert fx.types().count("LEVEL_TEL") == n + 1


def test_alarms_have_deadband():
    fx = Rec(); p = logic.Process(fx)
    for i, d in enumerate((20, 9, 12, 8, 9)):                  # 수위 180 -> 191 -> 188 -> 192 -> 191 (경계에서 떨림)
        p.step(d, 25.0, 1000 + i * 1000)
    assert [e for e in fx.events if e[0] == "ALARM"] == [("ALARM", "HH 191cm overflow risk")]   # 한 번만
    p.step(30, 25.0, 9000)                                     # 수위 170 < 190-5 -> 해제
    p.step(8, 25.0, 10000)
    assert sum(1 for e in fx.events if e[0] == "ALARM") == 2    # 다시 올라가면 새로 울린다
    p2_fx = Rec(); p2 = logic.Process(p2_fx)
    p2.step(185, 25.0, 1000)                                   # 수위 15 <= 20
    assert ("ALARM", "LL 15cm tank low") in p2_fx.events and p2_fx.sounds[-1] == (500, 300, 2)


def test_level_jump_is_throttled_into_one_summary():
    fx = Rec(); p = logic.Process(fx)
    p.step(100, 25.0, 0)                                       # 수위 100
    for i in range(1, 8):                                      # 0.2초마다 +-60cm (300cm/s) 급변
        p.step(40 if i % 2 else 100, 25.0, i * 200)
    jumps = [e for e in fx.events if e[0] == "LEVEL_JUMP"]
    assert len(jumps) == 1 and jumps[0][1].endswith("cm/s")    # 첫 건만 바로
    p.step(100, 25.0, 11000)                                   # 10초 뒤 묶어서 한 줄
    jumps = [e for e in fx.events if e[0] == "LEVEL_JUMP"]
    assert len(jumps) == 2 and jumps[1][1].startswith("+") and "in 10s max" in jumps[1][1]


def test_sensor_error_turns_pump_off_and_recovers():
    fx = Rec(); p = logic.Process(fx)
    p.step(160, 25.0, 1000)                                    # 수위 40 -> 펌프 켬
    assert fx.pump_state is True
    p.step(-1, 25.0, 1200)
    assert fx.pump_state is False and fx.events[-1] == ("SENSOR_ERR", "level sensor no echo")
    assert fx.lines[-1] == (1, "LEVEL SENSOR ERR")
    n = len(fx.events)
    p.step(-1, 25.0, 1400)
    assert len(fx.events) == n                                 # 들어갈 때 한 번만 기록
    p.step(160, 25.0, 1600)
    assert fx.lines[-1][0] == 1 and fx.lines[-1][1].startswith("L 40")   # 회복하면 2줄을 다시 쓴다


def test_motor_interlock_forces_pump_off_with_hysteresis():
    fx = Rec(); p = logic.Process(fx)
    p.step(160, 25.0, 1000)                                    # 펌프 켜짐
    p.step(160, 72.0, 1200)
    assert fx.events[-1] == ("INTERLOCK", "motor 72C pump forced off") and fx.pump_state is False
    assert fx.lines[-1][1].endswith("PIL") and p.pump_on is True    # 제어 판단은 켜짐이지만 실제로는 꺼짐
    p.step(160, 65.0, 1400)                                    # 65도: 아직 못 돈다 (60 아래로 식어야)
    assert fx.pump_state is False and p.interlock
    p.step(160, 59.0, 1600)
    assert fx.events[-1] == ("INTERLOCK", "motor 59C pump allowed") and fx.pump_state is True


# ── 환경 ──
def test_environment_alarms_and_dht_failures():
    fx = Rec(); env = logic.Environment(fx)
    env.read_ok(25.0, 50.0)
    assert fx.events == []
    env.read_ok(41.5, 90.0)
    assert fx.events == [("ENV_HOT", "room 41.5C overheat"), ("ENV_HUMID", "room 90% humid")]
    env.read_ok(42.0, 91.0)
    assert len(fx.events) == 2                                 # 계속 높아도 한 번만
    for _ in range(2):
        env.read_failed()
    assert len(fx.events) == 2                                 # 한두 번 실패는 기록 안 함
    env.read_failed()
    assert fx.events[-1] == ("SENSOR_ERR", "dht 3 reads failed")
    env.read_ok(25.0, 50.0)
    assert fx.events[-1] == ("SENSOR_OK", "dht recovered")


# ── 사고 기록 ──
def test_event_log_ring_buffer_format_and_truncation():
    out = []
    log = logic.EventLog(3, out.append)
    log.add(1500, "CONTROL", "L172 valve open pump off")
    assert out[0] == 'EVENT {"t":1,"type":"CONTROL","detail":"L172 valve open pump off"}'   # 서버가 받는 형식
    for i in range(4):
        log.add(61000 + i, "FAIL", "%d/5 in 60s" % i)
    assert len(log.items) == 3 and log.items[0][2] == "1/5 in 60s"           # 가장 오래된 것부터 버림
    ev = log.add(0, "VERY_LONG_TYPE_NAME", "x" * 80)
    assert len(ev[1]) == 15 and len(ev[2]) == 31        # rtu.ino type[16] · detail[32] (12-08 전에는 11 을 고정해 잘림 버그까지 시험이 굳혔다)
    lines = log.dump_lines()
    assert lines[0] == "=== 사고 기록 3건 ===" and lines[-1].startswith("T+00:00  VERY_LONG_")


def test_event_log_keeps_longest_event_type_whole():
    """사건 종류는 15자까지 그대로 (rtu.ino type[16] 과 같음). 12-08 까지 11자로 잘라 SENSOR_SUSPECT 가 SENSOR_SUSP 로 서버에 갔다."""
    log = logic.EventLog(out=lambda *_: None)
    ev = log.add(1000, "SENSOR_SUSPECT", "x" * 40)
    assert ev[1] == "SENSOR_SUSPECT" and len(ev[2]) == logic.MAX_DETAIL
