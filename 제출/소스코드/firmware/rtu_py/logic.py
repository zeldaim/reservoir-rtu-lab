# logic.py - 장치의 판단 로직 (하드웨어를 직접 만지지 않는다)
#
# 출입통제 · 공정 제어 · 설비실 환경 · 침입 감지 · 사고 기록.
# 핀을 읽고 쓰는 일은 main.py/hal.py 가 하고, 여기서는 "값을 받아서 무엇을 할지 정하는" 것만 한다.
# 그래서 이 파일은 PC 의 일반 파이썬에서도 그대로 돌고, tests/ 에서 시험으로 검증한다.
#
# 시간은 전부 now(부팅 뒤 밀리초)를 인자로 받는다. 이 파일은 시계를 직접 읽지 않는다 - 시험에서 시간을 마음대로 돌릴 수 있게.
#
# 바깥 세상(화면 · 소리 · 문 · 밸브 · 사건 기록)에 일을 시키는 통로가 Effects 다.
import config


class Effects:
    """로직이 바깥에 일을 시키는 통로. main.py 의 Rtu 가 진짜 하드웨어에 연결해서 쓰고, 시험에서는 기록만 하는 가짜를 쓴다."""

    def log(self, etype, detail):
        pass

    def sound(self, freq, ms, count):
        pass

    def door(self, is_open):
        pass

    def valve(self, is_open):
        pass

    def pump(self, on):
        pass

    def led_ok(self, on):
        pass

    def led_ng(self, on):
        pass

    def line(self, row, text):
        pass


# ── 사고 기록 ──────────────────────────────────────────
MAX_TYPE, MAX_DETAIL = 15, 31      # rtu.ino 의 Event 구조(type[16] · detail[32], 끝의 NUL 제외)와 같은 크기. 12-08 까지 11 이라 SENSOR_SUSPECT 가 SENSOR_SUSP 로 잘렸다


class EventLog:
    """사고 기록 - 가장 최근 size 건만 남기는 링 버퍼. 한 건 = (부팅 뒤 ms, 종류, 상세)."""

    def __init__(self, size=50, out=print):
        self.size, self.out = size, out
        self.items = []

    def add(self, now_ms, etype, detail):
        ev = (now_ms, str(etype)[:MAX_TYPE], str(detail)[:MAX_DETAIL])
        self.items.append(ev)
        if len(self.items) > self.size:
            del self.items[0]                       # 가장 오래된 것부터 버린다
        # 시리얼에도 한 줄 JSON 으로 남긴다 (영상 · 디버깅에서 바로 보이게)
        self.out('EVENT {"t":%d,"type":"%s","detail":"%s"}' % (now_ms // 1000, ev[1], ev[2]))
        return ev

    def dump_lines(self):
        """콘솔 명령 `log` 의 출력 - 가장 오래된 것부터 T+분:초 순서로."""
        lines = ["=== 사고 기록 %d건 ===" % len(self.items)]
        for ms, etype, detail in self.items:
            lines.append("T+%02d:%02d  %-10s %s" % (ms // 60000, (ms // 1000) % 60, etype, detail))
        return lines


# ── 출입통제 ────────────────────────────────────────────
class AccessControl:
    """조작반 PIN 으로 문을 여는 상태 기계.

    LOCKED(잠김) --PIN 맞음--> OPEN(열림, OPEN_MS 뒤 자동 잠김)
    LOCKED --60초 안에 5번 틀림--> LOCKOUT(잠금: 30초, 반복하면 2배씩 최대 16배) --시간 끝--> LOCKED
    """

    LOCKED, OPEN, LOCKOUT = 0, 1, 2

    def __init__(self, fx, cfg=config):
        self.fx, self.c = fx, cfg
        self.state = self.LOCKED
        self.state_until = 0
        self.msg_until = None            # "DENIED" 같은 짧은 메시지를 지울 시각 (없으면 None)
        self.entered = ""                # 지금까지 누른 숫자
        self.fail_times = [0] * cfg.FAIL_LIMIT   # 최근 실패 시각 (원형 버퍼)
        self.fail_idx = 0
        self.fail_count = 0
        self.lockout_count = 0           # 지금까지 잠긴 횟수 (잠금 시간을 늘리는 데 쓴다)
        self.last_auth_at = None         # 마지막으로 PIN 이 맞은 시각 (침입 감지가 읽는다)
        self.door_open = False
        self.on_auth = None              # PIN 이 맞았을 때 부를 함수(now) - 센서 위조 래치 해제에 쓴다 (main.py 가 연결)
        self._last_draw = 0

    def start(self):
        self.show_input()

    def show_input(self):
        """LCD 1줄에 입력한 자릿수만큼 * 를 보여 준다 (PIN 값 자체는 화면에 안 보인다)."""
        stars = "".join("*" if i < len(self.entered) else "_" for i in range(self.c.PW_LEN))
        self.fx.line(0, "PIN " + stars)

    def _check_password(self):
        # 끝까지 비교한다 - 처음 틀린 자리에서 멈추면 응답 시간으로 몇 번째 자리까지 맞았는지 추측할 수 있다
        diff = 0
        for a, b in zip(self.entered, self.c.PASSWORD):
            diff |= ord(a) ^ ord(b)
        return diff == 0 and len(self.entered) == len(self.c.PASSWORD)

    def recent_failures(self, now):
        """최근 FAIL_WINDOW(60초) 안의 PIN 실패 횟수 - 오래된 실패는 세지 않는다."""
        return sum(1 for i in range(self.fail_count) if now - self.fail_times[i] <= self.c.FAIL_WINDOW)

    def _wrong(self, now):
        """PIN 이 틀렸을 때: 실패 시각을 적고 FAIL 을 기록한다. 60초 안에 FAIL_LIMIT 번이면 LOCKOUT 으로 간다."""
        c = self.c
        self.fail_times[self.fail_idx] = now
        self.fail_idx = (self.fail_idx + 1) % c.FAIL_LIMIT
        if self.fail_count < c.FAIL_LIMIT:
            self.fail_count += 1
        n = self.recent_failures(now)
        self.fx.log("FAIL", "%d/%d in 60s" % (n, c.FAIL_LIMIT))
        self.fx.led_ng(True)
        if n >= c.FAIL_LIMIT:
            dur = c.LOCKOUT_BASE << min(self.lockout_count, 4)    # 30초 -> 60 -> 120 -> 240 -> 480초
            self.lockout_count += 1
            self.state = self.LOCKOUT
            self.state_until = now + dur
            self.fail_count = 0
            self.fail_idx = 0
            self.fx.log("LOCKOUT", "#%d %ds" % (self.lockout_count, dur // 1000))
            self.fx.sound(1000, 150, 3)
        else:
            self.fx.sound(300, 300, 1)
            self.fx.line(0, "DENIED %d/%d" % (n, c.FAIL_LIMIT))
            self.msg_until = now + c.MSG_MS

    def key(self, key, now):
        """버튼 하나(1~4)가 눌렸을 때."""
        c = self.c
        if self.state == self.LOCKOUT:                       # 잠금 중에는 입력을 무시하고 기록만 남긴다
            self.fx.log("KEY_LOCKED", "input during lockout")
            self.fx.sound(200, 80, 1)
            return
        if self.state == self.OPEN:
            return
        if self.msg_until is not None:                       # 메시지가 떠 있으면 지우고 새 입력을 받는다
            self.msg_until = None
            self.fx.led_ng(False)
        self.fx.sound(1500, 30, 1)
        self.entered += str(key)
        self.show_input()
        if len(self.entered) < c.PW_LEN:
            return
        if self._check_password():
            self.state = self.OPEN
            self.state_until = now + c.OPEN_MS
            self.fail_count = 0
            self.fail_idx = 0
            self.last_auth_at = now
            self.door_open = True
            self.fx.log("OPEN", "pin ok")
            if self.on_auth is not None:
                self.on_auth(now)
            self.fx.door(True)
            self.fx.led_ok(True)
            self.fx.sound(2000, 100, 1)
            self.fx.line(0, "DOOR OPEN")
        else:
            self._wrong(now)
        self.entered = ""

    def tick(self, now):
        """시간이 지나서 일어나는 일: 메시지 지우기 · 문 자동 잠김 · 잠금 해제와 남은 시간 표시."""
        c = self.c
        if self.msg_until is not None and now >= self.msg_until:
            self.msg_until = None
            self.fx.led_ng(False)
            self.show_input()
        if self.state == self.OPEN and now >= self.state_until:
            self.state = self.LOCKED
            self.door_open = False
            self.fx.door(False)
            self.fx.led_ok(False)
            self.fx.log("CLOSE", "auto lock")
            self.show_input()
        if self.state == self.LOCKOUT:
            if now >= self.state_until:
                self.state = self.LOCKED
                self.fx.led_ng(False)
                self.fx.log("UNLOCK", "lockout ended")
                self.show_input()
            elif now - self._last_draw > 1000:               # 1초마다 남은 시간을 갱신
                self._last_draw = now
                self.fx.line(0, "LOCKED %ds" % ((self.state_until - now) // 1000 + 1))


# ── 공정 제어 ───────────────────────────────────────────
class Process:
    """수위 -> 밸브 · 펌프 자동 제어, 경보, 급변 감지, 모터 과열 인터록. 공정 작업이 200ms 마다 step() 을 부른다."""

    def __init__(self, fx, cfg=config):
        self.fx, self.c = fx, cfg
        self.valve_open = False
        self.pump_on = False
        self.interlock = False           # 모터 과열로 펌프 강제 정지 중
        self.hh_active = False           # 넘침 경보가 켜져 있는가
        self.ll_active = False           # 고갈 경보
        self.sensor_err = False
        self.last_level = -1
        self.last_level_at = 0
        self.jump_start = None           # 급변 묶음이 시작된 시각 (없으면 None)
        self.jump_count = 0
        self.jump_max = 0
        self.level_tel_at = None         # LEVEL_TEL 을 마지막으로 보낸 시각
        self.last_line = ""              # LCD 2줄 - 바뀔 때만 다시 쓴다
        self.level_now = -1
        self.motor_now = None
        self.suspect = None              # 센서 위조 · 고장 의심 이유 (없으면 None). 있으면 펌프를 끈 채 래치 - operator_ack 로만 풀린다
        self.motor_last = None           # 직전 모터 온도 (급냉 판정용)
        self.freeze_ref = None           # 수위 고정 판정: 기준 수위와 그 값이 시작된 시각
        self.freeze_since = 0
        self.pump_out = False            # 가드를 거친 실제 펌프 출력
        self.pump_at = None              # 출력이 마지막으로 바뀐 시각
        self.starts = []                 # 최근 시작 시각들 (시간당 시작 횟수 가드)
        self.block_until = 0             # 이 시각까지는 펌프를 켜지 않는다 (최소 off · 최대 가동 뒤 휴식 · 건식 운전 뒤 휴식)
        self.guard = None                # 지금 가드가 펌프를 막고 있는 이유 (없으면 None) - 들어갈 때 한 번만 기록
        self.dry_ref = None              # 건식 운전 판정: 기준 수위와 그 값이 시작된 시각
        self.dry_since = 0
        self.dist_buf = []               # 중앙값 필터용 최근 거리값
        self.hh_n = 0                    # 경보 디바운스: 기준을 연속으로 넘은 횟수
        self.ll_n = 0

    def _guard_note(self, why, detail):
        if self.guard != why:
            self.guard = why
            self.fx.log("PUMP_GUARD", detail)

    def _pump_guard(self, want, forced_off, level, now):
        """펌프 출력을 정한다. want = 제어가 원하는 상태, forced_off = 안전 사유(과열 · 위조 · 넘침)로 꺼야 하는 상태.
        가드는 켜는 쪽 · 오래 켜 둔 쪽만 막는다. 안전 사유로 끄는 것은 어떤 가드도 늦추지 못한다."""
        c = self.c
        out = self.pump_out
        if forced_off:
            want = False
        if out:
            if not want:
                if not forced_off and c.PUMP_MIN_ON_MS and now - self.pump_at < c.PUMP_MIN_ON_MS:
                    want = True                              # 최소 가동 시간 - 아직 못 끈다
                    self._guard_note("min_on", "min on %dms" % c.PUMP_MIN_ON_MS)
            elif c.PUMP_MAX_RUN_MS and now - self.pump_at >= c.PUMP_MAX_RUN_MS:
                want = False
                self.block_until = now + c.PUMP_MIN_OFF_MS
                self._guard_note("max_run", "max run %ds" % (c.PUMP_MAX_RUN_MS // 1000))
            if want and c.PUMP_DRY_MS:                       # 건식 운전: 켜 뒀는데 수위가 안 오른다
                if self.dry_ref is None or level > self.dry_ref:
                    self.dry_ref, self.dry_since = level, now
                elif now - self.dry_since >= c.PUMP_DRY_MS:
                    want = False
                    self.block_until = now + max(c.PUMP_MIN_OFF_MS, c.PUMP_DRY_MS)
                    self._guard_note("dry", "dry run L%d no rise" % level)
        else:
            self.dry_ref = None
            if want:
                if now < self.block_until:
                    want = False
                    self._guard_note("rest", "rest %ds left" % ((self.block_until - now) // 1000 + 1))
                elif c.PUMP_MAX_STARTS_PER_H:
                    self.starts = [t for t in self.starts if now - t < 3600000]
                    if len(self.starts) >= c.PUMP_MAX_STARTS_PER_H:
                        want = False
                        self._guard_note("starts", "starts %d/h limit" % c.PUMP_MAX_STARTS_PER_H)
        if want != out:
            if want:
                self.starts.append(now)
                self.guard = None
            else:
                if c.PUMP_MIN_OFF_MS and self.block_until < now + c.PUMP_MIN_OFF_MS:
                    self.block_until = now + c.PUMP_MIN_OFF_MS
                self.dry_ref = None
            self.pump_out, self.pump_at = want, now
        if want == self.pump_on and not forced_off:
            self.guard = None                                # 가드가 붙잡고 있는 것이 없다
        return want

    def _set_suspect(self, why, detail, now):
        """위조 · 고장 의심을 래치한다. 이 상태에서 펌프는 꺼진다 (수위를 믿을 수 없을 때 안전한 쪽 = 유입을 멈춘다)."""
        if self.suspect is None:
            self.suspect = why
            self.fx.log("SENSOR_SUSPECT", detail)
            self.fx.sound(2200, 250, 4)
            self.last_line = ""                              # LCD 2줄을 다시 쓰게

    def operator_ack(self, now):
        """현장 운전원이 조작반 PIN 으로 확인했다 - 래치를 푼다. 값이 계속 위조라면 다시 걸린다 (한 번의 확인이 영구 허용은 아니다)."""
        if self.suspect is not None:
            self.fx.log("SUSPECT_CLR", "operator pin ack")
            self.suspect = None
            self.last_level = -1                             # 다음 읽기를 새 기준으로 (같은 급변이 곧바로 다시 걸리지 않게)
            self.freeze_ref = None
            self.motor_last = None
            self.last_line = ""

    def _motor(self, motor_c, now):
        """모터 온도 위조 검사와 과열 인터록. 수위 센서가 죽어도 계속 돈다."""
        c, fx = self.c, self.fx
        # 모터 온도 센서 위조 · 고장: 범위 밖이거나, 인터록 중에 물리적으로 불가능하게 빨리 식었다 -> 인터록을 풀어 주지 않는다
        # 한계: 처음부터 범위 안의 낮은 값을 보내는 위조는 여기서 못 본다 (급냉 검사는 인터록 중에만 의미가 있다)
        if c.SENSOR_LATCH:
            if motor_c < c.MOTOR_MIN_C or motor_c > c.MOTOR_MAX_C:
                self._set_suspect("motor", "motor %.0fC out of range" % motor_c, now)
            elif self.interlock and self.motor_last is not None and self.motor_last - motor_c >= c.MOTOR_DROP_C:
                self._set_suspect("motor", "motor %.0f->%.0fC impossible" % (self.motor_last, motor_c), now)
        self.motor_last = motor_c

        # 인터록: 모터가 뜨거우면 제어 판단과 상관없이 펌프를 끈다 (식을 때까지)
        self.motor_now = motor_c
        if not self.interlock and motor_c >= c.MOTOR_HOT_C:
            self.interlock = True
            fx.log("INTERLOCK", "motor %.0fC pump forced off" % motor_c)
            fx.sound(1500, 400, 3)
        elif self.interlock and motor_c <= c.MOTOR_RESET_C:
            self.interlock = False
            fx.log("INTERLOCK", "motor %.0fC pump allowed" % motor_c)

    def step(self, dist_cm, motor_c, now):
        """dist_cm: 초음파 거리(echo 없음이면 음수), motor_c: 모터 온도."""
        c, fx = self.c, self.fx
        if dist_cm < 0:                                      # 센서가 응답이 없다
            if not self.sensor_err:                          # 들어갈 때 한 번만 기록
                fx.log("SENSOR_ERR", "level sensor no echo")
                fx.line(1, "LEVEL SENSOR ERR")
                self.last_line = ""                          # 회복하면 2줄을 다시 쓰게
            self.sensor_err = True
            # 수위를 모를 때의 안전 상태 (12-13, 외부 검증 2-3): 펌프는 끈다 - 유입이 멈추니 밸브가 어느 쪽이든 넘치지 않는다.
            # 밸브는 마지막 상태를 그대로 유지한다고 '명시적으로' 다시 시킨다 - 수위를 모른 채 열면 탱크를 비울 수 있고, 닫아도 유입이 없어 넘치지 않는다.
            # 모터 위조 검사 · 과열 인터록은 수위와 상관없으므로 계속 돈다 (예전에는 여기서 바로 돌아가 건너뛰었다).
            self._motor(motor_c, now)
            fx.valve(self.valve_open)
            fx.pump(False)
            return

        self.sensor_err = False
        n = c.LEVEL_MEDIAN_N
        if n > 1:                                            # 튀는 에코 한 개를 지운다 (중앙값)
            self.dist_buf.append(dist_cm)
            del self.dist_buf[:-n]
            dist_cm = sorted(self.dist_buf)[len(self.dist_buf) // 2]
        level = max(0, min(c.TANK_CM - int(dist_cm), c.TANK_CM))   # 센서는 위에 있어서 수위 = 깊이 - 거리
        self.level_now = level

        # 변화 속도 - 물리적으로 불가능하게 빠르면 센서 조작이나 누수를 의심한다.
        # 슬라이더를 끌면 몇 초에 급변이 수십 건 나와 전송 큐가 찼던 경험이 있어서, 첫 급변만 바로 기록하고
        # 이후 JUMP_WINDOW_MS 동안은 세기만 하다가 한 줄로 묶는다.
        # 기준값(last_level)은 JUMP_RATE_WINDOW_MS 이상 지났을 때만 바꾸고, 간격이 그보다 짧아도 그 시간으로 나눈다 (12-13):
        # 200ms 마다 직전 값과 비교하면 7cm 노이즈가 35cm/s 로 부풀었다. 큰 순간 점프(래치 100cm)는 그대로 바로 걸린다.
        win = getattr(c, "JUMP_RATE_WINDOW_MS", 0)
        if self.last_level >= 0 and now > self.last_level_at:
            rate = abs(level - self.last_level) * 1000 // max(now - self.last_level_at, win)
            if rate > c.JUMP_CM_PER_S:
                if c.SENSOR_LATCH and abs(level - self.last_level) >= c.JUMP_LATCH_CM:
                    self._set_suspect("level", "level %d->%dcm impossible" % (self.last_level, level), now)
                if self.jump_start is None:
                    fx.log("LEVEL_JUMP", "%d->%dcm %dcm/s" % (self.last_level, level, rate))
                    self.jump_start, self.jump_count, self.jump_max = now, 0, 0
                else:
                    self.jump_count += 1
                    self.jump_max = max(self.jump_max, rate)
        if self.jump_start is not None and now - self.jump_start >= c.JUMP_WINDOW_MS:
            if self.jump_count > 0:
                fx.log("LEVEL_JUMP", "+%d in 10s max %dcm/s" % (self.jump_count, self.jump_max))
            self.jump_start = None
        if self.last_level < 0 or now < self.last_level_at or now - self.last_level_at >= win:
            self.last_level, self.last_level_at = level, now

        # 수위 고정(재생 공격 · 센서 고착): 펌프만 켜져 물이 들어오는데 수위가 안 오르면 의심
        if c.LEVEL_FREEZE_MS and self.pump_on and not self.valve_open and not self.interlock:
            if self.freeze_ref is None or level > self.freeze_ref:
                self.freeze_ref, self.freeze_since = level, now
            elif now - self.freeze_since >= c.LEVEL_FREEZE_MS:
                self._set_suspect("freeze", "level frozen %dcm while pumping" % level, now)
        else:
            self.freeze_ref = None

        # 자동 제어 (히스테리시스: HIGH 와 LOW 사이에서는 지금 상태를 유지한다)
        if level >= c.LEVEL_HIGH and (not self.valve_open or self.pump_on):
            self.valve_open, self.pump_on = True, False
            fx.log("CONTROL", "L%d valve open pump off" % level)
        elif level <= c.LEVEL_LOW and (self.valve_open or not self.pump_on):
            self.valve_open, self.pump_on = False, True
            fx.log("CONTROL", "L%d valve shut pump on" % level)

        # 수위 주기 보고 (12-10): CONTROL 은 제어가 바뀔 때만 나가서, 관제 화면의 수위가 그 사이 낡은 값으로 멈춰 있었다
        tel_ms = getattr(c, "LEVEL_TEL_MS", 0)
        if tel_ms and (self.level_tel_at is None or now - self.level_tel_at >= tel_ms):
            self.level_tel_at = now
            fx.log("LEVEL_TEL", "L%d valve %s pump %s" % (level, "open" if self.valve_open else "shut",
                                                          "on" if self.pump_on else "off"))

        self._motor(motor_c, now)

        fx.valve(self.valve_open)
        forced_off = self.interlock or self.suspect is not None or level >= c.LEVEL_HH
        fx.pump(self._pump_guard(self.pump_on, forced_off, level, now))

        # 공정 경보 - 들어갈 때 한 번, ALARM_DEADBAND 만큼 되돌아와야 해제 (경계에서 같은 경보가 거듭 울리는 것을 막는다)
        self.hh_n = self.hh_n + 1 if level >= c.LEVEL_HH else 0
        self.ll_n = self.ll_n + 1 if level <= c.LEVEL_LL else 0
        if self.hh_n >= c.ALARM_CONFIRM_N and not self.hh_active:
            fx.log("ALARM", "HH %dcm overflow risk" % level)
            fx.sound(1800, 300, 2)
            self.hh_active = True
        elif self.hh_active and level < c.LEVEL_HH - c.ALARM_DEADBAND:
            self.hh_active = False
        if self.ll_n >= c.ALARM_CONFIRM_N and not self.ll_active:
            fx.log("ALARM", "LL %dcm tank low" % level)
            fx.sound(500, 300, 2)
            self.ll_active = True
        elif self.ll_active and level > c.LEVEL_LL + c.ALARM_DEADBAND:
            self.ll_active = False

        # LCD 는 I2C 라 느리다 - 매번 다시 쓰지 않고 내용이 바뀔 때만 쓴다 (공정 주기가 늘어나지 않게)
        pump_txt = "SU" if self.suspect else ("IL" if self.interlock else ("ON" if self.pump_on else "OF"))   # SU = 센서 위조 의심, IL = 인터록으로 정지
        line2 = "L%3d V%s P%s" % (level, "OPN" if self.valve_open else "SHT", pump_txt)
        if line2 != self.last_line:
            fx.line(1, line2)
            self.last_line = line2


# ── 설비실 환경 ─────────────────────────────────────────
class Environment:
    """설비실 온습도(DHT22) 판정: 과열 · 결로. 읽기 실패는 연속 DHT_FAIL_LOG_AFTER 번일 때만 기록한다."""

    def __init__(self, fx, cfg=config):
        self.fx, self.c = fx, cfg
        self.fails = 0
        self.err_active = self.hot_active = self.humid_active = False
        self.temp_now = None
        self.hum_now = None

    def read_failed(self):
        self.fails += 1
        if self.fails == self.c.DHT_FAIL_LOG_AFTER:
            self.fx.log("SENSOR_ERR", "dht %d reads failed" % self.fails)
            self.err_active = True

    def read_ok(self, t, h):
        fx, c = self.fx, self.c
        if self.err_active:
            fx.log("SENSOR_OK", "dht recovered")
        self.fails = 0
        self.err_active = False
        self.temp_now, self.hum_now = t, h
        hot, humid = t >= c.ENV_HOT_C, h >= c.ENV_HUMID_PCT
        if hot and not self.hot_active:
            fx.log("ENV_HOT", "room %.1fC overheat" % t)
            fx.sound(1200, 200, 2)
        if humid and not self.humid_active:
            fx.log("ENV_HUMID", "room %.0f%% humid" % h)
            fx.sound(900, 200, 2)
        self.hot_active, self.humid_active = hot, humid


# ── 침입 감지 ───────────────────────────────────────────
class Intrusion:
    """PIR 로 움직임을 본다. 문이 열려 있거나 PIN 인증 직후(AUTH_GRACE_MS)면 정상 출입, 아니면 침입."""

    def __init__(self, fx, access, cfg=config):
        self.fx, self.access, self.c = fx, access, cfg
        self.last_motion = False

    def poll(self, motion, now):
        if motion and not self.last_motion:                  # 움직임이 새로 시작될 때 한 번만 판단
            auth = self.access.last_auth_at
            authorized = self.access.door_open or (auth is not None and now - auth <= self.c.AUTH_GRACE_MS)
            if authorized:
                self.fx.log("MOTION", "after pin auth")
            else:
                self.fx.log("INTRUSION", "motion without pin auth")
                self.fx.sound(2500, 200, 5)
        self.last_motion = motion



# ── 정수장 센서 ─────────────────────────────────────────
class PlantReplay:
    """실제 정수장 수질 표(kwater_table.ROWS)를 ADC 원시값으로 되돌려 PlantSensors 에 넣는다 (2026-12-17).
    값을 PlantSensors 뒤가 아니라 앞(ADC)에 넣는 이유: 단선 · 단락 · 불가능한 변화 · 경보 판정과 텔레메트리 형식을 가변저항일 때와 똑같이 거치게 하려고.
    이 값이 '평소 값' 이고, 공격(위조 사건 · 센서 조작)은 이 위에서 벗어난 값으로 보인다 - 서버 쪽 기준선 탐지(PLANT_BASELINE_DEVIATION)가 잡는다."""

    def __init__(self, rows, cfg=config):
        self.rows, self.c = rows, cfg
        self.ranges = (cfg.PH_RANGE, cfg.TURB_RANGE, cfg.CL_RANGE)

    def row(self, now):
        return self.rows[(now // self.c.PLANT_REPLAY_ROW_MS) % len(self.rows)]

    def raws(self, now):
        out = []
        for i, v in enumerate(self.row(now)):
            lo, hi = self.ranges[i]
            val = v / PlantSensors.SCALE[i]
            out.append(max(0, min(self.c.ADC_MAX, int((val - lo) * self.c.ADC_MAX / (hi - lo) + 0.5))))
        return tuple(out)


class PlantSensors:
    """pH · 탁도 · 잔류염소 아날로그 센서(ADC 원시값 0~4095)를 공학값으로 바꾸고, 믿을 수 있는지 · 기준을 넘었는지 판정한다.
    측정 사슬의 첫 고리: 센서 -> ADC -> (여기) -> 레지스터 -> SCADA. 단선 · 단락 · 불가능한 변화 · 고착은 값을 버리고(None) 사건으로 남긴다."""
    NAMES = ("ph", "turb", "cl")
    SCALE = (100, 1000, 100)         # 레지스터 배율 (plant/regmap.py 의 AIT-802 · AIT-801 · AIT-803 과 같다)
    NONE_REG = 65535

    def __init__(self, fx, cfg=config):
        self.fx, self.c = fx, cfg
        self.ranges = (cfg.PH_RANGE, cfg.TURB_RANGE, cfg.CL_RANGE)
        self.limits = (cfg.PH_LIMITS, cfg.TURB_LIMITS, cfg.CL_LIMITS)
        self.bufs = [[], [], []]
        self.values = [None, None, None]     # 공학값 (믿을 수 없으면 None)
        self.fault = [None, None, None]      # 센서 이상 이유
        self.alarm = [None, None, None]      # "low" | "high" | None
        self.bad_n = [0, 0, 0]
        self.last_val = [None, None, None]
        self.last_at = 0
        self.jumping = [False, False, False]
        self.same_raw = [None, None, None]
        self.same_since = [0, 0, 0]

    def _set_fault(self, i, why, detail):
        if self.fault[i] != why:
            self.fault[i] = why
            if why is not None:
                self.fx.log("PSENS_ERR", "%s %s" % (self.NAMES[i], detail))

    def step(self, raws, now):
        c = self.c
        dt = now - self.last_at if self.last_at else 0
        for i in range(3):
            b = self.bufs[i]
            b.append(raws[i])
            del b[:-c.PLANT_AVG_N]
            raw = sum(b) // len(b)
            lo, hi = self.ranges[i]
            if raw <= c.ADC_RAIL_RAW or raw >= c.ADC_MAX - c.ADC_RAIL_RAW:
                self._set_fault(i, "rail", "raw %d open/short" % raw)
                self.values[i], self.last_val[i], self.bad_n[i] = None, None, 0
                continue
            if c.PLANT_STUCK_MS:
                if raw != self.same_raw[i]:
                    self.same_raw[i], self.same_since[i] = raw, now
                elif now - self.same_since[i] >= c.PLANT_STUCK_MS:
                    self._set_fault(i, "stuck", "raw %d stuck" % raw)
                    self.values[i] = None
                    continue
            val = lo + (hi - lo) * raw / c.ADC_MAX
            prev = self.last_val[i]
            if prev is not None and dt > 0:                  # 불가능한 변화 속도
                rate = abs(val - prev) * 1000 / dt
                if rate > c.PLANT_JUMP_PER_S[i]:
                    if not self.jumping[i]:
                        self.jumping[i] = True
                        self.fx.log("PLANT_JMP", "%s %.2f->%.2f" % (self.NAMES[i], prev, val))
                else:
                    self.jumping[i] = False
            self.last_val[i], self.values[i] = val, val
            self._set_fault(i, None, "")
            lo_l, hi_l = self.limits[i]                      # 기준 밖이 N번 연속이어야 경보
            side = "low" if val < lo_l else ("high" if val > hi_l else None)
            self.bad_n[i] = self.bad_n[i] + 1 if side else 0
            if side is None:
                self.alarm[i] = None
            elif self.bad_n[i] >= c.PLANT_CONFIRM_N and self.alarm[i] != side:
                self.alarm[i] = side
                self.fx.log("PLANT_ALM", "%s %.2f %s" % (self.NAMES[i], val, side))
        self.last_at = now

    def telemetry(self):
        """서버로 보낼 한 줄 (사건 상세는 31자 안): 'ph=7.20 ntu=0.400 cl=0.80'. 믿을 수 없는 값은 '-'. 셋 다 없으면 None."""
        if all(v is None for v in self.values):
            return None
        f = ("%.2f", "%.3f", "%.2f")
        return "ph=%s ntu=%s cl=%s" % tuple("-" if v is None else f[i] % v for i, v in enumerate(self.values))

    def regs(self):
        """Modbus 입력 레지스터에 실을 정수 3개 (pH x100, 탁도 x1000, 염소 x100). 믿을 수 없는 값은 65535."""
        return [self.NONE_REG if v is None else max(0, min(65534, int(round(v * s))))
                for v, s in zip(self.values, self.SCALE)]
