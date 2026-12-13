# ecu_safety.py - 안전 로직 · 인터락 · 와치독 (S1, E3, E2 일부). **PC(CPython)와 장치(MicroPython)가 같은 파일을 쓴다.**
# 액추에이터 바로 앞에서 IDS 와 독립적으로 동작한다. 탐지는 틀릴 수 있으므로, 탐지와 무관하게 "위험하면 펌프를 멈추는" 마지막 방어선이다.
#   펌프 허용 = 명령 유효(와치독) AND 입력 타당 AND 수위/압력/전류 정상 AND 비상정지 아님 AND 래치 없음
#   - 래치(자동 복구 안 됨, 현장 reset() 으로만 해제, 버스 메시지로는 못 푼다): ESTOP · OVERCURRENT · OVERPRESSURE · LEVEL_HH
#   - 비래치(조건이 사라지면 복구): WATCHDOG · SENSOR_STALE · SENSOR_INVALID
# 한계: **인터락은 입력의 신뢰도까지만 안전하다** - 입력이 위조되면 속는다. 변화율 검사는 급격한 위조만 잡고 천천히 바꾸는 위조(drift)는 못 잡는다.
#       위조로 일부러 위험 값을 보내면 불필요한 정지(가용성 공격)가 난다 - 안전 쪽으로 실패하는 것이 의도다.
#       소프트웨어 모델이다 (하드웨어 인터락은 hw/can_ids/interlock_hw.v). MicroPython 에서의 실행은 ecu_selftest.py 로 사용자가 확인해야 한다.
# MicroPython 제약을 지킨다: dataclasses · typing · __future__ 없음, f-string 대신 % 서식.

LATCHED = ("ESTOP", "OVERCURRENT", "OVERPRESSURE", "LEVEL_HH")


class Limits:
    def __init__(self, **kw):
        self.level_hh_m = 4.8            # 정수지 수위 상한 (센서 범위 0~6)
        self.pressure_max_bar = 6.0
        self.current_max_a = 14.3        # 정격 11 A 의 1.3 배
        self.level_range = (0.0, 6.0)
        self.pressure_range = (0.0, 10.0)
        self.current_range = (0.0, 40.0)
        self.level_rate_max_m_s = 0.05   # 실제 수위는 초당 0.001 m 정도 변한다
        self.level_rate_window_ms = 1000 # 변화율은 이 시간 이상 떨어진 기준값과 비교 (1cm 해상도 x 100ms 프레임 = 0.1 m/s 오탐 방지)
        self.stale_ms = 1000
        self.watchdog_ms = 3000
        for k in kw:
            if not hasattr(self, k):
                raise TypeError("unknown limit: " + k)
            setattr(self, k, kw[k])


def _noop(kind, detail):
    return None


class SafetyLogic:
    def __init__(self, limits=None, report=None):
        self.limits = limits if limits is not None else Limits()
        self.report = report if report is not None else _noop
        self._hz = {"level": None, "pressure": None, "amps": None}
        self._invalid_level = False
        self._invalid_press = False
        self.latched = set()
        self.soft = set()
        self.estop_pressed = False
        self._level = None                       # (값, 시각) 변화율 기준 수위 - window 이상 지나면 새 값으로
        self._seen = {"level": None, "power": None}
        self.last_cmd_ms = 0
        self.trips = 0

    # ── 입력 ──
    def on_command_ok(self, now_ms):
        self.last_cmd_ms = now_ms

    def estop(self):
        """현장의 비상정지 버튼(배선 입력). 버스 프레임이 아니다."""
        self.estop_pressed = True
        self._latch("ESTOP", "button")

    def reset(self):
        """현장 리셋. 비상정지 버튼이 풀려 있고 위험 조건이 사라졌을 때만 래치를 푼다."""
        if self.estop_pressed or self._hazard_now():
            return False
        self.latched.clear()
        return True

    def release_estop(self):
        self.estop_pressed = False

    def _latch(self, kind, detail):
        if kind not in self.latched:
            self.latched.add(kind)
            self.trips += 1
            self.report("SAFETY_TRIP", ("%s %s" % (kind, detail))[:31])

    def _soft(self, active, kind, on, detail=""):
        if on and kind not in self.soft:
            self.trips += 1
            self.report("SAFETY_TRIP", ("%s %s" % (kind, detail))[:31])
        if on:
            active.add(kind)

    def _hazard_now(self):
        lim, h = self.limits, self._hz
        return bool((h["level"] is not None and h["level"] >= lim.level_hh_m)
                    or (h["pressure"] is not None and h["pressure"] > lim.pressure_max_bar)
                    or (h["amps"] is not None and h["amps"] > lim.current_max_a))

    def feed(self, now_ms, level_m=None, pressure_bar=None, amps=None):
        """센서 프레임 한 개의 값을 넣는다 (None = 그 값은 이번 프레임에 없음)."""
        lim = self.limits
        if level_m is not None:
            self._seen["level"] = now_ms
            bad = not (lim.level_range[0] <= level_m <= lim.level_range[1])
            win = lim.level_rate_window_ms
            if self._level is not None and now_ms > self._level[1]:
                dt = now_ms - self._level[1]
                rate = abs(level_m - self._level[0]) / (max(dt, win) / 1000)    # 짧은 간격은 window 로 나눈다: 큰 급변만 바로 잡힘
                bad = bad or rate > lim.level_rate_max_m_s
            if self._level is None or now_ms < self._level[1] or now_ms - self._level[1] >= win:
                self._level = (level_m, now_ms)
            self._invalid_level = bad
            self._hz["level"] = level_m
            if not bad and level_m >= lim.level_hh_m:
                self._latch("LEVEL_HH", "%.2fm" % level_m)
        if pressure_bar is not None:
            self._hz["pressure"] = pressure_bar
            if not (lim.pressure_range[0] <= pressure_bar <= lim.pressure_range[1]):
                self._invalid_press = True
            else:
                self._invalid_press = False
                if pressure_bar > lim.pressure_max_bar:
                    self._latch("OVERPRESSURE", "%.1fbar" % pressure_bar)
        if amps is not None:
            self._seen["power"] = now_ms
            self._hz["amps"] = amps
            if amps > lim.current_max_a and lim.current_range[0] <= amps <= lim.current_range[1]:
                self._latch("OVERCURRENT", "%.1fA" % amps)

    # ── 판정 ──
    def evaluate(self, now_ms):
        lim = self.limits
        active = set()
        self._soft(active, "WATCHDOG", now_ms - self.last_cmd_ms > lim.watchdog_ms, "no cmd")
        stale = False
        for t in self._seen.values():
            if t is None or now_ms - t > lim.stale_ms:
                stale = True
        self._soft(active, "SENSOR_STALE", stale and now_ms > lim.stale_ms, "no frames")
        self._soft(active, "SENSOR_INVALID", self._invalid_level or self._invalid_press, "range/rate")
        self.soft = active
        reasons = sorted(self.latched | active)
        return {"pump_allowed": not reasons, "valve_allowed": "ESTOP" not in self.latched, "reasons": reasons}
