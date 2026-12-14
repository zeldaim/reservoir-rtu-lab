"""안전 로직 · 인터락 · 와치독 (S1, E3, E2 일부) - 액추에이터 ECU 바로 앞에서 IDS 와 독립적으로 동작한다.

IDS 는 틀릴 수 있다. 이 로직은 탐지와 무관하게 "위험하면 설비를 안전 상태(펌프 정지)로" 두는 마지막 방어선이다.
  펌프 허용 = 명령 유효(와치독) AND 입력 타당 AND 수위 정상 AND 압력 정상 AND 전류 정상 AND 비상정지 아님 AND 래치 없음
  - 래치(자동 복구 안 됨, 현장 reset() 으로만 해제. 버스 메시지로는 못 푼다): ESTOP · OVERCURRENT · OVERPRESSURE · LEVEL_HH
  - 비래치(조건이 사라지면 복구): WATCHDOG(명령이 끊김) · SENSOR_STALE(센서 프레임이 끊김) · SENSOR_INVALID(범위 · 변화율 이상)
한계(문서에도 쓴다): **인터락은 입력의 신뢰도까지만 안전하다.** 입력(수위 · 압력 · 전류)이 위조되면 인터락도 속는다.
  변화율 검사(E2)는 급격한 위조만 잡고, 천천히 조금씩 바꾸는 위조(drift)는 못 잡는다. 독립된 이중 센서 · 메시지 인증이 필요하다.
  또 위조로 일부러 위험 값을 보내면 불필요한 정지(가용성 공격)가 일어난다 - 안전 쪽으로 실패하는 것이 의도된 선택이다(fail-safe).
실제 하드웨어 인터락(조합 논리 회로)이 아니라 소프트웨어 모델이다. Verilog 버전은 6단계.
"""
from __future__ import annotations

from dataclasses import dataclass, field

LATCHED = ("ESTOP", "OVERCURRENT", "OVERPRESSURE", "LEVEL_HH")


@dataclass
class Limits:
    level_hh_m: float = 4.8            # 정수지 수위 상한 (센서 범위 0~6)
    pressure_max_bar: float = 6.0
    current_max_a: float = 14.3        # 정격 11 A 의 1.3 배
    level_range: tuple = (0.0, 6.0)
    pressure_range: tuple = (0.0, 10.0)
    current_range: tuple = (0.0, 40.0)
    level_rate_max_m_s: float = 0.05   # 실제 수위는 초당 0.001 m 정도 변한다
    level_rate_window_ms: int = 1000   # 변화율 기준값과의 최소 간격 (1cm 해상도 x 100ms 프레임 오탐 방지)
    stale_ms: int = 1000
    watchdog_ms: int = 3000


@dataclass
class SafetyLogic:
    limits: Limits = field(default_factory=Limits)
    report: object = field(default=None)

    def __post_init__(self):
        if self.report is None:
            self.report = lambda kind, detail: None
        self._hz = {"level": None, "pressure": None, "amps": None}
        self._invalid_level = False
        self._invalid_press = False
        self.latched: set[str] = set()
        self.soft: set[str] = set()
        self.estop_pressed = False
        self._level: tuple[float, int] | None = None        # (값, 시각) 직전 수위
        self._seen = {"level": None, "power": None}
        self.last_cmd_ms = 0
        self.trips = 0

    # ── 입력 ──
    def on_command_ok(self, now_ms: int) -> None:
        self.last_cmd_ms = now_ms

    def estop(self) -> None:
        """현장의 비상정지 버튼(배선 입력). 버스 프레임이 아니다."""
        self.estop_pressed = True
        self._latch("ESTOP", "button")

    def reset(self) -> bool:
        """현장 리셋. 비상정지 버튼이 풀려 있고 위험 조건이 사라졌을 때만 래치를 푼다."""
        if self.estop_pressed or self._hazard_now():
            return False
        self.latched.clear()
        return True

    def release_estop(self) -> None:
        self.estop_pressed = False

    def _latch(self, kind: str, detail: str) -> None:
        if kind not in self.latched:
            self.latched.add(kind)
            self.trips += 1
            self.report("SAFETY_TRIP", f"{kind} {detail}"[:31])

    def _soft(self, active: set[str], kind: str, on: bool, detail: str = "") -> None:
        if on and kind not in self.soft:
            self.trips += 1
            self.report("SAFETY_TRIP", f"{kind} {detail}"[:31])
        if on:
            active.add(kind)

    def _hazard_now(self) -> bool:
        l, h = self.limits, self._hz
        return bool((h["level"] is not None and h["level"] >= l.level_hh_m) or (h["pressure"] is not None and h["pressure"] > l.pressure_max_bar)
                    or (h["amps"] is not None and h["amps"] > l.current_max_a))

    def feed(self, now_ms: int, level_m=None, pressure_bar=None, amps=None) -> None:
        """센서 프레임 한 개의 값을 넣는다 (None = 그 값은 이번 프레임에 없음)."""
        l = self.limits
        if level_m is not None:
            self._seen["level"] = now_ms
            bad = not (l.level_range[0] <= level_m <= l.level_range[1])
            win = l.level_rate_window_ms
            if self._level is not None and now_ms > self._level[1]:
                dt = now_ms - self._level[1]
                rate = abs(level_m - self._level[0]) / (max(dt, win) / 1000)
                bad = bad or rate > l.level_rate_max_m_s
            if self._level is None or now_ms < self._level[1] or now_ms - self._level[1] >= win:
                self._level = (level_m, now_ms)
            self._invalid_level = bad
            self._hz["level"] = level_m
            if not bad and level_m >= l.level_hh_m:
                self._latch("LEVEL_HH", f"{level_m:.2f}m")
        if pressure_bar is not None:
            self._hz["pressure"] = pressure_bar
            if not (l.pressure_range[0] <= pressure_bar <= l.pressure_range[1]):
                self._invalid_press = True
            else:
                self._invalid_press = False
                if pressure_bar > l.pressure_max_bar:
                    self._latch("OVERPRESSURE", f"{pressure_bar:.1f}bar")
        if amps is not None:
            self._seen["power"] = now_ms
            self._hz["amps"] = amps
            if amps > l.current_max_a and l.current_range[0] <= amps <= l.current_range[1]:
                self._latch("OVERCURRENT", f"{amps:.1f}A")

    # ── 판정 ──
    def evaluate(self, now_ms: int) -> dict:
        l = self.limits
        active: set[str] = set()
        self._soft(active, "WATCHDOG", now_ms - self.last_cmd_ms > l.watchdog_ms, "no cmd")
        stale = any(t is None or now_ms - t > l.stale_ms for t in self._seen.values())
        self._soft(active, "SENSOR_STALE", stale and now_ms > l.stale_ms, "no frames")
        self._soft(active, "SENSOR_INVALID", self._invalid_level or self._invalid_press, "range/rate")
        self.soft = active
        reasons = sorted(self.latched | active)
        return {"pump_allowed": not reasons, "valve_allowed": "ESTOP" not in self.latched, "reasons": reasons}
