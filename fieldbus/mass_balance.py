"""물질수지 검사 (S1 한계 줄이기) - 정수지 수위 변화가 들어온 물 - 나간 물 과 맞는가. 게이트웨이 쪽 수동 검사 (제어 경로 밖).

안전 로직의 변화율 검사(초당 0.05 m)는 급격한 위조만 잡는다. 천천히 바꾼 위조(drift)는 한 프레임씩 보면 정상이지만,
물리적으로는 수위가 바뀔 이유(유입 · 유출 차이)가 없다. 그래서 창(window) 동안
  관측 변화 = 수위(지금) - 수위(창 시작)
  예측 변화 = Σ (유입 - 유출) / 3600 · dt / 면적
을 비교해 차이(잔차)가 임계를 넘으면 FIELD_MASS_BALANCE 를 낸다.
  유입 = 원수 펌프 유량. 버스에 유입 유량계가 없어서 **펌프 전류로 추정**한다 (electrical.pump_power 의 부하 모델을 거꾸로: 정지 = 0).
  유출 = 송수 유량 FT-1001 (수위 프레임에 함께 실림). 면적 38 m2 = plant/model.py 의 정수지 (설계 자료로 아는 값이라는 가정).
창 두 개: 60초 임계 0.05 m, 600초 임계 0.10 m (긴 창은 더 느린 위조를 본다).

한계: **수위와 유출(FT-1001)은 같은 프레임 · 같은 ECU 에서 온다.** 그 ECU 가 털렸거나 버스오프 뒤 사칭당하면 공격자가 수위와 유출을
  서로 맞게(물리에 맞게) 위조할 수 있고 그러면 이 검사는 못 잡는다 - 공격자에게 '면적 · 유량 관계를 알고 함께 바꿔야 한다'는 부담을 줄 뿐이다.
  유입도 같은 ECU 의 전류에서 추정한다. 독립된 계측기(다른 ECU 의 유량계)가 있어야 의미가 커진다 - 전력 일관성 검사(power_check.py)와 같은 한계.
  창 60초 기준 약 0.05 m/분보다 느린 위조는 짧은 창을 피하고, 600초 창도 0.10 m/10분 보다 느리면 피한다. 임계는 이 시뮬레이터의 잡음으로 정했고
  실제 정수지(수면 흔들림 · 유량계 오차 · 누수)에서 재 보지 않았다.
"""
from __future__ import annotations

import bisect
from collections import deque

from . import codec, electrical

AREA_M2 = 38.0
DESIGN_M3H = 2.5 * 1000 / 24                       # plant/model.py DESIGN_M3H 와 같은 값
WINDOWS = ((60_000, 0.05), (600_000, 0.10))         # (창 ms, 잔차 임계 m)
STALE_MS = 1000
SAMPLE_MS = 1000                                    # 창 비교용 표본은 1초에 하나만 남긴다 (적분은 프레임마다)
ALERT_EVERY_MS = 30_000


def inflow_from_amps(amps: float) -> float:
    """펌프 전류 -> 유입 유량 추정 (m3/h). 부하 = 0.55 + 0.45·(유량/설계) 를 거꾸로 푼다. 1 A 미만 = 정지."""
    if amps < 1.0:
        return 0.0
    load = amps / electrical.RATED_A
    return DESIGN_M3H * min(1.2, max(0.0, (load - 0.55) / 0.45))


class MassBalance:
    def __init__(self, gateway, report=None):
        self.gw = gateway
        self.report = report or (lambda t, d: None)
        self.alerts: list[dict] = []
        self._hist: deque = deque()                  # (t_ms, 수위, 누적 예측 변화)
        self._pred = 0.0
        self._last_t: int | None = None
        self._now = None
        self._last_alert = -10**9
        gateway.observers.append(lambda cid, t: self.on_level(t) if cid == codec.ID_LEVEL else None)

    def residual(self, window_ms: int) -> float | None:
        if not self._hist:
            return None
        t, lv, pred = self._now
        times = [h[0] for h in self._hist]
        i = bisect.bisect_left(times, t - window_ms)  # 창 시작에 가장 가까운(창보다 오래되지 않은) 표본
        if i >= len(times) or t - times[i] < window_ms * 0.9:
            return None                              # 창을 채울 만큼 쌓이지 않았다
        _, lv0, pred0 = self._hist[i]
        return (lv - lv0) - (pred - pred0)

    def on_level(self, now_ms: int) -> None:
        lv = self.gw.values.get(codec.ID_LEVEL)
        pw = self.gw.values.get(codec.ID_POWER)
        if not lv or not pw or now_ms - self.gw.seen_at.get(codec.ID_POWER, -10**9) > STALE_MS:
            self._hist.clear()                       # 입력이 끊기면 처음부터 다시 쌓는다 (낡은 값으로 적분하지 않는다)
            self._last_t = None
            self._now = None
            return
        if self._last_t is not None:
            dt_s = (now_ms - self._last_t) / 1000
            self._pred += (inflow_from_amps(pw["amps"]) - lv["flow_m3h"]) / 3600 * dt_s / AREA_M2
        self._last_t = now_ms
        self._now = (now_ms, lv["level_m"], self._pred)
        if self._hist and now_ms - self._hist[-1][0] < SAMPLE_MS:
            return                                   # 창 비교는 1초 표본에서만
        self._hist.append(self._now)
        longest = max(w for w, _ in WINDOWS)
        while self._hist and now_ms - self._hist[0][0] > longest:
            self._hist.popleft()
        for win, limit in WINDOWS:
            r = self.residual(win)
            if r is not None and abs(r) > limit and now_ms - self._last_alert >= ALERT_EVERY_MS:
                self._last_alert = now_ms
                a = {"window_s": win // 1000, "residual_m": round(r, 3), "t_ms": now_ms}
                self.alerts.append(a)
                self.report("FIELD_MASS_BALANCE", f"{r:+.2f}m/{win // 1000}s"[:31])
                break
