"""전력 · 부하 이상 탐지 (E6, S2): 소비 전류 · 전력의 물리 일관성과 "명령 vs 실제 전력 상태" 불일치를 본다. 게이트웨이 쪽 검사 (수동, 제어 경로 밖).

규칙 (FIELD_POWER_ANOMALY 의 사유):
  P_INCONSISTENT  보고된 전력 W 가 sqrt(3)·V·I·역률 에서 5% 넘게 벗어남 - 전류만(또는 전력만) 위조한 프레임은 물리 관계가 깨진다
  P_STOP_DRAW     안전 로직이 펌프를 막은 지 3초가 지났는데 전류가 0.5 A 넘게 흐름 - 접촉기가 붙었거나 전류 보고가 위조됨 (명령 vs 실제 불일치)
  P_OVERLOAD      정격의 1.15 배(12.65 A)를 5초 넘게 유지 - 과전류 차단(1.3 배) 전의 경고 (기계 마모 · 막힘 징후)
한계: 모델의 역률(0.85) · 정격(11 A) 은 가정값이고 실제 모터의 부하 곡선과 맞춰 보지 않았다. 전류와 전력을 **일관되게** 위조하면 P_INCONSISTENT 는 못 잡는다.
센서(전류 · 전력 · 전압)가 모두 같은 ECU 에서 오므로 그 ECU 가 털리면 일관된 거짓 값도 만들 수 있다 - 독립된 계측기가 있어야 의미가 커진다.
"""
from __future__ import annotations

import math

from . import codec, electrical

TOL = 0.05
STOP_GRACE_MS = 3000
STOP_DRAW_A = 0.5
OVERLOAD_A = electrical.RATED_A * 1.15
OVERLOAD_MS = 5000
ALERT_EVERY_MS = 5000


class PowerCheck:
    def __init__(self, gateway, safety_state, report=None):
        """gateway = FieldGateway(values 를 읽는다), safety_state() -> (pump_allowed: bool). report(type, detail)."""
        self.gw, self.pump_allowed = gateway, safety_state
        self.report = report or (lambda t, d: None)
        self.alerts: list[dict] = []
        self._blocked_since: int | None = None
        self._over_since: int | None = None
        self._last: dict[str, int] = {}
        gateway.observers.append(lambda cid, t: self.tick(t) if cid == codec.ID_POWER else None)     # 프레임이 올 때마다 검사 (틱 사이에 덮이는 위조를 놓치지 않는다)

    def _alert(self, why: str, detail: str, now_ms: int) -> None:
        if now_ms - self._last.get(why, -10**9) < ALERT_EVERY_MS:
            return
        self._last[why] = now_ms
        self.alerts.append({"why": why, "t_ms": now_ms})
        self.report("FIELD_POWER_ANOMALY", f"{why} {detail}"[:31])

    def tick(self, now_ms: int) -> None:
        p = self.gw.values.get(codec.ID_POWER)
        if not p or now_ms - self.gw.seen_at.get(codec.ID_POWER, -10**9) > 1000:
            return                                           # 낡은 값은 판단하지 않는다 (신선도는 안전 로직의 일)
        v, a, w = p["volts"], p["amps"], p["watts"]
        expect = math.sqrt(3) * v * a * electrical.PF
        if expect > 100 and abs(w - expect) > TOL * expect:
            self._alert("P_INCONSISTENT", f"{w:.0f}W vs {expect:.0f}W", now_ms)
        if self.pump_allowed():
            self._blocked_since = None
        else:
            self._blocked_since = self._blocked_since if self._blocked_since is not None else now_ms
            if now_ms - self._blocked_since >= STOP_GRACE_MS and a > STOP_DRAW_A:
                self._alert("P_STOP_DRAW", f"{a:.1f}A after stop", now_ms)
        if a > OVERLOAD_A:
            self._over_since = self._over_since if self._over_since is not None else now_ms
            if now_ms - self._over_since >= OVERLOAD_MS:
                self._alert("P_OVERLOAD", f"{a:.1f}A", now_ms)
        else:
            self._over_since = None
