"""배수지 탱크 물리 모델 - 물질수지(유입 - 유출 = 저장량 변화).

    A · dh/dt = Q_in - Q_out
    Q_in  = 펌프 유량. 수위가 높을수록 양정이 커져 조금 줄어든다:  Q_MAX · (1 - PUMP_DROP · h / H)
    Q_out = 유출 밸브(토리첼리: 수두의 제곱근에 비례)  CV · √h   +  수요(소비) — 하루 주기 변동 + 작은 잡음
    단위: 수위 cm, 유량 L/s, 탱크 단면적 1 m²  →  1 L/s 가 0.1 cm/s

예전 에뮬레이터는 펌프 +2.0 · 밸브 -1.5 · 소비 -0.2 cm/s 의 고정 속도였다. 여기 값은 수위 100cm 에서 그 크기와
비슷하게 맞췄다(펌프 17 L/s = 1.7 cm/s, 밸브 15 L/s = 1.5 cm/s, 수요 평균 2 L/s = 0.2 cm/s) - 기존 시나리오의 시간 감각이 그대로다.

유량계 두 개가 있다고 둔다: 유입관(Q_in)과 유출 본관(밸브 + 수요 = Q_out). 그래서 수위 변화는 두 유량계로 설명돼야 하고,
안 맞으면 센서 고장이나 위조다(라우터 IDS 의 물질수지 검사, testbed/router/ids.py).
모든 값은 가정이다 - 실제 배수지 제원이 아니다.
"""
from __future__ import annotations

import math
import random

AREA_M2 = 1.0                     # 단면적. 1 m² 에서 1 L/s = 0.1 cm/s
PUMP_Q_MAX = 20.0                 # L/s, 수위 0 에서
PUMP_DROP = 0.3                   # 수위가 탱크 깊이만큼 오르면 유량이 30% 준다 (양정 증가)
VALVE_CV = 1.5                    # L/s / √cm  → 수위 100cm 에서 15 L/s
DEMAND_MEAN = 2.0                 # L/s
DEMAND_AMP = 0.5                  # 하루 주기 진폭 (L/s)
DEMAND_PERIOD_S = 600.0           # '하루' 를 10분으로 줄였다 (시험이 몇 분이라)
DEMAND_NOISE = 0.1                # L/s, 가우스 잡음 표준편차
L_PER_S_TO_CM_PER_S = 0.1 / AREA_M2


class Tank:
    def __init__(self, depth_cm: float, level_cm: float, seed: int = 0):
        self.depth = float(depth_cm)
        self.level = float(level_cm)
        self.q_in = self.q_out = self.q_demand = 0.0
        self.t = 0.0
        self._rng = random.Random(seed)

    def pump_flow(self, on: bool) -> float:
        return PUMP_Q_MAX * (1.0 - PUMP_DROP * self.level / self.depth) if on else 0.0

    def valve_flow(self, open_: bool) -> float:
        return VALVE_CV * math.sqrt(max(self.level, 0.0)) if open_ else 0.0

    def demand(self) -> float:
        d = DEMAND_MEAN + DEMAND_AMP * math.sin(2 * math.pi * self.t / DEMAND_PERIOD_S) + self._rng.gauss(0.0, DEMAND_NOISE)
        return min(max(d, 0.0), self.level * 10.0)          # 빈 탱크에서는 못 뽑는다

    def step(self, dt_s: float, pump_on: bool, valve_open: bool) -> float:
        """dt_s 만큼 진행. 새 수위(cm)를 돌려준다. 유량은 이번 걸음의 평균으로 q_in · q_out 에 남는다."""
        self.t += dt_s
        self.q_in = self.pump_flow(pump_on)
        self.q_demand = self.demand()
        self.q_out = self.valve_flow(valve_open) + self.q_demand
        self.level = min(max(self.level + (self.q_in - self.q_out) * L_PER_S_TO_CM_PER_S * dt_s, 0.0), self.depth)
        return self.level
