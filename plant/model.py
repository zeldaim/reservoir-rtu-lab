"""정수장 10단계 처리 공정 모델 - 센서가 "측정"할 수 있는 값을 만드는 물리 모델 (시뮬레이션).

왜 만드나: 정수장에는 탁도 · pH · 잔류염소 · 유량 · 압력을 재는 센서가 원래 있다. 그 값들이 센서 → RTU 레지스터 → SCADA 로 흘러가는
**측정 사슬**을 만들어야 임베디드 시스템 프로젝트가 된다. 이 모듈은 그 사슬의 맨 앞, "물 속에서 실제로 일어나는 일"을 단순한 식으로 흉내 낸다.
화면에 값을 그냥 적는 것이 아니라, 약품 투입 -> 수질 변화 -> 센서 값 이라는 인과가 있어서 조작(약품 과투입 등)이 값에 반영되고 탐지할 수 있다.

10단계 (흐름 순서):
  1 취수(원수 우물)  2 원수 펌프(P-101 A/B)  3 급속 혼화(응집제 투입)  4 응집지  5 침전지(침전 + 슬러지)
  6 여과 급수조  7 급속 모래 여과기  8 활성탄 여과기  9 정수지(염소 소독)  10 송수 펌프(P-1001 A/B)
약품: 응집제(알럼) DP-201, 염소 DP-202, 알칼리(석회) DP-203.

한계(숨기지 않는다): 단순화한 1차 지연 모델이고 어떤 실제 정수장에도 맞춰 보정하지 않았다. 수치(용량 2.5 MLD 등)는 시험용 가정값이다.
탁도 제거율 · pH 변화 · 염소 소모 식은 정성적으로 맞게(알럼이 부족하면 탁도가 안 떨어짐, 석회를 과하게 넣으면 pH 가 올라감, 염소는 수요만큼 소모됨)
만든 것이며 정량적 예측이 아니다. 시간 해상도는 1초이고, 물리 시간 상수는 시험이 빨리 돌도록 실제보다 짧게 잡았다.
"""
from __future__ import annotations

import math
import random
from dataclasses import dataclass, field

DESIGN_MLD = 2.5                                   # 설계 용량 (백만 L/일)
DESIGN_M3H = DESIGN_MLD * 1000 / 24                # = 약 104 m3/h


def lag(prev: float, target: float, dt: float, tau: float) -> float:
    """1차 지연: 시간 상수 tau(초) 로 target 을 따라간다."""
    return target if tau <= 0 else prev + (target - prev) * (1 - math.exp(-dt / tau))


@dataclass
class Setpoints:
    ph: float = 7.2                                # 정수 pH 목표
    cl: float = 0.8                                # 정수지 잔류염소 목표 (mg/L)
    alum_ff: float = 1.0                           # 응집제 투입 배율 (1.0 = 원수 탁도에 맞춘 기본)
    lime_override: float | None = None             # 석회 투입 강제값 (mg/L) - 조작 공격 · 시험용
    alum_override: float | None = None             # 응집제 투입 강제값 (mg/L)
    cl_override: float | None = None               # 염소 투입 강제값 (mg/L)


@dataclass
class Plant:
    rng: random.Random = field(default_factory=lambda: random.Random(0))
    sp: Setpoints = field(default_factory=Setpoints)
    # ---- 원수 (외부 조건) ----
    raw_turb: float = 18.0                         # NTU
    raw_ph: float = 7.4
    # ---- 상태 ----
    intake_level: float = 3.2                      # m (취수 우물)
    filter_feed_level: float = 3.0                 # m
    clear_level: float = 3.6                       # m (정수지)
    flow: float = DESIGN_M3H                       # m3/h (원수 펌프 토출, FT-101)
    out_flow: float = DESIGN_M3H                   # m3/h (송수, FT-1001)
    pump_a_run: bool = True
    pump_b_run: bool = False
    pump_inhibit: bool = False                     # 안전 로직(fieldbus/safety.py)이 거는 펌프 차단. True 면 수위와 상관없이 원수 펌프 정지
    alum: float = 0.0                              # mg/L (현재 투입 농도)
    lime: float = 0.0
    chlorine_dose: float = 0.0
    flash_ph: float = 7.4
    clarifier_turb: float = 2.0
    filtered_turb: float = 0.2
    treated_ph: float = 7.2
    cl_residual: float = 0.8
    sand_dp: float = 0.4                           # bar (모래 여과기 차압)
    carbon_dp: float = 0.3
    discharge_pressure: float = 3.2                # bar (송수 펌프 토출)
    t: float = 0.0
    _ph_i: float = 0.0                             # pH 제어 적분
    _cl_i: float = 0.0
    backwashes: int = 0

    # ---- 제어: 약품 펌프는 유량 비례 + 피드포워드/피드백 ----
    def _dosing(self, dt: float) -> None:
        # 응집제: 원수 탁도에 비례하는 피드포워드 (탁도가 높을수록 더 넣는다). 단위 mg/L
        alum_t = (8.0 + 1.6 * self.raw_turb ** 0.8) * self.sp.alum_ff
        # 석회: pH 목표와 정수 pH 의 차이로 PI (알럼이 산성이라 응집 뒤 pH 가 내려가므로 보정이 필요)
        e = self.sp.ph - self.treated_ph
        self._ph_i = max(-20.0, min(40.0, self._ph_i + e * dt * 0.01))
        lime_t = max(0.0, 6.0 + 18.0 * e + self._ph_i)
        # 염소: 수요(탁도 · 유기물) 를 보상하는 피드포워드 + 잔류염소 PI
        ec = self.sp.cl - self.cl_residual
        self._cl_i = max(-0.5, min(2.0, self._cl_i + ec * dt * 0.002))
        cl_t = max(0.0, 1.3 + 0.9 * self.filtered_turb + 1.5 * ec + self._cl_i)
        if self.sp.alum_override is not None:
            alum_t = self.sp.alum_override
        if self.sp.lime_override is not None:
            lime_t = self.sp.lime_override
        if self.sp.cl_override is not None:
            cl_t = self.sp.cl_override
        self.alum = lag(self.alum, alum_t, dt, 8.0)         # 약품 펌프가 설정값에 닿는 데 걸리는 시간
        self.lime = lag(self.lime, lime_t, dt, 8.0)
        self.chlorine_dose = lag(self.chlorine_dose, cl_t, dt, 8.0)

    def step(self, dt: float = 1.0, raw_turb: float | None = None, demand_m3h: float | None = None) -> None:
        """한 걸음. raw_turb = 원수 탁도(외부 조건, 비 오면 올라간다), demand_m3h = 송수 수요."""
        self.t += dt
        if raw_turb is not None:
            self.raw_turb = raw_turb
        out_target = DESIGN_M3H if demand_m3h is None else demand_m3h
        # --- 1~2 취수 · 원수 펌프: 정수지 수위로 가동/정지 (히스테리시스) ---
        if self.clear_level < 3.0:
            self.pump_a_run = True
        elif self.clear_level > 4.0:
            self.pump_a_run = False
        if self.pump_inhibit:
            self.pump_a_run = False
        target_in = DESIGN_M3H if self.pump_a_run else 0.0
        self.flow = lag(self.flow, target_in, dt, 5.0)
        self.out_flow = lag(self.out_flow, out_target, dt, 5.0)
        self.intake_level = max(0.5, min(5.0, self.intake_level + (0.0 + 0.00005 * (DESIGN_M3H - self.flow)) * dt))
        # --- 약품 투입 (3 급속 혼화) ---
        self._dosing(dt)
        # 혼화 뒤 pH: 알럼은 산성(pH 를 내린다), 석회는 알칼리(pH 를 올린다). 완충(알칼리도)은 단순히 선형으로 둔다.
        ph_target = self.raw_ph - 0.012 * self.alum + 0.032 * self.lime
        self.flash_ph = lag(self.flash_ph, max(4.0, min(11.0, ph_target)), dt, 20.0)
        # --- 4~5 응집 · 침전: 알럼이 충분하고 pH 가 6.2~7.8 근처일 때 탁도 제거율이 높다 ---
        dose_term = self.alum ** 2 / (self.alum ** 2 + 15.0 ** 2)
        ph_pen = math.exp(-((self.flash_ph - 6.9) / 1.4) ** 2)
        eta = 0.97 * dose_term * (0.55 + 0.45 * ph_pen)
        clar_target = self.raw_turb * (1 - eta) + 0.4
        self.clarifier_turb = lag(self.clarifier_turb, clar_target, dt, 40.0)
        # --- 6~8 여과: 모래 여과 + 활성탄. 막힐수록(차압) 거름 효율이 조금 떨어지고, 한계 차압에서 역세척 ---
        load = self.clarifier_turb * self.flow / DESIGN_M3H
        self.sand_dp = min(1.9, self.sand_dp + 0.00004 * load * dt)
        self.carbon_dp = min(1.5, self.carbon_dp + 0.000015 * load * dt)
        if self.sand_dp > 1.5:                                 # 역세척: 차압이 처음으로 돌아간다
            self.sand_dp, self.carbon_dp = 0.4, 0.3
            self.backwashes += 1
        filt_target = 0.05 + 0.06 * self.clarifier_turb * (1 + 0.5 * (self.sand_dp - 0.4)) * 0.8
        self.filtered_turb = lag(self.filtered_turb, filt_target, dt, 15.0)
        # --- 9 정수지: 염소 소독, 정수 pH ---
        self.treated_ph = lag(self.treated_ph, self.flash_ph + 0.02 * (7.0 - self.flash_ph), dt, 30.0)
        demand = 0.9 + 0.35 * self.filtered_turb              # 염소 수요 (mg/L): 수질이 나쁠수록 많이 먹는다
        cl_target = max(0.0, self.chlorine_dose - demand)
        self.cl_residual = lag(self.cl_residual, cl_target, dt, 60.0)
        # --- 수위 물수지: 정수지는 (원수 펌프 유입 - 송수) 로 변한다 (정수지 단면적 가정 값) ---
        self.clear_level = max(0.5, min(5.5, self.clear_level + (self.flow - self.out_flow) / 3600.0 * dt / 38.0))
        # --- 10 송수 펌프: 압력은 유량에 따라 조금 변한다 ---
        self.discharge_pressure = lag(self.discharge_pressure, 3.4 - 0.4 * (self.out_flow / DESIGN_M3H), dt, 10.0)

    def sensors(self, noise: bool = True) -> dict[str, float]:
        """현장 센서가 내는 값 (공학 단위). 센서마다 잡음이 있다 - 실제 센서처럼."""
        n = (lambda sigma: self.rng.gauss(0, sigma)) if noise else (lambda sigma: 0.0)
        return {
            "LT-101": round(self.intake_level + n(0.01), 3),                         # m 취수 수위
            "FT-101": round(self.flow + n(0.6), 2),                                  # m3/h 원수 유량
            "AIT-101": round(max(0.0, self.raw_turb + n(0.15)), 2),                  # NTU 원수 탁도
            "AIT-102": round(self.raw_ph + n(0.01), 3),                              # 원수 pH
            "PIT-101": round(2.1 + 0.2 * (self.flow / DESIGN_M3H) + n(0.01), 3),     # bar 원수 펌프 토출 압력
            "AIT-301": round(self.flash_ph + n(0.01), 3),                            # 혼화 후 pH
            "AIT-501": round(max(0.0, self.clarifier_turb + n(0.05)), 2),            # NTU 침전지 출구 탁도
            "LT-601": round(self.filter_feed_level + n(0.01), 3),                    # m 여과 급수조 수위
            "PIT-701": round(self.sand_dp + 1.2 + n(0.01), 3),                       # bar 모래 여과기 압력 (입구, 차압 포함)
            "PIT-702": round(self.carbon_dp + 1.0 + n(0.01), 3),                     # bar 활성탄 여과기 압력
            "AIT-801": round(max(0.0, self.filtered_turb + n(0.01)), 3),             # NTU 여과수 탁도
            "LT-801": round(self.clear_level + n(0.01), 3),                          # m 정수지 수위
            "AIT-802": round(self.treated_ph + n(0.01), 3),                          # 정수 pH
            "AIT-803": round(max(0.0, self.cl_residual + n(0.01)), 3),               # mg/L 잔류염소
            "FT-1001": round(self.out_flow + n(0.6), 2),                             # m3/h 송수 유량
            "PIT-1001": round(self.discharge_pressure + n(0.01), 3),                 # bar 송수 압력
            "DP-201": round(self.alum, 2),                                           # mg/L 응집제 투입 (약품 펌프 상태)
            "DP-202": round(self.chlorine_dose, 2),                                  # 염소 투입
            "DP-203": round(self.lime, 2),                                           # 석회 투입
        }
