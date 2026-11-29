"""공정 윈도우 특징 - "수위만 본다"와 "공정 관계를 본다"를 나눠서 비교한다.

raw (수위 한 변수):   mean_abs_d, std_d, net_change, frac_zero, level_mean  - 3.16 에서 쓰던 종류
proc (변수 사이 관계): 정상에서 배운 물리 모델의 잔차와 제어 일관성.
  res_*    관측 수위 변화 Δ 와 "펌프 · 밸브가 이랬으니 이만큼 변해야 한다" 예측의 차이(잔차). 정상에서 선형회귀로 배운다.
  ctrl_*   제어기가 보는 수위(관측값)와 실제 밸브 · 펌프 상태가 정해진 임계값 규칙과 맞는지. 설정값이 바뀌면 어긋난다.
  motor_*  펌프 상태로 예측한 모터 온도(1차 지연)와 관측의 차이. 온도 센서가 속으면 어긋난다.
"""
from __future__ import annotations

import numpy as np

from .sim import HIGH, LOW, PUMP_OFF_BAND, VALVE_CLOSE_BAND

W, STRIDE = 120, 30                               # 윈도우 120초, 30초마다
RAW_NAMES = ["mean_abs_d", "std_d", "net_change", "frac_zero", "level_mean"]
PROC_NAMES = ["res_mean", "res_std", "res_absmax", "res_drift", "ctrl_valve_mis", "ctrl_pump_mis", "motor_res_mean", "motor_res_absmax"]


class Physics:
    """정상 데이터에서 Δlevel ≈ a·pump + b·valve + c 를 최소제곱으로 배운다 (장치가 어떤 물리를 따르는지 학습)."""

    def fit(self, eps):
        rows, y = [], []
        for e in eps:
            d = np.diff(e["level"])
            rows.append(np.c_[e["pump"][1:], e["valve"][1:], np.ones(len(d))])
            y.append(d)
        A, y = np.vstack(rows), np.concatenate(y)
        self.coef, *_ = np.linalg.lstsq(A, y, rcond=None)
        self.res_sigma = float(np.std(y - A @ self.coef))
        return self

    def residual(self, e):
        d = np.diff(e["level"])
        A = np.c_[e["pump"][1:], e["valve"][1:], np.ones(len(d))]
        return d - A @ self.coef


def motor_pred(pump):
    """펌프 상태로 모터 온도를 1차 지연으로 예측 (시정수 60초). 초기값은 25도."""
    m, out = 30.0, np.empty(len(pump))
    for i, p in enumerate(pump):
        m += ((55.0 if p else 25.0) - m) / 60.0
        out[i] = m
    return out


def windows(e, phys, w=W, stride=STRIDE):
    """에피소드 하나 -> (raw 특징, proc 특징, 이상 비율). 윈도우의 '이상 비율' = 윈도우 안에서 이상이 진행 중인 시간 비율."""
    lvl, pump, valve, truth = e["level"], e["pump"], e["valve"], e["truth"]
    d = np.diff(lvl)
    res = phys.residual(e)
    mres = e["motor"] - motor_pred(pump)
    Xr, Xp, frac = [], [], []
    for s in range(0, len(lvl) - w - 1, stride):
        sl = slice(s, s + w)
        dd, rr, mm = d[sl], res[sl], mres[sl]
        l = lvl[sl]
        # 제어 일관성: 수위가 열기 임계 이상인데 밸브가 닫혀 있거나, 닫기 임계 이하인데 열려 있으면 어긋남 (경계 근처는 이력 때문에 건너뜀)
        v, p = valve[sl], pump[sl]
        v_mis = np.mean(((l >= HIGH + 3) & ~v) | ((l <= HIGH - VALVE_CLOSE_BAND - 3) & v))
        p_mis = np.mean(((l <= LOW - 3) & ~p) | ((l >= LOW + PUMP_OFF_BAND + 3) & p & ~v))
        Xr.append([np.mean(np.abs(dd)), np.std(dd), l[-1] - l[0], np.mean(np.abs(dd) < 0.05), l.mean()])
        Xp.append([rr.mean(), rr.std(), np.abs(rr).max(), np.polyfit(np.arange(w), np.cumsum(rr), 1)[0], v_mis, p_mis, mm.mean(), np.abs(mm).max()])
        frac.append(float(truth[sl].mean()))
    return np.array(Xr), np.array(Xp), np.array(frac)
