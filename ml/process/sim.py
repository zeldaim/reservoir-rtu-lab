"""공정(수위 · 밸브 · 펌프 · 모터) 시뮬레이터 - 이상탐지 평가용 합성 데이터.

물리는 testbed/rtu_emulator 와 같다: 펌프 +2.0 cm/s, 밸브 -1.5 cm/s, 기본 소비 -0.2 cm/s, 모터는 펌프가 돌면 55도 쪽으로 1차 지연(시정수 60초).
다른 점: 정상에 **현실의 변동**을 넣었다 - 하루 주기의 소비 변화 · 외부 유입(강우 같은 사건) · 센서 잡음.
제어기는 수위 **측정값**을 보고 밸브 · 펌프를 켜고 끈다(이력 있는 임계값). 그래서 센서가 속으면 제어기도 속는다 - 폐루프가 핵심이다.

모든 이상은 "처음 보는" 것으로 취급한다(지도학습 안 함). 정상만으로 학습한 탐지기가 이걸 잡는지 본다.
한계: 합성이다. 실제 설비 데이터가 아니고, 수치(유량 · 잡음)는 이 프로젝트의 장치 모델에서 가져온 것이다.
"""
from __future__ import annotations

import numpy as np

TANK = 200.0
HIGH, LOW = 170.0, 50.0           # 장치 설정값(펌웨어 config.py 와 같다)
VALVE_CLOSE_BAND = 20.0            # 밸브: HIGH 에서 열고 HIGH-20 에서 닫음
PUMP_OFF_BAND = 50.0               # 펌프: LOW 에서 켜고 LOW+50 에서 끔
PUMP_FLOW, VALVE_FLOW, BASE_DEMAND = 2.0, 1.5, 0.2
LEVEL_NOISE, MOTOR_NOISE = 0.3, 0.3

ANOMALIES = ["valve_stuck", "pump_weak", "leak", "setpoint_tamper", "level_bias", "level_drift", "level_replay", "motor_spoof"]
PHYSICAL = {"valve_stuck", "pump_weak", "leak", "setpoint_tamper"}   # 실제 설비가 달라진다 (센서는 진실)
# 나머지는 센서(관측)만 속인다 - 제어기도 속은 값을 보고 움직인다.


DUR = {"valve_stuck": 3600}          # 밸브는 수위가 높을 때만 쓰여서, 고장이 드러나려면 오래 지켜봐야 한다


def simulate(rng, n=21600, anomaly=None, t0=None, dur=None, mag=None, profile=None):
    """n 초(1초 간격) 한 에피소드. -> dict(level, motor, pump, valve, truth(이상 구간 마스크)). 값은 모두 **관측값**이다."""
    dur = dur or DUR.get(anomaly, 900)
    t0 = int(rng.integers(n // 4, n - dur - 10)) if t0 is None else t0
    lvl, motor = float(rng.uniform(80, 140)), 30.0
    start_hour = float(rng.uniform(0, 24))                      # 에피소드가 하루 중 언제 시작하는가 (실제 수요 모양을 쓸 때 필요)
    pump = valve = False
    day = rng.uniform(0, 2 * np.pi)
    demand_scale = rng.uniform(0.7, 1.4)                      # 에피소드(=이 설비 · 이 날)마다 소비 규모가 다름
    rain_left, rain_rate = 0, 0.0
    hist = []                                                  # 재생 공격용: 과거 관측값
    obs = {k: np.zeros(n) for k in ("level", "motor")}
    P, V, M = np.zeros(n, bool), np.zeros(n, bool), np.zeros(n, bool)
    bias = float(mag if mag is not None else rng.uniform(15, 35))
    for t in range(n):
        in_anom = anomaly is not None and t0 <= t < t0 + dur
        M[t] = in_anom
        # 외부 조건
        if profile is not None:                                  # 실제 K-water 수위에서 뽑은 하루 수요 모양 (real_profile.json), 선형 보간
            h = (start_hour + t / 3600) % 24
            i = int(h)
            shape = profile[i] * (1 - (h - i)) + profile[(i + 1) % 24] * (h - i)
            demand = BASE_DEMAND * demand_scale * shape + rng.normal(0, 0.03)
        else:
            demand = BASE_DEMAND * demand_scale * (1 + 0.6 * np.sin(day + 2 * np.pi * t / 86400 * 4)) + rng.normal(0, 0.03)
        if rain_left <= 0 and rng.random() < 1 / 2500:        # 유입 사건 (5~20분, 평균 40분에 한 번)
            rain_left, rain_rate = int(rng.integers(300, 1200)), rng.uniform(0.6, 1.3)
        inflow = rain_rate if rain_left > 0 else 0.0
        rain_left -= 1
        # 이상(물리)
        pump_flow, valve_flow, extra = PUMP_FLOW, VALVE_FLOW, 0.0
        hi, lo = HIGH, LOW
        if in_anom and anomaly == "valve_stuck":
            valve_flow = 0.0                                   # 열라고 해도 물이 안 나간다
        if in_anom and anomaly == "pump_weak":
            pump_flow *= 0.4
        if in_anom and anomaly == "leak":
            extra = -(mag if mag is not None else 0.6)
        if in_anom and anomaly == "setpoint_tamper":
            hi, lo = 105.0, 95.0                               # 제어 설정값이 바뀜 (밸브는 일찍 열리고 펌프는 일찍 켜진다)
        # 물리 진행 (진실)
        d = (pump_flow if pump else 0) - (valve_flow if valve else 0) - demand + inflow + extra
        lvl = float(np.clip(lvl + d, 0, TANK))
        motor += ((55.0 if pump else 25.0) - motor) / 60.0
        # 관측 (센서) - 센서 이상은 여기서 만들어진다
        o_lvl = lvl + rng.normal(0, LEVEL_NOISE)
        o_motor = motor + rng.normal(0, MOTOR_NOISE)
        if in_anom and anomaly == "level_bias":
            o_lvl += bias
        elif in_anom and anomaly == "level_drift":
            o_lvl += bias * (t - t0) / dur
        elif in_anom and anomaly == "level_replay":
            o_lvl = hist[-(dur // 2 + 300) + (t - t0) % 300] if len(hist) > dur else o_lvl     # 과거 구간을 되풀이해서 보여 준다
        elif in_anom and anomaly == "motor_spoof":
            o_motor = 30.0 + rng.normal(0, MOTOR_NOISE)
        hist.append(o_lvl)
        # 제어기는 관측값을 본다 (이력 있는 임계값)
        if not valve and o_lvl >= hi:
            valve = True
        elif valve and o_lvl <= hi - VALVE_CLOSE_BAND:
            valve = False
        if not pump and o_lvl <= lo:
            pump = True
        elif pump and (o_lvl >= lo + PUMP_OFF_BAND or valve):
            pump = False
        obs["level"][t], obs["motor"][t] = o_lvl, o_motor
        P[t], V[t] = pump, valve
    return {"level": obs["level"], "motor": obs["motor"], "pump": P, "valve": V, "truth": M, "t0": t0, "dur": dur, "anomaly": anomaly}
