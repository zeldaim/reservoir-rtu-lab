"""실제 공공데이터용 탐지기 (3.44). 시설별 "자기 평소 값" 기준선과, 비교용 센서 간 관계 · 임계값 규칙.

실제 정수 수질은 시뮬레이션보다 훨씬 안정적이고 센서 사이 상관이 약하다 (real_eval.py 결과). 그래서 기본 탐지기는 관계가 아니라 **그 시설의 평소 값에서
벗어난 정도**(z 점수)다. σ 가 거의 0 인 센서(탁도가 0.05 로 거의 고정 등)에서 양자화 잡음으로 울리지 않도록 센서 분해능 가정값을 바닥(SIGMA_FLOOR)으로 둔다.

monitor.PlantMonitor 가 쓰는 모양(scores · explain)을 그대로 따른다.
한계: 기준선은 그 시설의 과거(훈련 구간)에서 배운 것이라 계절 · 수원 변화 같은 느린 변화가 오면 다시 배워야 한다. 두 센서를 평소 범위 안에서 같이 속이면 못 잡는다.
"""
from __future__ import annotations

import numpy as np

from plant.real_data import TAGS

SIGMA_FLOOR = {"AIT-802": 0.03, "AIT-801": 0.01, "AIT-803": 0.03}     # 센서 분해능 가정값 (pH · NTU · mg/L). 가정이라 real_eval.py 에서 민감도를 같이 본다
LABEL = {"AIT-802": "pH", "AIT-801": "탁도", "AIT-803": "염소"}


class BaselineDetector:
    def __init__(self, floor: dict | None = None):
        self.floor = floor or SIGMA_FLOOR

    def fit(self, series: list[list[dict]] | list[dict]):
        rows = [d for s in series for d in s] if series and isinstance(series[0], list) else list(series)
        a = np.array([[d[t] for t in TAGS] for d in rows], dtype=float)
        self.mu = dict(zip(TAGS, a.mean(0)))
        self.sigma = {t: max(float(a[:, i].std()), self.floor[t]) for i, t in enumerate(TAGS)}
        return self

    def z(self, d: dict) -> dict:
        return {t: (d[t] - self.mu[t]) / self.sigma[t] for t in TAGS}

    def scores(self, series: list[dict], window: int = 1) -> np.ndarray:
        """시점마다 최근 window 개 샘플의 평균 |z| 중 가장 큰 센서 값 (window=1 이면 그 시점의 최대 |z|)."""
        Z = np.array([[abs(v) for v in self.z(d).values()] for d in series])
        if window <= 1 or len(Z) < window:
            return Z.max(axis=1)
        k = np.ones(window) / window
        sm = np.vstack([np.convolve(Z[:, j], k, mode="valid") for j in range(Z.shape[1])]).T
        out = np.zeros(len(Z))
        out[window - 1:] = sm.max(axis=1)
        return out

    def explain(self, d: dict) -> str:
        z = self.z(d)
        t = max(z, key=lambda k: abs(z[k]))
        return f"{LABEL[t]} 기준선 z={z[t]:+.1f}"


class CrossTagDetector:
    """비교용: 각 센서를 나머지 두 센서로 회귀하고 잔차 z 를 본다 (시뮬레이션에서 쓴 관계 탐지의 실제 데이터 판)."""

    def fit(self, series: list[dict]):
        a = np.array([[d[t] for t in TAGS] for d in series], dtype=float)
        self.coef, self.sigma = [], []
        for i in range(3):
            others = [j for j in range(3) if j != i]
            X = np.column_stack([a[:, others], np.ones(len(a))])
            c, *_ = np.linalg.lstsq(X, a[:, i], rcond=None)
            self.coef.append((others, c))
            self.sigma.append(max(float((a[:, i] - X @ c).std()), SIGMA_FLOOR[TAGS[i]]))
        return self

    def scores(self, series: list[dict], window: int = 1) -> np.ndarray:
        a = np.array([[d[t] for t in TAGS] for d in series], dtype=float)
        Z = np.column_stack([abs(a[:, i] - np.column_stack([a[:, o], np.ones(len(a))]) @ c) / self.sigma[i] for i, (o, c) in enumerate(self.coef)])
        return Z.max(axis=1)


class RuleDetector:
    """비교용: 고정 임계값 규칙 (화면 경보 기준: pH 5.8~8.5 · 탁도 0.5 NTU 초과 · 염소 0.1~4.0 mg/L). 점수 = 기준 밖이면 1, 아니면 0."""

    def fit(self, series):
        return self

    def scores(self, series: list[dict], window: int = 1) -> np.ndarray:
        return np.array([float(not (5.8 <= d["AIT-802"] <= 8.5 and d["AIT-801"] <= 0.5 and 0.1 <= d["AIT-803"] <= 4.0)) for d in series])
