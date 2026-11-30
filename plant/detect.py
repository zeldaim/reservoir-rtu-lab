"""정수장 공정 관계 탐지 - 센서 값 사이의 물리 관계를 정상에서 배우고, 관계가 깨지면 경보를 낸다.

왜: 임계값 규칙(탁도 1 NTU, pH 8.5 ...)은 값이 범위를 벗어나야 울린다. 그런데 올즈마형 조작은 **센서 값 자체를 속이거나**(탁도 값을 얼려 둠,
pH 값을 낮춰 보고) 값이 범위 안에서 어긋나는 형태로도 온다. 이때 센서들은 서로 모순된다 - 침전지 출구 탁도(AIT-501)는 높은데 여과수 탁도(AIT-801)는
그대로이거나, 혼화 후 pH(AIT-301)는 9인데 정수 pH(AIT-802)는 8 이다. 그런 **관계의 깨짐**을 잡는다.

학습하는 관계 4개 (정상 운전에서 최소제곱, 잔차를 정상의 표준편차로 정규화한 z):
  R1 혼화 후 pH(AIT-301)   ~ 원수 pH + 응집제 + 석회 투입      (약품 투입이 pH 를 정한다)
  R2 정수 pH(AIT-802)      ~ 혼화 후 pH                         (정수지 pH 는 혼화 후 pH 를 따라간다)
  R3 여과수 탁도(AIT-801)  ~ 침전지 출구 탁도 + 모래 여과기 압력  (여과는 침전수를 거른 것)
  R4 잔류염소(AIT-803)     ~ 염소 투입 + 여과수 탁도             (염소 수요는 수질에 따른다)
점수 = 최근 창(기본 60초)에서 4개 관계 중 가장 큰 |z|. 문턱은 정상 데이터 점수의 높은 분위(오탐 약속)로 정한다.
한계: 관계는 선형 근사이고 시뮬레이션 모델에서 배운 것이다(실제 설비에서는 다시 배워야 한다). 센서 두 개를 같이 속이면(관계를 지키며 조작) 못 잡는다.
"""
from __future__ import annotations

import numpy as np

RELATIONS = {
    "R1_dose_to_mixph": ("AIT-301", ["AIT-102", "DP-201", "DP-203"]),
    "R2_mixph_to_treatedph": ("AIT-802", ["AIT-301"]),
    "R3_clarified_to_filtered": ("AIT-801", ["AIT-501", "PIT-701"]),
    "R4_dose_to_chlorine": ("AIT-803", ["DP-202", "AIT-801"]),
}


class RelationDetector:
    def fit(self, series: list[list[dict]]) -> "RelationDetector":
        """series: 정상 운전 기록 목록 (각 기록 = 센서 딕셔너리의 시간순 리스트)."""
        rows = [d for s in series for d in s]
        self.coef, self.sigma = {}, {}
        for name, (y, xs) in RELATIONS.items():
            X = np.array([[d[x] for x in xs] + [1.0] for d in rows])
            Y = np.array([d[y] for d in rows])
            c, *_ = np.linalg.lstsq(X, Y, rcond=None)
            self.coef[name] = c
            self.sigma[name] = float(np.std(Y - X @ c)) + 1e-6
        return self

    def z(self, d: dict) -> dict:
        out = {}
        for name, (y, xs) in RELATIONS.items():
            pred = np.array([d[x] for x in xs] + [1.0]) @ self.coef[name]
            out[name] = (d[y] - pred) / self.sigma[name]
        return out

    def scores(self, series: list[dict], window: int = 6) -> np.ndarray:
        """시점마다 최근 window 개 샘플의 평균 |z| 중 가장 큰 관계 값 (순간 잡음에 덜 흔들리게 평균한다)."""
        Z = np.array([[abs(v) for v in self.z(d).values()] for d in series])
        if len(Z) < window:
            return Z.max(axis=1)
        k = np.ones(window) / window
        sm = np.vstack([np.convolve(Z[:, j], k, mode="valid") for j in range(Z.shape[1])]).T
        out = np.zeros(len(Z))
        out[window - 1:] = sm.max(axis=1)
        return out

    def explain(self, d: dict) -> str:
        """가장 크게 깨진 관계의 이름 (분석가에게 보여 줄 근거)."""
        z = self.z(d)
        k = max(z, key=lambda n: abs(z[n]))
        return f"{k} z={z[k]:+.1f}"
