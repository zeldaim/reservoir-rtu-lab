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


def region_of(code: str) -> str:
    """시설 코드 앞 2자리(시도). 공개 데이터에 수계(어느 강 물을 쓰는지) 정보가 없어서 **지역을 수계 대신 쓴다 - 가정이다.**
    같은 시도라도 다른 수계일 수 있고(경기 8곳 중 덕소 · 와부 · 시흥은 12월 초 pH 가 안 움직였다), 다른 시도라도 같은 수계일 수 있다."""
    return code[:2] if code and len(code) >= 2 else ""


# 정수장 → 수계. 출처: K-water OneClick 데이터서비스 계통도 메뉴 https://www.water.or.kr/kdm/network/network.do (2026-12-07 확인).
# 페이지의 수계 구분(한강 · 낙동강 · 금강 · 영산강)을 그대로 옮겼다. **대권역 수준이라 같은 취수원을 뜻하지 않는다**
# (예: 한강 수계에 황지(태백) · 충주(충주댐)와 팔당 계통 정수장이 함께 들어 있다). 취수장 단위 계통은 공개 목록에서 확인하지 못했다.
BASIN = {
    **{n: "한강" for n in ("고양", "일산", "파주(공)", "와부", "덕소", "팔당", "반월", "시흥", "성남", "수지", "화성", "송전", "황지", "충주")},
    **{n: "낙동강" for n in ("구미", "학야", "고령", "자인", "운문", "밀양", "양산", "반송", "사천", "구천", "연초")},
    **{n: "금강" for n in ("아산", "천안", "청주", "석성", "공주", "보령", "금산", "고산", "군산", "부안", "산성")},
    **{n: "영산강" for n in ("동화", "평림", "화순", "대불", "별량", "덕정")},
}


def basin_of(plant_name: str) -> str:
    """'수지정수장' · '아산 정수장(생활)' → BASIN 의 수계. 목록에 없으면 '' (이웃 없음 = 시설별 기준선 그대로)."""
    n = plant_name.replace(" ", "").split("(")[0].removesuffix("정수장")
    return BASIN.get(n, "")


class CrossPlantCheck:
    """시설 간 교차 확인 (3.44, 2026-12-07). 시설별 기준선 경보를 **끄지 않고 두 등급으로 나눈다.**

      1 개별 이상 - 이 시설만 평소에서 벗어남 (위조 · 그 시설 계측 문제 의심) → 지금처럼 시설별 경보
      2 공통 변화 - 같은 수계(basin_of) 다른 시설 m곳 이상이 **같은 방향**으로 h σ 넘게 같이 움직임 (원수 변화 같은 공통 원인 의심)
                   → 시설별 경보 대신 지역 알림 한 건으로 묶어 사람이 본다

    끄지 않는 이유: 공통 변화를 그냥 끄면, 공격자가 대상 시설과 이웃 m곳을 **같이** 속였을 때 경보가 사라진다(평가에서 탐지 8~14%).
    등급만 낮추면 그 경우에도 '공통 변화'로는 보인다. 대신 공통 변화 알림을 운영자가 매번 확인해야 한다는 비용이 남는다.
    """

    NORMAL, INDIVIDUAL, COMMON = 0, 1, 2

    def __init__(self, k: float = 6.0, h: float = 3.0, m: int = 2):
        self.k, self.h, self.m = k, h, m

    def classify(self, z_self: np.ndarray, z_peers: np.ndarray) -> np.ndarray:
        """z_self: (T, 3) 이 시설의 부호 있는 z. z_peers: (P, T, 3) 같은 시각 이웃 시설들의 z (값이 없는 시각은 NaN).
        반환 (T,): 시각마다 0 정상 · 1 개별 이상 · 2 공통 변화. 한 시각에 센서 하나라도 개별 이상이면 개별 이상이 이긴다."""
        z_self = np.asarray(z_self, dtype=float)
        over = np.abs(z_self) > self.k                                           # NaN 은 False
        if len(z_peers):
            zp = np.asarray(z_peers, dtype=float)
            same = (np.sign(zp) == np.sign(z_self)[None]) & (np.abs(zp) > self.h)   # NaN 비교는 모두 False
            shared = over & (same.sum(axis=0) >= self.m)
        else:
            shared = np.zeros_like(over)
        out = np.zeros(len(z_self), dtype=int)
        out[(over & shared).any(axis=1)] = self.COMMON
        out[(over & ~shared).any(axis=1)] = self.INDIVIDUAL
        return out


class RuleDetector:
    """비교용: 고정 임계값 규칙 (화면 경보 기준: pH 5.8~8.5 · 탁도 0.5 NTU 초과 · 염소 0.1~4.0 mg/L). 점수 = 기준 밖이면 1, 아니면 0."""

    def fit(self, series):
        return self

    def scores(self, series: list[dict], window: int = 1) -> np.ndarray:
        return np.array([float(not (5.8 <= d["AIT-802"] <= 8.5 and d["AIT-801"] <= 0.5 and 0.1 <= d["AIT-803"] <= 4.0)) for d in series])
