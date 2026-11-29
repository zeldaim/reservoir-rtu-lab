"""정상 운전원 페르소나 - 기존 `sim.normal_window`(SCADA 85% + 운전원 15%)보다 정상을 넓고 어렵게 만든다.

왜: 정상이 단순하면 규칙이 "정상과 다른 것 = 공격"으로 이미 다 잡아서 ML 이 더할 게 없다(3.16 · 3.18 의 결론).
현실의 정상에는 **공격처럼 보이는 합법 행동**(점검자가 지도 안 주소를 처음부터 끝까지 훑기, 기록계가 전체를 주기적으로 읽기)이 있다.
그런 정상(어려운 음성 사례)을 넣어야 "규칙이 오탐하는 곳에서 ML 이 구분하는가"를 잴 수 있다.

타이밍 몸통은 traffic-persona-lab(`generator/timing.py`)이 ClarkNet · NASA 실측으로 교차검증한 **로그정규** 모양을 따른다.
다만 그쪽 값은 1995년 웹 사람 행동이다. 여기서는 모양만 쓰고 크기는 이 시설(운전원 몇 초~수십 초)에 맞춰 직접 정한 값이다 -
검증된 수치가 아니다. 레포 사이를 import 로 묶지 않으려고 코드를 가져오지 않고 모양만 따라 썼다.

모든 요청은 지도 안 주소(0..7)와 읽기 함수(1·2·3·4)만 쓴다 = 정상. 요청 형식은 sim.py 와 같다: (t, fc, addr, qty, exc).
"""
from __future__ import annotations

import numpy as np

from .sim import MAP_SIZE, READ_FCS, WINDOW_S, _poll_stream

PERSONAS = ["scada_poller", "shift_operator", "maintenance_sweep", "historian_full_read", "dashboard_refresh"]
# 어려운 음성 사례: 겉모습이 공격과 비슷한 정상 (규칙이 오탐하기 쉬운 쪽)
HARD = {"maintenance_sweep", "historian_full_read", "dashboard_refresh"}


def _lognormal_gap(rng, median_s, sigma=0.9):
    """로그정규 간격(초). 사람 행동의 몸통 모양. median_s = 중앙값."""
    return float(np.exp(rng.normal(np.log(median_s), sigma)))


def _client_params(rng, persona):
    """클라이언트마다 고정되는 성향. 같은 클라이언트의 윈도우는 비슷하고 클라이언트끼리는 다르다."""
    return {"rate": float(np.exp(rng.normal(0, 0.35))),          # 이 클라이언트의 평소 속도 배율
            "sets": [[(4, 0, 3), (1, 0, 2)], [(4, 0, 3)], [(1, 0, 2)], [(4, 0, 1), (4, 1, 1), (4, 2, 1), (1, 0, 2)]][int(rng.integers(4))],
            "period": float(rng.uniform(0.5, 6.0)), "jitter": float(rng.uniform(0.01, 0.15))}


def window(rng, persona, params, day_factor=1.0):
    """페르소나 하나의 60초 윈도우. day_factor = 그날의 활동량(폭우 · 점검일이면 크다)."""
    rate = params["rate"] * day_factor
    if persona == "scada_poller":                                  # 주기적 자동 폴링
        return _poll_stream(rng, params["period"] / day_factor, params["jitter"], params["sets"])
    out = []
    if persona == "shift_operator":                                # 묶음 읽기 + 한참 쉬기 (교대 · 순찰)
        t = rng.uniform(0, 20)
        while t < WINDOW_S:
            for _ in range(int(rng.integers(1, 5))):                # 한 번에 1~4건 연달아
                out.append((t, int(rng.choice(READ_FCS)), int(rng.integers(0, 3)), int(rng.integers(1, 4)), 0))
                t += rng.uniform(0.3, 1.5)
            t += _lognormal_gap(rng, 12 / rate)
    elif persona == "maintenance_sweep":                           # 점검: 지도 안 0..7 을 순서대로 한 번 훑는다 (정상인데 정찰처럼 보임)
        t = rng.uniform(0, 30)
        for a in range(MAP_SIZE):
            if t >= WINDOW_S:
                break
            out.append((t, int(rng.choice(READ_FCS)), a, 1, 0))
            t += _lognormal_gap(rng, 2.5 / rate, 0.5)
    elif persona == "historian_full_read":                         # 기록계: 전체를 한 번에 읽고 주기적으로 반복 (주소 수가 많음)
        period = float(rng.uniform(20, 40)) / day_factor
        t = rng.uniform(0, period)
        while t < WINDOW_S:
            for a in range(MAP_SIZE):
                out.append((t + a * 0.05, 4, a, 1, 0))
            t += period * (1 + rng.normal(0, 0.03))
    elif persona == "dashboard_refresh":                           # 화면 갱신: 짧은 주기로 몇 개 레지스터 (속도가 빠르게 보임)
        out = _poll_stream(rng, float(rng.uniform(0.3, 1.0)) / day_factor, 0.05, [(4, 0, 3), (4, 3, 1), (1, 0, 2)])
    else:
        raise ValueError(persona)
    return [r for r in out if r[0] < WINDOW_S]


def make_normal_personas(rng, n_clients=300, per_client=6, n_days=7, weights=None):
    """-> 요청 목록 리스트와 메타 (persona, client, day). 클라이언트는 페르소나 하나에 고정, 날마다 활동량이 다르다.
    분할은 **클라이언트(또는 날) 단위**로 해야 한다 - 같은 클라이언트의 이웃 윈도우가 학습과 시험에 갈리면 성능이 부풀려진다."""
    w = np.array(weights or [0.45, 0.2, 0.1, 0.1, 0.15], float)
    w /= w.sum()
    wins, meta = [], []
    day_factors = np.exp(rng.normal(0, 0.25, n_days))               # 그날 활동량
    for c in range(n_clients):
        p = PERSONAS[int(rng.choice(len(PERSONAS), p=w))]
        params = _client_params(rng, p)
        for _ in range(per_client):
            d = int(rng.integers(n_days))
            wins.append(window(rng, p, params, float(day_factors[d])))
            meta.append((p, c, d))
    return wins, meta
