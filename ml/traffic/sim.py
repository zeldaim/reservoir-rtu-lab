"""Modbus 요청 트래픽 시뮬레이터 - 정상 SCADA/운전원 읽기와 여러 공격 유형을 만든다.

중요한 한계: 이 트래픽은 **우리가 정한 규칙으로 만든 합성 데이터**다 (이 시설의 실제 트래픽은 시연 PC 하나뿐이라 학습할 만큼 없다).
그래서 이 평가가 말해 주는 것은 "이 접근법이 이런 가정 아래서 규칙보다 나은가"이지 "현장에서 이만큼 잡는다"가 아니다.

요청 한 건 = (t 초, fc 함수 코드, addr 주소, qty 개수, exc 예외 응답 여부). 출발지 하나의 60초 구간 = 윈도우 하나.
이 시설의 레지스터 지도(modbus/gateway.py): 주소 0~7 만 존재(실제 쓰는 건 0~2), 읽기 함수 = 1·2·3·4.
"""
from __future__ import annotations

import numpy as np

WINDOW_S = 60.0
READ_FCS = (1, 2, 3, 4)
MAP_SIZE = 8                       # 존재하는 주소 0..7


def _poll_stream(rng, period, jitter, fcs_addrs, t0=0.0, dur=WINDOW_S):
    """주기적 폴링: period 초마다 fcs_addrs 의 (fc, addr, qty) 를 차례로 요청. jitter = 주기의 상대 흔들림."""
    out, t = [], t0 + rng.uniform(0, period)
    while t < t0 + dur:
        for fc, addr, qty in fcs_addrs:
            out.append((t, fc, addr, qty, 0))
        t += max(0.01, period * (1 + rng.normal(0, jitter)))
    return out


def normal_window(rng):
    """정상 클라이언트 60초: 85% = SCADA 자동 폴링(주기 · 흔들림 · 읽는 레지스터가 클라이언트마다 다름), 15% = 사람 운전원(불규칙)."""
    if rng.random() < 0.85:
        period = rng.uniform(0.5, 6.0)
        jitter = rng.uniform(0.01, 0.15)
        sets = [[(4, 0, 3), (1, 0, 2)], [(4, 0, 3)], [(1, 0, 2)], [(4, 0, 1), (4, 1, 1), (4, 2, 1), (1, 0, 2)]]
        return _poll_stream(rng, period, jitter, sets[rng.integers(len(sets))])
    out, t = [], rng.uniform(0, 5)                          # 운전원: 지수 분포 간격 평균 3~10초, 지도 안의 주소만
    mean = rng.uniform(3, 10)
    while t < WINDOW_S:
        fc = int(rng.choice(READ_FCS))
        out.append((t, fc, int(rng.integers(0, 3)), int(rng.integers(1, 4)), 0))
        t += rng.exponential(mean)
    return out


# ── 공격 유형 (각각 출발지 하나의 60초) ──
def recon_sweep(rng):
    """주소 훑기: 빠르게 주소 0..N 을 순서대로 읽는다 (지도 밖 주소 포함). 초당 5~20건."""
    n = int(rng.uniform(5, 20) * WINDOW_S)
    ts = np.sort(rng.uniform(0, WINDOW_S, n))
    return [(float(t), int(rng.choice(READ_FCS)), int(a % 256), 1, int(a % 256 >= MAP_SIZE)) for a, t in enumerate(ts)]


def slow_recon(rng):
    """느린 주소 훑기: 3~6초마다 처음 보는 주소를 한 건씩 (지도 밖 포함). 속도로는 정상과 같다."""
    out, t = [], rng.uniform(0, 3)
    a = int(rng.integers(0, 20))
    while t < WINDOW_S:
        out.append((t, int(rng.choice(READ_FCS)), a, 1, int(a >= MAP_SIZE)))
        a += int(rng.integers(1, 5))
        t += rng.uniform(3, 6)
    return out


def slow_write(rng):
    """느린 쓰기: 정상 폴링 틈에 10~20초마다 코일 쓰기(fc5) 한 건. 기존 규칙(읽기 밖 함수)이 이미 잡는 유형 - 기준선."""
    out = _poll_stream(rng, 2.0, 0.05, [(4, 0, 3), (1, 0, 2)])
    t = rng.uniform(5, 15)
    while t < WINDOW_S:
        out.append((t, 5, int(rng.integers(0, 2)), 1, 0))
        t += rng.uniform(10, 20)
    return out


def odd_fc(rng):
    """진단 · 장치 식별 함수(fc8 · fc17 · fc43)를 간헐적으로 - 정찰 도구가 쓴다. 정상 폴링에 섞는다."""
    out = _poll_stream(rng, 2.0, 0.05, [(4, 0, 3)])
    t = rng.uniform(3, 10)
    while t < WINDOW_S:
        out.append((t, int(rng.choice([8, 17, 43])), 0, 1, int(rng.random() < 0.5)))
        t += rng.uniform(5, 15)
    return out


def flood(rng):
    """폭주: 정상과 같은 요청을 초당 50~200건 (서비스 방해)."""
    n = int(rng.uniform(50, 200) * WINDOW_S)
    ts = np.sort(rng.uniform(0, WINDOW_S, n))
    return [(float(t), 4, 0, 3, 0) for t in ts]


def fast_valid_poll(rng):
    """지도 안 주소만 정상보다 훨씬 빠르게 폴링(초당 5~15) - 규칙은 속도로 잡을 수 있다."""
    return _poll_stream(rng, 1 / rng.uniform(5, 15), 0.05, [(4, 0, 3)])


def irregular_valid_read(rng):
    """어려운 유형: 지도 안 주소만, 속도도 정상 수준, 간격만 사람처럼 불규칙 - 정상 '운전원'과 구별이 거의 안 된다.
    (공격자가 정상을 흉내 낸 경우. 잡을 수 있다고 주장하지 않는다 - 한계를 보이기 위한 유형.)"""
    out, t, mean = [], rng.uniform(0, 5), rng.uniform(3, 10)
    while t < WINDOW_S:
        out.append((t, int(rng.choice(READ_FCS)), int(rng.integers(0, 3)), int(rng.integers(1, 4)), 0))
        t += rng.exponential(mean)
    return out


ATTACKS = {"recon_sweep": recon_sweep, "slow_recon": slow_recon, "slow_write": slow_write, "odd_fc": odd_fc,
           "flood": flood, "fast_valid_poll": fast_valid_poll, "irregular_valid_read": irregular_valid_read}


def as_array(reqs):
    """요청 목록 -> (n, 5) 배열 [t, fc, addr, qty, exc], 시간순."""
    a = np.array(reqs, dtype=float).reshape(-1, 5)
    return a[np.argsort(a[:, 0], kind="stable")]
