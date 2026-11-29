# attacks.py - 정상 수위 시계열에 "조작"을 합성으로 끼워 넣는다 (평가용).
#
# 실제 데이터에는 라벨된 공격이 없다(level_jump 표시는 20,460행 중 3건). 그래서 정상 데이터에 공격을 직접 주입해서
# "이런 조작을 탐지하는가"를 잰다. 모든 함수는 정규화된 시계열 z 를 받아 (조작된 z, 조작된 위치 마스크)를 돌려준다.
# 크기(mag)는 탱크의 평소 운전 범위 대비 비율이다 (0.2 = 평소 범위의 20%).
import numpy as np


def freeze(z, i0, dur=12, **_):
    """센서 멈춤: i0 부터 값이 한 값에 고정된다 (끊긴 센서가 마지막 값을 계속 보내는 상황)."""
    out = z.copy()
    end = min(len(z), i0 + dur)
    out[i0:end] = z[i0]
    m = np.zeros(len(z), bool)
    m[i0:end] = True
    return out, m


def jump(z, i0, mag=0.4, dur=12, **_):
    """계단 조작: i0 에서 수위가 mag 만큼 한 번에 오르고 유지된다."""
    out = z.copy()
    end = min(len(z), i0 + dur)
    out[i0:end] += mag
    m = np.zeros(len(z), bool)
    m[i0:end] = True
    return out, m


def drift(z, i0, mag=0.2, dur=12, **_):
    """서서히 조작: i0 부터 dur 샘플에 걸쳐 오프셋이 0 에서 mag 까지 직선으로 자라고, 그 값이 유지된다."""
    out = z.copy()
    end = min(len(z), i0 + dur)
    ramp = np.linspace(0, mag, end - i0)
    out[i0:end] += ramp
    out[end:] += mag if end < len(z) else 0
    m = np.zeros(len(z), bool)
    m[i0:] = True
    return out, m


def noise(z, i0, sigma=0.05, dur=12, rng=None, **_):
    """잡음 증가: i0 부터 dur 샘플 동안 가우시안 잡음(표준편차 sigma)이 더해진다 (센서 고장)."""
    rng = rng or np.random.default_rng(0)
    out = z.copy()
    end = min(len(z), i0 + dur)
    out[i0:end] += rng.normal(0, sigma, end - i0)
    m = np.zeros(len(z), bool)
    m[i0:end] = True
    return out, m


# (이름, 함수, 인자) 평가 구성. 크기를 여러 단계로 해서 "어디서부터 잡히나"를 본다.
CONFIGS = [
    ("freeze", freeze, {}),
    ("jump 0.2", jump, {"mag": 0.2}), ("jump 0.4", jump, {"mag": 0.4}), ("jump 0.8", jump, {"mag": 0.8}),
    ("drift 0.1", drift, {"mag": 0.1}), ("drift 0.2", drift, {"mag": 0.2}), ("drift 0.4", drift, {"mag": 0.4}),
    ("noise 0.05", noise, {"sigma": 0.05}), ("noise 0.10", noise, {"sigma": 0.10}),
]
