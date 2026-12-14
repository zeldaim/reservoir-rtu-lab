"""센서 ADC 양자화와 펌프 전력 모델 (시뮬레이션, 보정하지 않은 가정값).

ADC: 센서 전압(0~3.3V) 을 12비트로 양자화한다. 분해능보다 작은 변화는 값에 나타나지 않는다.
전력: 3상 유도 전동기 펌프. 전류는 부하(유량 · 압력)에 비례해 변하고, 정지하면 0 이다. P = sqrt(3) * V * I * 역률.
"""
from __future__ import annotations

import math
import random

ADC_BITS = 12
ADC_FULL = (1 << ADC_BITS) - 1
VREF = 3.3
LINE_V = 400.0                    # 선간 전압 (가정)
RATED_A = 11.0                    # 정격 전류 (가정)
PF = 0.85                         # 역률 (가정)


def adc_quantize(value: float, lo: float, hi: float, rng: random.Random | None = None, noise_lsb: float = 0.0) -> float:
    """공학 값(lo~hi) -> 센서 전압 -> ADC 코드 -> 다시 공학 값. 잡음(LSB 단위)과 양자화 오차가 들어간다."""
    frac = (min(max(value, lo), hi) - lo) / (hi - lo)
    code = frac * ADC_FULL + (rng.gauss(0, noise_lsb) if rng and noise_lsb else 0.0)
    code = max(0, min(ADC_FULL, round(code)))
    return lo + code / ADC_FULL * (hi - lo)


def pump_power(running: bool, flow_m3h: float, design_m3h: float, rng: random.Random | None = None) -> tuple[float, float, float]:
    """(전압 V, 전류 A, 전력 W). 정지 중에는 (400, 0, 0)."""
    if not running:
        return LINE_V, 0.0, 0.0
    load = 0.55 + 0.45 * min(1.2, max(0.0, flow_m3h / design_m3h))
    amps = RATED_A * load + (rng.gauss(0, 0.05) if rng else 0.0)
    volts = LINE_V + (rng.gauss(0, 0.8) if rng else 0.0)
    return volts, max(0.0, amps), math.sqrt(3) * volts * amps * PF
