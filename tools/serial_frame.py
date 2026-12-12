"""UART 프레임(시리얼 한 글자)과 패리티 비트 - 수업 10주차 내용을 코드로 확인한다 (개발문서 제출본 3.11 · 원본 3.64).

장치 시리얼은 기본 8N1(데이터 8비트 · 패리티 없음 · 정지 1비트)이고, rtu.ino 의 SERIAL_PARITY_EVEN=1 이면 8E1(짝수 패리티)이다.
이 파일은 그 프레임을 비트 단위로 만들고 받는 쪽 검사를 흉내 내서 패리티가 무엇을 잡고 무엇을 놓치는지 전수로 센다.
Wokwi 의 시리얼 모니터는 패리티 오류를 흉내 내지 않을 수 있어서(확인 못 함), 검출 규칙은 여기서 PC 시험으로 보인다.

  python tools/serial_frame.py        # 전수 집계 출력
"""
from __future__ import annotations

from itertools import combinations


def frame(byte: int, parity: str = "E") -> list[int]:
    """한 글자를 선에 실리는 순서대로: 시작 0 · 데이터 8비트(LSB 먼저) · [패리티] · 정지 1."""
    data = [(byte >> i) & 1 for i in range(8)]
    bits = [0] + data
    if parity == "E":
        bits.append(sum(data) % 2)             # 1 의 개수가 짝수가 되도록
    elif parity == "O":
        bits.append(1 - sum(data) % 2)
    elif parity != "N":
        raise ValueError(parity)
    return bits + [1]


def receive(bits: list[int], parity: str = "E") -> tuple[int | None, str]:
    """받는 쪽 UART: (글자, 상태). 상태 = ok · parity_error · framing_error(정지 비트가 0)."""
    if bits[-1] != 1:
        return None, "framing_error"
    data = bits[1:9]
    value = sum(b << i for i, b in enumerate(data))
    if parity != "N":
        p = bits[9]
        want = sum(data) % 2 if parity == "E" else 1 - sum(data) % 2
        if p != want:
            return None, "parity_error"
    return value, "ok"


def flip(bits: list[int], positions) -> list[int]:
    out = list(bits)
    for i in positions:
        out[i] ^= 1
    return out


def census(nflips: int, parity: str = "E") -> dict[str, int]:
    """모든 글자(256) × 데이터 · 패리티 비트 중 nflips 개를 뒤집는 모든 경우를 받아 본다.
    detected = 오류로 거부 · silent = 다른 글자로 조용히 받아들임(가장 나쁨) · same = 같은 글자(일어나지 않음)."""
    span = range(1, 10 if parity != "N" else 9)          # 시작 · 정지 비트는 빼고 데이터 + 패리티만
    out = {"detected": 0, "silent": 0, "same": 0}
    for b in range(256):
        f = frame(b, parity)
        for pos in combinations(span, nflips):
            v, st = receive(flip(f, pos), parity)
            out["detected" if st != "ok" else ("same" if v == b else "silent")] += 1
    return out


if __name__ == "__main__":
    for par, name in (("N", "8N1 (패리티 없음, 지금 기본)"), ("E", "8E1 (짝수 패리티)")):
        for k in (1, 2, 3):
            c = census(k, par)
            tot = sum(c.values())
            print(f"{name:22s} {k}비트 오류: 잡음 {c['detected']:5d} / {tot}  조용히 다른 글자 {c['silent']:5d}")
