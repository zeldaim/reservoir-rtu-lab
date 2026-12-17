# compat.py - MicroPython 과 일반 파이썬(CPython) 양쪽에서 같은 코드가 돌게 하는 얇은 호환 계층.
# 장치에서는 MicroPython 의 진짜 함수를 그대로 쓰고, PC 에서 시험할 때만 대체 구현이 쓰인다.
# 순수 로직(logic.py · sign.py · netclient.py)을 PC 에서 시험하려고 둔 것이다.
import time

try:
    import asyncio
except ImportError:                      # 오래된 MicroPython
    import uasyncio as asyncio

# ── 시간 (밀리초 · 마이크로초 단조 시계) ──
if hasattr(time, "ticks_ms"):            # MicroPython
    ticks_ms = time.ticks_ms
    ticks_us = time.ticks_us
    ticks_diff = time.ticks_diff
    ticks_add = time.ticks_add
else:                                    # CPython (시험용)
    def ticks_ms():
        return int(time.monotonic() * 1000)

    def ticks_us():
        return int(time.monotonic() * 1000000)

    def ticks_diff(a, b):
        return a - b

    def ticks_add(a, b):
        return a + b


async def sleep_ms(ms):
    """작업을 ms 밀리초 재운다 (그동안 다른 작업이 돈다)."""
    if hasattr(asyncio, "sleep_ms"):
        await asyncio.sleep_ms(ms)
    else:
        await asyncio.sleep(ms / 1000)


def block_ms(ms):
    """부른 쪽을 통째로 멈춘다 (다른 작업도 못 돈다). 분리 전 구조를 흉내 낼 때만 쓴다."""
    if hasattr(time, "sleep_ms"):
        time.sleep_ms(ms)
    else:
        time.sleep(ms / 1000)


def unix_time():
    """유닉스 초. MicroPython(ESP32)의 time.time() 은 2000-01-01 기준이라 30년 치 초를 더해 맞춘다."""
    t = time.time()
    if time.gmtime(0)[0] == 2000:
        t += 946684800
    return int(t)
