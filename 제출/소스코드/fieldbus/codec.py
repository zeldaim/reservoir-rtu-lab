"""CAN 프레임 ID 와 데이터 배치 (이 프로젝트가 정한 가상 배치 - 실제 표준이 아니다). 모든 값은 빅엔디언 정수."""
from __future__ import annotations

import struct

ID_LEVEL = 0x100        # 센서 ECU: 수위 · 유량 · 압력
ID_POWER = 0x110        # 센서 ECU: 펌프 전압 · 전류 · 전력
ID_CMD = 0x200          # 게이트웨이 -> 액추에이터 ECU: 밸브 · 펌프 명령
ID_ACT = 0x201          # 액추에이터 ECU: 밸브 · 펌프 상태

_LEVEL = struct.Struct(">HHH")     # 수위 m x100 (LT-801) · 유량 m3/h x10 · 압력 bar x100
_POWER = struct.Struct(">HHH")     # 전압 V x10 · 전류 A x100 · 전력 W
_ONOFF = struct.Struct(">BB")      # 밸브 · 펌프 (0/1)


def enc_level(level_m: float, flow_m3h: float, pressure_bar: float) -> bytes:
    return _LEVEL.pack(*(max(0, min(65535, round(v))) for v in (level_m * 100, flow_m3h * 10, pressure_bar * 100)))


def dec_level(d: bytes) -> dict:
    lv, fl, pr = _LEVEL.unpack(d[:6])
    return {"level_m": lv / 100, "flow_m3h": fl / 10, "pressure_bar": pr / 100}


def enc_power(volts: float, amps: float, watts: float) -> bytes:
    return _POWER.pack(*(max(0, min(65535, round(v))) for v in (volts * 10, amps * 100, watts)))


def dec_power(d: bytes) -> dict:
    v, a, w = _POWER.unpack(d[:6])
    return {"volts": v / 10, "amps": a / 100, "watts": w}


def enc_onoff(valve: bool, pump: bool) -> bytes:
    return _ONOFF.pack(int(valve), int(pump))


def dec_onoff(d: bytes) -> dict:
    v, p = _ONOFF.unpack(d[:2])
    return {"valve": bool(v), "pump": bool(p)}
