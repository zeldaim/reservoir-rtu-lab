"""하드웨어(Verilog) 모듈의 비트 단위 파이썬 기준 구현. hw/can_ids/*.v 와 같은 벡터(hw/can_ids/vectors.json)로 비교한다.

RuleModel   = can_ids_hw.v   (프레임당 3개 판정: unknown · period_fast · flood)
InterlockModel = interlock_hw.v (래치 + 조합 인터락)
소프트웨어 CAN-IDS(can_ids.py)와의 차이: 플러딩은 여기서 1000ms **고정 창**(하드웨어가 싼 방식), 소프트웨어는 이동 창이다. 침묵 · MAC · 카운터 검사는 하드웨어에 없다.
"""
from __future__ import annotations

from . import codec

KNOWN = {codec.ID_LEVEL, codec.ID_POWER, codec.ID_CMD, codec.ID_ACT}
HALF = {codec.ID_LEVEL: 50, codec.ID_POWER: 100, codec.ID_ACT: 250}
WINDOW_MS = 1000
FLOOD_MAX = 100
M16 = 0xFFFF
LEVEL_HH, PRESS_MAX, AMPS_MAX = 480, 600, 1430          # x100 정수. safety.Limits 의 4.8 m · 6.0 bar · 14.3 A


class RuleModel:
    def __init__(self):
        self.last: dict[int, int] = {}
        self.started = False
        self.win_start = 0
        self.count = 0

    def frame(self, can_id: int, t_ms: int) -> tuple[int, int, int]:
        """(unknown, period_fast, flood). t_ms 는 16비트로 본다 (감김)."""
        t = t_ms & M16
        fast = can_id in HALF and can_id in self.last and ((t - self.last[can_id]) & M16) < HALF[can_id]
        new_win = (not self.started) or (((t - self.win_start) & M16) >= WINDOW_MS)
        nxt = 1 if new_win else min(255, self.count + 1)
        out = (int(can_id not in KNOWN), int(fast), int(nxt > FLOOD_MAX))
        self.started = True
        if new_win:
            self.win_start = t
        self.count = nxt
        if can_id in HALF:
            self.last[can_id] = t
        return out


class InterlockModel:
    def __init__(self):
        self.trips = {"level": 0, "press": 0, "curr": 0, "estop": 0}

    def step(self, cmd_ok: int, estop: int, reset_btn: int, level: int, press: int, amps: int) -> dict:
        """한 클록: 입력을 유지한 채 에지 -> 에지 뒤의 출력."""
        h = {"level": int(level >= LEVEL_HH), "press": int(press > PRESS_MAX), "curr": int(amps > AMPS_MAX)}
        hazard = any(h.values())
        if reset_btn and not hazard and not estop:
            self.trips = dict.fromkeys(self.trips, 0)
        else:
            for k in h:
                self.trips[k] |= h[k]
            self.trips["estop"] |= estop
        any_trip = any(self.trips.values())
        return {"pump_en": int(bool(cmd_ok) and not hazard and not estop and not any_trip),
                "valve_en": int(not (estop or self.trips["estop"])),
                **{f"trip_{k}": v for k, v in self.trips.items()}}
