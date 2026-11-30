#!/usr/bin/env python3
"""정수장 에뮬레이터 - plant/model.py 의 공정을 돌리고, 센서 값을 Modbus TCP 레지스터(regmap.py)로 내보낸다. 시뮬레이션이다.

  python plant/plant_emulator.py --port 5030 --scale 20      (시간 배율 20: 1초가 20초의 공정 시간)
홀딩 레지스터 쓰기가 곧바로 공정 설정값(pH 목표 · 약품 투입 덮어쓰기)에 반영된다 - 인증이 없는 것이 의도다 (시험용 취약점, regmap.py 참고).
원수 탁도는 하루 주기 + 비 오는 사건(규칙적 시각)으로 변한다. 같은 시드면 같은 값이 나온다.
"""
from __future__ import annotations

import argparse
import asyncio
import math
import random
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from plant import regmap  # noqa: E402
from plant.model import Plant  # noqa: E402

try:                                            # pymodbus 는 서버로 띄울 때만 필요하다 (모델 · 레지스터 시험은 없이도 돈다)
    from pymodbus.datastore import ModbusSequentialDataBlock, ModbusServerContext, ModbusSlaveContext
    from pymodbus.server import ModbusTcpServer
except ImportError:  # pragma: no cover
    ModbusTcpServer = None


def raw_turbidity(t: float) -> float:
    """원수 탁도(NTU): 기본 18 + 하루 주기 + 비 사건(하루에 두 번, 각 40분)."""
    base = 18 + 5 * math.sin(2 * math.pi * t / 86400)
    h = (t % 86400) / 3600
    rain = 55 if (6.0 <= h < 6.67 or 17.0 <= h < 17.67) else 0
    return base + rain


class PlantEmulator:
    def __init__(self, seed: int = 0):
        self.plant = Plant(rng=random.Random(seed))
        self.ir = [0] * (regmap.STATUS_ADDR + 1)
        self.hr = list(regmap.DEFAULT_HOLDING)
        self.lock = threading.Lock()
        self.faults: dict[str, tuple[str, float]] = {}      # 센서 조작: {태그: ("freeze"|"bias", 값)} - 물리 공정은 그대로고 보고되는 값만 속인다
        self._frozen: dict[str, float] = {}
        self.store = None
        if ModbusTcpServer is not None:
            self.store = ModbusSlaveContext(ir=ModbusSequentialDataBlock(0, [0] * 32),
                                            hr=ModbusSequentialDataBlock(0, list(regmap.DEFAULT_HOLDING) + [0] * 26),
                                            co=ModbusSequentialDataBlock(0, [0] * 8), di=ModbusSequentialDataBlock(0, [0] * 8), zero_mode=True)
            self.context = ModbusServerContext(slaves=self.store, single=True)
        self.sync_out()

    def _apply_holding(self, hr: list[int]) -> None:
        sp = self.plant.sp
        sp.ph = max(5.0, min(9.0, hr[0] / regmap.HOLDING_SCALE))
        sp.cl = max(0.0, min(5.0, hr[1] / regmap.HOLDING_SCALE))
        sp.alum_ff = max(0.0, min(5.0, hr[2] / regmap.HOLDING_SCALE))

        def ov(v):
            return None if v == regmap.NONE else max(0.0, min(200.0, v / regmap.HOLDING_SCALE))
        sp.lime_override, sp.alum_override, sp.cl_override = ov(hr[3]), ov(hr[4]), ov(hr[5])

    def sync_in(self) -> None:
        """Modbus 에서 쓴 홀딩 레지스터를 공정 설정값으로 (인증 없음 - 의도된 취약점)."""
        if self.store is not None:
            self.hr = list(self.store.getValues(3, 0, count=len(regmap.HOLDING)))
        self._apply_holding(self.hr)

    def set_fault(self, tag: str, kind: str, value: float = 0.0) -> None:
        """센서 값 조작(시험용). freeze = 지금 값을 계속 보고, bias = 보고값에 value 를 더한다."""
        self.faults[tag] = (kind, value)
        self._frozen.pop(tag, None)

    def clear_faults(self) -> None:
        self.faults.clear()
        self._frozen.clear()

    def _apply_faults(self, sensors: dict) -> dict:
        for tag, (kind, val) in self.faults.items():
            if kind == "freeze":
                sensors[tag] = self._frozen.setdefault(tag, sensors[tag])
            elif kind == "bias":
                sensors[tag] = max(0.0, sensors[tag] + val)
        return sensors

    def sync_out(self) -> None:
        p = self.plant
        status = (1 if p.pump_a_run else 0) | (2 if p.pump_b_run else 0) | (4 if any(x is not None for x in (p.sp.lime_override, p.sp.alum_override, p.sp.cl_override)) else 0)
        self.ir = regmap.encode_inputs(self._apply_faults(p.sensors(noise=True)), status)
        if self.store is not None:
            self.store.setValues(4, 0, self.ir)
            self.store.setValues(1, 0, [int(p.pump_a_run)])

    def advance(self, seconds: float) -> None:
        """공정 시간을 seconds 만큼 진행 (1초 걸음). 시험에서는 이걸 직접 부른다."""
        with self.lock:
            for _ in range(int(seconds)):
                self.sync_in()
                self.plant.step(1.0, raw_turb=raw_turbidity(self.plant.t))
            self.sync_out()

    def run(self, host: str, port: int, scale: float) -> None:
        def loop():
            last = time.monotonic()
            while True:
                time.sleep(0.5)
                now = time.monotonic()
                self.advance((now - last) * scale)
                last = now
        threading.Thread(target=loop, daemon=True).start()
        print(f"정수장 에뮬레이터 Modbus {host}:{port} · 시간 배율 {scale} · 센서 {len(regmap.INPUTS)}개 (시뮬레이션)", flush=True)

        async def serve():
            srv = ModbusTcpServer(self.context, address=(host, port))
            await srv.serve_forever()
        asyncio.run(serve())


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=5030)
    ap.add_argument("--scale", type=float, default=10.0)
    ap.add_argument("--seed", type=int, default=0)
    a = ap.parse_args()
    PlantEmulator(a.seed).run(a.host, a.port, a.scale)


if __name__ == "__main__":
    main()
