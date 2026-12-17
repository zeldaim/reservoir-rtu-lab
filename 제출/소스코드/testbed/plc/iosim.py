#!/usr/bin/env python3
"""원격 I/O 시뮬레이터 - OpenPLC 가 Modbus 마스터로 폴링하는 현장 쪽 (탱크 · 펌프 모터 · 유량계).

  판단은 하지 않는다. 판단은 PLC(testbed/plc/reservoir.st)가 한다. 여기는 물리(testbed/rtu_emulator/physics.py)와 입출력뿐이다.
    입력 레지스터 FC04  0 수위 cm · 1 모터 온도 x10 · 2 유입 유량 x10 · 3 유출 유량 x10
    코일 FC01/05        0 밸브 · 1 펌프   (PLC 가 쓴다)
  장애 주입(시나리오용): 파일 FAULT_FILE 에 이름을 쓰면 켜진다.
    motor_hot   모터 온도를 85도로 (인터록 시험)
    level_jump  수위 센서 값에 +120cm (센서 위조 래치 시험)
"""
from __future__ import annotations

import argparse
import asyncio
import os
import sys
from pathlib import Path

from pymodbus.datastore import ModbusSequentialDataBlock, ModbusServerContext, ModbusSlaveContext
from pymodbus.server import StartAsyncTcpServer

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rtu_emulator"))
import physics  # noqa: E402

TANK_CM = 200


class Field:
    """물리 상태. step() 에 시간을 넣어 주므로 시험에서 마음대로 돌린다."""

    def __init__(self, level0: float = 120.0, motor0: float = 30.0, seed: int = 0):
        self.tank = physics.Tank(TANK_CM, level0, seed=seed)
        self.motor = float(motor0)
        self.fault: str | None = None

    def step(self, dt_s: float, pump: bool, valve: bool) -> None:
        self.tank.step(dt_s, pump, valve)
        self.motor += ((55.0 if pump else 25.0) - self.motor) * min(1.0, dt_s / 60.0)

    def inputs(self) -> list[int]:
        level = self.tank.level + (120.0 if self.fault == "level_jump" else 0.0)
        motor = 85.0 if self.fault == "motor_hot" else self.motor
        return [int(round(min(level, 1000.0))), int(round(motor * 10)),
                int(round(self.tank.q_in * 10)), int(round(self.tank.q_out * 10))]


async def run(field: Field, ctx: ModbusServerContext, dt: float, scale: float, fault_file: str | None) -> None:
    slave = ctx[1]
    while True:
        if fault_file:
            try:
                name = Path(fault_file).read_text().strip() or None
            except FileNotFoundError:
                name = None
            field.fault = name
        valve, pump = (bool(b) for b in slave.getValues(1, 0, 2))
        field.step(dt * scale, pump, valve)
        slave.setValues(4, 0, field.inputs())
        await asyncio.sleep(dt)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=502)
    ap.add_argument("--scale", type=float, default=float(os.environ.get("TIME_SCALE", "3")))
    ap.add_argument("--level0", type=float, default=120.0)
    ap.add_argument("--fault-file", default=os.environ.get("FAULT_FILE"))
    a = ap.parse_args()
    field = Field(a.level0)
    slave = ModbusSlaveContext(co=ModbusSequentialDataBlock(0, [0] * 8), ir=ModbusSequentialDataBlock(0, [0] * 8),
                               di=ModbusSequentialDataBlock(0, [0] * 8), hr=ModbusSequentialDataBlock(0, [0] * 8), zero_mode=True)
    ctx = ModbusServerContext(slaves={1: slave}, single=False)
    slave.setValues(4, 0, field.inputs())

    async def both():
        asyncio.create_task(run(field, ctx, 0.2, a.scale, a.fault_file))
        await StartAsyncTcpServer(context=ctx, address=(a.host, a.port))

    asyncio.run(both())


if __name__ == "__main__":
    main()
