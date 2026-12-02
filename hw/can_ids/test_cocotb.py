"""cocotb 시험 (RTL 시뮬레이션, Icarus Verilog) - CI 용. **이 PC 에는 Icarus 와 cocotb 가 없어 로컬에서 실행하지 못했다** (Yosys 넷리스트 시험은 test_hw.py 가 한다).
같은 vectors.json 으로 RTL 이 기준 구현과 일치하는지 본다. 실행: cd hw/can_ids && make   (cocotb · iverilog 필요)
pytest 수집에서는 빠진다 (이름이 test_cocotb.py 이고 run_all_tests 는 test_hw.py 만 가리킨다).
"""
import json
from pathlib import Path

import cocotb
from cocotb.clock import Clock
from cocotb.triggers import RisingEdge

VEC = json.loads((Path(__file__).resolve().parent / "vectors.json").read_text(encoding="utf-8"))


async def _start(dut):
    cocotb.start_soon(Clock(dut.clk, 10, units="ns").start())
    dut.rst.value = 1
    await RisingEdge(dut.clk)
    dut.rst.value = 0


@cocotb.test()
async def can_ids_matches_vectors(dut):
    await _start(dut)
    for i, v in enumerate(VEC["can_ids"]):
        dut.valid.value, dut.can_id.value, dut.t_ms.value = v["valid"], v["can_id"], v["t_ms"]
        await RisingEdge(dut.clk)
        await cocotb.triggers.Timer(1, units="ns")
        got = [int(dut.unknown.value), int(dut.period_fast.value), int(dut.flood.value)]
        assert got == v["expect"], f"벡터 {i}: {v} -> {got}"
