"""Yosys 가 합성한 게이트 넷리스트(JSON)를 파이썬으로 시뮬레이션한다 - Icarus Verilog 가 없는 환경에서도 '합성된 하드웨어'를 같은 벡터로 시험하기 위해서다.

흐름: Verilog -> (Yosys: proc · flatten · synth · dfflegalize · abc) -> 게이트 + D 플립플롭 -> 이 시뮬레이터.
RTL 시뮬레이션(Icarus/cocotb)과 다르다: 여기서 시험하는 것은 합성 결과(넷리스트)이므로 합성 가능성과 기능을 한꺼번에 확인한다. 타이밍 · 초기값 · X 전파는 보지 않는다.
시뮬레이터는 리셋(rst=1) 한 클록으로 플립플롭을 초기화한다고 가정한다 (초기 Q = 0 으로 시작).
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent

GATES = {
    "$_AND_": lambda a, b: a & b, "$_NAND_": lambda a, b: 1 - (a & b), "$_OR_": lambda a, b: a | b, "$_NOR_": lambda a, b: 1 - (a | b),
    "$_XOR_": lambda a, b: a ^ b, "$_XNOR_": lambda a, b: 1 - (a ^ b), "$_ANDNOT_": lambda a, b: a & (1 - b), "$_ORNOT_": lambda a, b: a | (1 - b),
}


def synthesize(top: str, sources: list[Path], out_json: Path) -> None:
    from yowasp_yosys import run_yosys
    script = (f"read_verilog -sv {' '.join(s.as_posix() for s in sources)}; hierarchy -check -top {top}; proc; flatten; "
              f"synth -top {top}; dfflegalize -cell $_DFF_P_ 01; abc -g AND,NAND,OR,NOR,XOR,XNOR,ANDNOT,ORNOT,MUX; opt_clean -purge; "
              f"check -assert; write_json {out_json.as_posix()}")
    rc = run_yosys(["-q", "-p", script])
    if rc:
        raise RuntimeError(f"yosys 합성 실패 ({top}), 종료 코드 {rc}")


def stats(netlist: dict, top: str) -> dict:
    cells = netlist["modules"][top]["cells"]
    out: dict[str, int] = {}
    for c in cells.values():
        out[c["type"]] = out.get(c["type"], 0) + 1
    return out


class Sim:
    def __init__(self, netlist: dict, top: str):
        m = netlist["modules"][top]
        self.ports = {n: (p["direction"], p["bits"]) for n, p in m["ports"].items()}
        self.val: dict[int, int] = {}
        self.cells = list(m["cells"].values())
        for c in self.cells:
            bad = c["type"] not in GATES and c["type"] not in ("$_NOT_", "$_MUX_", "$_DFF_P_", "$_BUF_")
            if bad:
                raise ValueError(f"지원하지 않는 셀: {c['type']}")
        self.ffs = [c for c in self.cells if c["type"] == "$_DFF_P_"]
        self.comb = self._order([c for c in self.cells if c["type"] != "$_DFF_P_"])
        for c in self.ffs:
            self.val[c["connections"]["Q"][0]] = 0

    def _bit(self, b):
        if isinstance(b, str):
            return 1 if b == "1" else 0                      # "0" · "1" · "x" (x 는 0 으로)
        return self.val.get(b, 0)

    def _order(self, cells):
        """조합 셀을 의존 순서로 정렬한다 (조합 루프가 있으면 오류)."""
        driven = {c["connections"]["Y"][0]: c for c in cells}
        done, out, visiting = set(), [], set()

        def visit(c):
            cid = id(c)
            if cid in done:
                return
            if cid in visiting:
                raise ValueError("조합 루프")
            visiting.add(cid)
            for k, bits in c["connections"].items():
                if k != "Y":
                    for b in bits:
                        if not isinstance(b, str) and b in driven:
                            visit(driven[b])
            visiting.discard(cid)
            done.add(cid)
            out.append(c)
        for c in cells:
            visit(c)
        return out

    def set(self, name: str, value: int) -> None:
        for i, b in enumerate(self.ports[name][1]):
            self.val[b] = (value >> i) & 1

    def get(self, name: str) -> int:
        return sum(self._bit(b) << i for i, b in enumerate(self.ports[name][1]))

    def eval(self) -> None:
        for c in self.comb:
            k, t = c["connections"], c["type"]
            if t == "$_NOT_":
                v = 1 - self._bit(k["A"][0])
            elif t == "$_BUF_":
                v = self._bit(k["A"][0])
            elif t == "$_MUX_":
                v = self._bit(k["B"][0]) if self._bit(k["S"][0]) else self._bit(k["A"][0])
            else:
                v = GATES[t](self._bit(k["A"][0]), self._bit(k["B"][0]))
            self.val[k["Y"][0]] = v

    def clock(self) -> None:
        """입력을 유지한 채 조합 평가 -> 플립플롭 갱신 -> 다시 조합 평가."""
        self.eval()
        nxt = [(c["connections"]["Q"][0], self._bit(c["connections"]["D"][0])) for c in self.ffs]
        for q, d in nxt:
            self.val[q] = d
        self.eval()


def load(top: str, files: list[str], build_dir: Path | None = None) -> tuple[Sim, dict]:
    build_dir = build_dir or HERE / "build"
    build_dir.mkdir(exist_ok=True)
    js = build_dir / f"{top}.json"
    synthesize(top, [HERE / f for f in files], js)
    nl = json.loads(js.read_text())
    return Sim(nl, top), stats(nl, top)


if __name__ == "__main__":
    for top, f in (("can_ids_hw", "can_ids_hw.v"), ("interlock_hw", "interlock_hw.v")):
        _, st = load(top, [f])
        print(top, st)
    sys.exit(0)
