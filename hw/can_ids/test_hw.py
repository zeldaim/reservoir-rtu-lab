"""6단계 시험: Verilog CAN-IDS · 하드웨어 인터락 (Yosys 합성 -> 게이트 넷리스트 -> 파이썬 시뮬레이션) + 파이썬 기준 구현과 공유 벡터 대조.

필요: pip install yowasp-yosys (WebAssembly 판 Yosys - 별도 설치 없음). 없으면 SKIP 이 아니라 이 묶음이 못 돈다고 알린다(CI --strict 에서 실패).
RTL 시뮬레이션(Icarus · cocotb)은 이 PC 에 도구가 없어 돌리지 못했다 - hw/can_ids/test_cocotb.py 와 .github/workflows/hw.yml 은 CI 용이고 로컬에서는 실행하지 않았다.
"""
import json
import re
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(HERE))

import netlist_sim as ns  # noqa: E402
from fieldbus import hw_ref  # noqa: E402
from fieldbus.safety import Limits, SafetyLogic  # noqa: E402

VEC = json.loads((HERE / "vectors.json").read_text(encoding="utf-8"))


@pytest.fixture
def mut_dir():
    """변형 하드웨어를 둘 폴더. YoWASP(WebAssembly) 은 리눅스에서 작업 폴더 밖 파일(/tmp)을 못 보므로 레포 안(build/, gitignore)에 둔다 (CI 에서 발견)."""
    import shutil
    import tempfile
    (HERE / "build").mkdir(exist_ok=True)
    d = Path(tempfile.mkdtemp(dir=HERE / "build", prefix="mut_"))
    yield d
    shutil.rmtree(d, ignore_errors=True)


@pytest.fixture(scope="module")
def can_ids():
    return ns.load("can_ids_hw", ["can_ids_hw.v"])


@pytest.fixture(scope="module")
def interlock():
    return ns.load("interlock_hw", ["interlock_hw.v"])


def _reset(sim):
    for p in ("valid", "can_id", "t_ms", "cmd_ok", "estop", "reset_btn", "level_x100", "pressure_x100", "amps_x100"):
        if p in sim.ports:
            sim.set(p, 0)
    sim.set("rst", 1)
    sim.clock()
    sim.set("rst", 0)


# ── 합성 가능성 ──
def test_both_modules_synthesize_to_plain_gates_and_flipflops_only(can_ids, interlock):
    for _sim, st in (can_ids, interlock):
        assert set(st) <= {"$_NOT_", "$_AND_", "$_NAND_", "$_OR_", "$_NOR_", "$_XOR_", "$_XNOR_", "$_ANDNOT_", "$_ORNOT_", "$_MUX_", "$_DFF_P_"}
        assert not any("LATCH" in t.upper() for t in st)               # 의도치 않은 래치가 없다
    assert can_ids[1]["$_DFF_P_"] == 79 and interlock[1]["$_DFF_P_"] == 4     # 상태 비트 수가 설계와 같다 (3+48 마지막 시각 + 1 + 16 + 8 + 3 출력 = 79 / 트립 4)


# ── 공유 벡터: 합성된 하드웨어 == 파이썬 기준 ──
def test_can_ids_netlist_matches_every_shared_vector(can_ids):
    sim = can_ids[0]
    _reset(sim)
    for i, v in enumerate(VEC["can_ids"]):
        sim.set("valid", v["valid"]); sim.set("can_id", v["can_id"]); sim.set("t_ms", v["t_ms"])
        sim.clock()
        got = [sim.get("unknown"), sim.get("period_fast"), sim.get("flood")]
        assert got == v["expect"], f"벡터 {i}: {v} -> 하드웨어 {got}"


def test_interlock_netlist_matches_every_shared_vector(interlock):
    sim = interlock[0]
    _reset(sim)
    for i, v in enumerate(VEC["interlock"]):
        for k, p in (("cmd_ok", "cmd_ok"), ("estop", "estop"), ("reset_btn", "reset_btn"), ("level", "level_x100"), ("press", "pressure_x100"), ("amps", "amps_x100")):
            sim.set(p, v[k])
        sim.clock()
        got = {n: sim.get(n) for n in v["expect"]}
        assert got == v["expect"], f"벡터 {i}: {v} -> 하드웨어 {got}"


def test_vectors_are_not_trivial():
    c = VEC["can_ids"]
    for idx, name in enumerate(("unknown", "period_fast", "flood")):
        assert sum(v["expect"][idx] for v in c) >= 50, f"{name} 가 벡터에서 거의 안 나온다 - 시험이 약하다"
        assert sum(1 - v["expect"][idx] for v in c if v["valid"]) >= 50
    i = VEC["interlock"]
    for key in ("pump_en", "trip_level", "trip_press", "trip_curr", "trip_estop"):
        assert {v["expect"][key] for v in i} == {0, 1}, key


def test_vectors_file_is_up_to_date():
    import gen_vectors
    assert (HERE / "vectors.json").read_text(encoding="utf-8") == gen_vectors.build()


# ── 시험의 감도: 하드웨어를 일부러 틀리게 하면 벡터가 잡아낸다 ──
@pytest.mark.parametrize("old,new", [("HALF_LEVEL = 16'd50", "HALF_LEVEL = 16'd60"), ("FLOOD_MAX = 8'd100", "FLOOD_MAX = 8'd101"),
                                     ("(gap_p < HALF_POWER)", "(gap_p <= HALF_POWER)")])
def test_mutated_can_ids_hardware_is_caught_by_the_vectors(mut_dir, old, new):
    src = (HERE / "can_ids_hw.v").read_text(encoding="utf-8")
    assert old in src
    (mut_dir / "m.v").write_text(src.replace(old, new), encoding="utf-8")
    ns.synthesize("can_ids_hw", [mut_dir / "m.v"], mut_dir / "m.json")
    sim = ns.Sim(json.loads((mut_dir / "m.json").read_text()), "can_ids_hw")
    _reset(sim)
    diff = 0
    for v in VEC["can_ids"]:
        sim.set("valid", v["valid"]); sim.set("can_id", v["can_id"]); sim.set("t_ms", v["t_ms"])
        sim.clock()
        diff += [sim.get("unknown"), sim.get("period_fast"), sim.get("flood")] != v["expect"]
    assert diff > 0, "변형(고장난) 하드웨어를 벡터가 못 잡았다"


def test_mutated_interlock_hardware_is_caught_by_the_vectors(mut_dir):
    src = (HERE / "interlock_hw.v").read_text(encoding="utf-8")
    old = "wire clear   = reset_btn & ~hazard & ~estop;"
    assert old in src
    (mut_dir / "m.v").write_text(src.replace(old, "wire clear   = reset_btn;"), encoding="utf-8")      # 위험이 남아도 리셋되는 결함
    ns.synthesize("interlock_hw", [mut_dir / "m.v"], mut_dir / "m.json")
    sim = ns.Sim(json.loads((mut_dir / "m.json").read_text()), "interlock_hw")
    _reset(sim)
    diff = 0
    for v in VEC["interlock"]:
        for k, p in (("cmd_ok", "cmd_ok"), ("estop", "estop"), ("reset_btn", "reset_btn"), ("level", "level_x100"), ("press", "pressure_x100"), ("amps", "amps_x100")):
            sim.set(p, v[k])
        sim.clock()
        diff += {n: sim.get(n) for n in v["expect"]} != v["expect"]
    assert diff > 0


# ── 상수가 소프트웨어와 어긋나지 않는다 ──
def test_hardware_constants_match_software_limits():
    iv = (HERE / "interlock_hw.v").read_text(encoding="utf-8")
    lim = Limits()
    assert re.search(rf"LEVEL_HH = 16'd{round(lim.level_hh_m * 100)}", iv)
    assert re.search(rf"PRESS_MAX = 16'd{round(lim.pressure_max_bar * 100)}", iv)
    assert re.search(rf"AMPS_MAX = 16'd{round(lim.current_max_a * 100)}", iv)
    assert (hw_ref.LEVEL_HH, hw_ref.PRESS_MAX, hw_ref.AMPS_MAX) == (480, 600, 1430)
    cv = (HERE / "can_ids_hw.v").read_text(encoding="utf-8")
    from fieldbus import can_ids
    for cid, period in can_ids.KNOWN.items():
        if period:
            assert hw_ref.HALF[cid] == int(period * can_ids.FAST_FACTOR)
    assert "FLOOD_MAX = 8'd100" in cv and can_ids.FLOOD_PER_S == 100


def test_hardware_interlock_agrees_with_software_safety_on_hazard_thresholds():
    """같은 입력에서 하드웨어 모델의 트립과 소프트웨어 안전 로직의 래치가 일치한다 (경계값 포함)."""
    for key, vals, soft in (("amps", (1429, 1430, 1431), "OVERCURRENT"), ("press", (599, 600, 601), "OVERPRESSURE")):
        for v in vals:
            hw = hw_ref.InterlockModel().step(1, 0, 0, 360, v if key == "press" else 320, v if key == "amps" else 1100)
            s = SafetyLogic()
            s.on_command_ok(0)
            s.feed(0, level_m=3.6, pressure_bar=(v if key == "press" else 320) / 100)
            s.feed(0, amps=(v if key == "amps" else 1100) / 100)
            assert bool(hw["trip_" + ("curr" if key == "amps" else "press")]) == (soft in s.latched), (key, v)
    for lv in (479, 480, 481):
        hw = hw_ref.InterlockModel().step(1, 0, 0, lv, 320, 1100)
        s = SafetyLogic()
        s.feed(0, level_m=lv / 100, pressure_bar=3.2)
        assert bool(hw["trip_level"]) == ("LEVEL_HH" in s.latched), lv


def test_hardware_rules_agree_with_software_ids_on_attack_scenarios():
    """같은 버스 기록에서 하드웨어 규칙이 소프트웨어 CAN-IDS 와 같은 종류의 이상을 본다 (플러딩 창 방식 차이는 시나리오가 크게 벗어나지 않게 골랐다)."""
    from fieldbus import codec
    from fieldbus.bus import Frame
    from fieldbus.zone import FieldZone

    def run(scn):
        z = FieldZone(ids=True, tel_every_ms=0)
        z.tick(3.0)
        if scn == "spoof":
            for _ in range(10):
                z.bus.send(Frame(codec.ID_LEVEL, codec.enc_level(5.5, 104.0, 3.2), z.now_ms, "attacker"))
                z.tick(0.05)
        elif scn == "flood":
            for _ in range(300):
                z.bus.send(Frame(0x010, b"\x00" * 8, z.now_ms, "attacker"))
        elif scn == "unknown":
            z.bus.send(Frame(0x7DF, b"\x00", z.now_ms, "attacker"))
        z.tick(0.5)
        m, kinds = hw_ref.RuleModel(), set()
        for f in z.bus.log:
            u, p, fl = m.frame(f.can_id, f.t_ms)
            kinds |= {k for k, on in (("CAN_ID_UNKNOWN", u), ("CAN_PERIOD_ANOMALY", p), ("CAN_FLOOD", fl)) if on}
        sw = {a["type"] for a in z.ids.alerts} & {"CAN_ID_UNKNOWN", "CAN_PERIOD_ANOMALY", "CAN_FLOOD"}
        return kinds, sw
    for scn in ("normal", "spoof", "flood", "unknown"):
        hwk, swk = run(scn)
        assert hwk == swk, (scn, hwk, swk)
