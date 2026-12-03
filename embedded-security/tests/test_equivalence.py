"""Python/C 동작 동등성 검증 - 같은 입력(공통 벡터)을 Python 기준 구현과 C 구현에 넣어 출력이 글자 단위로 같은지 본다.

기준(기대 출력 golden)은 vectors/*.json 이고 Python 기준 구현이 만든다. C 가 한 글자라도 다르면 실패한다.
빌드는 일반 빌드와 AddressSanitizer + UndefinedBehaviorSanitizer 빌드 둘 다 (메모리 오류 · 정의되지 않은 동작이 있으면 같은 벡터에서 실패).
추가로: 일부러 고장 낸 C 소스(비교 연산자 한 글자)를 벡터가 잡아내는지 시험한다 - 시험이 헛돌지 않는다는 증거.

필요: cmake · C 컴파일러(gcc/clang). 없으면 건너뛰지만 CI(환경변수 CI) 또는 REQUIRE_C=1 이면 건너뛰지 않고 실패한다.
한계: 공통 벡터에 없는 입력의 동등성은 보장하지 않는다. C 는 일부 입력을 Python 보다 엄격하게 거부한다 (프레임 길이 · ID 범위, NaN 거리 - ref_runner.py 머리말 참고).
"""
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ES = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ES / "verification"))

import gen_vectors  # noqa: E402
from ref_runner import run_lines  # noqa: E402

VEC_DIR = ES / "vectors"
FILES = ["normal.json", "sensor_spoof.json", "overflow.json", "malformed_frame.json"]


def _load_vectors():
    out = []
    for fn in FILES:
        for v in json.loads((VEC_DIR / fn).read_text(encoding="utf-8")):
            out.append((fn, v))
    return out


VECTORS = _load_vectors()
IDS = [v["name"] for _, v in VECTORS]


def _need_c():
    if shutil.which("cmake") and (shutil.which("gcc") or shutil.which("cc") or shutil.which("clang")):
        return
    if os.environ.get("CI") or os.environ.get("REQUIRE_C"):
        pytest.fail("CI 인데 cmake · C 컴파일러가 없다")
    pytest.skip("cmake 또는 C 컴파일러가 없다 (리눅스/WSL 에서 시험한다)")


def _build(src: Path, dst: Path, sanitize: bool, werror: bool = True) -> Path:
    args = ["cmake", "-S", str(src), "-B", str(dst), "-DCMAKE_BUILD_TYPE=Debug", f"-DECU_WERROR={'ON' if werror else 'OFF'}"]
    if sanitize:
        args.append("-DECU_SANITIZE=ON")
    r = subprocess.run(args, capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
    r = subprocess.run(["cmake", "--build", str(dst), "-j4"], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
    return dst


@pytest.fixture(scope="session")
def builds(tmp_path_factory):
    _need_c()
    base = tmp_path_factory.mktemp("ecu_build")
    return {"plain": _build(ES, base / "plain", False), "sanitize": _build(ES, base / "san", True)}


def run_c(build_dir: Path, commands):
    r = subprocess.run([str(build_dir / "ecu_runner")], input="\n".join(commands) + "\n", capture_output=True, text=True, timeout=120)
    return r


# ── 벡터 파일 자체 ──
def test_vector_files_are_up_to_date():
    for name, vec in gen_vectors.build().items():
        assert (VEC_DIR / name).read_text(encoding="utf-8").replace("\r\n", "\n") == gen_vectors.render(vec), f"{name} 이 낡았다 - gen_vectors.py 를 다시 실행하라"


def test_vector_coverage_meets_the_target():
    assert len(VECTORS) >= 30
    assert len(set(IDS)) == len(IDS)
    mods = {}
    for _, v in VECTORS:
        mods[v["module"]] = mods.get(v["module"], 0) + 1
    assert set(mods) == {"safety", "frame", "guard"} and min(mods.values()) >= 10
    assert sum(len(v["commands"]) for _, v in VECTORS) >= 1000
    for fn in FILES:
        assert sum(1 for f, _ in VECTORS if f == fn) >= 8


def test_expected_outputs_are_not_trivial():
    """기대 출력에 실제로 다양한 결과가 있다 (모든 시나리오가 '정상' 하나만 내는 약한 시험이 아니다)."""
    text = "\n".join("\n".join(v["expect"]) for _, v in VECTORS)
    for needle in ("EVAL pump=1", "EVAL pump=0", "reasons=OVERCURRENT", "reasons=OVERPRESSURE", "reasons=LEVEL_HH", "reasons=ESTOP", "SENSOR_INVALID", "WATCHDOG",
                   "SENSOR_STALE", "RESET 0", "RESET 1", "EV SENSOR_SUSPECT", "EV LEVEL_JUMP", "EV INTERLOCK", "EV CONTROL", "EV SENSOR_ERR", "suspect=level", "suspect=motor",
                   "suspect=freeze", "VERIFY ok", "VERIFY mac", "VERIFY replay", "VERIFY err -2", "VERIFY err -3", "MACOK 1", "MACOK 0", "ERR hex"):
        assert needle in text, needle


# ── Python 기준 = golden ──
@pytest.mark.parametrize("fn,vec", VECTORS, ids=IDS)
def test_python_reference_reproduces_golden(fn, vec):
    assert run_lines(vec["commands"]) == vec["expect"]


# ── C = golden ──
@pytest.mark.parametrize("mode", ["plain", "sanitize"])
@pytest.mark.parametrize("fn,vec", VECTORS, ids=IDS)
def test_c_matches_golden(builds, mode, fn, vec):
    r = run_c(builds[mode], vec["commands"])
    assert r.returncode == 0, f"C 실행기 종료 코드 {r.returncode}\n{r.stderr[:2000]}"
    assert r.stderr == "", f"새니타이저/표준오류 출력:\n{r.stderr[:2000]}"
    got = r.stdout.splitlines()
    if got != vec["expect"]:
        for i, (a, b) in enumerate(zip(got, vec["expect"])):
            if a != b:
                pytest.fail(f"{vec['name']} 출력 {i}번째 줄 불일치\n  C     : {a}\n  기대  : {b}\n  명령 수 {len(vec['commands'])}")
        pytest.fail(f"{vec['name']} 출력 줄 수가 다르다: C {len(got)} / 기대 {len(vec['expect'])}")


def test_c_unit_tests_pass_in_both_builds(builds):
    for mode, d in builds.items():
        r = subprocess.run(["ctest", "--output-on-failure"], cwd=d, capture_output=True, text=True)
        assert r.returncode == 0, f"{mode}\n{r.stdout[-3000:]}"
        assert "100% tests passed" in r.stdout


# ── 시험의 감도: 일부러 고장 낸 C 를 벡터가 잡는가 ──
MUTANTS = [
    ("src/ecu_safety.c", "amps > l->current_max_a &&", "amps >= l->current_max_a &&", "과전류 경계 > -> >="),
    ("src/ecu_safety.c", "(now_ms - s->seen_t[i]) > l->stale_ms", "(now_ms - s->seen_t[i]) >= l->stale_ms", "센서 끊김 경계 > -> >="),
    ("src/frame_validator.c", "d <= FV_MAX_JUMP", "d < FV_MAX_JUMP", "카운터 점프 경계 <= -> <"),
    ("src/frame_validator.c", "if (data_len > FV_MAX_FRAME) return ECU_ERR_TOO_LONG;", "if (data_len > FV_MAX_FRAME + 1) return ECU_ERR_TOO_LONG;", "프레임 길이 한계 +1"),
    ("src/sensor_guard.c", "iabs(level - g->last_level) >= c->jump_latch_cm", "iabs(level - g->last_level) > c->jump_latch_cm", "급변 래치 경계 >= -> >"),
    ("src/sensor_guard.c", "g->motor_last - motor_c >= c->motor_drop_c", "g->motor_last - motor_c > c->motor_drop_c", "모터 급냉 경계 >= -> >"),
    ("src/sensor_guard.c", "motor_c >= c->motor_hot_c", "motor_c > c->motor_hot_c", "모터 과열 경계 >= -> >"),
]


@pytest.mark.parametrize("rel,old,new,why", MUTANTS, ids=[m[3] for m in MUTANTS])
def test_vectors_catch_a_mutated_c_implementation(tmp_path, rel, old, new, why):
    _need_c()
    src = tmp_path / "src_copy"
    shutil.copytree(ES, src, ignore=shutil.ignore_patterns("vectors", "verification", "__pycache__", "build*"))
    text = (src / rel).read_text(encoding="utf-8")
    assert old in text, f"변형 대상 문장을 못 찾았다(소스가 바뀌었나): {old}"
    (src / rel).write_text(text.replace(old, new, 1), encoding="utf-8")
    d = _build(src, tmp_path / "b", False, werror=False)
    diffs = [v["name"] for _, v in VECTORS if run_c(d, v["commands"]).stdout.splitlines() != v["expect"]]
    assert diffs, f"고장 낸 C({why})를 벡터가 못 잡았다 - 시험이 약하다"
