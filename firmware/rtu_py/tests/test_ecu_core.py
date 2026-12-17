"""공유 ECU 로직(ecu_secoc.py · ecu_safety.py)시험 - PC 와 장치가 같은 파일을 쓰므로, 장치 쪽(MicroPython) 제약을 지키는지와 PC 의 독립 기준 구현과 같은 답을 내는지 본다.

확인하는 것: ① 독립 기준값(표준 hmac 모듈을 쓰는 옛 CPython 구현, fieldbus/_ref/)과 무작위 대조 ② MicroPython 에 없는 모듈 · 문법을 안 쓰는지(정적 검사) ③ mpy-cross(MicroPython v1.29)로 컴파일되는지
④ 장치용 자가시험(ecu_selftest.py)이 통과하고, 일부러 고장 낸 구현은 잡아내는지.
확인하지 못한 것: **실제 MicroPython 인터프리터에서의 실행** - ecu_selftest.py 를 Wokwi MicroPython 에서 사용자가 돌려야 한다 (D:\\practice\\wokwi_ecu_selftest).
"""
import ast
import os
import random
import subprocess
import sys
from pathlib import Path

import pytest

FW = Path(__file__).resolve().parents[1]
ROOT = FW.parents[1]
sys.path.insert(0, str(ROOT))

import ecu_safety  # noqa: E402
import ecu_secoc  # noqa: E402
import ecu_selftest  # noqa: E402
# 독립 기준 구현(fieldbus/_ref)은 저장소에만 있다. 제출용 소스코드 묶음(임베디드만)에는 없어서 그 대조만 건너뛴다.
# 폴더가 있으면 그대로 불러온다 - 저장소에서 import 가 깨지면 건너뛰지 않고 실패한다.
HAS_REF = (ROOT / "fieldbus" / "_ref").is_dir()
if HAS_REF:
    from fieldbus._ref import safety_cpython_ref as ref_safety  # noqa: E402
    from fieldbus._ref import secoc_cpython_ref as ref_secoc  # noqa: E402
needs_ref = pytest.mark.skipif(not HAS_REF, reason="기준 구현 fieldbus/_ref 없음 (제출용 묶음) - 저장소 CI 에서 대조")

SHARED = ["ecu_secoc.py", "ecu_safety.py", "ecu_selftest.py"]


# ── ① 독립 기준 구현과 같은 답 ──
@needs_ref
def test_secoc_frames_equal_the_cpython_reference_for_random_inputs():
    rng = random.Random(1)
    for _ in range(300):
        key = bytes(rng.randrange(256) for _ in range(rng.choice([1, 16, 32, 64, 65, 100])))        # 블록 크기 경계(64) 위아래 키 포함
        cid, ctr = rng.randrange(0x800), rng.randrange(0x10000)
        payload = bytes(rng.randrange(256) for _ in range(rng.randrange(0, 20)))
        assert ecu_secoc.sign(key, cid, payload, ctr) == ref_secoc.sign(key, cid, payload, ctr)


@needs_ref
def test_secoc_receiver_sequences_match_the_reference():
    rng = random.Random(2)
    key = b"k" * 16
    for _ in range(40):
        a_tx, r_tx = ecu_secoc.Sender(key), ref_secoc.Sender(key)
        a_rx, r_rx = ecu_secoc.Receiver(key), ref_secoc.Receiver(key)
        frames = [(a_tx.sign(0x100, bytes([i])), r_tx.sign(0x100, bytes([i]))) for i in range(6)]
        assert [f[0] for f in frames] == [f[1] for f in frames]
        order = [rng.randrange(6) for _ in range(10)]
        for i in order:
            f = frames[i][0]
            if rng.random() < 0.2:
                f = f[:-1] + bytes([f[-1] ^ 1])
            assert a_rx.verify(0x100, f) == r_rx.verify(0x100, f)


@needs_ref
def test_safety_logic_equals_the_dataclass_reference_on_random_sensor_streams():
    rng = random.Random(3)
    for _ in range(60):
        ev_a, ev_r = [], []
        a = ecu_safety.SafetyLogic(report=lambda k, d: ev_a.append((k, d)))
        r = ref_safety.SafetyLogic(report=lambda k, d: ev_r.append((k, d)))
        t = 0
        for _step in range(60):
            t += rng.choice([20, 50, 100, 100, 100, 500, 1500, 4000])
            op = rng.random()
            if op < 0.5:
                kw = dict(level_m=rng.choice([3.6, 3.61, 2.0, 4.8, 4.9, 5.5, 7.0]), pressure_bar=rng.choice([3.2, 6.0, 6.1, 11.0]))
                a.feed(t, **kw); r.feed(t, **kw)
                kw = dict(amps=rng.choice([0.0, 10.0, 14.3, 14.4, 50.0]))
                a.feed(t, **kw); r.feed(t, **kw)
            elif op < 0.7:
                a.on_command_ok(t); r.on_command_ok(t)
            elif op < 0.78:
                a.estop(); r.estop()
            elif op < 0.84:
                a.release_estop(); r.release_estop()
            elif op < 0.9:
                assert a.reset() == r.reset()
            assert a.evaluate(t) == r.evaluate(t)
        assert ev_a == ev_r and a.trips == r.trips and a.latched == r.latched


@needs_ref
def test_fieldbus_modules_are_thin_wrappers_around_the_shared_files():
    import fieldbus.safety as fs
    import fieldbus.secoc as fc
    assert fc.Receiver is ecu_secoc.Receiver and fc.sign is ecu_secoc.sign and fs.SafetyLogic is ecu_safety.SafetyLogic and fs.Limits is ecu_safety.Limits
    for name in ("secoc.py", "safety.py"):
        assert len((ROOT / "fieldbus" / name).read_text(encoding="utf-8").splitlines()) < 25      # 구현이 다시 생기지 않았다


# ── ② MicroPython 제약 (정적) ──
FORBIDDEN_IMPORTS = {"hmac", "dataclasses", "typing", "enum", "abc", "functools", "itertools", "pathlib", "logging", "__future__"}


@pytest.mark.parametrize("name", SHARED)
def test_no_modules_or_syntax_that_micropython_lacks(name):
    tree = ast.parse((FW / name).read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            assert not ({a.name.split(".")[0] for a in node.names} & FORBIDDEN_IMPORTS), (name, node.lineno)
        elif isinstance(node, ast.ImportFrom):
            assert (node.module or "").split(".")[0] not in FORBIDDEN_IMPORTS, (name, node.lineno)
        assert not isinstance(node, ast.JoinedStr), f"{name}:{node.lineno} f-string 대신 % 서식을 쓴다 (장치 호환)"
        if isinstance(node, ast.FunctionDef):
            assert not node.decorator_list or all(not isinstance(d, ast.Name) or d.id != "dataclass" for d in node.decorator_list)
        if isinstance(node, ast.ClassDef):
            assert not any(isinstance(d, ast.Name) and d.id == "dataclass" for d in node.decorator_list), name


# ── ③ mpy-cross 컴파일 (MicroPython v1.29 문법) ──
def _mpy():
    try:
        import mpy_cross
        return mpy_cross
    except ImportError:
        if os.environ.get("CI") or os.environ.get("REQUIRE_MPY_CROSS"):
            pytest.fail("CI 인데 mpy-cross 가 없다 (requirements-dev 로 설치돼야 한다)")
        pytest.skip("mpy-cross 가 없다 (pip install mpy-cross)")


@pytest.mark.parametrize("name", ["ecu_secoc.py", "ecu_safety.py", "ecu_selftest.py", "sign.py", "transport.py", "main.py", "config.py"])
def test_compiles_with_mpy_cross(name, tmp_path):
    mpy = _mpy()
    p = mpy.run(str(FW / name), "-o", str(tmp_path / "x.mpy"), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    out, err = p.communicate(timeout=60)
    assert p.returncode == 0, (out + err).decode(errors="replace")
    assert (tmp_path / "x.mpy").stat().st_size > 100


def test_mpy_cross_really_rejects_non_micropython_code(tmp_path):
    """검사가 헛돌지 않는다: 문법 오류는 실제로 컴파일 실패한다."""
    mpy = _mpy()
    bad = tmp_path / "bad.py"
    bad.write_text("def f(:\n    pass\n")
    p = mpy.run(str(bad), "-o", str(tmp_path / "bad.mpy"), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    p.communicate(timeout=60)
    assert p.returncode != 0


# ── ④ 장치용 자가시험 ──
def test_selftest_passes_on_cpython_with_independent_known_answers():
    ok, n = ecu_selftest.run(out=lambda *a: None)
    assert ok == n and n >= 30


def test_selftest_catches_a_broken_mac_implementation(monkeypatch):
    lines = []
    monkeypatch.setattr(ecu_secoc, "_mac", lambda key, cid, payload, ctr: b"\x00" * ecu_secoc.MAC_LEN)
    ok, n = ecu_selftest.run(out=lines.append)
    assert ok < n and any("secoc frame" in x for x in lines)


def test_selftest_catches_a_broken_safety_limit(monkeypatch):
    lines = []
    monkeypatch.setattr(ecu_safety.Limits, "__init__", lambda self, **kw: (_ for _ in ()).throw(RuntimeError("broken")))
    with pytest.raises(RuntimeError):
        ecu_selftest.run(out=lines.append)


def test_wokwi_upload_set_is_documented_and_complete():
    """장치에 올릴 파일 목록: 자가시험이 import 하는 모듈이 전부 firmware/rtu_py 안에 있다."""
    tree = ast.parse((FW / "ecu_selftest.py").read_text(encoding="utf-8"))
    mods = {n.names[0].name for n in ast.walk(tree) if isinstance(n, ast.Import)} | {n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
    local = {m for m in mods if (FW / f"{m}.py").exists()}
    assert local == {"ecu_safety", "ecu_secoc", "sign"}
