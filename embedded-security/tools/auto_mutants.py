#!/usr/bin/env python3
"""자동 뮤테이션 (12-13, 외부 검증 3-2) - 사람이 고른 뮤턴트(tests/mutants.py 12개)와 별개로, 안전 C 소스의 연산자를 기계적으로 하나씩 바꿔
공통 벡터가 몇 개를 잡는지 센다. 리눅스/WSL 에서 gcc 로 돈다 (CI 에서는 돌리지 않는다 - 수백 번 컴파일).

  python3 embedded-security/tools/auto_mutants.py [--json 결과.json]

바꾸는 것 (한 번에 한 곳): 비교 < <= > >= == != 를 경계 쪽으로 (< <-> <=, > <-> >=, == <-> !=), 논리 && <-> ||.
대상: src/sensor_guard.c · src/ecu_safety.c · src/frame_validator.c 의 함수 본문 (주석 · 문자열 · #include 줄은 건드리지 않는다).
판정: 컴파일 실패 = 제외(무효), 벡터 출력이 하나라도 다르거나 죽거나 시간 초과, 또는 C 단위시험(tests/test_*.c)이 실패 = 잡음(killed),
      전부 같음 = 살아남음(survived). 실행 파일은 ASan · UBSan 으로 빌드한다 (CI 의 sanitize 빌드와 같은 조건 - 범위 밖 읽기 · 쓰기를 잡는다).
살아남은 뮤턴트는 '벡터가 못 보는 자리' 이거나 '동등 뮤턴트(출력이 바뀔 수 없음)' 다. 어느 쪽인지는 사람이 읽어서 판단한다 - 이 도구는 판단하지 않는다.
한계: 연산자 종류가 적다 (산술 · 상수 · 문장 삭제는 안 바꾼다). 점수는 이 연산자 집합에 대한 것이다.
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ES = Path(__file__).resolve().parents[1]
FILES = ["src/sensor_guard.c", "src/ecu_safety.c", "src/frame_validator.c"]
SWAP = {"<": "<=", "<=": "<", ">": ">=", ">=": ">", "==": "!=", "!=": "==", "&&": "||", "||": "&&"}
TOKEN = re.compile(r"<=|>=|==|!=|&&|\|\||<<|>>|->|<|>")


def code_spans(text: str):
    """주석 · 문자열 · 문자 상수 · 전처리 줄을 뺀 (시작, 끝) 구간들."""
    spans, i, n, start = [], 0, len(text), 0
    while i < n:
        if text.startswith("/*", i):
            spans.append((start, i)); i = text.index("*/", i) + 2; start = i
        elif text.startswith("//", i):
            spans.append((start, i)); i = text.find("\n", i); i = n if i < 0 else i; start = i
        elif text[i] in "\"'":
            q = text[i]; spans.append((start, i)); i += 1
            while text[i] != q:
                i += 2 if text[i] == "\\" else 1
            i += 1; start = i
        elif text[i] == "#" and (i == 0 or text[i - 1] == "\n"):
            spans.append((start, i)); i = text.find("\n", i); i = n if i < 0 else i; start = i
        else:
            i += 1
    spans.append((start, n))
    return [(a, b) for a, b in spans if b > a]


def sites(text: str):
    out = []
    for a, b in code_spans(text):
        for m in TOKEN.finditer(text, a, b):
            tok = m.group(0)
            if tok in SWAP:
                out.append((m.start(), tok))
    return out


SAN = ["-fsanitize=address,undefined", "-fno-sanitize-recover=undefined", "-fno-omit-frame-pointer"]


def _gcc(src_dir: Path, main_c: Path, exe: Path) -> bool:
    srcs = [str(p) for p in sorted((src_dir / "src").glob("*.c"))] + [str(main_c)]
    r = subprocess.run(["gcc", "-O1", "-std=c99", *SAN, "-I", str(src_dir / "include"), "-I", str(src_dir / "tests"), *srcs, "-lm", "-o", str(exe)],
                       capture_output=True, text=True)
    return r.returncode == 0


def build(src_dir: Path, exe: Path) -> bool:
    return _gcc(src_dir, src_dir / "tools" / "ecu_runner.c", exe)


def unit_tests_fail(src_dir: Path, work: Path) -> bool:
    """C 단위시험 중 하나라도 빌드 실패 · 실패 · 시간 초과면 True."""
    for t in sorted((src_dir / "tests").glob("test_*.c")):
        exe = work / t.stem
        if not _gcc(src_dir, t, exe):
            return True
        try:
            if subprocess.run([str(exe)], capture_output=True, timeout=30).returncode != 0:
                return True
        except subprocess.TimeoutExpired:
            return True
    return False


def load_vectors():
    vs = []
    for fn in sorted((ES / "vectors").glob("*.json")):
        vs.extend(json.loads(fn.read_text(encoding="utf-8")))
    return vs


def kills(exe: Path, vectors) -> bool:
    for v in vectors:
        try:
            r = subprocess.run([str(exe)], input="\n".join(v["commands"]) + "\n", capture_output=True, text=True, errors="replace", timeout=20)
        except subprocess.TimeoutExpired:
            return True
        if r.returncode != 0 or r.stdout.splitlines() != v["expect"]:
            return True
    return False


def line_of(text: str, pos: int) -> tuple[int, str]:
    ln = text.count("\n", 0, pos) + 1
    return ln, text.splitlines()[ln - 1].strip()


def main(argv) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--json")
    a = ap.parse_args(argv)
    if not shutil.which("gcc"):
        print("gcc 가 없다 (리눅스/WSL 에서 실행)"); return 2
    vectors = load_vectors()
    work = Path(tempfile.mkdtemp(prefix="automut-"))
    tree = work / "es"
    shutil.copytree(ES / "src", tree / "src"); shutil.copytree(ES / "include", tree / "include")
    (tree / "tools").mkdir(); shutil.copy(ES / "tools" / "ecu_runner.c", tree / "tools")
    shutil.copytree(ES / "tests", tree / "tests", ignore=shutil.ignore_patterns("*.py", "__pycache__"))
    exe = work / "runner"
    assert build(tree, exe) and not kills(exe, vectors), "원본이 빌드되지 않거나 벡터와 다르다"
    assert not unit_tests_fail(tree, work), "원본에서 C 단위시험이 실패한다"
    results = []
    for rel in FILES:
        orig = (ES / rel).read_text(encoding="utf-8")
        for pos, tok in sites(orig):
            new = SWAP[tok]
            (tree / rel).write_text(orig[:pos] + new + orig[pos + len(tok):], encoding="utf-8")
            ln, src = line_of(orig, pos)
            if not build(tree, exe):
                status = "invalid"
            else:
                status = "killed" if kills(exe, vectors) or unit_tests_fail(tree, work) else "survived"
            results.append({"file": rel, "line": ln, "from": tok, "to": new, "status": status, "source": src})
            print(f"{status:8s} {rel}:{ln} {tok} -> {new}   {src[:90]}", flush=True)
        (tree / rel).write_text(orig, encoding="utf-8")
    valid = [r for r in results if r["status"] != "invalid"]
    killed = sum(r["status"] == "killed" for r in valid)
    print(f"\n뮤턴트 {len(results)}개 (컴파일 실패 {len(results) - len(valid)}개 제외) 중 {killed}/{len(valid)} 검출 = {100 * killed / max(1, len(valid)):.1f}%")
    if a.json:
        Path(a.json).write_text(json.dumps({"vectors": len(vectors), "total": len(results), "valid": len(valid), "killed": killed,
                                            "mutants": results}, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    shutil.rmtree(work, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
