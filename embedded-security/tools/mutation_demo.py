#!/usr/bin/env python3
"""시연용: C 소스의 비교 연산자 한 글자를 일부러 바꿔 빌드하고, 공통 벡터가 그것을 잡아내는 모습을 보여 준다 (리눅스/WSL, cmake · gcc 필요).

  python embedded-security/tools/mutation_demo.py                # 기본: 과전류 경계 (> -> >=)
  python embedded-security/tools/mutation_demo.py --list         # 고장 낼 수 있는 곳 목록
  python embedded-security/tools/mutation_demo.py --pick 3       # 목록의 3번

원본 소스는 건드리지 않는다 (임시 폴더에 복사해서 고친다). 정상 C 는 같은 벡터에서 전부 통과하는 것을 먼저 보여 준다.
"""
import argparse
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ES = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ES / "tests"))

MUTANTS = [
    ("src/ecu_safety.c", "amps > l->current_max_a &&", "amps >= l->current_max_a &&", "과전류 경계: 14.3A 를 트립으로 오판 (> 를 >= 로)"),
    ("src/ecu_safety.c", "(now_ms - s->seen_t[i]) > l->stale_ms", "(now_ms - s->seen_t[i]) >= l->stale_ms", "센서 프레임 끊김 경계 (> 를 >= 로)"),
    ("src/frame_validator.c", "d <= FV_MAX_JUMP", "d < FV_MAX_JUMP", "카운터 점프 1000 을 재전송으로 오판 (<= 를 < 로)"),
    ("src/frame_validator.c", "if (data_len > FV_MAX_FRAME) return ECU_ERR_TOO_LONG;", "if (data_len > FV_MAX_FRAME + 1) return ECU_ERR_TOO_LONG;", "프레임 길이 한계 +1 (65바이트를 통과시킴)"),
    ("src/sensor_guard.c", "iabs(level - g->last_level) >= c->jump_latch_cm", "iabs(level - g->last_level) > c->jump_latch_cm", "정확히 100cm 급변을 놓침 (>= 를 > 로)"),
    ("src/sensor_guard.c", "g->motor_last - motor_c >= c->motor_drop_c", "g->motor_last - motor_c > c->motor_drop_c", "정확히 40도 급냉 위조를 놓침 (>= 를 > 로)"),
    ("src/sensor_guard.c", "motor_c >= c->motor_hot_c", "motor_c > c->motor_hot_c", "모터 70도 인터락이 늦게 걸림 (>= 를 > 로)"),
]


def build(src: Path, dst: Path) -> Path:
    for cmd in (["cmake", "-S", str(src), "-B", str(dst), "-DCMAKE_BUILD_TYPE=Debug", "-DECU_WERROR=OFF"], ["cmake", "--build", str(dst), "-j4"]):
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode:
            sys.exit(r.stdout + r.stderr)
    return dst / "ecu_runner"


def check(runner: Path, vectors):
    bad = []
    for v in vectors:
        out = subprocess.run([str(runner)], input="\n".join(v["commands"]) + "\n", capture_output=True, text=True).stdout.splitlines()
        if out != v["expect"]:
            for i, (a, b) in enumerate(zip(out, v["expect"])):
                if a != b:
                    bad.append((v["name"], i, a, b))
                    break
            else:
                bad.append((v["name"], min(len(out), len(v["expect"])), "(줄 수가 다름)", ""))
    return bad


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--pick", type=int, default=1)
    a = ap.parse_args()
    if a.list:
        for i, m in enumerate(MUTANTS, 1):
            print(f"{i}. {m[0]}: {m[3]}")
        return 0
    if not (shutil.which("cmake") and (shutil.which("gcc") or shutil.which("clang") or shutil.which("cc"))):
        sys.exit("cmake 와 C 컴파일러가 필요하다 (리눅스/WSL)")
    rel, old, new, why = MUTANTS[a.pick - 1]
    vectors = [v for fn in ("normal", "sensor_spoof", "overflow", "malformed_frame") for v in json.loads((ES / "vectors" / f"{fn}.json").read_text(encoding="utf-8"))]
    with tempfile.TemporaryDirectory() as t:
        t = Path(t)
        print(f"공통 벡터 {len(vectors)}개 · 명령 {sum(len(v['commands']) for v in vectors)}줄")
        ok_runner = build(ES, t / "ok")
        bad = check(ok_runner, vectors)
        print(f"[정상 C]   불일치 {len(bad)}개  ->  {'전부 통과' if not bad else '??? 정상 C 가 실패'}")
        if bad:
            return 1
        src = t / "src_copy"
        shutil.copytree(ES, src, ignore=shutil.ignore_patterns("vectors", "verification", "__pycache__", "build*"))
        text = (src / rel).read_text(encoding="utf-8")
        assert old in text, "변형 대상 문장을 못 찾았다 (소스가 바뀌었나)"
        (src / rel).write_text(text.replace(old, new, 1), encoding="utf-8")
        print(f"\n일부러 고장 냄: {rel}\n  {old}\n  -> {new}\n  ({why})")
        bad = check(build(src, t / "mut"), vectors)
        print(f"[고장 낸 C] 불일치 {len(bad)}개 벡터")
        for name, i, got, want in bad[:6]:
            print(f"  - {name} (출력 {i}번째 줄)\n      C 출력 : {got}\n      기대   : {want}")
        if len(bad) > 6:
            print(f"  … 외 {len(bad) - 6}개")
        print("\n=> 공통 벡터가 고장을 잡았다." if bad else "\n=> 못 잡았다: 벡터가 약하다 (벡터를 보강해야 한다)")
        return 0 if bad else 1


if __name__ == "__main__":
    sys.exit(main())
