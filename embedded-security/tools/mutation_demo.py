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

# 동등 뮤턴트: 소스를 바꿔도 출력이 같다(관측 가능한 차이 없음). 벡터로 잡을 수 없는 게 정상이라 못 잡아도 실패로 치지 않는다.
EQUIVALENT = {
    8: "하한이 없어도 amps > current_max_a 가 먼저라 음수 전류는 어차피 트립하지 않는다",
    11: "상태가 0 으로 초기화되고 stale 은 now_ms > stale_ms 일 때만 보므로, 한 번도 안 온 센서도 같은 결과가 된다",
}

MUTANTS = [
    ("src/ecu_safety.c", "amps > l->current_max_a &&", "amps >= l->current_max_a &&", "과전류 경계: 14.3A 를 트립으로 오판 (> 를 >= 로)"),
    ("src/ecu_safety.c", "(now_ms - s->seen_t[i]) > l->stale_ms", "(now_ms - s->seen_t[i]) >= l->stale_ms", "센서 프레임 끊김 경계 (> 를 >= 로)"),
    ("src/frame_validator.c", "d <= FV_MAX_JUMP", "d < FV_MAX_JUMP", "카운터 점프 1000 을 재전송으로 오판 (<= 를 < 로)"),
    ("src/frame_validator.c", "if (data_len > FV_MAX_FRAME) return ECU_ERR_TOO_LONG;", "if (data_len > FV_MAX_FRAME + 1) return ECU_ERR_TOO_LONG;", "프레임 길이 한계 +1 (65바이트를 통과시킴)"),
    ("src/sensor_guard.c", "iabs(level - g->last_level) >= c->jump_latch_cm", "iabs(level - g->last_level) > c->jump_latch_cm", "정확히 100cm 급변을 놓침 (>= 를 > 로)"),
    ("src/sensor_guard.c", "g->motor_last - motor_c >= c->motor_drop_c", "g->motor_last - motor_c > c->motor_drop_c", "정확히 40도 급냉 위조를 놓침 (>= 를 > 로)"),
    ("src/sensor_guard.c", "motor_c >= c->motor_hot_c", "motor_c > c->motor_hot_c", "모터 70도 인터락이 늦게 걸림 (>= 를 > 로)"),
    # --- 2차 추가 (비교 연산자 외 결함: 하한 · 정수 wrap · 시각 역행 · 초기 상태 · 해제 조건) ---
    ("src/ecu_safety.c", "amps > l->current_max_a && l->current_range[0] <= amps &&", "amps > l->current_max_a &&", "전류 유효 하한 제거 (음수 전류 허용). 과전류는 amps > max 를 먼저 보므로 동등 뮤턴트일 수 있다"),
    ("src/frame_validator.c", "uint16_t d = (uint16_t)(ctr - rx->last[can_id]);", "int d = (int)ctr - (int)rx->last[can_id];", "카운터 16비트 wrap 처리 오류 (65535 -> 0 을 재전송으로 오판)"),
    ("src/sensor_guard.c", "g->last_level >= 0 && now_ms > g->last_level_at", "g->last_level >= 0 && now_ms >= g->last_level_at", "같은 시각 두 샘플(dt=0)도 속도 검사 -> 0 으로 나누기 (시각 가드 > 를 >= 로). 시각 역행을 거부하는 코드는 이 소스에 없다"),
    ("src/ecu_safety.c", "if (!s->seen_has[i] || (now_ms - s->seen_t[i]) > l->stale_ms) stale = 1;", "if ((now_ms - s->seen_t[i]) > l->stale_ms) stale = 1;", "한 번도 프레임이 안 온 센서를 끊김으로 안 봄 (초기 상태 우회)"),
    ("src/sensor_guard.c", "g->interlock && motor_c <= c->motor_reset_c", "g->interlock && motor_c < c->motor_hot_c", "인터락 해제 조건 완화 (60도 이하 -> 70도 미만, 히스테리시스 소멸)"),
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
        if not bad and a.pick in EQUIVALENT:
            print(f"\n=> 동등 뮤턴트라 못 잡는 게 정상: {EQUIVALENT[a.pick]}")
            return 0
        print("\n=> 공통 벡터가 고장을 잡았다." if bad else "\n=> 못 잡았다: 벡터가 약하다 (벡터를 보강해야 한다)")
        return 0 if bad else 1


if __name__ == "__main__":
    sys.exit(main())
