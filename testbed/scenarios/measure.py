#!/usr/bin/env python3
"""반복 측정 (2026-12-08 2차): 시나리오 S1~S6 를 라운드마다 새 테스트베드에서 다시 돌려 탐지율 · 오탐률 · 탐지 시간 · 복구 시간을 잰다.

  python testbed/scenarios/measure.py --rounds 5 --soak 120

라운드 = docker compose down -v → up (서버 DB · 센서 상태 초기화 - 10분 중복 제거가 다음 라운드 탐지를 가리지 않게)
        → 정상 운전 soak 초 동안 공격 없이 둔다 (이 동안 나온 탐지는 전부 오탐)
        → S1(C1) · S2(P) · S3(2) · S4(I) · S5/S6(F2) 실행 (run_scenarios.py 의 함수 그대로, 증거 묶음은 라운드마다 덮어씀)
결과: docs/data/measure_rounds.json (라운드별 원자료) · docs/data/measure_summary.md (표)

정직한 한계: 같은 컴퓨터 · 같은 도커 망 · 같은 공격 도구라 라운드 사이 차이는 작다. '탐지율 5/5'는 이 조건에서 재현된다는 뜻이지
다른 공격 변형에 대한 탐지율이 아니다. 오탐률은 soak 시간 동안의 정상 운전(합성 수요 · 잡음)에 대한 것이다.
"""
from __future__ import annotations

import argparse
import json
import statistics
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import evidence  # noqa: E402
import run_scenarios as rs  # noqa: E402

ROOT = rs.ROOT
PLAN = [("S1", "c1_spoof", "PROCESS_MODEL_MISMATCH"), ("S2", "p_polling", "MODBUS_UNKNOWN_POLLER"),
        ("S3", "s2_register_tamper", "MODBUS_UNAUTH_WRITE"), ("S4", "i_injection", "MODBUS_INJECTION"),
        ("S5", "c_comm", "COMM_DEGRADED"), ("S6", "c_comm", "RTU_COMM_LOSS")]


def fresh() -> None:
    h = (time.gmtime().tm_hour + 9) % 24
    env = {**__import__("os").environ, "OP_HOURS": "13-23" if h < 12 else "1-11"}
    rs.sh([*rs.COMPOSE, "down", "-v"], timeout=180)
    r = subprocess.run([*rs.COMPOSE, "up", "-d"], env=env, capture_output=True, text=True, timeout=600)
    if r.returncode:
        sys.exit("테스트베드를 못 띄웠다:\n" + r.stderr[-800:])
    ok, _ = rs.wait(lambda: (rs.hmi().get("scada") is not None) or None, 120, 1.0)
    if not ok:
        sys.exit("SCADA 가 RTU 를 못 읽는다")


def one_round(n: int, soak: int) -> dict:
    fresh()
    rs.REC = evidence.Recorder(rs.sh, rs.api, rs.hmi, rs.rtu_local_read, rs.SITE)
    rs.S3_PENDING = None
    t_soak = time.time()
    time.sleep(soak)
    fps = [{"kind": d["kind"], "detail": d.get("detail")} for d in rs.detections(t_soak)]
    steps, done = {}, set()
    for sid, fn, _kind in PLAN:
        if fn not in done:
            steps[fn] = getattr(rs, fn)()
            done.add(fn)
            if fn == "s2_register_tamper":                      # S3 증거는 7단계(안전 모드 확인)가 닫는다
                steps["s7_failsafe"] = rs.s7_failsafe()
    rows = {}
    for rec in rs.REC.done:
        kind = next(k for s, _f, k in PLAN if s == rec["id"])
        hit = [d for d in rec["detections"] if d["kind"] == kind]
        resp = [r for r in rec["responses"] if r["action"] in ("BLOCK_SOURCE", "SAFE_MODE", "BLOCK_SKIPPED")]
        rows[rec["id"]] = {"passed": rec["passed"], "detected": bool(hit), "detect_s": hit[0]["after_s"] if hit else None,
                           "response_s": resp[0]["after_s"] if resp else None, "recovery_s": rec["recovery"]["after_s"],
                           "other_kinds": sorted({d["kind"] for d in rec["detections"]} - {kind})}
    # S6 탐지는 복구 뒤 도착하므로 시나리오 기록 안에 있으면 탐지로 친다 (detect_s 는 단절 시작부터)
    rs.release()
    return {"round": n, "soak_s": soak, "false_positives": fps, "scenarios": rows}


def summarize(rounds: list[dict]) -> str:
    n = len(rounds)
    soak_h = sum(r["soak_s"] for r in rounds) / 3600
    fp = sum(len(r["false_positives"]) for r in rounds)
    lines = ["# 반복 측정 요약 (자동 생성 - testbed/scenarios/measure.py)", "",
             f"라운드 {n}회, 라운드마다 테스트베드를 새로 띄움. 측정 {time.strftime('%Y-%m-%d %H:%M')}.", "",
             f"**오탐**: 정상 운전 {soak_h * 60:.0f}분(라운드당 {rounds[0]['soak_s']}초) 동안 탐지 {fp}건"
             + (f" - {', '.join(sorted({f['kind'] for r in rounds for f in r['false_positives']}))}" if fp else ""), "",
             "| 시나리오 | 통과 | 탐지율 | 탐지 시간 중앙값(초) | 최대 | 대응 시간 중앙값(초) | 복구 시간 중앙값(초) | 함께 나온 다른 탐지 |",
             "|---|---|---|---|---|---|---|---|"]

    def med(xs):
        xs = [x for x in xs if x is not None]
        return f"{statistics.median(xs):.2f}" if xs else "-"

    def mx(xs):
        xs = [x for x in xs if x is not None]
        return f"{max(xs):.2f}" if xs else "-"
    for sid, _fn, kind in PLAN:
        rows = [r["scenarios"].get(sid) or {} for r in rounds]
        det = sum(bool(x.get("detected")) for x in rows)
        others = sorted({k for x in rows for k in x.get("other_kinds", [])})
        lines.append(f"| {sid} `{kind}` | {sum(bool(x.get('passed')) for x in rows)}/{n} | {det}/{n} | {med([x.get('detect_s') for x in rows])} "
                     f"| {mx([x.get('detect_s') for x in rows])} | {med([x.get('response_s') for x in rows])} "
                     f"| {med([x.get('recovery_s') for x in rows])} | {', '.join(others) or '-'} |")
    lines += ["", "시간은 시나리오 시작(공격 · 고장 주입 직전)부터 잰 값이다. 복구 시간에는 운전원 조치를 흉내 낸 스크립트 대기(수 초)가 들어 있다.",
              "S6 의 탐지(RTU_COMM_LOSS)는 RTU 가 보내는 보고라서 링크가 복구된 뒤 도착한다 - 단절 '탐지'는 S5 와 같은 COMM_DEGRADED 가 먼저 한다."]
    return "\n".join(lines) + "\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rounds", type=int, default=5)
    ap.add_argument("--soak", type=int, default=120)
    a = ap.parse_args()
    rounds = []
    for i in range(1, a.rounds + 1):
        print(f"── 라운드 {i}/{a.rounds}", flush=True)
        rounds.append(one_round(i, a.soak))
        (ROOT / "docs" / "data" / "measure_rounds.json").write_text(json.dumps(rounds, ensure_ascii=False, indent=1), encoding="utf-8")
    md = summarize(rounds)
    (ROOT / "docs" / "data" / "measure_summary.md").write_text(md, encoding="utf-8")
    print(md)
    rs.sh([*rs.COMPOSE, "down", "-v"], timeout=180)


if __name__ == "__main__":
    main()
