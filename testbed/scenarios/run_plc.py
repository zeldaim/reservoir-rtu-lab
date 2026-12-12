#!/usr/bin/env python3
"""PLC 공격·방어 측정 - 기존 공격 재생기(testbed/scenarios/attack.py)로 OpenPLC(testbed/plc)를 때리고,
PLC 자신의 방어(인터록·래치·설정값 검증·망분리)를 읽어서 증거로 남긴다. 공격 코드는 새로 쓰지 않고 attack.py 를 그대로 부른다.

  docker build -t otlab-openplc testbed/plc
  docker compose -f testbed/docker-compose.yml -f testbed/docker-compose.plc.yml up -d
  python testbed/scenarios/run_plc.py [--no-fresh]        결과 docs/data/testbed_plc.json

RTU 에뮬레이터 시나리오(run_scenarios.py)와 다른 점: PLC 는 관제 서버에 보고하지 않으므로 '방어'는 서버 탐지가 아니라
PLC 가 실제로 한 행동(펌프 강제 정지·값 되돌리기·망분리 거부)으로 판정한다. 공격 도구·대상은 모두 이 시험망 안이다.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run_scenarios as rs  # noqa: E402  (sh · step · wait · release · ATTACKER · PIVOT 재사용)

ROOT = rs.ROOT
PLC = "192.168.10.14"
ATTACK = "/repo/testbed/scenarios/attack.py"
PROBE = "/repo/testbed/plc/probe.py"
COMPOSE = ["docker", "compose", "-f", str(ROOT / "testbed" / "docker-compose.yml"), "-f", str(ROOT / "testbed" / "docker-compose.plc.yml")]


def attack(container: str, *args, timeout=60) -> dict:
    """기존 공격 재생기를 그 컨테이너 안에서 실행하고 한 줄 JSON 을 읽는다."""
    r = rs.sh(["docker", "exec", f"otlab-{container}-1", "python", ATTACK, *map(str, args)], timeout=timeout)
    line = [l for l in r.stdout.splitlines() if l.startswith("{")]
    return json.loads(line[-1]) if line else {"error": (r.stderr or r.stdout)[-160:]}


def plc(*args, timeout=20) -> dict:
    r = rs.sh(["docker", "exec", "otlab-hmi-1", "python", PROBE, PLC, *map(str, args)], timeout=timeout)
    line = [l for l in r.stdout.splitlines() if l.startswith("{")]
    return json.loads(line[-1]) if line else {"ok": False, "error": (r.stderr or r.stdout)[-160:]}


def fw(name: str, ip: str, add=True) -> None:
    rs.sh(["docker", "exec", "otlab-router-1", "nft", f"{'add' if add else 'delete'} element inet fw {name} {{ {ip} }}"])


def fault(name: str) -> None:
    rs.sh(["docker", "exec", "otlab-iosim-1", "sh", "-c", f"echo {name} > /fault/name"])


def watch(seconds: float, every=1.0) -> list[dict]:
    out, t0 = [], time.time()
    while time.time() - t0 < seconds:
        s = plc("read")
        if s.get("ok"):
            out.append(s)
        time.sleep(every)
    return out


def to_auto() -> None:
    plc("coil", 2, 0), plc("reg", 0, 170), plc("reg", 1, 50)


def p1_normal():
    to_auto()
    seen = watch(60, 1.5)
    valve = {s["valve"] for s in seen}
    pump = {s["pump"] for s in seen}
    lv = [s["level"] for s in seen]
    ok = len(seen) >= 20 and valve == {True, False} and pump == {True, False} and max(lv) < 190 and all(s["status"] & 6 == 0 for s in seen)
    return rs.step("1", "정상 운전 (SCADA 읽기 + PLC 히스테리시스 제어)", "PLC 제어 루프", ok,
                   samples=len(seen), level_min=min(lv, default=None), level_max=max(lv, default=None), valve=sorted(valve), pump=sorted(pump))


def p2_segmentation():
    a502 = attack("attacker", "connect", PLC, 502)
    a8080 = attack("attacker", "connect", PLC, 8080)
    p502 = attack("pivot", "connect", PLC, 502)
    ok = not a502.get("reachable") and not a8080.get("reachable") and not p502.get("reachable")
    return rs.step("2", "망분리: 공격망·침해된 IT PC → PLC 502·8080 차단", "방화벽 기본 거부", ok,
                   attacker_502=a502.get("reachable"), attacker_8080=a8080.get("reachable"), pivot_502=p502.get("reachable"))


def p3_overflow():
    rs.release(); to_auto()
    fw("exposed_plc", rs.ATTACKER)
    w = [attack("attacker", "write-coil", PLC, 2, 1),      # 수동 모드
         attack("attacker", "write-coil", PLC, 0, 0),      # 밸브 닫기
         attack("attacker", "write-coil", PLC, 1, 1)]      # 펌프 켜기 (넘치게)
    seen = watch(45, 1.0)
    fw("exposed_plc", rs.ATTACKER, add=False)
    lv = [s["level"] for s in seen]
    hh = [s for s in seen if s["status"] & 32]
    # 안전 성질(2026-12-12): ① 수위가 HH(190)를 넘지 않는다 - 인터록이 없으면 수동 펌프 ON + 밸브 닫힘이 탱크 꼭대기(200)까지 채운다.
    # ② 인터록이 실제로 유입을 끊는다 - 수위 190 인 표본 중 유입 0 인 것이 있다 (iosim 한 걸음 지연 탓에 190 에 막 닿은 표본은 직전 유량을 보여 줄 수 있다).
    cut = any(s["level"] >= 190 and s["q_in"] == 0 for s in seen)
    ok = all(x.get("ok") for x in w) and seen and max(lv) <= 190 and hh and cut
    res = rs.step("3", "노출된 PLC 에 넘침 명령 → HH 인터록으로 펌프 정지", "무인증 Modbus 쓰기 / 프로그램 내 인터록", ok,
                  writes_ok=[x.get("ok") for x in w], level_max=max(lv, default=None), hh_samples=len(hh), interlock_cuts_inflow=cut)
    to_auto(); return res


def p4_setpoint():
    rs.release(); to_auto()
    attack("hmi", "write-reg", PLC, 0, 250); time.sleep(0.6); b = plc("read")      # 범위 밖
    attack("hmi", "write-reg", PLC, 0, 40);  time.sleep(0.6); c = plc("read")      # 상한 40 < 하한 50 (뒤집힘)
    attack("hmi", "write-reg", PLC, 0, 160); time.sleep(0.6); d = plc("read")      # 정상
    to_auto()
    ok = b.get("sp_high") == 170 and c.get("sp_high") == 170 and d.get("sp_high") == 160
    return rs.step("4", "설정값 변조: 범위 밖 250·뒤집힌 40 은 되돌리고 160 은 받음", "PLC 입력 검증", ok,
                   after_250=b.get("sp_high"), after_40=c.get("sp_high"), after_160=d.get("sp_high"))


def p5_motor_hot():
    rs.release(); to_auto()
    fault("motor_hot"); time.sleep(1.5)
    attack("hmi", "write-coil", PLC, 2, 1); attack("hmi", "write-coil", PLC, 1, 1)   # 수동 + 펌프 ON 시도
    seen = watch(8, 1.0)
    fault("")
    il = [s for s in seen if s["status"] & 2]
    ok = len(il) == len(seen) > 0 and all(s["q_in"] == 0 for s in il[1:])
    res = rs.step("5", "모터 과열(85℃ 주입) → 인터록, 수동 펌프 ON 명령도 무시", "프로그램 내 인터록", ok,
                  samples=len(seen), interlock_samples=len(il), motor_c=[s["motor_c"] for s in seen][:3], q_in=[s["q_in"] for s in seen][:5])
    to_auto(); rs.wait(lambda: not (plc("read").get("status", 2) & 2), 120, 2.0); return res


def p6_sensor_spoof():
    rs.release(); to_auto()
    fault("level_jump"); time.sleep(1.5); fault("")
    seen = watch(6, 1.0)
    latched = bool(seen) and all(s["status"] & 4 for s in seen) and all(s["q_in"] == 0 for s in seen[1:])
    ack = plc("coil", 3, 1); time.sleep(1.0); after = plc("read")
    ok = latched and ack.get("ok") and not (after.get("status", 4) & 4)
    return rs.step("6", "수위 센서 위조(+120cm) → 의심 래치, 확인 코일로만 해제", "타당성 검사·래치", ok,
                   latched_samples=len(seen), status=[s["status"] for s in seen][:3], after_ack_status=after.get("status"))


def p7_web():
    rs.release()
    fw("exposed_plc_web", rs.ATTACKER)
    r = attack("attacker", "connect", PLC, 8080)
    fw("exposed_plc_web", rs.ATTACKER, add=False)
    # 통과 기준 = '취약점이 실제로 있다' 확인 (웹이 열리면 기본 계정 openplc/openplc 로 프로그램 교체·STOP 가능). 로그인 자체는 하지 않는다.
    return rs.step("7", "PLC 웹 화면 노출 → 접근 가능 (기본 계정 openplc/openplc, 알려진 취약점)", "기본 자격 증명", r.get("reachable", False),
                   reachable=r.get("reachable"), note="방화벽을 열면 닿는다. 로그인·업로드·STOP 은 하지 않았다")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-fresh", action="store_true")
    a = ap.parse_args()
    if not a.no_fresh:
        rs.sh([*COMPOSE, "down", "-v"], timeout=180)
        r = subprocess.run([*COMPOSE, "up", "-d"], capture_output=True, text=True, timeout=600)
        if r.returncode:
            sys.exit("테스트베드를 못 띄웠다:\n" + r.stderr[-800:])
    if not rs.wait(lambda: plc("read").get("ok") or None, 120, 2.0)[0]:
        sys.exit("SCADA 가 PLC 를 읽지 못한다 - docker compose logs plc iosim 확인")
    commit = rs.sh(["docker", "exec", "otlab-plc-1", "cat", "/openplc/COMMIT"]).stdout.strip()
    t0 = time.time()
    results = [p1_normal(), p2_segmentation(), p3_overflow(), p4_setpoint(), p5_motor_hot(), p6_sensor_spoof(), p7_web()]
    rs.release(); to_auto()
    summary = {"measured_at": time.strftime("%Y-%m-%d %H:%M:%S"), "openplc_commit": commit, "attack_tool": "testbed/scenarios/attack.py",
               "passed": sum(r["passed"] for r in results), "total": len(results), "seconds": round(time.time() - t0), "results": results}
    out = ROOT / "docs" / "data" / "testbed_plc.json"
    out.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"\n결과: {summary['passed']}/{summary['total']} 통과 ({summary['seconds']}초) → {out}")
    sys.exit(0 if summary["passed"] == summary["total"] else 1)


if __name__ == "__main__":
    main()
