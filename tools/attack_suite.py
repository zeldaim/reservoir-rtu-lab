#!/usr/bin/env python3
"""공격 시나리오 한곳에서 돌리기 - 흩어진 공격 실행기를 시나리오 매트릭스(S1~S8) · ATT&CK for ICS 번호로 묶는 얇은 앞단.

공격 코드는 새로 쓰지 않는다. 각 실행기를 그대로 부르고, 결과를 같은 모양의 표 하나로 모은다.
  fieldbus   fieldbus/attack.py           프로세스 안 시뮬레이션 (도커 불필요, CI 에서 돈다)
  rtu        testbed/scenarios/run_scenarios.py   도커 시험망 (RTU · 서버 · 방화벽 · IDS)
  sidecar    testbed/scenarios/run_sidecar.py     도커 시험망 (Modbus 보안 사이드카)
  plant      testbed/scenarios/run_plant.py       도커 시험망 (정수장 에뮬레이터 · 약품 과투입)
  plc        testbed/scenarios/run_plc.py         도커 시험망 (OpenPLC)

  python tools/attack_suite.py list                          시나리오 목록
  python tools/attack_suite.py run                           fieldbus 를 돌리고, 도커 묶음은 저장된 최근 결과(docs/data/testbed_*.json)를 읽는다
  python tools/attack_suite.py run --only F11 F12            고른 것만 (fieldbus ID)
  python tools/attack_suite.py run --docker rtu plc          도커 묶음을 실제로 다시 돌린다 (시험망을 새로 띄운다, 수 분)
  python tools/attack_suite.py run --save                    결과를 docs/data/attack_suite.json 에 쓴다
종료 코드: 기대와 다른 결과가 하나라도 있으면 1.

'기대'는 방어가 이긴다는 뜻이 아니다. 알려진 한계(공격이 통하는 경우)도 '통한다'를 기대값으로 고정한다 - 한계가 몰래 바뀌면 알 수 있게.
대상은 이 저장소의 시뮬레이션 · 도커 시험망뿐이다.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

# ── fieldbus: (ID, 매트릭스, ATT&CK, 시나리오, 인증, 키 방식, 설명, 판정 종류, 기대 함수) ──
# 판정 종류: 차단 = 거짓 값 · 명령이 반영되지 않음 / 탐지 = 반영됐지만 경보가 남 / 안전정지 = 펌프가 안전 쪽으로 멈춤 / 한계 = 통하고 못 막음(알려진 한계)
FIELDBUS = [
    ("F01", "S1", "T0856", "spoof_level", False, "shared", "수위 프레임 위조 (인증 없음)", "탐지",
     lambda r: r["gateway_polluted"] and r["alerts"] == ["CAN_PERIOD_ANOMALY"]),
    ("F02", "S3", "T0856", "spoof_level", True, "shared", "수위 프레임 위조 (메시지 인증)", "차단",
     lambda r: not r["gateway_polluted"] and r["alerts"] == ["CAN_AUTH_FAIL"]),
    ("F03", "S3", "T0855", "spoof_valve", False, "shared", "밸브 · 펌프 명령 위조 (인증 없음)", "한계",
     lambda r: r["actuator_obeyed"] and r["alerts"] == []),
    ("F04", "S3", "T0855", "spoof_valve", True, "shared", "밸브 · 펌프 명령 위조 (메시지 인증)", "차단",
     lambda r: not r["actuator_obeyed"] and r["alerts"] == ["CAN_AUTH_FAIL"]),
    ("F05", "S4", "T0830", "replay_level", False, "shared", "녹화 프레임 재전송 (인증 없음)", "탐지",
     lambda r: r["alerts"] == ["CAN_PERIOD_ANOMALY"]),
    ("F06", "S4", "T0830", "replay_level", True, "shared", "녹화 프레임 재전송 (메시지 인증)", "차단",
     lambda r: r["alerts"] == ["CAN_REPLAY"] and r["gateway_rejected"] == 3),
    ("F07", "S6", "T0814", "flood", True, "shared", "모르는 ID 로 프레임 폭주", "탐지",
     lambda r: {"CAN_FLOOD", "CAN_ID_UNKNOWN"} <= set(r["alerts"])),
    ("F08", "S3", "T0855", "unknown_id", True, "shared", "목록에 없는 ID (진단 요청 흉내)", "탐지",
     lambda r: r["alerts"] == ["CAN_ID_UNKNOWN"]),
    ("F09", "S3", "T0856", "spoof_level", True, "shared+insider", "키를 가진 내부자의 수위 위조 (공유키)", "한계",
     lambda r: r["gateway_polluted"] and "CAN_REPLAY" in r["alerts"]),
    ("F10", "S6", "T0814", "busoff", True, "shared", "버스오프: 센서 ECU 를 버스에서 떨어뜨림", "안전정지",
     lambda r: r["victim_bus_off"] and "CAN_BUS_ERROR" in r["alerts"] and not r["pump_allowed"]),
    ("F11", "S1", "T0856", "busoff_masquerade", False, "shared", "버스오프 뒤 센서 사칭 + 천천히 낮춤 (인증 없음)", "탐지",
     lambda r: r["gateway_polluted"] and r["alerts"] == ["CAN_BUS_ERROR"] and r["mass_balance_alerts"] >= 1),
    ("F12", "S3", "T0856", "busoff_masquerade", True, "per_ecu", "버스오프 뒤 센서 사칭 (ECU 별 키)", "차단",
     lambda r: not r["gateway_polluted"] and "CAN_AUTH_FAIL" in r["alerts"] and not r["pump_allowed"]),
    ("F13", "S1", "T0856", "drift_insider", True, "per_ecu", "털린 센서 ECU 가 자기 키로 수위를 천천히 낮춤", "탐지",
     lambda r: r["gateway_polluted"] and r["alerts"] == [] and r["mass_balance_alerts"] >= 1),
    ("F14", "S3", "T0855", "insider_cmd", True, "shared", "털린 센서 ECU 가 명령 위조 (공유키)", "한계",
     lambda r: r["actuator_obeyed"]),
    ("F15", "S3", "T0855", "insider_cmd", True, "per_ecu", "털린 센서 ECU 가 명령 위조 (ECU 별 키)", "차단",
     lambda r: not r["actuator_obeyed"] and r["alerts"] == ["CAN_AUTH_FAIL"]),
]

# ── 도커 묶음: 실행기 · 결과 파일 · 단계 -> (매트릭스, ATT&CK) (작성자 판단, 단계 이름은 결과 파일에서 읽는다) ──
DOCKER = {
    "rtu": ("testbed/scenarios/run_scenarios.py", "docs/data/testbed_scenarios.json", "results", "step",
            {"1": ("S2", "T0846"), "2": ("S2", "T0836"), "3·4": ("S2", "T0855"), "C1": ("S1", "T0856"), "P": ("S2", "T0801"),
             "7": ("S8", "T0855"), "T": ("S2", "T0836"), "I": ("S2", "T0836"), "F1": ("S1", "T0856"), "F2": ("S6", "T0814"),
             "E1": ("S2", "T0886"), "E2": ("S4", "T0830"), "E3": ("S5", "T0839"), "E4": ("S7", "T0862")}),
    "sidecar": ("testbed/scenarios/run_sidecar.py", "docs/data/testbed_sidecar.json", "steps", "id",
                {"SC2": ("S2", "T0846"), "SC3": ("S2", "T0855"), "SC4": ("S2", "T0836"), "SC6": ("S2", "T0855")}),
    "plant": ("testbed/scenarios/run_plant.py", "docs/data/testbed_plant.json", "steps", "id",
              {"PL2": ("S2", "T0846"), "PL3": ("S2", "T0836"), "PL4": ("S2", "T0836"), "PL6": ("S2", "T0836")}),
    "plc": ("testbed/scenarios/run_plc.py", "docs/data/testbed_plc.json", "results", "step",
            {"2": ("S2", "T0846"), "3": ("S8", "T0855"), "4": ("S2", "T0836"), "5": ("S8", "T0855"), "6": ("S1", "T0856"), "7": ("S2", "T0883")}),
}


def _fieldbus_args(auth: bool, keying: str) -> dict:
    if keying == "shared+insider":
        return {"auth": auth, "key_known": True}
    return {"auth": auth, "keying": keying} if auth else {"auth": False}


def run_fieldbus(only: set[str] | None = None) -> list[dict]:
    from fieldbus import attack
    rows = []
    for fid, s, tech, name, auth, keying, desc, kind, expect in FIELDBUS:
        if only and fid not in only:
            continue
        t0 = time.perf_counter()
        r = attack.run(name, **_fieldbus_args(auth, keying))
        rows.append({"id": fid, "group": "fieldbus", "matrix": s, "attack_ics": tech, "name": desc,
                     "defense": ("인증 없음" if not auth else {"shared": "공유키", "per_ecu": "ECU 별 키", "shared+insider": "공유키(내부자)"}[keying]),
                     "verdict": kind, "as_expected": bool(expect(r)), "seconds": round(time.perf_counter() - t0, 2),
                     "evidence": {k: r[k] for k in ("alerts", "field_reports", "gateway_polluted", "actuator_obeyed", "pump_allowed",
                                                     "victim_bus_off", "mass_balance_alerts") if k in r}})
    return rows


def run_docker(group: str, rerun: bool) -> list[dict]:
    runner, result, key, idkey, mapping = DOCKER[group]
    if rerun:
        subprocess.run([sys.executable, str(ROOT / runner)], cwd=ROOT, check=False)
    path = ROOT / result
    if not path.exists():
        return [{"id": f"{group}:-", "group": group, "name": f"결과 파일 없음 ({result}) - --docker {group} 로 돌릴 것", "as_expected": False}]
    data = json.loads(path.read_text(encoding="utf-8"))
    when = data.get("measured_at") or data.get("when")
    rows = []
    for st in data.get(key, []):
        sid = str(st.get(idkey))
        m, tech = mapping.get(sid, ("-", "-"))
        rows.append({"id": f"{group}:{sid}", "group": group, "matrix": m, "attack_ics": tech, "name": st.get("name", ""),
                     "verdict": "통과" if st.get("passed") else "실패", "as_expected": bool(st.get("passed")),
                     "source": "rerun" if rerun else f"saved {when}"})
    return rows


def table(rows: list[dict]) -> str:
    out = ["| ID | 매트릭스 | ATT&CK | 시나리오 | 방어 설정 | 결과 | 기대대로 |", "|---|---|---|---|---|---|---|"]
    for r in rows:
        out.append(f"| {r['id']} | {r.get('matrix', '-')} | {r.get('attack_ics', '-')} | {r['name']} | {r.get('defense', r.get('source', '-'))} | "
                   f"{r.get('verdict', '-')} | {'예' if r['as_expected'] else '**아니오**'} |")
    return "\n".join(out)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list")
    r = sub.add_parser("run")
    r.add_argument("--only", nargs="+", help="fieldbus ID (F01 ...) 만")
    r.add_argument("--docker", nargs="*", choices=sorted(DOCKER), help="이 도커 묶음은 실제로 다시 돌린다 (이름 없이 주면 전부)")
    r.add_argument("--no-saved", action="store_true", help="저장된 도커 결과를 읽지 않는다 (fieldbus 만)")
    r.add_argument("--save", action="store_true", help="docs/data/attack_suite.json 에 쓴다")
    a = ap.parse_args(argv)
    if a.cmd == "list":
        for fid, s, tech, name, auth, keying, desc, kind, _ in FIELDBUS:
            print(f"{fid}  {s}  {tech}  fieldbus  {desc}  -> 기대: {kind}")
        for g, (runner, result, *_rest) in DOCKER.items():
            print(f"{g:<8} 도커  {runner}  (결과 {result})")
        return 0
    rows = run_fieldbus(set(a.only) if a.only else None)
    rerun = set(DOCKER) if a.docker == [] else set(a.docker or [])
    if not a.only:
        for g in DOCKER:
            if g in rerun or not a.no_saved:
                rows += run_docker(g, g in rerun)
    print(table(rows))
    bad = [x["id"] for x in rows if not x["as_expected"]]
    by = {}
    for x in rows:
        by[x.get("verdict", "-")] = by.get(x.get("verdict", "-"), 0) + 1
    print(f"\n{len(rows)}개 · 기대와 다름 {len(bad)}개 {bad if bad else ''} · 결과별 {by}")
    if a.save:
        out = ROOT / "docs" / "data" / "attack_suite.json"
        out.write_text(json.dumps({"measured_at": time.strftime("%Y-%m-%d %H:%M:%S"), "total": len(rows), "not_as_expected": bad,
                                   "rows": rows}, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
        print(f"-> {out.relative_to(ROOT)}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
