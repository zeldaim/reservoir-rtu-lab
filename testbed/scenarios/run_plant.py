#!/usr/bin/env python3
"""정수장 시나리오 - 정수장 에뮬레이터(센서 19개) 앞의 사이드카가 올즈마형 약품 과투입을 실제 망 · 방화벽 위에서 막는지 확인한다 (6단계).

  python testbed/scenarios/run_plant.py [--no-fresh]      (결과: docs/data/testbed_plant.json)
  기본은 새로 띄운다: docker compose -f docker-compose.yml -f docker-compose.plant.yml down -v -> up -d --build

PL1 정상 감시        정수장 화면이 사이드카를 거쳐 센서 19개를 읽고 정상으로 표시한다
PL2 방화벽 기본      공격자는 사이드카도 정수장 502 도 닿지 못한다
PL3 운전원 권한      운전원은 범위 안 설정값(pH 목표)을 쓸 수 있고, 범위 밖 값과 약품 덮어쓰기 레지스터는 거부된다
PL4 사이드카 개방    방화벽 오설정으로 공격자가 사이드카에 닿아도 읽기만 되고 석회 덮어쓰기는 거부된다, 공정은 변하지 않는다
PL5 지표             사이드카 /metrics 에 거부 이유(fc · addr · register_range)가 쌓인다
PL6 정수장 직접 개방  방화벽이 정수장 502 를 직접 열면 **사이드카를 우회**해서 석회 과투입이 되고 정수 pH 가 경보 수준으로 오른다 (알려진 한계 + 물리적 영향)
순서: PL6 은 공정을 실제로 망가뜨리므로 마지막에 두고, 끝나면 자동(65535)으로 되돌린다. 시간 배율 20 이라 PL6 은 약 1분 걸린다.
"""
import json
import re
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run_scenarios as rs  # noqa: E402

ROOT = rs.ROOT
COMPOSE = ["docker", "compose", "-f", str(ROOT / "testbed" / "docker-compose.yml"), "-f", str(ROOT / "testbed" / "docker-compose.plant.yml")]
PLANT, SIDECAR = "192.168.10.12", "192.168.10.13"
TOOL = "/repo/plant/attack_tool.py"
steps: list[dict] = []


def tool(container: str, *args, timeout=60) -> dict:
    r = rs.sh(["docker", "exec", f"otlab-{container}-1", "python", TOOL, *map(str, args)], timeout=timeout)
    line = [l for l in r.stdout.splitlines() if l.startswith("{")]
    return json.loads(line[-1]) if line else {"error": (r.stderr or r.stdout)[-200:]}


def plant_state() -> dict:
    import urllib.request
    try:
        return json.loads(urllib.request.urlopen("http://127.0.0.1:8110/state", timeout=10).read())
    except Exception:  # noqa: BLE001
        return {}


def metrics() -> dict:
    code = "import urllib.request;print(urllib.request.urlopen('http://127.0.0.1:9103/metrics').read().decode())"
    text = rs.sh(["docker", "exec", "otlab-plant-sidecar-1", "python", "-c", code]).stdout
    out = {}
    for m in re.finditer(r'rtu_modbus_denied_total\{reason="([^"]+)"\} (\d+)', text):
        out[m.group(1)] = int(m.group(2))
    return out


def fw_set(name, ip, add=True):
    rs.sh(["docker", "exec", "otlab-router-1", "nft", f"{'add' if add else 'delete'} element inet fw {name} {{ {ip} }}"])


def step(no, name, passed, **evidence):
    steps.append({"id": no, "name": name, "passed": bool(passed), **evidence})
    print(f"[{'OK' if passed else 'FAIL'}] {no} {name} {json.dumps(evidence, ensure_ascii=False)[:280]}", flush=True)


def main():
    if "--no-fresh" not in sys.argv:
        rs.sh(COMPOSE + ["down", "-v", "--remove-orphans"], timeout=300)
        r = rs.sh(COMPOSE + ["up", "-d", "--build"], timeout=900)
        if r.returncode:
            sys.exit("compose up 실패: " + (r.stderr or "")[-300:])
    t0 = time.time()
    while time.time() - t0 < 120:
        st = plant_state()
        if st.get("tags"):
            break
        time.sleep(2)
    else:
        sys.exit("정수장 화면이 사이드카를 거쳐 읽지 못한다 - docker compose logs plant-sidecar plant-hmi 확인")
    time.sleep(10)                                              # 에뮬레이터가 정상 운전 상태로 자리 잡을 때까지

    st = plant_state()
    step("PL1", "정상 감시: 정수장 화면 -> 사이드카 -> 에뮬레이터, 센서 19개", st.get("tags") is not None and len(st["tags"]) == 19 and st.get("state") in ("ok", "warn"),
         상태=st.get("state"), 정수_pH=st["tags"]["AIT-802"], 여과수_탁도=st["tags"]["AIT-801"], 잔류염소=st["tags"]["AIT-803"])

    rs.release()
    a = tool("attacker", "connect", SIDECAR, 5022)
    b = tool("attacker", "connect", PLANT, 502)
    step("PL2", "방화벽 기본: 공격자는 사이드카도 정수장 502 도 닿지 못한다", a.get("reachable") is False and b.get("reachable") is False, 사이드카=a, 정수장=b)

    ok_set = tool("hmi", "write-reg", SIDECAR, 5022, 0, 730)
    bad_range = tool("hmi", "write-reg", SIDECAR, 5022, 0, 950)
    bad_ovr = tool("hmi", "write-reg", SIDECAR, 5022, 3, 6000)
    after = tool("hmi", "read", SIDECAR, 5022)
    step("PL3", "운전원 권한: 범위 안 설정값은 쓰고, 범위 밖 값 · 약품 덮어쓰기는 거부된다",
         ok_set.get("ok") is True and bad_range.get("ok") is False and bad_ovr.get("ok") is False and after.get("status", 9) & 4 == 0,
         설정값_730=ok_set.get("ok"), 범위밖_950=bad_range.get("ok"), 석회_덮어쓰기=bad_ovr.get("ok"), 덮어쓰기_상태비트=after.get("status"))
    tool("hmi", "write-reg", SIDECAR, 5022, 0, 720)              # pH 목표를 원래대로

    fw_set("exposed_plant", rs.ATTACKER)
    time.sleep(1)
    rd = tool("attacker", "read", SIDECAR, 5022)
    w = tool("attacker", "write-reg", SIDECAR, 5022, 3, 6000)
    again = tool("attacker", "read", SIDECAR, 5022)
    step("PL4", "사이드카 개방(방화벽 오설정): 읽기만 되고 석회 덮어쓰기는 거부, 공정은 변하지 않는다",
         rd.get("ok") is True and w.get("ok") is False and again.get("status", 9) & 4 == 0,
         읽기=rd.get("ok"), 덮어쓰기_쓰기=w.get("ok"), 덮어쓰기_상태비트=again.get("status"), 정수_pH=again.get("tags", {}).get("AIT-802"))
    fw_set("exposed_plant", rs.ATTACKER, add=False)

    m = metrics()
    step("PL5", "지표: 사이드카 /metrics 에 거부 이유별 누계", m.get("fc", 0) >= 1 and m.get("addr", 0) >= 1 and m.get("unsafe:register_range@0", 0) >= 1, 거부=m)

    fw_set("exposed_plant_direct", rs.ATTACKER)
    time.sleep(1)
    w2 = tool("attacker", "write-reg", PLANT, 502, 3, 6000)
    ph = None
    t1 = time.time()
    while time.time() - t1 < 110:
        s2 = plant_state()
        if s2.get("tags") and s2["tags"]["AIT-802"] > 8.5:
            ph = s2["tags"]["AIT-802"]
            break
        time.sleep(3)
    s2 = plant_state()
    alarms = [a["msg"] for a in s2.get("alarms", [])]
    tool("attacker", "write-reg", PLANT, 502, 3, 65535)          # 자동으로 되돌리기
    fw_set("exposed_plant_direct", rs.ATTACKER, add=False)
    step("PL6", "정수장 직접 개방: 사이드카를 우회해 석회 과투입 -> 정수 pH 경보 (알려진 한계 + 물리적 영향)",
         w2.get("ok") is True and ph is not None and s2.get("state") == "alarm",
         직접_쓰기=w2.get("ok"), 정수_pH=ph, 화면_상태=s2.get("state"), 경보=alarms,
         해석="사이드카는 정수장으로 가는 유일한 경로일 때만 보호한다. 방화벽이 직접 열면 약품 과투입이 그대로 pH 에 나타난다")
    rs.release()

    out = ROOT / "docs" / "data" / "testbed_plant.json"
    out.write_text(json.dumps({"when": time.strftime("%Y-%m-%d %H:%M:%S"), "synthetic": True, "steps": steps}, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"\n{sum(s['passed'] for s in steps)}/{len(steps)} 통과 -> {out}")


if __name__ == "__main__":
    main()
