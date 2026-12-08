#!/usr/bin/env python3
"""사이드카 시나리오 - RTU 앞에 보안 사이드카(modbus/sidecar_proxy.py)를 둔 테스트베드에서 6가지를 확인한다.

  python testbed/scenarios/run_sidecar.py [--no-fresh]     (결과: docs/data/testbed_sidecar.json)
  기본은 테스트베드를 새로 띄운다: docker compose -f docker-compose.yml -f docker-compose.sidecar.yml down -v -> up -d --build

SC1 정상 감시 경로   SCADA 화면이 사이드카를 거쳐 RTU 를 읽고, 화면에 사이드카 지표가 나온다
SC2 방화벽 기본      공격자는 사이드카도 RTU 도 닿지 못한다
SC3 SCADA 권한       SCADA 는 밸브 코일은 쓸 수 있고, 수동 모드 코일과 설정값은 못 쓴다 (최소 권한)
SC4 사이드카 개방    방화벽 오설정으로 공격자가 사이드카에 닿아도, 쓰기(수동 모드 · 설정값)는 정책이 거부하고 RTU 는 변하지 않는다
SC5 지표             사이드카 /metrics 에 요청 · 거부 이유별 누계가 쌓인다
SC6 RTU 직접 개방    방화벽이 RTU 502 를 직접 열어 주면 **사이드카를 우회한다** (알려진 한계 - 사이드카는 유일한 경로일 때만 보호한다)
순서가 중요하다: SC6 의 직접 쓰기는 서버가 탐지해서 RTU 를 안전 모드(15분)로 만들고, 그 뒤에는 SCADA 의 정상 쓰기도 거부된다 - 그래서 가장 마지막에 둔다.
한계: 수위 안전 범위 검사(unsafe)는 RTU 수위를 시험에서 마음대로 올릴 수 없어서 이 시나리오에서는 확인하지 않는다(단위 시험 · 프록시 시험에서 확인).
"""
import json
import re
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run_scenarios as rs  # noqa: E402  (도우미: sh · hmi · api)

ROOT = rs.ROOT
COMPOSE = ["docker", "compose", "-f", str(ROOT / "testbed" / "docker-compose.yml"), "-f", str(ROOT / "testbed" / "docker-compose.sidecar.yml")]
SIDECAR = "192.168.10.11"
RTU = "192.168.10.10"
steps: list[dict] = []


def tool(container: str, *args, port: int | None = None, timeout=60) -> dict:
    env = ["-e", f"MODBUS_PORT={port}"] if port else []
    r = rs.sh(["docker", "exec", *env, f"otlab-{container}-1", "python", rs.TOOL, *map(str, args)], timeout=timeout)
    line = [l for l in r.stdout.splitlines() if l.startswith("{")]
    return json.loads(line[-1]) if line else {"error": (r.stderr or r.stdout)[-200:]}


def metrics() -> dict:
    code = "import urllib.request;print(urllib.request.urlopen('http://127.0.0.1:9102/metrics').read().decode())"
    text = rs.sh(["docker", "exec", "otlab-sidecar-1", "python", "-c", code]).stdout
    out = {"requests": {}, "denied": {}}
    for m in re.finditer(r'rtu_modbus_(requests|denied)_total\{(?:fc|reason)="([^"]+)"\} (\d+)', text):
        out[m.group(1)][m.group(2)] = int(m.group(3))
    return out


def step(no, name, passed, **evidence):
    steps.append({"id": no, "name": name, "passed": bool(passed), **evidence})
    print(f"[{'OK' if passed else 'FAIL'}] {no} {name} {json.dumps(evidence, ensure_ascii=False)[:260]}", flush=True)


def fw_set(name, ip, add=True):
    rs.sh(["docker", "exec", "otlab-router-1", "nft", f"{'add' if add else 'delete'} element inet fw {name} {{ {ip} }}"])


def main():
    if "--no-fresh" not in sys.argv:
        rs.sh(COMPOSE + ["down", "-v"], timeout=300)
        r = rs.sh(COMPOSE + ["up", "-d", "--build"], timeout=900)
        if r.returncode:
            sys.exit("compose up 실패: " + (r.stderr or "")[-300:])
    t0 = time.time()
    while time.time() - t0 < 120:                              # SCADA 화면이 사이드카를 거쳐 읽을 때까지
        st = rs.hmi()
        if st.get("scada") and st.get("sidecar") is not None:
            break
        time.sleep(2)
    else:
        sys.exit("SCADA 화면이 사이드카를 거쳐 RTU 를 읽지 못한다 - docker compose logs sidecar hmi 확인")

    st = rs.hmi()
    step("SC1", "정상 감시 경로: SCADA 화면 -> 사이드카 -> RTU", st.get("scada") is not None and st.get("sidecar") is not None,
         level=st["scada"]["level"], sidecar_requests=sum(st["sidecar"]["requests"].values()), status=st.get("status"))

    rs.release()
    a = tool("attacker", "connect", SIDECAR, 5021)
    b = tool("attacker", "connect", RTU, 502)
    step("SC2", "방화벽 기본: 공격자는 사이드카도 RTU 도 닿지 못한다", a.get("reachable") is False and b.get("reachable") is False, sidecar=a, rtu=b)

    ok_valve = tool("hmi", "write-coil", SIDECAR, 0, 0, port=5021)
    bad_manual = tool("hmi", "write-coil", SIDECAR, 2, 1, port=5021)
    bad_reg = tool("hmi", "write-reg", SIDECAR, 0, 10, port=5021)
    step("SC3", "SCADA 권한: 밸브 코일은 쓸 수 있고, 수동 모드 · 설정값은 못 쓴다 (최소 권한)",
         ok_valve.get("ok") is True and bad_manual.get("ok") is False and bad_reg.get("ok") is False,
         밸브_쓰기=ok_valve.get("ok"), 수동모드_쓰기=bad_manual.get("ok"), 설정값_쓰기=bad_reg.get("ok"))

    fw_set("exposed", rs.ATTACKER)
    time.sleep(1)
    rd = tool("attacker", "read", SIDECAR, port=5021)
    w_manual = tool("attacker", "write-coil", SIDECAR, 2, 1, port=5021)
    w_reg = tool("attacker", "write-reg", SIDECAR, 0, 10, port=5021)
    after_read = tool("attacker", "read", SIDECAR, port=5021)
    step("SC4", "사이드카 개방(방화벽 오설정): 읽기는 되지만 쓰기는 정책이 거부하고 RTU 는 변하지 않는다",
         rd.get("ok") is True and w_manual.get("ok") is False and w_reg.get("ok") is False and after_read.get("coils", [None] * 3)[2] is False,
         읽기=rd.get("ok"), 수동모드_쓰기=w_manual.get("ok"), 설정값_쓰기=w_reg.get("ok"), 수동모드_코일=after_read.get("coils"), 설정값=after_read.get("setpoints"))
    fw_set("exposed", rs.ATTACKER, add=False)

    m = metrics()
    denied = m["denied"]
    step("SC5", "지표: 사이드카 /metrics 에 요청과 거부 이유별 누계가 쌓인다",
         sum(m["requests"].values()) > 0 and denied.get("fc", 0) >= 2 and denied.get("addr", 0) >= 1, 요청=m["requests"], 거부=denied)

    fw_set("exposed_direct", rs.ATTACKER)
    time.sleep(1)
    # 쓰고 같은 연결로 바로 읽는다. 따로 읽으면(docker exec 두 번, 약 1초) 서버가 이 쓰기를 탐지해 건 자동 대응과 경쟁한다:
    # 공격자 차단이 먼저면 읽기 실패(coils=None), 안전 모드가 먼저면 RTU 가 수동 모드를 풀어 False (12-08 시연 녹화 4회 중 2회 실패)
    w_direct = tool("attacker", "write-coil-read", RTU, 2, 1, port=502)
    tool("rtu", "write-coil", "127.0.0.1", 2, 0, port=502)      # 되돌리기는 RTU 안에서 (공격자는 이미 차단됐을 수 있다)
    fw_set("exposed_direct", rs.ATTACKER, add=False)
    step("SC6", "RTU 직접 개방: 사이드카를 우회해서 수동 모드가 켜진다 (알려진 한계 확인)",
         w_direct.get("ok") is True and (w_direct.get("coils") or [None] * 3)[2] is True,
         직접_쓰기=w_direct.get("ok"), 수동모드_코일=w_direct.get("coils"), 해석="사이드카는 RTU 로 가는 유일한 경로일 때만 보호한다 - 방화벽이 RTU 를 직접 열면 소용없다")
    rs.release()

    out = ROOT / "docs" / "data" / "testbed_sidecar.json"
    out.write_text(json.dumps({"when": time.strftime("%Y-%m-%d %H:%M:%S"), "synthetic": True, "steps": steps}, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"\n{sum(s['passed'] for s in steps)}/{len(steps)} 통과 -> {out}")


if __name__ == "__main__":
    main()
