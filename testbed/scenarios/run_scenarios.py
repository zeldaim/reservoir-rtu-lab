#!/usr/bin/env python3
"""Virtual OT 시나리오 실행기 (3.26) - 도커 테스트베드에서 공격 · 방어 8단계 + 추가 시나리오를 실제로 실행하고 증거를 모은다.

  python testbed/scenarios/run_scenarios.py [--no-fresh]

--no-fresh 가 아니면 테스트베드를 새로 띄운다(docker compose down -v → up -d). 결과: docs/data/testbed_scenarios.json
각 단계는 '무엇을 했고 · 무엇이 막거나 잡았고 · 몇 초 걸렸는지'를 증거로 남긴다. 통과 기준은 각 함수에 적었다.
공격 도구는 시험망 안의 컨테이너(공격자 · 침해된 PC · SCADA 콘솔)에서만 돈다. 대상은 시험망의 가상 RTU 뿐이다.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
COMPOSE = ["docker", "compose", "-f", str(ROOT / "testbed" / "docker-compose.yml")]
SITE, TOKEN = "site-t", "op-lab"
API, HMI = "http://127.0.0.1:8001", "http://127.0.0.1:8095"
ATTACKER, PIVOT, SCADA = "192.168.30.10", "192.168.20.66", "192.168.20.20"
RTU = "192.168.10.10"
TOOL = "/repo/testbed/scenarios/attack.py"


# ── 도우미 ──
def sh(args, timeout=120, check=False):
    return subprocess.run(args, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout, check=check)


def tool(container: str, *args, timeout=90) -> dict:
    r = sh(["docker", "exec", f"otlab-{container}-1", "python", TOOL, *map(str, args)], timeout=timeout)
    line = [l for l in r.stdout.splitlines() if l.startswith("{")]
    return json.loads(line[-1]) if line else {"error": (r.stderr or r.stdout)[-200:]}


def api(path: str, method="GET", body=None):
    req = urllib.request.Request(API + path, method=method, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": f"Bearer {TOKEN}", "Content-Type": "application/json"})
    try:
        return json.loads(urllib.request.urlopen(req, timeout=60).read() or b"{}")
    except urllib.error.HTTPError as e:
        return {"_http": e.code}


def hmi() -> dict:
    try:
        return json.loads(urllib.request.urlopen(HMI + "/state", timeout=10).read())
    except (urllib.error.URLError, OSError, ValueError):
        return {}


def detections(since: float = 0) -> list[dict]:
    return [d for d in api(f"/api/v1/sites/{SITE}/detections?minutes=60").get("detections", []) if d["created_at"] >= since]


def responses(since: float = 0) -> list[dict]:
    return [r for r in api(f"/api/v1/sites/{SITE}/responses?minutes=60").get("responses", []) if r["created_at"] >= since]


def fw_blocked() -> set[str]:
    out = sh(["docker", "exec", "otlab-router-1", "nft", "list", "set", "inet", "fw", "blocked"]).stdout
    return set(re.findall(r"\d+\.\d+\.\d+\.\d+", out.split("elements", 1)[1] if "elements" in out else ""))


def wait(fn, timeout=15.0, step=0.1):
    """fn() 이 참(값)이 될 때까지 기다리고 (값, 걸린 초) 를 돌려준다. 시간 안에 안 되면 (None, None)."""
    t0 = time.time()
    while time.time() - t0 < timeout:
        v = fn()
        if v:
            return v, round(time.time() - t0, 2)
        time.sleep(step)
    return None, None


def det_for(kind: str, ip: str, since: float):
    return next((d for d in detections(since) if d["kind"] == kind and d.get("src_ip") == ip), None)


class Probe(threading.Thread):
    """공격이 시작되기 전에 켜 두고, 방화벽 차단과 RTU 안전 모드가 **처음 관찰된 시각**을 기록한다 (공격 명령이 끝난 뒤에 재기 시작하면 지연이 부풀려진다).
    관찰 해상도는 docker exec 한 번(약 0.1~0.3초)이다."""

    def __init__(self, ip: str):
        super().__init__(daemon=True)
        self.ip, self.t_fw, self.t_safe, self.stop = ip, None, None, False

    def run(self):
        while not self.stop and (self.t_fw is None or self.t_safe is None):
            if self.t_fw is None and self.ip in fw_blocked():
                self.t_fw = time.time()
            if self.t_safe is None and (hmi().get("scada") or {}).get("rtu_safe"):
                self.t_safe = time.time()


def release():
    """운전원 복구: 차단 · 안전 모드 해제, 시연용 노출 닫기. 방화벽과 RTU 가 풀릴 때까지 기다린다."""
    for b in api(f"/api/v1/sites/{SITE}/blocklist").get("blocked", []):
        api(f"/api/v1/sites/{SITE}/blocklist/{b['ip']}", "DELETE")
    api(f"/api/v1/sites/{SITE}/safe_mode", "DELETE")
    sh(["docker", "exec", "otlab-router-1", "python", "/repo/testbed/router/fw.py", "unexpose", ATTACKER])
    wait(lambda: not fw_blocked(), 10)
    wait(lambda: hmi().get("scada") and not hmi()["scada"].get("rtu_safe"), 10)


def expose():
    sh(["docker", "exec", "otlab-router-1", "python", "/repo/testbed/router/fw.py", "expose", ATTACKER])


def step(no, name, tech, passed, **evidence):
    mark = "통과" if passed else "실패"
    print(f"[{no}] {name} - {mark}", flush=True)
    for k, v in evidence.items():
        print(f"      {k}: {v}", flush=True)
    return {"step": no, "name": name, "tech": tech, "passed": bool(passed), "evidence": evidence}


# ── 시나리오 ──
def s0_baseline():
    time.sleep(12)                                              # 정상 SCADA 폴링(1초마다)과 RTU 운전이 한동안 돌게 둔다
    st, d = hmi(), detections()
    ok = st.get("scada") is not None and st.get("status") in ("ok",) and not d
    return step("0", "정상 운전 구분 (정상 SCADA 읽기 12초 + RTU 자체 사건)", "정상/비정상 구분", ok, hmi_status=st.get("status"),
                scada_level=(st.get("scada") or {}).get("level"), detections=[x["kind"] for x in d])


def s1_discovery():
    reach = tool("attacker", "connect", RTU, 502)
    t0 = time.time()
    scan = tool("attacker", "scan", RTU, timeout=120)
    det, _ = wait(lambda: det_for("PORT_SCAN", ATTACKER, t0), 20)
    blk, _ = wait(lambda: ATTACKER in fw_blocked() or None, 20)
    resp = next((r for r in responses(t0) if r["action"] == "BLOCK_SOURCE" and r["target"] == ATTACKER), None)
    ok = reach.get("reachable") is False and not scan.get("open") and det is not None and blk is not None
    return step("1", "공격자의 OT 서비스 탐색 (nmap)", "네트워크 탐지 · 방화벽 기본 차단", ok,
                direct_connect_to_rtu=reach, nmap=scan, detected_kind=det and det["kind"], distinct_ports_seen_by_sensor=det and det.get("count"),
                detect_latency_s_from_scan_start=det and round(det["created_at"] - t0, 2),
                block_decision_s_from_scan_start=resp and round(resp["created_at"] - t0, 2), firewall_blocked_ips=sorted(fw_blocked()),
                note="탐지 지연은 nmap 이 포트를 훑기 시작한 시각부터 잰 값이다(스캔 도중에 탐지된다)")


def s2_register_tamper():
    release()
    expose()                                                    # 방화벽 오설정 · 침해된 경로를 흉내 (기본 정책은 차단)
    base = tool("attacker", "read", RTU)
    probe = Probe(ATTACKER)
    probe.start()
    t0 = time.time()
    w = tool("attacker", "write-reg", RTU, 0, 60)               # 수위 상한 설정값 170 -> 60 (범위 안이라 RTU 가 받아들인다)
    det, _ = wait(lambda: det_for("MODBUS_UNAUTH_WRITE", ATTACKER, t0), 15)
    probe.join(15)
    probe.stop = True
    t_blk = probe.t_fw and probe.t_fw - t0                       # 공격 명령 시작 → 방화벽 차단이 처음 보인 시각
    safe = probe.t_safe is not None
    t_safe = probe.t_safe and probe.t_safe - t0
    after = tool("attacker", "connect", RTU, 502)
    restored, _ = wait(lambda: tool("hmi", "read", RTU).get("setpoints") == [170, 50] or None, 15)
    ok = base.get("ok") and w.get("ok") and det is not None and t_blk is not None and safe and after.get("reachable") is False and restored
    return step("2", "인증 없는 설정값(홀딩 레지스터) 변경 → 탐지 → 차단 → 안전 모드", "Modbus 이상 탐지 · 방화벽 차단 · 장치 안전 모드",
                ok, setpoints_before=base.get("setpoints"), write_accepted_by_rtu=w.get("ok"),
                detected=det and det["kind"], detect_latency_s=det and round(det["created_at"] - t0, 2),
                firewall_block_latency_s=t_blk and round(t_blk, 2), rtu_safe_mode_latency_s=t_safe and round(t_safe, 2),
                latency_note="공격 명령(컨테이너 exec 포함, 약 0.5~1초) 시작부터 잰 값이라 실제 대응 시간보다 크다 - 탐지 지연(서버 기록 기준)과 함께 본다",
                attacker_reachable_after_block=after.get("reachable"), setpoints_restored_to_default=bool(restored),
                responses=[f"{r['action']} {r['target']}" for r in responses(t0)])


def s7_failsafe():
    """안전 모드(2단계 직후): 허용된 SCADA 콘솔의 쓰기도 장치가 거부하고, 읽기(감시)는 계속된다."""
    write = tool("hmi", "write-coil", RTU, 2, 1)
    read = tool("hmi", "read", RTU)
    st = hmi()
    ok = write.get("ok") is False and read.get("ok") and (st.get("scada") or {}).get("manual") is False
    return step("7", "원격 명령 거부 · 안전 모드 (장치가 스스로 거부)", "Fail-safe", ok, scada_console_write_rejected=write.get("ok") is False,
                read_still_works=read.get("ok"), rtu_in_manual_mode=(st.get("scada") or {}).get("manual"), rtu_safe_bit=(st.get("scada") or {}).get("rtu_safe"))


def s3_s4_command_tamper():
    release()
    lvl0 = (hmi().get("scada") or {}).get("level")
    t0 = time.time()
    a = tool("hmi", "write-coil", RTU, 2, 1)                    # 침해된 SCADA 콘솔(허용된 출발지)이 수동 모드 + 밸브 개방 명령
    b = tool("hmi", "write-coil", RTU, 0, 1)
    mism, t_mis = wait(lambda: (hmi().get("mismatch") or None) if hmi().get("status") in ("mismatch", "defense") else None, 15)
    off, t_off = wait(lambda: det_for("MODBUS_OFFHOURS", SCADA, t0), 15)
    unauth = det_for("MODBUS_UNAUTH_WRITE", SCADA, t0)
    time.sleep(6)
    lvl1 = (hmi().get("scada") or {}).get("level")
    fix1, fix2 = tool("hmi", "write-coil", RTU, 2, 0), None      # 운전원이 자동 모드로 되돌린다
    cleared, _ = wait(lambda: hmi().get("status") == "ok" or None, 20)
    ok = a.get("ok") and b.get("ok") and mism and "수동" in " ".join(mism) and off is not None and unauth is None and cleared
    return step("3·4", "허용된 출발지에서 오는 제어 명령 변조 · SCADA 값과 장치 상태 불일치", "제어 명령 무결성 · 데이터 무결성 · 운전 시간 밖 명령",
                ok, commands_accepted=[a.get("ok"), b.get("ok")], scada_mismatch=mism, mismatch_seen_after_s=t_mis,
                offhours_detected=off and off["kind"], offhours_after_s=t_off, ip_allowlist_detected_it=unauth is not None,
                level_before=lvl0, level_after_6s=lvl1, recovered_after_operator_reset=bool(cleared))


def s5_alerts():
    d = detections()
    log = sh(["docker", "exec", "otlab-router-1", "sh", "-c", "wc -l < /var/log/ot-ids/events.json"]).stdout.strip()
    kinds = sorted({x["kind"] for x in d})
    ok = {"PORT_SCAN", "MODBUS_UNAUTH_WRITE", "MODBUS_OFFHOURS"} <= set(kinds) and log.isdigit() and int(log) > 0
    return step("5", "탐지 시스템 경보", "서버 규칙 (+ Wazuh 로 보낼 센서 JSON 로그)", ok, detection_kinds=kinds, sensor_json_log_lines=log,
                note="Wazuh/ML 은 이 테스트베드에 연결하지 않았다 - 서버 규칙과 센서 로그까지")


def s8_report():
    r = api(f"/api/v1/sites/{SITE}/report?minutes=60", "POST")
    rep = r.get("report") or r
    ok = bool(rep) and rep.get("risk_level") in ("high", "critical")
    return step("8", "사고 보고서 자동 생성", "AI 사고 보고서 (이 테스트베드에서는 규칙 기반 엔진)", ok, engine=r.get("engine"), risk=rep.get("risk_level"),
                title=rep.get("title"), lcd=rep.get("lcd_line"), note="로컬 LLM(Ollama)은 이 컨테이너에 연결하지 않았다 - 서버의 규칙 엔진 보고서")


def e_lateral():
    release()
    t0 = time.time()
    reach = tool("pivot", "connect", RTU, 502)
    det, t_det = wait(lambda: det_for("LATERAL_MOVE", PIVOT, t0), 15)
    _, t_blk = wait(lambda: PIVOT in fw_blocked() or None, 15)
    return step("E1", "IT 망 침해 후 OT 망으로 이동 시도", "경로 탐지 · 구역 정책", reach.get("reachable") is False and det is not None and t_blk is not None,
                direct_connect=reach, detected=det and det["kind"], detect_latency_s=det and round(det["created_at"] - t0, 2), firewall_blocked=PIVOT in fw_blocked())


def e_replay():
    release()
    r = tool("pivot", "replay", "http://192.168.20.10:8000", SITE, "tok-ids", "sec-ids")
    codes = r.get("codes", [])
    return step("E2", "가로챈 서명 요청 재전송 (센서 데이터 재전송 공격)", "일련번호 · 시각 검증", codes[:1] == [200] and codes[1:] == [409], status_codes=codes,
                note="가로챈 요청은 서명 비밀을 아는 것으로 모의했다. 두 번째가 409(이미 받은 번호)로 거부되어야 한다")


def e_firmware():
    r = sh([sys.executable, "-m", "pytest", "-q", "--no-header", "-k", "tampered or rollback or wrong_key or traversal or power_loss",
            str(ROOT / "firmware" / "rtu_py" / "tests" / "test_updater.py")], timeout=180)
    last = r.stdout.strip().splitlines()[-1] if r.stdout.strip() else r.stderr[-120:]
    return step("E3", "RTU 펌웨어 변조 · 서명 검증 실패", "서명된 업데이트만 적용 (3.23)", r.returncode == 0, pytest=last,
                note="장치 쪽 검증 시험(변조 · 키 불일치 · 롤백 · 경로 이탈 · 전원 차단)을 그대로 실행했다 - 실제 장치에서 실행한 것은 아니다")


def e_gate():
    bad = ROOT / "docs" / "data" / "_gate_bad.json"
    bad.write_text(json.dumps({"matches": [{"vulnerability": {"id": "CVE-0000-FAKE", "severity": "High", "fix": {"state": "fixed", "versions": ["9.9"]}},
                                            "artifact": {"name": "starlette", "version": "0.41.3"}}]}), encoding="utf-8")
    try:
        blocked = sh([sys.executable, str(ROOT / "supply-chain" / "gate.py"), str(bad)])
    finally:
        bad.unlink(missing_ok=True)
    real = sh([sys.executable, str(ROOT / "supply-chain" / "gate.py"), str(ROOT / "supply-chain" / "vulns-rtu-server-locked.json")])
    return step("E4", "공급망 취약점이 있는 서버 이미지 배포 차단", "배포 게이트 (supply-chain/gate.py)", blocked.returncode == 1 and real.returncode == 0,
                synthetic_fixable_high=blocked.stdout.strip().splitlines()[0], committed_scan=real.stdout.strip().splitlines()[0],
                note="수정 가능한 High 가 있으면 차단 · 수정 불가능한 것은 목록으로 남기고 통과 (--strict 는 이 이미지를 차단한다)")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-fresh", action="store_true")
    a = ap.parse_args()
    if not a.no_fresh:
        h = (time.gmtime().tm_hour + 9) % 24                       # KST 시각 -> '지금'이 운전 시간 밖이 되는 구간을 서버에 준다
        env = {**__import__("os").environ, "OP_HOURS": "13-23" if h < 12 else "1-11"}
        sh([*COMPOSE, "down", "-v"], timeout=120)
        r = subprocess.run([*COMPOSE, "up", "-d", "--build"], env=env, capture_output=True, text=True, timeout=600)
        if r.returncode:
            sys.exit("테스트베드를 못 띄웠다:\n" + r.stderr[-800:])
        ready, _ = wait(lambda: (hmi().get("scada") is not None) or None, 90, 1.0)
        if not ready:
            sys.exit("SCADA 화면이 RTU 를 읽지 못한다 - docker compose logs 확인")
    t_start = time.time()
    # 순서: 허용된 출발지의 야간 명령(3·4)을 안전 모드 시험(2 · 7)보다 먼저 - 7 의 쓰기 시도도 같은 탐지를 만들어 10분 중복 제거에 가려지기 때문
    results = [s0_baseline(), s1_discovery(), s3_s4_command_tamper(), s2_register_tamper(), s7_failsafe(), s5_alerts(), s8_report(),
               e_lateral(), e_replay(), e_firmware(), e_gate()]
    release()
    summary = {"measured_at": time.strftime("%Y-%m-%d %H:%M:%S"), "passed": sum(r["passed"] for r in results), "total": len(results),
               "seconds": round(time.time() - t_start), "results": results}
    out = ROOT / "docs" / "data" / "testbed_scenarios.json"
    out.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"\n결과: {summary['passed']}/{summary['total']} 통과 ({summary['seconds']}초) → {out}")
    sys.exit(0 if summary["passed"] == summary["total"] else 1)


if __name__ == "__main__":
    main()
