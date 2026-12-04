"""서버 컨테이너가 실제 HTTP 요청을 받아 쓴 탐지 로그가 Wazuh 에서 알럿이 되는지 확인한다 (wazuh_collect.py 의 순환을 줄인다).
카탈로그의 탐지 16종을 전부 HTTP 요청으로 일으킨다.

  1) 현재 server/ 코드를 이미지로 빌드해 **격리 컨테이너**로 띄운다 (별도 포트 · 가짜 장치 · 가짜 운전원 · 볼륨 없음 - 기존 데모 DB 는 건드리지 않는다)
  2) 호스트에서 실제 요청을 보낸다: 장치 사건(정수장 · Modbus · 네트워크 센서 · 계량 · PIN 실패) · 인증 거부 · 타 사이트 접근 · 명세 밖 경로
  3) 컨테이너가 쓴 DETECTION_LOG 를 꺼내 Wazuh 매니저에 넣고, 줄마다 알럿이 하나씩 · 카탈로그의 그 종류 룰(RTU-0xx)로 나오는지 본다

사용: python tools/wazuh_e2e.py   (Docker 필요. 서버 이미지는 pip 패키지를 받으므로 네트워크가 필요하다. WAZUH_IMAGE 로 매니저 이미지를 바꿀 수 있다)
한계: 사건의 detail 문자열은 게이트웨이 · 네트워크 센서가 보내는 형식을 우리가 직접 만들어 보낸 것이다(그 구성요소 자체는 띄우지 않음).
      에이전트 -> 매니저 전송은 여전히 아니다. 서버가 쓰는 로그와 룰의 필드가 맞는지까지만 확인한다.
"""
import http.client
import json
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from wazuh_manager import ENV, ROOT, collect  # noqa: E402

sys.path.insert(0, str(ROOT / "server"))
from app.security import sign  # noqa: E402

TAG, NAME, PORT = "rtu-server:e2e", "rtu-e2e", 18090
DEV = {"device_id": "e2e-dev", "site_id": "site-a", "token": "e2e-dev-token", "secret": "e2e-secret"}
OP = {"name": "e2e", "token": "e2e-op-token", "sites": ["site-a"]}
DEVICE_IP, ATTACK_IP, ALLOWED_WRITER = "10.0.0.10", "10.0.0.9", "10.2.2.2"


def run(*a: str) -> subprocess.CompletedProcess:
    return subprocess.run(a, capture_output=True, text=True, encoding="utf8", env=ENV)


def request(method: str, path: str, headers: dict, body: bytes = b"") -> int:
    req = urllib.request.Request(f"http://127.0.0.1:{PORT}{path}", data=body or None, method=method, headers=headers)
    try:
        return urllib.request.urlopen(req, timeout=10).status
    except urllib.error.HTTPError as e:
        return e.code
    except (OSError, http.client.HTTPException):         # 서버가 아직 안 떴다 (포트는 열렸는데 연결을 끊는 경우 포함)
        return 0


def post_events(events: list[dict], seq: int, ts: int | None = None, secret: bytes | None = None,
                token: str | None = None, ip: str = DEVICE_IP) -> int:
    body = json.dumps({"events": events}).encode()
    ts = int(time.time()) if ts is None else ts
    return request("POST", "/api/v1/sites/site-a/events", {
        "Authorization": f"Bearer {token or DEV['token']}", "X-Timestamp": str(ts), "X-Seq": str(seq),
        "X-Signature": sign(secret or DEV["secret"].encode(), ts, seq, body), "X-Client-IP": ip,
        "Content-Type": "application/json"}, body)


def scenarios() -> list[tuple[str, list[dict]]]:
    """(이름, 장치 사건들). 서버 탐지기가 읽는 사건 모양은 server/app/*_detect.py · grid.py 의 정규식을 따른다."""
    e = lambda t, d: {"type": t, "detail": d}      # noqa: E731
    return [
        ("SLOW_BRUTEFORCE", [e("FAIL", "1/5 in 60s")] * 10),
        ("MODBUS_UNAUTH_WRITE", [e("MB_WRITE", "fc5 a1 v0 ip=10.1.1.1 denied")]),
        ("MODBUS_OFFHOURS", [e("MB_WRITE", f"fc5 a1 v0 ip={ALLOWED_WRITER}")]),
        ("MODBUS_RECON", [e("MB_OOB", "oob n=3 ip=10.1.1.3")]),
        ("MODBUS_FLOOD", [e("MB_RATE", "rate n=400 ip=10.1.1.4")]),
        ("HONEYPOT_HIT", [e("HP_HIT", "port=2323 ip=10.1.1.5")]),
        ("PORT_SCAN", [e("NET_SCAN", "ports=12 ip=10.1.1.6")]),
        ("LATERAL_MOVE", [e("NET_LATERAL", "ip=10.1.1.7 dst=10.9.0.5")]),
        ("POWER_MISMATCH", [e("CONTROL", "L100 valve open pump off"), e("METER", "gen=0.0kW pump=0.0kW")]),
        ("PLANT_SENSOR_TAMPER", [e("PSENS_ERR", "ph open"), e("PLANT_JMP", "turb 0->9")]),
        ("PLANT_RELATION_BREAK", [e("PLANT_REL", "ph vs cl2")]),
        ("PLANT_BASELINE_DEVIATION", [e("PLANT_BASE", "turb above baseline")]),
    ]


def main() -> int:
    cat = json.loads((ROOT / "rules" / "catalog.json").read_text(encoding="utf8"))
    rule_of = {r["kind"]: r["id"] for r in cat["rules"]}
    b = run("docker", "build", "-q", "-t", TAG, str(ROOT / "server"))
    if b.returncode:
        print(b.stdout + b.stderr)
        return 1
    # 운전 시간(OP_HOURS)을 '지금 시각(KST)이 바깥'이 되게 정한다: 시작 = 지금 시 + 2, 끝 = 시작 + 1
    hour_kst = int(((time.time() + 9 * 3600) % 86400) // 3600)
    start = (hour_kst + 2) % 24
    run("docker", "rm", "-f", NAME)
    r = run("docker", "run", "-d", "--name", NAME, "-p", f"127.0.0.1:{PORT}:8000",
            "-e", f"DEVICES={json.dumps([DEV])}", "-e", f"OPERATORS={json.dumps([OP])}",
            "-e", "DETECTION_LOG=/tmp/det.json", "-e", "LAB_VULN_BOLA=1",
            "-e", f"MODBUS_WRITERS={ALLOWED_WRITER}", "-e", f"OP_HOURS={start}-{start + 1}", "-e", "OP_TZ_H=9", TAG)
    if r.returncode:
        print(r.stdout + r.stderr)
        return 1
    responses: dict[str, int] = {}
    try:
        for _ in range(30):
            if request("GET", "/healthz", {}) == 200:
                break
            time.sleep(1)
        else:
            print("서버가 안 떴다:", run("docker", "logs", NAME).stdout[-500:])
            return 1
        seq = 0
        # 장치 사건들 (정상 출발지로 보낸다 - 자동 대응이 정상 요청을 막지 않게 공격 출발지와 분리)
        for name, events in scenarios():
            seq += 1
            responses[name] = post_events(events, seq)
        # 장치 구간 인증 거부 (출발지 ATTACK_IP)
        seq += 1
        responses["AUTH_정상(탐지 없어야 함)"] = post_events([{"type": "FAIL", "detail": "x"}], seq, ip=ATTACK_IP)
        responses["AUTH_서명 위조"] = post_events([{"type": "X", "detail": "x"}], seq + 1, secret=b"guess", ip=ATTACK_IP)
        responses["AUTH_재전송"] = post_events([{"type": "X", "detail": "x"}], seq, ip=ATTACK_IP)
        responses["AUTH_오래된 시각"] = post_events([{"type": "X", "detail": "x"}], seq + 2, ts=int(time.time()) - 3600, ip=ATTACK_IP)
        responses["AUTH_모르는 토큰"] = post_events([{"type": "X", "detail": "x"}], seq + 3, token="nope", ip=ATTACK_IP)
        op = {"Authorization": f"Bearer {OP['token']}"}
        responses["CROSS_SITE_DENIED"] = request("GET", "/api/v1/sites/site-b/events", op)          # 403
        responses["BOLA_LEAK"] = request("GET", "/api/v0/sites/site-b/events", op)                  # 취약 경로: 200 이면 새어 나감
        responses["SHADOW_API_PROBE"] = request("GET", "/api/v1/sites/site-a/nope", op)             # 404
        time.sleep(1)
        log = run("docker", "exec", NAME, "cat", "/tmp/det.json").stdout
        tail = run("docker", "logs", NAME).stdout[-300:]
    finally:
        run("docker", "rm", "-f", NAME)
    lines = [json.loads(x) for x in log.splitlines() if x.strip()]
    print("HTTP 응답:", responses)
    print(f"서버가 쓴 탐지 로그 {len(lines)}줄, 종류 {len(set(x['kind'] for x in lines))}종")
    missing = sorted(set(rule_of) - {x["kind"] for x in lines})
    if missing:
        print("서버가 이 종류의 탐지를 만들지 않았다(시나리오 또는 서버 문제):", missing)
        print("서버 로그 끝:", tail)
        return 1

    alerts, conf = collect({"server.json": "".join(json.dumps(x, ensure_ascii=False) + "\n" for x in lines)})
    kinds_log = sorted(x["kind"] for x in lines)
    kinds_alert = sorted(a["data"]["kind"] for a in alerts)
    wrong = []
    for a in alerts:
        m = re.match(r"(RTU-\d+)", a["rule"]["description"])
        if not m or m.group(1) != rule_of.get(a["data"]["kind"]):
            wrong.append((a["data"]["kind"], a["rule"]["description"]))
    ok = conf == "1" and kinds_log == kinds_alert and not wrong
    print(f"localfile {conf}곳 | 로그 {len(lines)}줄 -> 알럿 {len(alerts)}개 | 종류 일치: {kinds_log == kinds_alert} | 룰 ID 어긋남: {wrong or '없음'}")
    for a in sorted(alerts, key=lambda a: a["rule"]["id"]):
        print(f"  rule {a['rule']['id']} level {a['rule']['level']}  {a['rule']['description']}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
