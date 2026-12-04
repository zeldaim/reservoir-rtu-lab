"""서버 컨테이너가 실제 HTTP 요청을 받아 쓴 탐지 로그가 Wazuh 에서 알럿이 되는지 확인한다 (wazuh_collect.py 의 순환을 줄인다).

  1) 현재 server/ 코드를 이미지로 빌드해 **격리 컨테이너**로 띄운다 (별도 포트 · 가짜 장치 · 가짜 운전원 · 볼륨 없음 - 기존 데모 DB 는 건드리지 않는다)
  2) 호스트에서 실제 요청을 보낸다: 서명 위조 · 재전송 · 오래된 시각 · 모르는 토큰 · 명세 밖 경로 탐침
  3) 컨테이너가 쓴 DETECTION_LOG 를 꺼내 Wazuh 매니저에 넣고, 줄마다 알럿이 하나씩 나오는지 · 종류가 맞는지 본다

사용: python tools/wazuh_e2e.py   (Docker 필요. 서버 이미지는 pip 패키지를 받으므로 네트워크가 필요하다)
한계: 서버가 만들 수 있는 탐지 중 HTTP 로 쉽게 일으킬 수 있는 일부만 시험한다(전 종류가 아니다). 에이전트 -> 매니저 전송은 여전히 아니다.
"""
import http.client
import json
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


def post_events(seq: int, ts: int | None = None, secret: bytes | None = None, token: str | None = None) -> int:
    body = json.dumps({"events": [{"t": 12, "type": "FAIL", "detail": "1/5 in 60s"}]}).encode()
    ts = int(time.time()) if ts is None else ts
    return request("POST", "/api/v1/sites/site-a/events", {
        "Authorization": f"Bearer {token or DEV['token']}", "X-Timestamp": str(ts), "X-Seq": str(seq),
        "X-Signature": sign(secret or DEV["secret"].encode(), ts, seq, body), "X-Client-IP": "10.0.0.9",
        "Content-Type": "application/json"}, body)


def main() -> int:
    b = run("docker", "build", "-q", "-t", TAG, str(ROOT / "server"))
    if b.returncode:
        print(b.stdout + b.stderr)
        return 1
    run("docker", "rm", "-f", NAME)
    r = run("docker", "run", "-d", "--name", NAME, "-p", f"127.0.0.1:{PORT}:8000",
            "-e", f"DEVICES={json.dumps([DEV])}", "-e", f"OPERATORS={json.dumps([OP])}",
            "-e", "DETECTION_LOG=/tmp/det.json", TAG)
    if r.returncode:
        print(r.stdout + r.stderr)
        return 1
    try:
        for _ in range(30):
            if request("GET", "/healthz", {}) == 200:
                break
            time.sleep(1)
        else:
            print("서버가 안 떴다:", run("docker", "logs", NAME).stdout[-500:])
            return 1
        got = {
            "정상": post_events(1),
            "서명 위조": post_events(2, secret=b"guess"),
            "재전송": post_events(1),
            "오래된 시각": post_events(3, ts=int(time.time()) - 3600),
            "모르는 토큰": post_events(4, token="nope"),
            "명세 밖 경로": request("GET", "/api/v0/sites/site-a/events", {"Authorization": f"Bearer {OP['token']}"}),
        }
        time.sleep(1)
        log = run("docker", "exec", NAME, "cat", "/tmp/det.json").stdout
    finally:
        run("docker", "rm", "-f", NAME)
    lines = [json.loads(x) for x in log.splitlines() if x.strip()]
    print("HTTP 응답:", got)
    print("서버가 쓴 탐지 로그:", [(x["kind"], x.get("reason", x.get("window"))) for x in lines])
    if not lines:
        print("탐지 로그가 비어 있다 - 시험을 계속할 수 없다")
        return 1

    alerts, conf = collect({"server.json": "".join(json.dumps(x, ensure_ascii=False) + "\n" for x in lines)})
    kinds_log = sorted(x["kind"] for x in lines)
    kinds_alert = sorted(a["data"]["kind"] for a in alerts)
    ok = conf == "1" and kinds_log == kinds_alert
    print(f"localfile {conf}곳 | 로그 {len(lines)}줄 -> 알럿 {len(alerts)}개 | 종류 일치: {kinds_log == kinds_alert}")
    for a in alerts:
        print(f"  rule {a['rule']['id']} level {a['rule']['level']}  {a['rule']['description']}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
