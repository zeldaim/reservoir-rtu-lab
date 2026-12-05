#!/usr/bin/env python3
"""마이크로서비스를 kind 클러스터에 올리고 끝에서 끝까지 확인한다 (WSL Ubuntu 안에서 실행).

  python deploy.py up       이미지가 이미 클러스터에 있다고 보고(build_images.sh) 네임스페이스 · 시크릿 · 서비스를 올린다
  python deploy.py e2e      게이트웨이를 거쳐 흐름 확인: 차단 · 보고서 · 재전송 방어(파드 여러 개) · 경로 분리
  python deploy.py down     네임스페이스를 지운다

시크릿(장치 비밀 · 운전원 토큰 · DB 비밀번호)은 무작위로 만들어 레포 밖 ~/.rtu_k8s_secrets.json (권한 600)에만 둔다. 출력하지 않는다.
KUBECTL 환경변수로 kubectl 호출을 바꿀 수 있다 (기본: kubectl --context kind-rtu).
"""
import json
import os
import secrets
import shlex
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "server"))
KC = shlex.split(os.environ.get("KUBECTL", "kubectl --context kind-rtu"))
NS = "rtu"
SECRETS = Path.home() / ".rtu_k8s_secrets.json"
DEPLOYS = ["postgres", "redis", "report", "ingest", "operator", "detection", "response", "alert", "gateway"]


def kc(*args, stdin=None, check=True):
    r = subprocess.run(KC + list(args), input=stdin, capture_output=True, text=True)
    if check and r.returncode:
        sys.exit(f"kubectl {' '.join(args)} 실패:\n{r.stderr.strip()[:600]}")
    return r.stdout


def load_secrets() -> dict:
    if not SECRETS.exists():
        pw = secrets.token_urlsafe(24)
        s = {"devices": [{"device_id": "rtu-a1", "site_id": "site-a", "token": secrets.token_hex(16), "secret": secrets.token_hex(16)}],
             "operators": [{"name": "운전원A", "token": secrets.token_hex(16), "sites": ["site-a"]}],
             "internal_token": secrets.token_hex(16), "pg_password": pw}
        SECRETS.write_text(json.dumps(s), encoding="utf-8")
        SECRETS.chmod(0o600)
    return json.loads(SECRETS.read_text(encoding="utf-8"))


def up():
    s = load_secrets()
    kc("create", "namespace", NS, check=False)
    kc("apply", "-f", str(HERE / "rtu.yaml"), "--dry-run=server")        # 서버가 매니페스트를 받아들이는지 먼저 (네임스페이스가 있어야 한다)
    sec = {"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "rtu-secrets", "namespace": NS}, "type": "Opaque",
           "stringData": {"DEVICES": json.dumps(s["devices"]), "OPERATORS": json.dumps(s["operators"]), "INTERNAL_TOKEN": s["internal_token"],
                          "POSTGRES_PASSWORD": s["pg_password"], "DB_URL": f"postgresql://rtu:{s['pg_password']}@postgres:5432/rtu"}}
    kc("apply", "-f", "-", stdin=json.dumps(sec))
    kc("apply", "-f", str(HERE / "rtu.yaml"))
    for d in DEPLOYS:
        out = kc("-n", NS, "rollout", "status", f"deploy/{d}", "--timeout=240s", check=False)
        print(f"{d:10} {out.strip().splitlines()[-1] if out.strip() else '시간 초과'}")
    print(kc("-n", NS, "get", "pods", "-o", "wide").strip())


def down():
    kc("delete", "namespace", NS, "--ignore-not-found", "--wait=true", "--timeout=120s")
    print("네임스페이스 삭제")


# ── e2e ──
def req(method, url, headers=None, body=None):
    r = urllib.request.Request(url, data=body, headers=headers or {}, method=method)
    try:
        x = urllib.request.urlopen(r, timeout=20)
        return x.status, x.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def e2e():
    from app.security import sign
    s = load_secrets()
    dev, op = s["devices"][0], s["operators"][0]
    port = free_port()
    pf = subprocess.Popen(KC + ["-n", NS, "port-forward", "svc/gateway", f"{port}:80"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    base, ok = f"http://127.0.0.1:{port}", True
    try:
        for _ in range(50):
            try:
                if req("GET", base + "/healthz")[0] == 200:
                    break
            except Exception:
                time.sleep(0.2)
        H_OP = {"Authorization": f"Bearer {op['token']}"}
        n_req = [0]
        seq0 = int(time.time())                      # 일련번호는 매번 새로 (같은 번호를 다시 쓰면 재전송으로 거부된다 - 정상 동작)

        def fresh_ip():
            """게이트웨이는 출발지별로 분당 60회로 제한한다. 측정용 폴링이 그 한도에 걸리지 않게 요청마다 다른 출발지 헤더를 붙인다
            (실제 사용자 흉내가 아니라 측정 도구의 사정 - 한도 자체는 ② 에서 따로 본다)."""
            n_req[0] += 1
            return {"CF-Connecting-IP": f"7.7.{n_req[0] // 250}.{n_req[0] % 250 + 1}"}

        def post_events(seq, events, secret=None, ip=None):
            body = json.dumps({"events": events}).encode()
            ts = int(time.time())
            h = {"Authorization": f"Bearer {dev['token']}", "X-Timestamp": str(ts), "X-Seq": str(seq),
                 "X-Signature": sign((secret or dev["secret"]).encode(), ts, seq, body), **(ip or {})}
            return req("POST", f"{base}/api/v1/sites/site-a/events", h, body)

        # ① 비인가 Modbus 쓰기 → (게이트웨이 → ingest → 버스 → detection → response) → 운전원 조회에 차단이 보인다
        t0 = time.time()
        code, _ = post_events(seq0, [{"t": 1, "type": "MB_WRITE", "detail": "fc5 a1 v0 ip=10.0.0.9"}], ip=fresh_ip())
        seen = None
        while time.time() - t0 < 20 and not seen:
            c, b = req("GET", f"{base}/api/v1/sites/site-a/blocklist", {**H_OP, **fresh_ip()})
            seen = json.loads(b).get("blocked") if c == 200 else None
            time.sleep(0.1)
        print(f"① 비인가 쓰기 수신 {code} → 운전원 조회에 차단 " + (f"{(time.time() - t0) * 1000:.0f}ms 만에 보임" if seen else "안 보임(실패)"))
        ok &= code == 200 and bool(seen)

        # ② 같은 서명 요청을 게이트웨이로 40번 → ingest 파드 2개에 나뉘어도 정확히 1번만 통과 (Redis 공유 상태)
        body = json.dumps({"events": [{"t": 1, "type": "FAIL", "detail": "x"}]}).encode()
        ts = int(time.time())
        h = {"Authorization": f"Bearer {dev['token']}", "X-Timestamp": str(ts), "X-Seq": str(seq0 + 10),
             "X-Signature": sign(dev["secret"].encode(), ts, seq0 + 10, body)}
        codes = [req("POST", f"{base}/api/v1/sites/site-a/events", {**h, "CF-Connecting-IP": f"8.8.{i}.1"}, body)[0] for i in range(40)]
        print(f"② 같은 요청 40번(ingest 파드 2개): 200 {codes.count(200)}번 · 409 {codes.count(409)}번 · 그 밖 {len(codes) - codes.count(200) - codes.count(409)}번")
        ok &= codes.count(200) == 1

        # ③ 보고서: operator → report 서비스(클러스터 안 내부 호출)
        code, b = req("POST", f"{base}/api/v1/sites/site-a/report?minutes=60", {**H_OP, **fresh_ip()})
        rep = json.loads(b) if code == 200 else {}
        print(f"③ 보고서(operator → report): {code} engine={rep.get('engine')} 사건 {rep.get('events')}건")
        ok &= code == 200 and "report" in rep

        # ④ 경로 분리: 게이트웨이는 메서드로 갈라 보낸다. 내부 API 와 없는 경로는 밖에서 닿지 않는다
        c1 = req("GET", f"{base}/internal/sites/site-a/report", fresh_ip())[0]
        c2 = req("POST", f"{base}/internal/sites/site-a/report", {"X-Internal-Token": s["internal_token"], **fresh_ip()})[0]
        c3 = req("GET", f"{base}/api/v1/sites/site-a/summary", {"Authorization": f"Bearer {dev['token']}", **fresh_ip()})[0]
        print(f"④ 게이트웨이 밖에서 /internal: GET {c1} · POST(올바른 토큰) {c2} (둘 다 404 여야 함) / 장치 summary {c3} (200)")
        ok &= c1 == 404 and c2 == 404 and c3 == 200
    finally:
        pf.terminate()
    print("결과:", "모두 통과" if ok else "실패 있음")
    return 0 if ok else 1


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "up":
        up()
    elif cmd == "down":
        down()
    elif cmd == "e2e":
        sys.exit(e2e())
    else:
        sys.exit(__doc__)
