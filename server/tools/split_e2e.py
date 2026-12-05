#!/usr/bin/env python3
"""분리된 서비스를 실제 프로세스로 띄워 끝에서 끝까지 확인한다 (Redis · PostgreSQL 필요).

  python tools/split_e2e.py          # 흐름 확인
  python tools/split_e2e.py bench    # 수신 응답 시간: 모놀리스(all) vs 분리(ingest)

띄우는 것: ingest · operator · report (uvicorn) + detection · response · alert (워커) + 가짜 웹훅(알림 받는 쪽).
확인: ① 비인가 쓰기 → 수 초 안에 운전원 서비스에서 차단이 보인다 ② 장치 구간 거부 → 알림이 웹훅에 도착
      ③ 보고서가 report 서비스를 거쳐 온다 ④ 다른 역할의 경로는 그 서비스에 없다.
"""
import http.server
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from app.security import sign  # noqa: E402

PG = os.environ.get("DB_URL", "postgresql://rtu:rtu-dev-only@127.0.0.1:5432/rtu_test")
REDIS = os.environ.get("STATE_URL", "redis://127.0.0.1:6379/13")
DEVICES = [{"device_id": "rtu-a1", "site_id": "site-a", "token": "tok-a1", "secret": "secret-a1"}]
OPERATORS = [{"name": "운전원A", "token": "op-a", "sites": ["site-a"]}]
MBW = [{"t": 1, "type": "MB_WRITE", "detail": "fc5 a1 v0 ip=10.0.0.9"}]


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def http_call(method, url, headers=None, body=None):
    req = urllib.request.Request(url, data=body, headers=headers or {}, method=method)
    try:
        r = urllib.request.urlopen(req, timeout=15)
        return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def post_events(base, seq, events=MBW, secret=b"secret-a1"):
    body = json.dumps({"events": events}).encode()
    ts = int(time.time())
    return http_call("POST", f"{base}/api/v1/sites/site-a/events", {
        "Authorization": "Bearer tok-a1", "X-Timestamp": str(ts), "X-Seq": str(seq),
        "X-Signature": sign(secret, ts, seq, body), "X-Client-IP": f"9.9.{seq % 250}.1"}, body)


class Stack:
    def __init__(self, roles, webhook=None, db=PG):
        self.procs, self.ports, self.webhook = [], {}, webhook
        import psycopg, redis
        redis.Redis.from_url(REDIS).flushdb()
        with psycopg.connect(db, autocommit=True) as c:
            c.execute("DROP TABLE IF EXISTS events, device_seq, detections, reports, blocks, safe_mode, responses")
        self.env = {**os.environ, "DEVICES": json.dumps(DEVICES), "OPERATORS": json.dumps(OPERATORS), "DB_URL": db,
                    "STATE_URL": REDIS, "INTERNAL_TOKEN": "e2e-internal", "MODBUS_WRITERS": "", "PYTHONUNBUFFERED": "1"}
        self.log = tempfile.mkdtemp()
        for r in roles:
            self.start(r)

    def start(self, role):
        env = dict(self.env)
        if role in ("ingest", "operator", "report", "all"):
            port = free_port()
            self.ports[role] = port
            env["SERVICE_ROLE"] = role
            if role == "operator":
                env["REPORT_URL"] = f"http://127.0.0.1:{self.ports['report']}"
            cmd = [sys.executable, "-m", "uvicorn", "app.main:app", "--port", str(port), "--log-level", "warning"]
        else:
            if role == "alert" and self.webhook:
                env["SLACK_WEBHOOK_URL"] = self.webhook
            cmd = [sys.executable, "-m", "app.workers", role]
        self.procs.append(subprocess.Popen(cmd, cwd=ROOT, env=env, stdout=open(os.path.join(self.log, role + ".log"), "w"), stderr=subprocess.STDOUT))

    def wait_ready(self):
        for role, port in self.ports.items():
            for _ in range(150):
                try:
                    urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=1)
                    break
                except Exception:
                    time.sleep(0.2)
            else:
                raise SystemExit(f"{role} 서비스가 안 뜸 (로그: {self.log})")

    def url(self, role):
        return f"http://127.0.0.1:{self.ports[role]}"

    def stop(self):
        for p in self.procs:
            p.terminate()
        for p in self.procs:
            try:
                p.wait(10)
            except Exception:
                p.kill()


def until(fn, timeout=15.0):
    t0 = time.time()
    while time.time() - t0 < timeout:
        v = fn()
        if v:
            return time.time() - t0
        time.sleep(0.05)
    return None


def flow():
    got = []

    class H(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            got.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            self.send_response(200)
            self.end_headers()

        def log_message(self, *a):
            pass
    hook = http.server.HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=hook.serve_forever, daemon=True).start()
    st = Stack(["report", "ingest", "operator", "detection", "response", "alert"], webhook=f"http://127.0.0.1:{hook.server_address[1]}")
    ok = True
    try:
        st.wait_ready()
        time.sleep(1.0)                                              # 워커가 소비자 그룹에 붙을 시간
        ing, op = st.url("ingest"), st.url("operator")
        H_OP = {"Authorization": "Bearer op-a"}

        t0 = time.time()
        code, _ = post_events(ing, 1)
        t_ack = time.time() - t0
        lat = until(lambda: json.loads(http_call("GET", f"{op}/api/v1/sites/site-a/blocklist", H_OP)[1]).get("blocked"))
        print(f"① 비인가 쓰기: 수신 {code} ({t_ack * 1000:.0f}ms) → 운전원 서비스에서 차단이 보임까지 "
              + (f"{lat * 1000:.0f}ms" if lat is not None else "안 보임(실패)"))
        ok &= code == 200 and lat is not None

        post_events(ing, 2, secret=b"wrong")                          # 장치 구간 위조 시도
        lat2 = until(lambda: any("DEVICE_AUTH_REJECT" in m.get("text", "") for m in got))
        print("② 장치 구간 거부 → 알림 웹훅 도착: " + (f"{lat2 * 1000:.0f}ms" if lat2 is not None else "안 옴(실패)"))
        ok &= lat2 is not None

        code, body = http_call("POST", f"{op}/api/v1/sites/site-a/report?minutes=60", H_OP)
        rep = json.loads(body) if code == 200 else {}
        print(f"③ 보고서(operator → report 서비스): {code} engine={rep.get('engine')} 사건 {rep.get('events')}건")
        ok &= code == 200 and "report" in rep

        c1, _ = http_call("GET", f"{ing}/api/v1/sites/site-a/blocklist", H_OP)
        c2, _ = http_call("POST", f"{op}/api/v1/sites/site-a/events", {}, b"{}")
        c3, _ = http_call("POST", f"{op}/internal/sites/site-a/report", {"X-Internal-Token": "e2e-internal"})
        print(f"④ 다른 역할의 경로: ingest 의 운전원 API {c1} · operator 의 장치 API {c2} · operator 의 내부 API {c3}  (모두 404/405 여야 함)")
        ok &= c1 == 404 and c2 in (404, 405) and c3 in (404, 405)
    finally:
        st.stop()
        hook.shutdown()
    print("결과:", "모두 통과" if ok else "실패 있음")
    return 0 if ok else 1


def bench(n=150):
    res = {}
    for role, workers in (("all", []), ("ingest", ["detection", "response"])):
        st = Stack((["report"] if role == "ingest" else []) + [role] + workers)
        try:
            st.wait_ready()
            time.sleep(1.0)
            base = st.url(role)
            normal = [{"t": 1, "type": "PLANT_TEL", "detail": "ph=7.20 ntu=0.400 cl=0.80"}] * 40
            lat = []
            for i in range(1, n + 1):
                t0 = time.time()
                code, _ = post_events(base, i, normal)
                lat.append((time.time() - t0) * 1000)
                assert code == 200, code
            lat.sort()
            res[role] = (sum(lat) / n, lat[n // 2], lat[int(n * 0.95)])
        finally:
            st.stop()
    for role, (mean, p50, p95) in res.items():
        print(f"{role:7} 평균 {mean:6.1f}ms · 중앙값 {p50:6.1f}ms · p95 {p95:6.1f}ms  (사건 40개짜리 요청 {n}번, 직렬)")
    return 0


if __name__ == "__main__":
    sys.exit(bench() if len(sys.argv) > 1 and sys.argv[1] == "bench" else flow())
