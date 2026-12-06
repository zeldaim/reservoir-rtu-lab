#!/usr/bin/env python3
"""uvicorn 워커 2개에 같은 서명 요청을 동시에 N번 보내 몇 번 통과하는지 센다 (문서 3.47 의 약점 실측).

  python tools/replay_workers.py memory   # 상태가 워커 메모리 → 워커 수만큼 통과(재전송 방어 무력화)
  python tools/replay_workers.py redis    # 상태가 Redis → 정확히 1번만 통과
  python tools/replay_workers.py full     # Redis + PostgreSQL → 1번만 통과, DB 에도 사건이 정확히 1건

서버는 이 스크립트가 직접 띄우고 끈다. 필요: uvicorn · redis(서버 127.0.0.1:6379).
"""
import concurrent.futures as cf
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from app.security import sign  # noqa: E402

N, WORKERS, PORT = 40, 2, 8089
DEVICES = [{"device_id": "rtu-a1", "site_id": "site-a", "token": "tok-a1", "secret": "secret-a1"}]


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def run(mode: str) -> dict:
    port = free_port()
    tmp = tempfile.mkdtemp()
    env = {**os.environ, "DEVICES": json.dumps(DEVICES), "OPERATORS": "[]", "DB_PATH": os.path.join(tmp, "r.db")}
    pgurl = os.environ.get("DB_URL", "postgresql://rtu:rtu-dev-only@127.0.0.1:5432/rtu_test")
    if mode in ("redis", "full"):
        env["STATE_URL"] = os.environ.get("STATE_URL", "redis://127.0.0.1:6379/14")
        import redis
        redis.Redis.from_url(env["STATE_URL"]).flushdb()
    if mode == "full":
        import psycopg
        env["DB_URL"] = pgurl
        with psycopg.connect(pgurl, autocommit=True) as c:          # 이전 실행 흔적 지우기
            c.execute("DROP TABLE IF EXISTS events, device_seq, detections, reports, blocks, safe_mode, responses")
    p = subprocess.Popen([sys.executable, "-m", "uvicorn", "app.main:app", "--port", str(port), "--workers", str(WORKERS),
                          "--log-level", "warning"], cwd=ROOT, env=env)
    try:
        for _ in range(100):
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=1)
                break
            except Exception:
                time.sleep(0.2)
        body = json.dumps({"events": [{"t": 1, "type": "FAIL", "detail": "x"}]}).encode()
        ts = int(time.time())
        hdr = {"Authorization": "Bearer tok-a1", "X-Timestamp": str(ts), "X-Seq": "1",
               "X-Signature": sign(b"secret-a1", ts, 1, body), "X-Client-IP": "9.9.9.9"}

        def one(i):
            req = urllib.request.Request(f"http://127.0.0.1:{port}/api/v1/sites/site-a/events", data=body, headers={**hdr, "X-Client-IP": f"9.9.9.{i}"})
            try:
                return urllib.request.urlopen(req, timeout=10).status
            except urllib.error.HTTPError as e:
                return e.code
        with cf.ThreadPoolExecutor(N) as ex:
            codes = list(ex.map(one, range(N)))
        out = {c: codes.count(c) for c in sorted(set(codes))}
        if mode == "full":
            import psycopg
            with psycopg.connect(pgurl) as c:
                out["db_events"] = c.execute("SELECT count(*) FROM events").fetchone()[0]
        return out
    finally:
        p.terminate()
        p.wait(10)


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else "redis"
    r = run(mode)
    ok = r.get(200, 0)
    print(f"상태={mode} 워커={WORKERS} 같은 요청 {N}번 → {r}  (통과 {ok}번)")
    good = (ok == 1 and r.get("db_events", 1) == 1) if mode in ("redis", "full") else ok != 1
    sys.exit(0 if good else 1)
