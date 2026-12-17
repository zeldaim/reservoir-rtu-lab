#!/usr/bin/env python3
"""마이크로서비스를 kind 클러스터에 올리고 끝에서 끝까지 확인한다 (WSL Ubuntu 안에서 실행).

  python deploy.py up       이미지가 이미 클러스터에 있다고 보고(build_images.sh) 네임스페이스 · 시크릿 · 서비스를 올린다
  python deploy.py e2e      게이트웨이를 거쳐 흐름 확인: 차단 · 보고서 · 재전송 방어(파드 여러 개) · 경로 분리
  python deploy.py netpol   서비스별 NetworkPolicy 실측: 적용 전(양성 대조)과 후를 허용 호출 표(gen.FLOWS)와 대조한다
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
sys.path.insert(0, str(HERE))
import gen  # noqa: E402  (서비스 표 · 허용 호출 표)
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


TLS_DIR = Path.home() / ".rtu_k8s_tls"       # 레포 밖. CA 개인키는 여기에만 두고 클러스터에는 넣지 않는다
TLS_NAMES = sorted(gen.SERVICES)                  # 서비스 9개 전부(저장소 포함)가 각자 인증서를 갖는다


def sh(*a, cwd):
    r = subprocess.run(a, cwd=cwd, capture_output=True, text=True)
    if r.returncode:
        sys.exit(f"{a[0]} {a[1]} 실패: {r.stderr.strip()[:300]}")


def make_tls():
    """CA 1개 + 서비스별 인증서(서버·클라이언트 겸용, 짧은 수명). 이미 있으면 다시 만들지 않는다."""
    TLS_DIR.mkdir(mode=0o700, exist_ok=True)
    if not (TLS_DIR / "ca.crt").exists():
        sh("openssl", "req", "-x509", "-newkey", "rsa:3072", "-nodes", "-keyout", "ca.key", "-out", "ca.crt", "-days", "30",
           "-subj", "/CN=rtu-internal-ca", cwd=TLS_DIR)
    for n in TLS_NAMES:
        if (TLS_DIR / f"{n}.crt").exists():
            continue
        sh("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{n}.key", "-out", f"{n}.csr", "-subj", f"/CN={n}", cwd=TLS_DIR)
        san = ",".join(f"DNS:{x}" for x in (n, f"{n}.{gen.NS}", f"{n}.{gen.NS}.svc", f"{n}.{gen.NS}.svc.cluster.local"))
        (TLS_DIR / f"{n}.ext").write_text(f"subjectAltName={san}\nextendedKeyUsage=serverAuth,clientAuth\nbasicConstraints=CA:FALSE\n")
        sh("openssl", "x509", "-req", "-in", f"{n}.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial", "-out", f"{n}.crt",
           "-days", "30", "-extfile", f"{n}.ext", cwd=TLS_DIR)
    for f in TLS_DIR.glob("*.key"):
        f.chmod(0o600)
    for n in TLS_NAMES:                               # 서비스마다 자기 인증서만 든 시크릿 (다른 서비스 키는 못 본다)
        sec = {"apiVersion": "v1", "kind": "Secret", "metadata": {"name": f"tls-{n}", "namespace": NS}, "type": "Opaque",
               "stringData": {"ca.crt": (TLS_DIR / "ca.crt").read_text(), "tls.crt": (TLS_DIR / f"{n}.crt").read_text(),
                              "tls.key": (TLS_DIR / f"{n}.key").read_text()}}
        kc("apply", "-f", "-", stdin=json.dumps(sec))


def up():
    s = load_secrets()
    kc("create", "namespace", NS, check=False)
    kc("apply", "-f", str(HERE / "rtu.yaml"), "--dry-run=server")        # 서버가 매니페스트를 받아들이는지 먼저 (네임스페이스가 있어야 한다)
    sec = {"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "rtu-secrets", "namespace": NS}, "type": "Opaque",
           "stringData": {"DEVICES": json.dumps(s["devices"]), "OPERATORS": json.dumps(s["operators"]), "INTERNAL_TOKEN": s["internal_token"],
                          "POSTGRES_PASSWORD": s["pg_password"], "DB_URL": f"postgresql://rtu:{s['pg_password']}@postgres:5432/rtu?{gen.PG_SSL}"}}
    kc("apply", "-f", "-", stdin=json.dumps(sec))
    make_tls()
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


def cluster_secrets() -> dict:
    """클러스터의 rtu-secrets 에서 시험에 필요한 값만 읽는다 (deploy.py up 으로 올렸든 Terraform 으로 올렸든 같게 동작). 출력하지 않는다."""
    import base64
    raw = json.loads(kc("-n", NS, "get", "secret", "rtu-secrets", "-o", "json"))["data"]
    g = lambda k: base64.b64decode(raw[k]).decode()  # noqa: E731
    return {"devices": json.loads(g("DEVICES")), "operators": json.loads(g("OPERATORS")), "internal_token": g("INTERNAL_TOKEN")}


def e2e():
    from app.security import sign
    s = cluster_secrets()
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
        # ⑤ mTLS 음성 시험: report 에 (a) 평문 HTTP (b) 인증서 없는 TLS (c) 올바른 인증서 로 각각 걸어 본다 (operator 파드 안에서)
        code = ("import ssl,socket,urllib.request as u\n"
                "def t(f):\n"
                "    try: return f()\n"
                "    except Exception as e: return type(e).__name__\n"
                "ca=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); ca.load_verify_locations('/tls/ca.crt')\n"
                "from app import mtls\n"
                "print('plain',t(lambda: u.urlopen('http://report:8000/healthz',timeout=5).status))\n"
                "print('nocert',t(lambda: u.urlopen('https://report:8000/healthz',timeout=5,context=ca).status))\n"
                "print('mtls',t(lambda: u.urlopen('https://report:8000/healthz',timeout=5,context=mtls.client_context()).status))\n")
        res = dict(l.split(" ", 1) for l in kc("-n", NS, "exec", "deploy/operator", "--", "python", "-c", code).strip().splitlines())
        print(f"⑤ report 에 평문 HTTP: {res.get('plain')} · 인증서 없는 TLS: {res.get('nocert')} · 올바른 인증서(mTLS): {res.get('mtls')}")
        ok &= res.get("mtls", "").strip() == "200" and res.get("plain", "").strip() != "200" and res.get("nocert", "").strip() != "200"
        # ⑥ 저장소 mTLS 음성 시험 (operator 파드 안에서): 평문 · 인증서 없는 TLS 는 거부, 올바른 인증서는 통과. 예외는 클래스 이름만 출력한다(비밀번호 보호)
        code2 = ("import os,ssl,redis,psycopg\n"
                 "def t(f):\n"
                 "    try: return f()\n"
                 "    except BaseException as e: return type(e).__name__\n"
                 "base=os.environ['DB_URL'].split('?')[0]\n"
                 "d='/tls/'\n"
                 "def pg(q):\n"
                 "    with psycopg.connect(base+'?'+q,connect_timeout=5) as c: return c.execute('select 1').fetchone()[0]\n"
                 "print('redis_plain',t(lambda: redis.Redis(host='redis',port=6379,socket_timeout=5).ping()))\n"
                 "print('redis_nocert',t(lambda: redis.Redis(host='redis',port=6379,ssl=True,ssl_ca_certs=d+'ca.crt',socket_timeout=5).ping()))\n"
                 "print('redis_mtls',t(lambda: redis.Redis.from_url(os.environ['STATE_URL'],socket_timeout=5).ping()))\n"
                 "print('pg_plain',t(lambda: pg('sslmode=disable')))\n"
                 "print('pg_nocert',t(lambda: pg('sslmode=verify-full&sslrootcert='+d+'ca.crt')))\n"
                 "print('pg_mtls',t(lambda: pg(os.environ['DB_URL'].split('?')[1])))\n")
        r2 = dict(l.split(" ", 1) for l in kc("-n", NS, "exec", "deploy/operator", "--", "python", "-c", code2).strip().splitlines())
        r2 = {k: v.strip() for k, v in r2.items()}
        print(f"⑥ Redis  평문: {r2.get('redis_plain')} · 인증서 없는 TLS: {r2.get('redis_nocert')} · mTLS: {r2.get('redis_mtls')}")
        print(f"   Postgres 평문: {r2.get('pg_plain')} · 인증서 없는 TLS: {r2.get('pg_nocert')} · mTLS: {r2.get('pg_mtls')}")
        ok &= (r2.get("redis_mtls") == "True" and r2.get("pg_mtls") == "1"
               and r2.get("redis_plain") not in ("True",) and r2.get("redis_nocert") not in ("True",)
               and r2.get("pg_plain") != "1" and r2.get("pg_nocert") != "1")
        # ⑦ 호출자 신원(CN) 검사: 같은 CA 의 진짜 인증서라도 허용 호출 표에 없는 서비스면 끊긴다.
        #    NetworkPolicy 와 떼어 보려고 파드 안 루프백(127.0.0.1)으로 건다 - 루프백은 정책이 적용되지 않는다.
        #    report 파드의 report 인증서 → report (허용: operator 만), ingest 파드의 ingest 인증서 → ingest (허용: gateway 만)
        code3 = ("import http.client\n"
                 "from app import mtls\n"
                 "def t():\n"
                 "    ctx=mtls.client_context(); ctx.check_hostname=False\n"
                 "    try:\n"
                 "        c=http.client.HTTPSConnection('127.0.0.1',8000,context=ctx,timeout=5); c.request('GET','/healthz'); return c.getresponse().status\n"
                 "    except Exception as e: return type(e).__name__\n"
                 "print(t())\n")
        res7, why = {}, {}
        for d in ("report", "ingest"):          # 복제본이 여럿이면 같은 파드에서 걸고 그 파드 기록을 본다
            pod = kc("-n", NS, "get", "pod", "-l", f"{gen.LABEL}={d},app.kubernetes.io/part-of=rtu", "-o", "jsonpath={.items[0].metadata.name}").strip()
            res7[d] = kc("-n", NS, "exec", pod, "--", "python", "-c", code3).strip()
            # 다른 이유(포트 · 인증서 파일)로 실패해도 200 이 아니게 되므로, 서버가 CN 때문에 끊었다는 기록까지 확인한다
            why[d] = f"mtls peer rejected cn={d}" in kc("-n", NS, "logs", pod, "--since=2m")
        print(f"⑦ 같은 CA 다른 서비스 인증서: report 인증서 → report {res7['report']} · ingest 인증서 → ingest {res7['ingest']} "
              f"(200 이 아니어야 함, ③ 의 operator → report 는 200) / 서버의 CN 거부 기록: report {why['report']} · ingest {why['ingest']}")
        ok &= all(v != "200" for v in res7.values()) and all(why.values())
        # ⑧ 저장소 CN 검사(PostgreSQL): postgres 파드 안 루프백에서 postgres 자신의 인증서(같은 CA, 맵에 없는 CN)로 접속한다.
        #    비밀번호 · 인증서 · CA 가 모두 맞아도 CN 이 pg_ident 맵에 없으면 거부돼야 한다. 대조는 ⑥ 의 operator → postgres(통과).
        #    서버 기록 "no match in usermap" 까지 확인해 다른 이유(비밀번호 · 파일)로 실패한 것과 구분한다.
        pgpod = kc("-n", NS, "get", "pod", "-l", f"{gen.LABEL}=postgres", "-o", "jsonpath={.items[0].metadata.name}").strip()
        q = "host=127.0.0.1 dbname=rtu user=rtu sslmode=verify-ca sslrootcert=/tls/ca.crt sslcert=/tls/tls.crt sslkey=/tls/tls.key connect_timeout=5"
        got8 = kc("-n", NS, "exec", pgpod, "--", "sh", "-c", f'PGPASSWORD="$POSTGRES_PASSWORD" psql "{q}" -tAc "select 1"', check=False).strip() or "거부"
        why8 = "no match in usermap" in kc("-n", NS, "logs", pgpod, "--since=2m")
        print(f"⑧ 같은 CA 의 맵에 없는 인증서(CN=postgres) → PostgreSQL: {got8} (거부여야 함, ⑥ 의 operator 는 통과) / 서버의 usermap 거부 기록: {why8}")
        ok &= got8 != "1" and why8

        # ⑨ 관제 화면 (2026-12-16): 게이트웨이 → operator 로 화면 파일 · 로그인 · 사건 처리까지.
        #    세션은 Redis(operator 파드가 여러 개여도 유지), 사건 상태는 PostgreSQL. 쿠키로 쓰는 요청은 전용 헤더 없으면 403(CSRF).
        def raw(method, path, headers=None, body=None):
            r = urllib.request.Request(base + path, data=body, headers={**(headers or {}), **fresh_ip()}, method=method)
            try:
                x = urllib.request.urlopen(r, timeout=20)
                return x.status, x.headers, x.read()
            except urllib.error.HTTPError as e:
                return e.code, e.headers, e.read()
        c_page, h_page, b_page = raw("GET", "/console/")
        csps = h_page.get_all("Content-Security-Policy") or []
        page_ok = c_page == 200 and "배수지 RTU 관제".encode() in b_page and len(csps) == 1 and "script-src 'self'" in csps[0]
        c_login, h_login, _ = raw("POST", "/api/v1/console/login", {"Content-Type": "application/json", "X-RTU-Console": "1"}, json.dumps({"token": op["token"]}).encode())
        set_cookie = h_login.get("Set-Cookie", "")
        cookie = set_cookie.split(";", 1)[0]
        cookie_ok = c_login == 200 and cookie.startswith("__Host-rtu_console=") and all(f in set_cookie.lower() for f in ("httponly", "secure", "samesite=strict"))
        CK = {"Cookie": cookie}
        c_ov, _, b_ov = raw("GET", "/api/v1/console/overview", CK)
        c_cs, _, b_cs = raw("GET", "/api/v1/console/cases?status=all", CK)
        rows = json.loads(b_cs).get("cases", []) if c_cs == 200 else []
        target = next((r for r in rows if r["case"]["status"] == "new"), None)
        c_csrf = c_ack = fp_before = fp_after = None
        if target:
            url = f"/api/v1/sites/{target['site_id']}/cases/{target['id']}"
            ack = json.dumps({"action": "ack", "note": "e2e"}).encode()
            c_csrf = raw("POST", url, {**CK, "Content-Type": "application/json"}, ack)[0]
            c_ack = raw("POST", url, {**CK, "Content-Type": "application/json", "X-RTU-Console": "1"}, ack)[0]
            # 판정 → 규칙별 오탐률: 오탐으로 종결하면 그 규칙의 오탐 수가 하나 는다 (PostgreSQL 집계)
            def fp_of(kind):
                c, _, b = raw("GET", "/api/v1/console/rule_quality?days=1", CK)
                return next((r["false_positive"] for r in json.loads(b)["rules"] if r["kind"] == kind), 0) if c == 200 else None
            fp_before = fp_of(target["det"]["kind"])
            close = json.dumps({"action": "close", "resolution": "false_positive", "note": "e2e"}).encode()
            raw("POST", url, {**CK, "Content-Type": "application/json", "X-RTU-Console": "1"}, close)
            fp_after = fp_of(target["det"]["kind"])
        raw("POST", "/api/v1/console/logout", {**CK, "X-RTU-Console": "1"})
        c_after = raw("GET", "/api/v1/console/me", CK)[0]
        print(f"⑨ 관제 화면: 페이지 {c_page}(CSP {len(csps)}개 · 화면용={page_ok}) · 로그인 {c_login}(쿠키 속성={cookie_ok}) · 개요 {c_ov} · "
              f"사건 {len(rows)}건 · 헤더 없는 쿠키 쓰기 {c_csrf}(403 이어야) · 확인 {c_ack} · 오탐 종결 → 규칙 오탐 {fp_before}→{fp_after} · "
              f"로그아웃 뒤 {c_after}(401 이어야)")
        ok &= (page_ok and cookie_ok and c_ov == 200 and target is not None and c_csrf == 403 and c_ack == 200 and c_after == 401
               and fp_before is not None and fp_after == fp_before + 1)
    finally:
        pf.terminate()
    print("결과:", "모두 통과" if ok else "실패 있음")
    return 0 if ok else 1


# ── NetworkPolicy 실측 ──
PROBE_CODE = """
import socket, sys, json, concurrent.futures as cf
t = json.loads(sys.argv[1])
def c(x):
    n, h, p = x
    try:
        socket.create_connection((h, p), timeout=3).close()
        return n, True
    except Exception:
        return n, False
print(json.dumps(dict(cf.ThreadPoolExecutor(32).map(c, t))))
"""
EXTERNAL_NS = "rtu-outside"


def probe_pod(name: str, namespace: str, labels: dict) -> dict:
    return {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": name, "namespace": namespace, "labels": labels},
            "spec": {"automountServiceAccountToken": False, "restartPolicy": "Never",
                     "securityContext": {"runAsNonRoot": True, "runAsUser": 1000, "seccompProfile": {"type": "RuntimeDefault"}},
                     "containers": [{"name": "p", "image": gen.API_IMG, "imagePullPolicy": "IfNotPresent", "command": ["sleep", "3600"],
                                     "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]}}}]}}


def make_probes():
    # 지난 실행의 프로브가 Terminating 으로 남아 있으면 같은 이름으로 만든 새 파드와 섞이므로, 지워진 것을 확인하고 시작한다
    kc("-n", gen.NS, "delete", "pod", "-l", "rtu/probe=1", "--ignore-not-found", "--wait=true", "--timeout=90s")
    kc("delete", "namespace", EXTERNAL_NS, "--ignore-not-found", "--wait=true", "--timeout=120s")
    kc("create", "namespace", EXTERNAL_NS)
    pods = [probe_pod(f"probe-{n}", gen.NS, {gen.LABEL: n, "rtu/probe": "1"}) for n in gen.SERVICES] +            [probe_pod("probe-external", EXTERNAL_NS, {"rtu/probe": "1"})]
    kc("apply", "-f", "-", stdin=json.dumps({"apiVersion": "v1", "kind": "List", "items": pods}))
    kc("-n", gen.NS, "wait", "--for=condition=Ready", "pod", "-l", "rtu/probe=1", "--timeout=120s")
    kc("-n", EXTERNAL_NS, "wait", "--for=condition=Ready", "pod/probe-external", "--timeout=120s")


def measure() -> dict:
    """{출발: {도착: 열림 여부}}. 도착은 Service 가 있는 것(포트 포함)."""
    dests = {n: s for n, s in gen.SERVICES.items() if "svc_port" in s}
    out = {}
    for src in list(gen.SERVICES) + ["external"]:
        ns = EXTERNAL_NS if src == "external" else gen.NS
        targets = [[dst, f"{dst}.{gen.NS}.svc.cluster.local", d["svc_port"]] for dst, d in dests.items() if dst != src]
        res = kc("-n", ns, "exec", f"probe-{src}", "--", "python", "-c", PROBE_CODE, json.dumps(targets))
        out[src] = json.loads(res.strip().splitlines()[-1])
    return out


def expected(src: str, dst: str) -> bool:
    s = "EXTERNAL" if src == "external" else src
    return any(f[0] == s and f[1] == dst for f in gen.FLOWS)


def settle(done, timeout=90):
    """Calico 가 규칙을 파드에 반영하는 데는 시간이 든다. 기대 상태가 될 때까지 다시 측정한다(최대 timeout 초).
    끝내 안 맞으면 마지막 측정값을 돌려주고, 부른 쪽이 어긋남으로 보고한다 - 기다려서 맞춘 것이 아니라 못 맞춘 것을 숨기지 않는다."""
    end = time.time() + timeout
    while True:
        m = measure()
        if done(m) or time.time() > end:
            return m
        time.sleep(4)


def netpol() -> int:
    make_probes()
    kc("-n", gen.NS, "delete", "networkpolicy", "--all", "--ignore-not-found")
    before = settle(lambda m: all(v for r in m.values() for v in r.values()))
    total = sum(len(v) for v in before.values())
    opened = sum(sum(v.values()) for v in before.values())
    print(f"(1) 정책 없음(양성 대조): {total}개 경로 중 {opened}개 열림 - 전부 열려야 측정이 믿을 만하다")
    ok = opened == total
    kc("apply", "-f", str(HERE / "networkpolicy.yaml"))
    after = settle(lambda m: all(o == expected(s_, d) for s_, r in m.items() for d, o in r.items()))
    allowed_n = sum(1 for s, v in after.items() for d in v if expected(s, d))
    bad = []
    rows = []
    for s, v in after.items():
        for d, is_open in v.items():
            want = expected(s, d)
            rows.append({"src": s, "dst": d, "expected": want, "open": is_open})
            if is_open != want:
                bad.append((s, d, want, is_open))
    print(f"(2) 정책 적용 뒤: {total}개 경로 중 허용 {allowed_n}개가 기대값, 어긋남 {len(bad)}개")
    for s, d, want, got in bad:
        print(f"    어긋남: {s} → {d} 기대 {'열림' if want else '막힘'} · 실측 {'열림' if got else '막힘'}")
    print("    허용된 호출: " + ", ".join(f"{r['src']}→{r['dst']}" for r in rows if r["open"]))
    ok = ok and not bad
    Path(ROOT / "docs" / "data" / "k8s_microservices_netpol.json").write_text(
        json.dumps({"paths": total, "baseline_open": opened,
                    "expected_open": allowed_n, "mismatch": len(bad), "rows": rows}, ensure_ascii=False, indent=1), encoding="utf-8")
    kc("-n", gen.NS, "delete", "pod", "-l", "rtu/probe=1", "--wait=false", check=False)
    kc("delete", "namespace", EXTERNAL_NS, "--wait=false", check=False)
    print("결과:", "정책이 표대로 강제됨" if ok else "실패 있음")
    return 0 if ok else 1


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "up":
        up()
    elif cmd == "down":
        down()
    elif cmd == "e2e":
        sys.exit(e2e())
    elif cmd == "netpol":
        sys.exit(netpol())
    else:
        sys.exit(__doc__)
