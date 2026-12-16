#!/usr/bin/env python3
"""마이크로서비스 배포 매니페스트(rtu.yaml)와 서비스별 NetworkPolicy(networkpolicy.yaml)를 서비스 표 하나에서 만든다.

  python network/k8s/microservices/gen.py            # 두 파일을 쓴다
  python network/k8s/microservices/gen.py --check    # 파일이 표와 같은지만 본다 (CI 용)

서비스 표(SERVICES) 와 허용 호출 표(FLOWS) 가 원본이다. 손으로 YAML 을 고치지 않는다.
FLOWS 에 없는 호출은 전부 막힌다 (기본 거부) - policy.json 의 구역 · 통로 정책을 서비스 사이로 줄인 것.
"""
from __future__ import annotations

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))
import render  # noqa: E402  (to_yaml)

NS = "rtu"
API_IMG, REDIS_IMG, PG_IMG, NGINX_IMG = "rtu-api:dev", "rtu/redis:8.2.12-up", "rtu/postgres:18.7-up", "rtu/nginx:1.29.8-up"   # images/*/Dockerfile (다이제스트 고정 + apk upgrade)

# 서비스 표: 이름 → (종류, 역할/명령, 복제본 수, 서비스 포트)
SERVICES = {
    "gateway":   {"kind": "gateway", "replicas": 1, "port": 8080, "svc_port": 80},
    "ingest":    {"kind": "api", "role": "ingest", "replicas": 2, "port": 8000, "svc_port": 8000},
    "operator":  {"kind": "api", "role": "operator", "replicas": 1, "port": 8000, "svc_port": 8000},
    "report":    {"kind": "api", "role": "report", "replicas": 1, "port": 8000, "svc_port": 8000},
    "detection": {"kind": "worker", "role": "detection", "replicas": 2},
    "response":  {"kind": "worker", "role": "response", "replicas": 1},
    "alert":     {"kind": "worker", "role": "alert", "replicas": 1},
    "redis":     {"kind": "redis", "replicas": 1, "port": 6379, "svc_port": 6379},
    "postgres":  {"kind": "postgres", "replicas": 1, "port": 5432, "svc_port": 5432},
}

# 허용 호출 표: (출발, 도착, 포트, 이유). 여기 없는 호출은 막힌다.
FLOWS = [
    ("EXTERNAL", "gateway", 8080, "장치 · 운전원이 들어오는 유일한 입구"),
    ("gateway", "ingest", 8000, "장치 API (POST events · GET summary)"),
    ("gateway", "operator", 8000, "운전원 API"),
    ("operator", "report", 8000, "보고서 생성 위임 (내부 토큰)"),
    ("ingest", "redis", 6379, "일련번호 · 레이트 리밋 · 이벤트 발행"),
    ("ingest", "postgres", 5432, "사건 저장"),
    ("operator", "redis", 6379, "레이트 리밋 · 인증 실패 탐지 발행 (시작할 때 일련번호 상태도 읽는다)"),
    ("operator", "postgres", 5432, "조회 · 차단 해제"),
    ("report", "postgres", 5432, "사건 · 탐지 · 대응 읽기, 보고서 저장"),
    ("detection", "redis", 6379, "이벤트 소비 · 탐지 발행"),
    ("detection", "postgres", 5432, "사건 읽기 · 탐지 저장"),
    ("response", "redis", 6379, "탐지 소비 · 알림 발행"),
    ("response", "postgres", 5432, "차단 · 안전 모드 · 대응 기록"),
    ("alert", "redis", 6379, "알림 소비"),
]
DNS = ("kube-system", 53)       # 모든 서비스가 이름 풀이를 한다
LABEL = "app.kubernetes.io/name"
# mTLS: HTTP 로 오가는 서비스 사이 구간은 서버도 클라이언트도 인증서를 낸다 (deploy.py up 이 CA · 인증서를 만들어 tls-<서비스> 시크릿으로 넣는다)
MTLS_SERVERS = ("ingest", "operator", "report")      # 클라이언트 인증서 필수로 듣는 쪽
MTLS_CLIENTS = ("gateway", "operator")               # 인증서를 내며 거는 쪽 (gateway → ingest · operator, operator → report)
# 저장소 구간(Redis · PostgreSQL)도 같은 CA 로 mTLS: 앱 · 워커 전부가 클라이언트 인증서를 내고, 저장소는 인증서 없는 연결을 받지 않는다
REDIS_URL = ("rediss://redis:6379/0?ssl_cert_reqs=required&ssl_check_hostname=true"
             "&ssl_ca_certs=/tls/ca.crt&ssl_certfile=/tls/tls.crt&ssl_keyfile=/tls/tls.key")
PG_SSL = "sslmode=verify-full&sslrootcert=/tls/ca.crt&sslcert=/tls/tls.crt&sslkey=/tls/tls.key"      # DB_URL 뒤에 deploy.py 가 붙인다
PG_HBA = """\
# TLS 로 들어온 연결만, 클라이언트 인증서(우리 CA 가 발급)의 CN 이 svc 맵에서 접속 사용자(rtu)로 이어질 때만 받는다. 평문 TCP 는 거부.
local   all  all                 trust
hostssl all  all  all            cert  map=svc
hostnossl all all all            reject
"""
# cert + map: 맵은 허용 호출 표(FLOWS)에서 postgres 로 오는 서비스만 담는다 - 같은 CA 의 다른 인증서(gateway · alert · redis …)는 거부된다.
# map 은 cert 방식에서만 쓸 수 있어(scram-sha-256 + clientcert=verify-full 은 CN = 사용자 이름만 본다) 비밀번호 확인은 빠졌다.
# 비밀번호는 서비스 5개가 같은 값을 같은 파드의 시크릿에 들고 있어 서비스를 구분하지 못했다 - 구분은 서비스별 키(CN)가 한다 (문서 3.68).

NGINX_CONF = """\
# 게이트웨이 - 인터넷(터널)에서 들어오는 유일한 입구. 장치 API 는 ingest, 나머지는 operator 로 보낸다.
pid /tmp/nginx.pid;
events {}
http {
  client_body_temp_path /tmp/body; proxy_temp_path /tmp/proxy; fastcgi_temp_path /tmp/fcgi; uwsgi_temp_path /tmp/uwsgi; scgi_temp_path /tmp/scgi;
  map $http_cf_connecting_ip $client { "" $remote_addr; default $http_cf_connecting_ip; }
  # 같은 경로(/events)라도 메서드로 갈린다: 장치는 POST(수신), 운전원은 GET(조회)
  map "$request_method $uri" $backend {
    default operator;
    "~^POST /api/v1/sites/[^/]+/events$" ingest;
    "~^GET /api/v1/sites/[^/]+/summary$" ingest;
  }
  upstream ingest   { server ingest:8000; }
  upstream operator { server operator:8000; }
  limit_req_zone $client zone=perip:10m rate=60r/m;
  limit_req_status 429;
  access_log /dev/stdout;
  error_log /dev/stderr warn;
  server {
    listen 8080;
    server_tokens off;
    # 안쪽 서비스와는 mTLS: 서버 인증서를 내 CA 로 검증하고(이름 포함), 내 인증서도 낸다
    proxy_ssl_protocols TLSv1.3;
    proxy_ssl_verify on;
    proxy_ssl_verify_depth 2;
    proxy_ssl_trusted_certificate /tls/ca.crt;
    proxy_ssl_certificate /tls/tls.crt;
    proxy_ssl_certificate_key /tls/tls.key;
    proxy_ssl_server_name on;
    client_max_body_size 16k;
    add_header Content-Security-Policy "default-src 'none'; frame-ancestors 'none'" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header X-Frame-Options "DENY" always;
    add_header Referrer-Policy "no-referrer" always;
    location /api/ {
      limit_req zone=perip burst=20 nodelay;
      proxy_pass https://$backend;
      proxy_set_header X-Client-IP $client;
      proxy_read_timeout 120s;
    }
    location = /healthz { proxy_pass https://ingest; }
    # 관제 화면은 operator 가 낸다 (server/nginx.conf 와 같은 헤더 - location 안 add_header 는 server 단을 물려받지 않는다)
    location /console {
      limit_req zone=perip burst=20 nodelay;
      proxy_pass https://operator;
      proxy_set_header X-Client-IP $client;
      proxy_hide_header Content-Security-Policy;
      add_header Content-Security-Policy "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'" always;
      add_header X-Content-Type-Options "nosniff" always;
      add_header X-Frame-Options "DENY" always;
      add_header Referrer-Policy "no-referrer" always;
    }
    location / { return 404; }
  }
}
"""


def labels(name: str) -> dict:
    return {LABEL: name, "app.kubernetes.io/part-of": "rtu"}


def sec_ctx(uid: int, read_only: bool = True) -> dict:
    return {"runAsNonRoot": True, "runAsUser": uid, "allowPrivilegeEscalation": False, "readOnlyRootFilesystem": read_only,
            "capabilities": {"drop": ["ALL"]}, "seccompProfile": {"type": "RuntimeDefault"}}


def env_secret(name: str, key: str) -> dict:
    return {"name": name, "valueFrom": {"secretKeyRef": {"name": "rtu-secrets", "key": key}}}


def deployment(name: str, spec: dict, container: dict, volumes: list | None = None, pod_extra: dict | None = None) -> dict:
    return {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": name, "namespace": NS, "labels": labels(name)},
            "spec": {"replicas": spec["replicas"], "selector": {"matchLabels": {LABEL: name}},
                     "template": {"metadata": {"labels": labels(name)},
                                  "spec": {"automountServiceAccountToken": False, "containers": [container],
                                           "volumes": volumes or [], **(pod_extra or {})}}}}


def callers(name: str) -> list[str]:
    """허용 호출 표에서 name 으로 오는 서비스 이름들 (= mTLS 서버가 받을 인증서 CN)."""
    return sorted({src for src, dst, _, _ in FLOWS if dst == name and src in SERVICES})


def pg_ident() -> str:
    """postgres 의 호출자 CN → DB 사용자 rtu 매핑 (pg_ident.conf). 출처는 FLOWS 하나 - 정책 · mTLS 허용 목록과 같다."""
    rows = [f"svc  {cn:<10} rtu" for cn in callers("postgres")]
    return "# MAPNAME  인증서 CN  DB 사용자 (gen.py 가 FLOWS 에서 만든다)\n" + "\n".join(rows) + "\n"


def service(name: str, spec: dict) -> dict:
    # 셀렉터에 part-of 까지 넣는다: 측정용 프로브 파드는 서비스 이름 라벨만 달고(정책 신원을 얻으려고) part-of 는 없어서,
    # 이름 라벨 하나만 보면 아무것도 듣지 않는 프로브가 엔드포인트에 섞여 연결의 절반이 거부된다.
    return {"apiVersion": "v1", "kind": "Service", "metadata": {"name": name, "namespace": NS, "labels": labels(name)},
            "spec": {"selector": labels(name), "ports": [{"port": spec["svc_port"], "targetPort": spec["port"]}]}}


def app_env(name: str, spec: dict) -> list:
    env = [{"name": "SERVICE_ROLE", "value": spec["role"]}, {"name": "DB_URL", "valueFrom": {"secretKeyRef": {"name": "rtu-secrets", "key": "DB_URL"}}},
           {"name": "WORKER_NAME", "valueFrom": {"fieldRef": {"fieldPath": "metadata.name"}}}]
    if spec["role"] != "report":          # 보고서 서비스는 Redis 를 쓰지 않는다 (최소 권한: 주소도 주지 않고 정책도 열지 않는다)
        env.append({"name": "STATE_URL", "value": REDIS_URL})
    if spec["role"] in ("ingest", "operator"):
        env += [env_secret("DEVICES", "DEVICES"), env_secret("OPERATORS", "OPERATORS")]
    if spec["role"] == "operator":
        env += [{"name": "REPORT_URL", "value": "https://report:8000"}, env_secret("INTERNAL_TOKEN", "INTERNAL_TOKEN")]
    if spec["role"] == "report":
        env += [env_secret("INTERNAL_TOKEN", "INTERNAL_TOKEN"), env_secret("DEVICES", "DEVICES")]
    if spec["role"] == "alert":
        env += [{"name": "SLACK_WEBHOOK_URL", "valueFrom": {"secretKeyRef": {"name": "rtu-secrets", "key": "SLACK_WEBHOOK_URL", "optional": True}}}]
    return env


def manifests() -> list[dict]:
    out: list[dict] = [{"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": NS, "labels": {"rtu/zone": "services"}}}]
    tmp = {"name": "tmp", "mountPath": "/tmp"}
    tmpvol = {"name": "tmp", "emptyDir": {"sizeLimit": "64Mi"}}
    for name, s in SERVICES.items():
        k = s["kind"]
        if k in ("api", "worker"):
            cmd = (["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers"] if k == "api"
                   else ["python", "-m", "app.workers", s["role"]])
            if name in MTLS_SERVERS:
                # CA 검증 + 호출자 인증서 이름(CN) 검사: 허용 호출 표에서 이 서비스로 오는 출발지만 받는다 (app/peer_check.py)
                cmd = ["python", "-m", "app.serve", "--tls-dir", "/tls", "--allow", ",".join(callers(name))]
            c = {"name": name, "image": API_IMG, "imagePullPolicy": "IfNotPresent", "command": cmd, "env": app_env(name, s),
                 "securityContext": sec_ctx(1000), "volumeMounts": [tmp],
                 "resources": {"requests": {"cpu": "20m", "memory": "96Mi"}, "limits": {"memory": "384Mi"}}}
            vols, extra = [tmpvol], None
            if k == "api":
                c["ports"] = [{"containerPort": 8000}]
                # mTLS 서버는 kubelet 이 인증서를 못 내므로 HTTP 검사 대신 포트 검사 (살아 있음 + 소켓 열림까지만 본다)
                c["readinessProbe"] = ({"tcpSocket": {"port": 8000}, "periodSeconds": 5} if name in MTLS_SERVERS
                                       else {"httpGet": {"path": "/healthz", "port": 8000}, "periodSeconds": 5})
            if True:                                    # 저장소에도 인증서를 내야 하므로 앱 · 워커 전부
                c["volumeMounts"] = c["volumeMounts"] + [{"name": "tls", "mountPath": "/tls", "readOnly": True}]
                c["env"] = c["env"] + [{"name": "TLS_DIR", "value": "/tls"}]
                vols = vols + [{"name": "tls", "secret": {"secretName": f"tls-{name}", "defaultMode": 0o440}}]
                extra = {"securityContext": {"fsGroup": 1000}}
            out.append(deployment(name, s, c, vols, extra))
        elif k == "gateway":
            c = {"name": name, "image": NGINX_IMG, "imagePullPolicy": "IfNotPresent", "ports": [{"containerPort": 8080}],
                 "securityContext": sec_ctx(101), "volumeMounts": [tmp, {"name": "conf", "mountPath": "/etc/nginx/nginx.conf", "subPath": "nginx.conf"}],
                 "readinessProbe": {"httpGet": {"path": "/healthz", "port": 8080}, "periodSeconds": 5},
                 "resources": {"requests": {"cpu": "10m", "memory": "32Mi"}, "limits": {"memory": "128Mi"}}}
            out.append({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "gateway-conf", "namespace": NS},
                        "data": {"nginx.conf": NGINX_CONF}})
            c["volumeMounts"] = c["volumeMounts"] + [{"name": "tls", "mountPath": "/tls", "readOnly": True}]
            out.append(deployment(name, s, c, [tmpvol, {"name": "conf", "configMap": {"name": "gateway-conf"}},
                                               {"name": "tls", "secret": {"secretName": "tls-gateway", "defaultMode": 0o440}}],
                                  {"securityContext": {"fsGroup": 101}}))
        elif k == "redis":
            c = {"name": name, "image": REDIS_IMG, "imagePullPolicy": "IfNotPresent", "command": ["redis-server", "--appendonly", "yes", "--dir", "/data", "--protected-mode", "no", "--port", "0",
                                                                                "--tls-port", "6379", "--tls-cert-file", "/tls/tls.crt", "--tls-key-file", "/tls/tls.key",
                                                                                "--tls-ca-cert-file", "/tls/ca.crt", "--tls-auth-clients", "yes", "--tls-protocols", "TLSv1.3"],
                 "ports": [{"containerPort": 6379}], "securityContext": sec_ctx(999),
                 "volumeMounts": [{"name": "data", "mountPath": "/data"}, {"name": "tls", "mountPath": "/tls", "readOnly": True}],
                 "readinessProbe": {"exec": {"command": ["redis-cli", "--tls", "--cacert", "/tls/ca.crt", "--cert", "/tls/tls.crt", "--key", "/tls/tls.key", "ping"]}, "periodSeconds": 5},
                 "resources": {"requests": {"cpu": "10m", "memory": "32Mi"}, "limits": {"memory": "256Mi"}}}
            out.append(deployment(name, s, c, [{"name": "data", "emptyDir": {}}, {"name": "tls", "secret": {"secretName": "tls-redis", "defaultMode": 0o440}}],
                                  {"securityContext": {"fsGroup": 999}}))   # 실습용: 파드가 죽으면 버스 · 공유 상태는 사라지고 DB 기준으로 다시 채워진다
        elif k == "postgres":
            out.append({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "postgres-hba", "namespace": NS}, "data": {"pg_hba.conf": PG_HBA, "pg_ident.conf": pg_ident()}})
            c = {"name": name, "image": PG_IMG, "imagePullPolicy": "IfNotPresent", "ports": [{"containerPort": 5432}],
                 "args": ["postgres", "-c", "ssl=on", "-c", "ssl_cert_file=/tls/tls.crt", "-c", "ssl_key_file=/tls/tls.key", "-c", "ssl_ca_file=/tls/ca.crt",
                          "-c", "ssl_min_protocol_version=TLSv1.3", "-c", "hba_file=/etc/pg/pg_hba.conf", "-c", "ident_file=/etc/pg/pg_ident.conf"],
                 "env": [{"name": "POSTGRES_USER", "value": "rtu"}, {"name": "POSTGRES_DB", "value": "rtu"}, env_secret("POSTGRES_PASSWORD", "POSTGRES_PASSWORD")],
                 "securityContext": sec_ctx(70, read_only=False),      # 데이터 디렉터리를 쓰므로 루트 파일시스템 읽기 전용은 못 쓴다
                 "volumeMounts": [{"name": "data", "mountPath": "/var/lib/postgresql"}, {"name": "run", "mountPath": "/var/run/postgresql"},
                                  {"name": "tls", "mountPath": "/tls", "readOnly": True}, {"name": "hba", "mountPath": "/etc/pg", "readOnly": True}],
                 "readinessProbe": {"exec": {"command": ["pg_isready", "-U", "rtu", "-d", "rtu"]}, "periodSeconds": 5},
                 "resources": {"requests": {"cpu": "20m", "memory": "96Mi"}, "limits": {"memory": "512Mi"}}}
            out.append(deployment(name, s, c, [{"name": "data", "emptyDir": {}}, {"name": "run", "emptyDir": {}},
                                               {"name": "tls", "secret": {"secretName": "tls-postgres", "defaultMode": 0o440}},
                                               {"name": "hba", "configMap": {"name": "postgres-hba"}}],
                                  {"securityContext": {"fsGroup": 70}}))
        if "svc_port" in s:
            out.append(service(name, s))
    return out


def netpols() -> list[dict]:
    """기본 거부 + 서비스마다 '받는 곳(ingress)'과 '거는 곳(egress)' 허용."""
    def np(name: str, pod_sel: dict, ingress: list, egress: list) -> dict:
        return {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": {"name": name, "namespace": NS},
                "spec": {"podSelector": pod_sel, "policyTypes": ["Ingress", "Egress"], "ingress": ingress, "egress": egress}}

    out = [np("default-deny", {}, [], [])]
    dns = {"to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": DNS[0]}}, "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}}}],
           "ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}]}
    peer = lambda n: {LABEL: n}  # noqa: E731
    for name in SERVICES:
        ing = [{"from": [{"podSelector": {"matchLabels": peer(src)}}] if src != "EXTERNAL" else [{"namespaceSelector": {}}, {"ipBlock": {"cidr": "0.0.0.0/0"}}],
                "ports": [{"protocol": "TCP", "port": port}]} for src, dst, port, _ in FLOWS if dst == name]
        eg = [{"to": [{"podSelector": {"matchLabels": peer(dst)}}], "ports": [{"protocol": "TCP", "port": port}]} for src, dst, port, _ in FLOWS if src == name]
        out.append(np(f"allow-{name}", {"matchLabels": peer(name)}, ing, eg + [dns]))
    return out


def render_all() -> dict[str, str]:
    head = "# 자동 생성 - 손으로 고치지 않는다. 원본: network/k8s/microservices/gen.py (python gen.py)\n"
    return {"rtu.yaml": head + render.to_yaml(manifests()), "networkpolicy.yaml": head + render.to_yaml(netpols())}


if __name__ == "__main__":
    files = render_all()
    if "--check" in sys.argv:
        bad = [n for n, t in files.items() if not (HERE / n).exists() or (HERE / n).read_text(encoding="utf-8").replace("\r\n", "\n") != t]
        sys.exit(f"생성 파일이 표와 다름: {bad} - python gen.py 로 다시 만들 것" if bad else 0)
    for n, t in files.items():
        (HERE / n).write_text(t, encoding="utf-8", newline="\n")
        print(n, len(t.splitlines()), "줄")
