#!/usr/bin/env python3
"""Modbus TCP 게이트웨이 — 관제 서버의 상태를 SCADA 에 Modbus 로 내보내고, 읽기 밖 요청을 서버에 보고한다.

  ESP32 (Wokwi) ──HTTPS──▶ 관제 서버 ◀──(HTTP 조회)── 이 게이트웨이 ──Modbus TCP──▶ SCADA · 공격 도구
                              ▲                              │
                              └──── MB_WRITE 사건(서명) ─────┘

왜 이렇게 두나: Wokwi 의 가상 ESP32 는 인터넷으로만 나가고 터널은 HTTP 만 통과시켜서, 장치가 Modbus 를 직접 말할 수 없다.
그래서 장치 구간은 HTTPS 그대로 두고, 서버 · SCADA 구간에서 실제 Modbus TCP 를 쓴다 (현장의 프로토콜 변환 게이트웨이와 같은 위치).
**장치가 Modbus 로 통신하는 것은 아니다** — 문서에도 그렇게 쓴다.

레지스터 지도 (단위 번호 1, 주소는 0부터):
  입력 레지스터 FC04 (읽기)   0 수위 cm · 1 발전 kW×10 · 2 양수 kW×10   (계량 보고값, 없으면 계산값)
  코일          FC01 (읽기)   0 밸브 열림 · 1 펌프 켜짐
  코일 쓰기     FC05/FC15    프로토콜상 가능하다 — Modbus 에는 인증이 없기 때문. 이 구간의 핵심 취약점.

쓰기는 **기본 거부**다 (3.21): 쓰기 허용 목록(MODBUS_WRITERS, 쉼표 구분 IP · 기본 비어 있음)에 없는 출발지의 쓰기는 **첫 번째 요청부터**
실행 전에 거부하고(Modbus 예외 응답) 서버에는 MB_WRITE(denied)로 보고한다. 예전에는 "탐지 후에야 차단"이라 첫 쓰기가 통과했다.
Modbus 자체에는 인증이 없으므로 이 거부는 프로토콜이 아니라 게이트웨이 정책이다 (출발지 IP 기준 - 위조에 약함, 3.19).
무인증 쓰기가 통과하던 예전 동작(시연 · 평가용)은 --lab-open-writes (환경변수 LAB_MODBUS_OPEN=1) 로만 켠다. 열린 모드에서는 값이 바뀌지만 실제 장치(RTU)로 전달되지는 않는다 —
RTU 는 서버와 HTTPS 로만 연결돼 있고 서버는 장치에 명령을 보내는 경로가 없다.
쓰기를 서버에 보고하면 서버가 허용 목록(modbus_detect.py)과 비교해 탐지하고, 7단계 자동 대응(respond.py)이
그 출발지를 차단하고 현장을 안전 모드로 바꾼다. 게이트웨이는 서버의 차단 목록(GET …/blocklist)을 주기적으로 받아서
  - 허용 목록 밖 출발지의 쓰기 → 거부 (기본 거부) · MB_WRITE(denied) 로 보고 → 서버가 MODBUS_UNAUTH_WRITE 로 탐지 · 대응
  - 차단된 출발지의 쓰기 → 거부 (Modbus 예외 응답 ILLEGAL_FUNCTION) · MB_BLOCK 으로 보고
  - 안전 모드 → 출발지와 상관없이 모든 쓰기 거부
읽기는 어느 경우에도 막지 않는다. 차단은 15분 뒤 저절로 풀리고, 운전원이 바로 풀 수도 있다.

실행:  python modbus/gateway.py --server http://127.0.0.1:8090 --port 5020
  (502 는 관리자 권한이 필요한 포트라 시연은 5020 을 쓴다)
환경:  OPERATOR_TOKEN (서버 사건 조회용 운전원 토큰) · 장치 비밀값은 firmware/rtu/secrets.h 에서 읽는다
"""
from __future__ import annotations

import argparse
import asyncio
import collections
import hashlib
import hmac
import json
import os
import queue
import re
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

from pymodbus.datastore import ModbusSequentialDataBlock, ModbusServerContext, ModbusSlaveContext
from pymodbus.server import ModbusTcpServer, ModbusTlsServer
from pymodbus.pdu import ModbusExceptions
from pymodbus.server.async_io import ModbusServerRequestHandler

from honeypot import Honeypot
from sidecar import Metrics, SidecarPolicy, ident_keys, peer_cn

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "server"))
from app import grid  # noqa: E402  (발전 · 양수 계산식을 서버와 똑같이 쓴다)

READ_FCS = {1, 2, 3, 4}          # 허용 목록: 읽기 함수만. 이 밖의 요청(쓰기 5 · 6 · 15 · 16, 진단 8 등)은 서버에 보고한다
SECRETS_H = ROOT / "firmware" / "rtu" / "secrets.h"
OOB_REPORT_S = 10                # 지도 밖 읽기 보고 간격 (출발지별, 서버를 사건으로 덮지 않게)
RATE_MAX = 300                   # 60초에 이 건수를 넘으면 과속 (ml 평가: 정상 SCADA 최대 약 240건/분 - docs 3.18)
RATE_WINDOW_S = 60
REG_SIZE = 8                     # 레지스터 · 코일 블록 크기 (주소 0..7 만 존재)
DETAIL_MAX = 64                 # 서버가 저장하는 detail 최대 길이 (store.MAX_DETAIL)
REPORT_MIN_S = 2.0               # 같은 (사건 종류, 출발지) 의 거부 보고 최소 간격 - 서버 레이트 리밋(출발지별 10초 30건)에 게이트웨이 자신이 걸려 탐지 보고를 잃지 않게 (3.25 에서 발견)
SEND_TRIES = 4                   # 보고 전송 재시도 (429 · 5xx · 연결 실패일 때만)


derive_state = grid.current_state          # 상태 계산은 서버 grid.py 와 같은 코드를 쓴다 (스마트그리드 브리지도 같은 함수)


class ReadWatch:
    """읽기 요청 감시 - 지도 밖 주소 읽기(정찰)와 과속(폭주)을 사건으로 만든다. 순수 클래스: 시각을 받아서 시험하기 쉽다.
    (3.18 평가에서 쓰기 규칙이 못 보는 읽기 정찰을 이 두 규칙이 100% 잡았다.) 읽기는 막지 않고 보고만 한다."""

    def __init__(self):
        self.last_oob: dict[str, float] = {}
        self.oob_n: dict[str, int] = {}
        self.times: dict[str, collections.deque] = {}
        self.last_rate: dict[str, float] = {}

    def observe(self, ip: str, now: float, exc: bool) -> list[dict]:
        out = []
        if exc:
            self.oob_n[ip] = self.oob_n.get(ip, 0) + 1
            if now - self.last_oob.get(ip, -1e9) >= OOB_REPORT_S:
                self.last_oob[ip] = now
                out.append({"type": "MB_OOB", "detail": f"oob n={self.oob_n[ip]} ip={ip}"[:DETAIL_MAX]})
        q = self.times.setdefault(ip, collections.deque())
        q.append(now)
        while q and now - q[0] > RATE_WINDOW_S:
            q.popleft()
        if len(q) > RATE_MAX and now - self.last_rate.get(ip, -1e9) >= RATE_WINDOW_S:
            self.last_rate[ip] = now
            out.append({"type": "MB_RATE", "detail": f"rate n={len(q)} ip={ip}"[:DETAIL_MAX]})
        return out


class _Handler(ModbusServerRequestHandler):
    """pymodbus 의 TCP 요청 처리기는 추적 콜백에 클라이언트 주소를 넘기지 않는다(None).
    그래서 execute 를 다시 써서 (1) 소켓의 상대 주소(peername)를 직접 넘기고 (2) 차단 대상이면 실행 전에 거부한다."""

    def execute(self, request, *addr):
        peer = self.transport.get_extra_info("peername") if getattr(self, "transport", None) else None
        gate = getattr(self.server, "gate", None)
        cn = peer_cn(getattr(self, "transport", None))             # mTLS 신원 (TLS 가 아니면 None)
        if gate and gate(request, peer, cn):                           # 차단 · 안전 모드: 데이터 저장소를 건드리지 않고 거부
            response = request.doException(ModbusExceptions.IllegalFunction)
            response.transaction_id = request.transaction_id
            response.slave_id = request.slave_id
            self.server_send(response, *addr)
            return
        if self.server.request_tracer:
            self.server.request_tracer(request, peer)
        asyncio.run_coroutine_threadsafe(self._async_execute(request, *addr), self.loop)


class _Server(ModbusTcpServer):
    def callback_new_connection(self):
        return _Handler(self)


class _TlsServer(ModbusTlsServer):
    """mTLS 서버 (Modbus/TCP Security 방식). 클라이언트 인증서가 필수이고, 인증서의 CN 이 신원이 된다 (sidecar.peer_cn)."""

    def callback_new_connection(self):
        return _Handler(self)


def make_ssl_context(cert: str, key: str, ca: str):
    import ssl
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cert, key)
    ctx.load_verify_locations(ca)
    ctx.verify_mode = ssl.CERT_REQUIRED               # 인증서 없는 클라이언트는 핸드셰이크에서 끊긴다
    return ctx


def serve_metrics(gw, host: str, port: int) -> None:
    """/metrics (Prometheus 텍스트). 별도 스레드, 읽기 전용, 기본은 127.0.0.1 에만 연다."""
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            body = gw.metrics.render().encode() if self.path == "/metrics" else b""
            self.send_response(200 if body else 404)
            self.send_header("Content-Type", "text/plain; version=0.0.4")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass
    threading.Thread(target=ThreadingHTTPServer((host, port), H).serve_forever, daemon=True).start()


def env_writers() -> set[str]:
    """쓰기 허용 출발지 (MODBUS_WRITERS - 서버 modbus_detect.allowed_writers 와 같은 환경변수 · 같은 뜻)."""
    return {ip.strip() for ip in os.environ.get("MODBUS_WRITERS", "").split(",") if ip.strip()}


def describe_request(request, peer, etype: str = "MB_WRITE", denied: bool = False) -> dict | None:
    """읽기 밖 요청이면 서버에 보낼 사건을 만든다. 읽기(1~4)는 None. peer = (IP, 포트) 또는 None."""
    fc = int(request.function_code)
    if fc in READ_FCS:
        return None
    ip = peer[0] if isinstance(peer, (tuple, list)) and peer else "unknown"
    value = getattr(request, "value", None)
    if value is None:
        value = ",".join(str(v) for v in getattr(request, "values", [])[:4])
    head = f"fc{fc} a{getattr(request, 'address', 0)} v{int(value) if isinstance(value, (bool, int)) else value} ip={ip}"
    tail = " denied" if denied else ""                                  # 꼬리표는 잘리지 않게 앞부분을 먼저 줄인다
    return {"type": etype, "detail": head[:DETAIL_MAX - len(tail)] + tail}


class Gateway:
    def __init__(self, on_event=None, writers: set[str] | None = None, open_writes: bool | None = None, policy: SidecarPolicy | None = None):
        self.on_event = on_event or (lambda ev: None)           # 읽기 밖 요청 보고 (서버로 보내는 함수)
        self.writers = env_writers() if writers is None else set(writers)   # 쓰기 허용 출발지 (기본 비어 있음 = 전부 거부)
        self.open_writes = (os.environ.get("LAB_MODBUS_OPEN") == "1") if open_writes is None else bool(open_writes)  # 시연 · 평가용 취약 모드
        store = ModbusSlaveContext(co=ModbusSequentialDataBlock(0, [0] * 8), ir=ModbusSequentialDataBlock(0, [0] * 8),
                                   di=ModbusSequentialDataBlock(0, [0] * 8), hr=ModbusSequentialDataBlock(0, [0] * 8),
                                   zero_mode=True)
        self.context = ModbusServerContext(slaves=store, single=True)
        self.server: ModbusTcpServer | None = None
        self.blocked: set[str] = set()       # 서버가 차단한 출발지 IP (7단계)
        self.safe_mode = False               # 안전 모드: 출발지와 상관없이 쓰기 전부 거부
        self.watch = ReadWatch()
        self.requests = collections.deque(maxlen=100000)   # 요청 기록 (읽기 포함, 최근 10만 건)
        self._last_report: dict[tuple[str, str], float] = {}
        self.suppressed = 0                  # 묶어서 보고하지 않은 거부 건수 (요청 기록에는 모두 남는다)
        self.policy = policy                 # 사이드카 정책(역할 · 신원 · 공정 안전 범위). 없으면 예전 동작(허용 IP 목록)
        self.metrics = Metrics()             # /metrics 지표 (Prometheus 텍스트)
        self.level: float | None = None      # 마지막으로 읽은 수위 - 공정 안전 범위 검사에 쓴다

    def update_policy(self, blocked: set[str], safe_mode: bool) -> None:
        self.blocked, self.safe_mode = set(blocked), bool(safe_mode)
        self.metrics.safe_mode, self.metrics.blocked = int(self.safe_mode), len(self.blocked)

    def gate(self, request, peer, cn: str | None = None) -> bool:
        """True 면 이 요청을 거부한다. 읽기는 거부하지 않는다 (감시만).
        거부 이유: (1) 서버가 내린 차단 · 안전 모드 -> MB_BLOCK 보고, (2) 사이드카 정책이 있으면 신원(cn:이름 또는 IP)의 역할 · 허용 함수 · 쓰기 주소 · 분당 쓰기 ·
        공정 안전 범위 위반, 없으면 허용 IP 목록(기본 거부) -> 허용 목록 밖은 MB_WRITE(denied) 로 보고해 서버가 MODBUS_UNAUTH_WRITE 로 탐지 · 대응하게 한다.
        정책 위반 중 신원이 맞는 쪽(rate · unsafe)은 MB_BLOCK + 'policy:이유' 로 보고한다 - 허용된 운영 콘솔이 자동 차단되는 것은 원하지 않아서다."""
        fc = int(request.function_code)
        ip = peer[0] if isinstance(peer, (tuple, list)) and peer else "unknown"
        self.metrics.requests[fc] += 1
        if fc in READ_FCS:
            return False
        detail = None
        if self.safe_mode or ip in self.blocked:
            etype, deny, reason = "MB_BLOCK", True, "blocked" if ip in self.blocked else "safe_mode"
        elif self.policy is not None:
            ok, why, _role = self.policy.check(fc, self._targets(request), ident_keys(ip, cn), time.monotonic(), self.level)
            if ok:
                return False
            etype, deny, reason = ("MB_WRITE" if why in ("no_role", "fc", "addr") else "MB_BLOCK"), True, why
            if etype == "MB_BLOCK":
                detail = f"policy {why} {('cn:' + cn) if cn else ip}"
        elif not self.open_writes and ip not in self.writers:
            etype, deny, reason = "MB_WRITE", True, "not_allowed"
        else:
            return False
        self.metrics.denied[reason] += 1
        self.record(request, peer)                                  # 거부한 요청도 요청 기록에 남긴다 (실행은 안 했어도 도착은 했다)
        ev = describe_request(request, peer, etype, denied=(etype == "MB_WRITE"))   # MB_BLOCK 은 예전 형식 그대로
        if ev and detail:
            ev["detail"] = detail[:DETAIL_MAX]
        if ev:
            now, key = time.monotonic(), (etype, ip)
            if now - self._last_report.get(key, -1e9) >= REPORT_MIN_S:        # 같은 출발지의 같은 종류는 2초에 한 번만 보고한다
                self._last_report[key] = now                                   # (탐지에는 첫 한 건이면 충분하고, 폭주는 요청 기록 · MB_RATE 가 본다)
                self.on_event(ev)
            else:
                self.suppressed += 1
        return deny

    @staticmethod
    def _targets(request) -> list[tuple[int, bool | None]]:
        """쓰기 요청이 건드리는 (코일 주소, 쓰려는 값) 목록. 코일이 아닌 쓰기(레지스터)는 값을 None 으로 둔다."""
        fc, addr = int(request.function_code), int(getattr(request, "address", 0))
        if fc == 5:
            return [(addr, bool(getattr(request, "value", None)))]
        if fc == 15:
            return [(addr + i, bool(v)) for i, v in enumerate(getattr(request, "values", []))]
        n = len(getattr(request, "values", [None])) if fc == 16 else 1
        return [(addr + i, None) for i in range(n)]

    def record(self, request, peer) -> None:
        """모든 요청(읽기 포함)을 요청 기록에 남긴다 - 트래픽 이상 탐지 ML 의 입력 (ml/traffic). 서버로는 보내지 않는다.
        기록 한 건 = (시각 초, 출발지 IP, 함수 코드, 주소, 개수, 예외 여부). 예외 = 존재하지 않는 주소 범위를 요청."""
        ip = peer[0] if isinstance(peer, (tuple, list)) and peer else "unknown"
        addr = int(getattr(request, "address", 0))
        qty = int(getattr(request, "count", 1) or 1)
        now, exc = time.time(), addr + qty > REG_SIZE
        self.requests.append((now, ip, int(request.function_code), addr, qty, int(exc)))
        if int(request.function_code) in READ_FCS:                  # 읽기 감시: 쓰기는 describe_request 가 따로 보고한다
            for ev in self.watch.observe(ip, now, exc):
                self.on_event(ev)

    def publish(self, st: dict) -> None:
        """서버에서 읽은 상태를 레지스터에 반영 (SCADA 가 읽는 값)."""
        slave = self.context[0]
        # 서버가 수위를 모르면(known=False) 0 이 아니라 '모름'(None)으로 둔다 - 지표는 NaN, 공정 안전 범위 검사는 건너뛴다.
        # (0.0 으로 내보내면 '수위 고갈' 경보와 실제 고갈이 구분되지 않는다.)
        self.level = float(st["level"]) if st.get("known", True) else None
        self.metrics.level = self.level
        slave.setValues(4, 0, [int(st["level"]), int(round(st["gen"] * 10)), int(round(st["pump_kw"] * 10))])
        slave.setValues(1, 0, [int(st["valve"]), int(st["pump"])])

    def trace(self, request, peer) -> None:
        self.record(request, peer)
        ev = describe_request(request, peer)
        if ev:
            self.on_event(ev)

    async def serve(self, host: str, port: int, sslctx=None) -> None:
        if sslctx is not None:
            self.server = _TlsServer(self.context, address=(host, port), sslctx=sslctx, request_tracer=self.trace)
        else:
            self.server = _Server(self.context, address=(host, port), request_tracer=self.trace)
        self.server.gate = self.gate
        await self.server.serve_forever()


# ── 서버와의 통신 ──
def read_secrets() -> dict:
    return dict(re.findall(r'#define\s+(\w+)\s+"([^"]*)"', SECRETS_H.read_text(encoding="utf-8")))


def post_event(server: str, secrets: dict, ev: dict) -> None:
    body = json.dumps({"events": [{"t": 0, **ev}]}).encode()
    ts, seq = int(time.time()), int(time.time() * 1000)
    sig = hmac.new(secrets["DEVICE_SECRET"].encode(), f"{ts}\n{seq}\n".encode() + body, hashlib.sha256).hexdigest()
    req = urllib.request.Request(f"{server}/api/v1/sites/{secrets['SITE_ID']}/events", data=body, method="POST", headers={
        "Authorization": f"Bearer {secrets['DEVICE_TOKEN']}", "X-Timestamp": str(ts), "X-Seq": str(seq),
        "X-Signature": sig, "Content-Type": "application/json", "User-Agent": "modbus-gw/1"})
    urllib.request.urlopen(req, timeout=10).read()


def post_with_retry(post, ev: dict, tries: int = SEND_TRIES, delay: float = 0.5, sleep=time.sleep) -> bool:
    """보고 한 건을 보낸다. 429(서버 레이트 리밋) · 5xx · 연결 실패는 점점 늦게 다시, 그 밖의 거절(400 · 401 · 403 · 409)은 다시 보내도 소용없으므로 포기.
    예전에는 한 번 실패하면 보고가 그냥 사라졌다 - 공격자가 요청을 쏟아 서버 한도를 채우면 탐지 보고가 유실될 수 있었다."""
    for i in range(tries):
        try:
            post(ev)
            return True
        except urllib.error.HTTPError as e:
            if e.code not in (429, 500, 502, 503, 504):
                return False
        except (urllib.error.URLError, OSError):
            pass
        sleep(delay * (2 ** i))
    return False


def fetch_events(server: str, site: str, token: str) -> list[dict]:
    req = urllib.request.Request(f"{server}/api/v1/sites/{site}/events?minutes=60", headers={"Authorization": f"Bearer {token}"})
    return json.loads(urllib.request.urlopen(req, timeout=10).read())["events"]


def fetch_policy(server: str, site: str, token: str) -> tuple[set[str], bool]:
    req = urllib.request.Request(f"{server}/api/v1/sites/{site}/blocklist", headers={"Authorization": f"Bearer {token}"})
    d = json.loads(urllib.request.urlopen(req, timeout=10).read())
    return {b["ip"] for b in d["blocked"]}, d["safe_mode"] is not None


async def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--server", default="http://127.0.0.1:8090")
    ap.add_argument("--host", default="127.0.0.1", help="기본은 이 PC 에서만 접속 가능 (시연용 취약 서비스를 망에 열지 않는다)")
    ap.add_argument("--port", type=int, default=5020)
    ap.add_argument("--poll", type=float, default=1.0)
    ap.add_argument("--writers", default=None, help="쓰기 허용 출발지 IP (쉼표 구분). 기본은 환경변수 MODBUS_WRITERS, 없으면 비어 있음 = 쓰기 전부 거부")
    ap.add_argument("--lab-open-writes", action="store_true",
                    help="시연 · 평가용: 무인증 쓰기를 통과시킨다 (예전 동작, 취약). 환경변수 LAB_MODBUS_OPEN=1 과 같다")
    ap.add_argument("--honeypot-ports", default=os.environ.get("HONEYPOT_PORTS", "2323,2404,44818"),
                     help="쉼표 구분 포트 목록 (honeypot.py). 빈 문자열이면 허니팟을 띄우지 않는다")
    ap.add_argument("--policy", default=None, help="사이드카 정책 JSON (modbus/sidecar_policy.example.json). 없으면 허용 IP 목록(--writers)만 쓴다")
    ap.add_argument("--metrics-port", type=int, default=0, help="0 이 아니면 127.0.0.1:<포트>/metrics 로 Prometheus 지표를 낸다")
    ap.add_argument("--tls-cert", default=None, help="mTLS: 서버 인증서. --tls-key · --tls-ca 와 같이 준다 (클라이언트 인증서 필수, CN 이 신원)")
    ap.add_argument("--tls-key", default=None)
    ap.add_argument("--tls-ca", default=None, help="클라이언트 인증서를 검증할 CA")
    a = ap.parse_args()
    secrets, token = read_secrets(), os.environ.get("OPERATOR_TOKEN", "")
    outq: queue.SimpleQueue = queue.SimpleQueue()
    gw = Gateway(on_event=outq.put, writers=None if a.writers is None else {x.strip() for x in a.writers.split(",") if x.strip()},
                 open_writes=True if a.lab_open_writes else None, policy=SidecarPolicy.load(a.policy) if a.policy else None)
    sslctx = make_ssl_context(a.tls_cert, a.tls_key, a.tls_ca) if a.tls_cert else None
    if a.metrics_port:
        serve_metrics(gw, "127.0.0.1", a.metrics_port)
    hp_ports = [int(p) for p in a.honeypot_ports.split(",") if p.strip()]
    hp = Honeypot(on_event=outq.put) if hp_ports else None

    def sender():                                               # 보고는 별도 스레드 — 요청 처리를 막지 않는다
        while True:
            ev = outq.get()
            if post_with_retry(lambda e: post_event(a.server, secrets, e), ev):
                print("보고:", ev["detail"], flush=True)
            else:
                print("보고 실패 (재시도 후 포기):", ev["detail"], flush=True)
    threading.Thread(target=sender, daemon=True).start()

    async def poller():
        loop = asyncio.get_running_loop()
        while True:
            try:
                events = await loop.run_in_executor(None, fetch_events, a.server, secrets["SITE_ID"], token)
                gw.publish(derive_state(events))
                blocked, safe = await loop.run_in_executor(None, fetch_policy, a.server, secrets["SITE_ID"], token)
                if (blocked, safe) != (gw.blocked, gw.safe_mode):
                    print(f"정책 변경: 차단 {sorted(blocked) or '없음'} · 안전 모드 {'켜짐' if safe else '꺼짐'}", flush=True)
                gw.update_policy(blocked, safe)
            except (urllib.error.URLError, OSError, KeyError, ValueError) as e:
                print("서버 조회 실패:", e, flush=True)
            await asyncio.sleep(a.poll)

    print(f"Modbus TCP 게이트웨이 {a.host}:{a.port} · 서버 {a.server} · 쓰기 "
          + ("사이드카 정책(" + a.policy + ")" if gw.policy else "열림(LAB - 무인증 쓰기 통과)" if gw.open_writes else f"기본 거부(허용 {sorted(gw.writers) or '없음'})")
          + (" · mTLS" if sslctx else "") + (f" · 지표 :{a.metrics_port}" if a.metrics_port else "")
          + (f" · 허니팟 {a.host}:{hp_ports}" if hp else " · 허니팟 꺼짐"), flush=True)
    tasks = [gw.serve(a.host, a.port, sslctx), poller()]
    if hp:
        tasks.append(hp.serve(a.host, hp_ports))
    await asyncio.gather(*tasks)


if __name__ == "__main__":
    asyncio.run(main())
