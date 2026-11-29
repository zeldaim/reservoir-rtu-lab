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

처음에는 쓰기가 그냥 통과한다 (Modbus 에 인증이 없으므로 — 시연의 요점). 값은 바뀌지만 실제 장치(RTU)로 전달되지는 않는다 —
RTU 는 서버와 HTTPS 로만 연결돼 있고 서버는 장치에 명령을 보내는 경로가 없다.
쓰기를 서버에 보고하면 서버가 허용 목록(modbus_detect.py)과 비교해 탐지하고, 7단계 자동 대응(respond.py)이
그 출발지를 차단하고 현장을 안전 모드로 바꾼다. 게이트웨이는 서버의 차단 목록(GET …/blocklist)을 주기적으로 받아서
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
from pymodbus.server import ModbusTcpServer
from pymodbus.pdu import ModbusExceptions
from pymodbus.server.async_io import ModbusServerRequestHandler

from honeypot import Honeypot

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
        if gate and gate(request, peer):                           # 차단 · 안전 모드: 데이터 저장소를 건드리지 않고 거부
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


def describe_request(request, peer, etype: str = "MB_WRITE") -> dict | None:
    """읽기 밖 요청이면 서버에 보낼 사건을 만든다. 읽기(1~4)는 None. peer = (IP, 포트) 또는 None."""
    fc = int(request.function_code)
    if fc in READ_FCS:
        return None
    ip = peer[0] if isinstance(peer, (tuple, list)) and peer else "unknown"
    value = getattr(request, "value", None)
    if value is None:
        value = ",".join(str(v) for v in getattr(request, "values", [])[:4])
    detail = f"fc{fc} a{getattr(request, 'address', 0)} v{int(value) if isinstance(value, (bool, int)) else value} ip={ip}"
    return {"type": etype, "detail": detail[:DETAIL_MAX]}


class Gateway:
    def __init__(self, on_event=None):
        self.on_event = on_event or (lambda ev: None)           # 읽기 밖 요청 보고 (서버로 보내는 함수)
        store = ModbusSlaveContext(co=ModbusSequentialDataBlock(0, [0] * 8), ir=ModbusSequentialDataBlock(0, [0] * 8),
                                   di=ModbusSequentialDataBlock(0, [0] * 8), hr=ModbusSequentialDataBlock(0, [0] * 8),
                                   zero_mode=True)
        self.context = ModbusServerContext(slaves=store, single=True)
        self.server: ModbusTcpServer | None = None
        self.blocked: set[str] = set()       # 서버가 차단한 출발지 IP (7단계)
        self.safe_mode = False               # 안전 모드: 출발지와 상관없이 쓰기 전부 거부
        self.watch = ReadWatch()
        self.requests = collections.deque(maxlen=100000)   # 요청 기록 (읽기 포함, 최근 10만 건)

    def update_policy(self, blocked: set[str], safe_mode: bool) -> None:
        self.blocked, self.safe_mode = set(blocked), bool(safe_mode)

    def gate(self, request, peer) -> bool:
        """True 면 이 요청을 거부한다. 읽기는 거부하지 않는다. 거부하면 MB_BLOCK 으로 서버에 보고."""
        if int(request.function_code) in READ_FCS:
            return False
        ip = peer[0] if isinstance(peer, (tuple, list)) and peer else "unknown"
        if not (self.safe_mode or ip in self.blocked):
            return False
        ev = describe_request(request, peer, "MB_BLOCK")
        if ev:
            self.on_event(ev)
        return True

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
        slave.setValues(4, 0, [int(st["level"]), int(round(st["gen"] * 10)), int(round(st["pump_kw"] * 10))])
        slave.setValues(1, 0, [int(st["valve"]), int(st["pump"])])

    def trace(self, request, peer) -> None:
        self.record(request, peer)
        ev = describe_request(request, peer)
        if ev:
            self.on_event(ev)

    async def serve(self, host: str, port: int) -> None:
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
    ap.add_argument("--honeypot-ports", default=os.environ.get("HONEYPOT_PORTS", "2323,2404,44818"),
                     help="쉼표 구분 포트 목록 (honeypot.py). 빈 문자열이면 허니팟을 띄우지 않는다")
    a = ap.parse_args()
    secrets, token = read_secrets(), os.environ.get("OPERATOR_TOKEN", "")
    outq: queue.SimpleQueue = queue.SimpleQueue()
    gw = Gateway(on_event=outq.put)
    hp_ports = [int(p) for p in a.honeypot_ports.split(",") if p.strip()]
    hp = Honeypot(on_event=outq.put) if hp_ports else None

    def sender():                                               # 보고는 별도 스레드 — 요청 처리를 막지 않는다
        while True:
            ev = outq.get()
            try:
                post_event(a.server, secrets, ev)
                print("보고:", ev["detail"], flush=True)
            except (urllib.error.URLError, OSError) as e:
                print("보고 실패:", e, flush=True)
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

    print(f"Modbus TCP 게이트웨이 {a.host}:{a.port} · 서버 {a.server}"
          + (f" · 허니팟 {a.host}:{hp_ports}" if hp else " · 허니팟 꺼짐"), flush=True)
    tasks = [gw.serve(a.host, a.port), poller()]
    if hp:
        tasks.append(hp.serve(a.host, hp_ports))
    await asyncio.gather(*tasks)


if __name__ == "__main__":
    asyncio.run(main())
