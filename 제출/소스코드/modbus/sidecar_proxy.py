#!/usr/bin/env python3
"""보안 사이드카 프록시 (bump-in-the-wire) - RTU 앞에서 Modbus TCP 요청을 정책으로 걸러 전달한다.

  SCADA · 공격자 ──(mTLS 또는 평문)──▶ [이 프록시: 신원 · 역할 · 공정 안전 범위] ──(평문 Modbus)──▶ RTU (수정 없음)

게이트웨이(gateway.py)는 서버 상태를 SCADA 에 내보내는 서버 쪽 장치이고, 이 프록시는 **실제 RTU 앞에 서는** 중간 장치다.
RTU 는 인증이 없는 채로 두고(의도), 프록시가 신원(mTLS CN) · 역할별 허용 함수 · 쓰기 주소 · 분당 쓰기 · 공정 안전 범위(수위)를 집행한다.
정책 엔진은 sidecar.py 와 같다. 수위는 프록시가 RTU 에 직접 물어서(입력 레지스터 0 = 수위 cm, 1초 간격) 안다.

동작: MBAP 헤더(7바이트) + PDU 를 읽어 함수 코드 · 주소 · 값을 해석 -> 정책 판정 -> 허용이면 그대로 RTU 에 전달해 응답을 돌려주고,
거부면 Modbus 예외 응답(ILLEGAL_FUNCTION 01)을 직접 돌려준다 (RTU 에는 도달하지 않는다).
지표(/metrics) · 사건 보고(MB_WRITE / MB_BLOCK) 는 gateway.py 와 같은 형식이다.

실행: python modbus/sidecar_proxy.py --upstream 192.168.10.10:502 --listen 0.0.0.0:5021 --policy modbus/sidecar_policy.example.json \\
        [--tls-cert 서버.crt --tls-key 서버.key --tls-ca ca.crt] [--metrics-port 9102] [--server http://… (사건 보고: DEVICE_TOKEN · DEVICE_SECRET · SITE_ID 환경변수)]
한계: 쓰기 값 해석은 FC05 · 06 · 15 · 16 만 한다(그 밖의 함수는 역할이 허용하지 않으면 거부). 프록시 하나가 죽으면 그 RTU 로 가는 길이 끊긴다(fail-closed) -
이중화는 구현하지 않았다. 서버가 내린 차단 · 안전 모드는 아직 이 프록시가 받지 않는다 (게이트웨이만 받음).
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import queue
import struct
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from sidecar import Metrics, SidecarPolicy, ident_keys, peer_cn  # noqa: E402

DETAIL_MAX = 64
REPORT_MIN_S = 2.0
READ_FCS = {1, 2, 3, 4}
ILLEGAL_FUNCTION = 0x01


def parse_targets(fc: int, pdu: bytes) -> list[tuple[int, bool | None]]:
    """쓰기 PDU 에서 (주소, 값) 목록. 코일이 아닌 쓰기는 값 None. 해석할 수 없으면 빈 목록(역할의 함수 허용 검사에서 걸린다)."""
    try:
        if fc == 5:
            addr, val = struct.unpack(">HH", pdu[1:5])
            return [(addr, val == 0xFF00)]
        if fc == 6:
            return [(struct.unpack(">H", pdu[1:3])[0], None)]
        if fc == 15:
            addr, qty, nbytes = struct.unpack(">HHB", pdu[1:6])
            bits = pdu[6:6 + nbytes]
            return [(addr + i, bool(bits[i // 8] >> (i % 8) & 1)) for i in range(qty)]
        if fc == 16:
            addr, qty = struct.unpack(">HH", pdu[1:5])
            return [(addr + i, None) for i in range(qty)]
    except (struct.error, IndexError):
        return []
    return []


def parse_reg_values(fc: int, pdu: bytes) -> list[tuple[int, int]]:
    """FC06 · FC16 PDU 에서 (레지스터 주소, 쓰려는 값) 목록. 해석할 수 없으면 빈 목록."""
    try:
        if fc == 6:
            addr, val = struct.unpack(">HH", pdu[1:5])
            return [(addr, val)]
        if fc == 16:
            addr, qty, nbytes = struct.unpack(">HHB", pdu[1:6])
            vals = struct.unpack(f">{qty}H", pdu[6:6 + 2 * qty])
            return [(addr + i, v) for i, v in enumerate(vals)]
    except (struct.error, IndexError):
        return []
    return []


def exception_response(tid: int, uid: int, fc: int, code: int = ILLEGAL_FUNCTION) -> bytes:
    return struct.pack(">HHHBBB", tid, 0, 3, uid, fc | 0x80, code)


class SidecarProxy:
    def __init__(self, upstream: tuple[str, int], policy: SidecarPolicy, on_event=None, sslctx=None, poll_level_enabled: bool = True):
        self.upstream, self.policy, self.sslctx = upstream, policy, sslctx
        self.poll_level_enabled = poll_level_enabled                 # 수위 레지스터가 없는 장치(예: 정수장 지도)에서는 끈다
        self.on_event = on_event or (lambda ev: None)
        self.plant_monitor = None                                    # plant.monitor.PlantMonitor (set_plant_monitor) - 정수장 센서 관계를 이 자리에서 본다
        self.metrics = Metrics()
        self.level: float | None = None
        self._last_report: dict[tuple[str, str], float] = {}

    def decide(self, fc: int, pdu: bytes, ip: str, cn: str | None) -> tuple[bool, str | None]:
        """(허용?, 거부 이유). 읽기는 정책이 읽기 함수를 허용하는 역할이면 통과한다."""
        targets = parse_targets(fc, pdu) if fc not in READ_FCS else []
        regs = parse_reg_values(fc, pdu) if fc in (6, 16) else None
        ok, why, _ = self.policy.check(fc, targets, ident_keys(ip, cn), time.monotonic(), self.level, reg_values=regs)
        return ok, why

    def report(self, fc: int, pdu: bytes, ip: str, cn: str | None, why: str) -> None:
        etype = "MB_WRITE" if why in ("no_role", "fc", "addr") else "MB_BLOCK"
        addr = struct.unpack(">H", pdu[1:3])[0] if len(pdu) >= 3 else 0
        who = f"cn:{cn}" if cn else ip
        detail = (f"fc{fc} a{addr} ip={ip} denied" if etype == "MB_WRITE" else f"policy {why} {who}")[:DETAIL_MAX]
        key, now = (etype, ip), time.monotonic()
        if now - self._last_report.get(key, -1e9) >= REPORT_MIN_S:
            self._last_report[key] = now
            self.on_event({"type": etype, "detail": detail})

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername")
        ip = peer[0] if peer else "unknown"
        cn = peer_cn(writer.transport)
        try:
            ur, uw = await asyncio.open_connection(*self.upstream)
        except OSError:
            writer.close()
            return
        try:
            while True:
                head = await reader.readexactly(7)
                tid, pid, length, uid = struct.unpack(">HHHB", head)
                pdu = await reader.readexactly(length - 1) if length > 1 else b""
                fc = pdu[0] if pdu else 0
                self.metrics.requests[fc] += 1
                ok, why = self.decide(fc, pdu, ip, cn) if pdu else (False, "fc")
                if not ok:
                    self.metrics.denied[why or "denied"] += 1
                    self.report(fc, pdu, ip, cn, why or "fc")
                    writer.write(exception_response(tid, uid, fc))
                    await writer.drain()
                    continue
                uw.write(head + pdu)
                await uw.drain()
                rh = await ur.readexactly(7)
                rlen = struct.unpack(">HHHB", rh)[2]
                writer.write(rh + (await ur.readexactly(rlen - 1) if rlen > 1 else b""))
                await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError, OSError):
            pass
        except Exception:                                      # noqa: BLE001 - 예상 못 한 오류는 보이게 남기고 연결만 닫는다 (프록시가 죽지 않게)
            import traceback
            traceback.print_exc()
        finally:
            for w in (uw, writer):
                w.close()

    async def poll_level(self, every: float = 1.0) -> None:
        """RTU 에 직접 수위(입력 레지스터 0)를 물어 공정 안전 범위 검사에 쓴다. 못 읽으면 None(검사 건너뜀 - 알려진 한계)."""
        req = struct.pack(">HHHBBHH", 1, 0, 6, 1, 4, 0, 1)
        while True:
            try:
                r, w = await asyncio.wait_for(asyncio.open_connection(*self.upstream), 2)
                try:
                    while True:
                        w.write(req)
                        await w.drain()
                        resp = await asyncio.wait_for(r.readexactly(11), 2)
                        self.level = float(struct.unpack(">H", resp[9:11])[0]) if resp[7] == 4 else None
                        self.metrics.level = self.level
                        await asyncio.sleep(every)
                finally:
                    w.close()
            except (asyncio.TimeoutError, asyncio.IncompleteReadError, ConnectionError, OSError):
                self.level = self.metrics.level = None
                await asyncio.sleep(every)

    def set_plant_monitor(self, mon) -> None:
        """정수장 관제 모니터를 붙인다. 사이드카는 RTU 앞에 서 있어서 센서 값(읽기)을 직접 볼 수 있다 - 별도 프로세스가 필요 없다."""
        self.plant_monitor = mon
        self.metrics.plant = {"score": 0.0, "threshold": mon.thr, "reports": 0}

    async def poll_plant(self, every: float = 0.5, count: int = 20) -> None:
        """RTU 에 직접 정수장 입력 레지스터(0~19: 센서 19개 + 상태)를 물어 관제 모니터에 넣는다. 못 읽으면 건너뛴다(알려진 한계)."""
        req = struct.pack(">HHHBBHH", 2, 0, 6, 1, 4, 0, count)
        while True:
            try:
                r, w = await asyncio.wait_for(asyncio.open_connection(*self.upstream), 2)
                try:
                    while True:
                        w.write(req)
                        await w.drain()
                        head = await asyncio.wait_for(r.readexactly(9), 2)
                        if head[7] != 4 or head[8] != count * 2:
                            break                                  # 예외 응답이거나 길이가 다르면 연결을 새로 맺는다
                        data = await asyncio.wait_for(r.readexactly(count * 2), 2)
                        regs = list(struct.unpack(f">{count}H", data))
                        self.plant_monitor.observe(regs)
                        self.metrics.plant = {"score": self.plant_monitor.last_score, "threshold": self.plant_monitor.thr,
                                              "reports": self.plant_monitor.reports}
                        await asyncio.sleep(every)
                finally:
                    w.close()
            except (asyncio.TimeoutError, asyncio.IncompleteReadError, ConnectionError, OSError):
                await asyncio.sleep(every)

    async def serve(self, host: str, port: int) -> asyncio.AbstractServer:
        return await asyncio.start_server(self.handle, host, port, ssl=self.sslctx)


def serve_metrics(metrics: Metrics, host: str, port: int) -> None:
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            body = metrics.render().encode() if self.path == "/metrics" else b""
            self.send_response(200 if body else 404)
            self.send_header("Content-Type", "text/plain; version=0.0.4")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass
    threading.Thread(target=ThreadingHTTPServer((host, port), H).serve_forever, daemon=True).start()


async def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--upstream", required=True, help="RTU 주소 host:port")
    ap.add_argument("--listen", default="127.0.0.1:5021")
    ap.add_argument("--policy", required=True)
    ap.add_argument("--tls-cert")
    ap.add_argument("--tls-key")
    ap.add_argument("--tls-ca")
    ap.add_argument("--no-level-poll", action="store_true", help="RTU 수위(입력 레지스터 0)를 읽지 않는다 - 수위 안전 범위 검사를 끈다 (정수장 지도처럼 레지스터 0 이 수위가 아닐 때)")
    ap.add_argument("--plant-monitor", action="store_true", help="정수장 센서 관계 탐지(plant/monitor.py)를 이 사이드카가 직접 돌린다 (numpy 필요). 사건은 DEVICE_* 신원으로 보고 - RTU 와 다른 신원을 쓸 것")
    ap.add_argument("--plant-poll-s", type=float, default=0.5, help="--plant-monitor 의 읽기 간격 (에뮬레이터 시간 배율 20 에서 0.5초 = 공정 10초)")
    ap.add_argument("--metrics-port", type=int, default=0)
    ap.add_argument("--metrics-host", default="127.0.0.1")
    ap.add_argument("--server", default=None, help="사건 보고용 관제 서버 (DEVICE_TOKEN · DEVICE_SECRET · SITE_ID 환경변수)")
    a = ap.parse_args()
    uh, up = a.upstream.rsplit(":", 1)
    lh, lp = a.listen.rsplit(":", 1)
    sslctx = None
    if a.tls_cert:
        from gateway import make_ssl_context
        sslctx = make_ssl_context(a.tls_cert, a.tls_key, a.tls_ca)
    outq: queue.SimpleQueue = queue.SimpleQueue()

    def sender():
        from gateway import post_event, post_with_retry
        secrets = {k: os.environ.get(k, "") for k in ("DEVICE_TOKEN", "DEVICE_SECRET", "SITE_ID")}
        while True:
            ev = outq.get()
            ok = post_with_retry(lambda e: post_event(a.server, secrets, e), ev) if a.server else False
            print(("보고: " if ok else "사건(서버 미보고): ") + json.dumps(ev, ensure_ascii=False), flush=True)
    threading.Thread(target=sender, daemon=True).start()
    proxy = SidecarProxy((uh, int(up)), SidecarPolicy.load(a.policy), on_event=outq.put, sslctx=sslctx, poll_level_enabled=not a.no_level_poll)
    if a.plant_monitor:
        sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
        from plant import monitor as plant_mon
        det, thr = plant_mon.build()
        proxy.set_plant_monitor(plant_mon.PlantMonitor(outq.put, det, thr))
    if a.metrics_port:
        serve_metrics(proxy.metrics, a.metrics_host, a.metrics_port)
    server = await proxy.serve(lh, int(lp))
    print(f"사이드카 프록시 {lh}:{lp} -> RTU {uh}:{up} · 정책 {a.policy}" + (" · mTLS" if sslctx else "") + (f" · 지표 {a.metrics_host}:{a.metrics_port}" if a.metrics_port else ""), flush=True)
    await asyncio.gather(*([server.serve_forever()] + ([proxy.poll_level()] if proxy.poll_level_enabled else [])
                           + ([proxy.poll_plant(a.plant_poll_s)] if proxy.plant_monitor is not None else [])))


if __name__ == "__main__":
    asyncio.run(main())
