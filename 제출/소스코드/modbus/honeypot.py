"""허니팟(decoy) — 정찰 다음에 오는 공격을 공격이 시작되기 **전**에 끊는다.

이미 있는 흐름은 전부 공격이 Modbus 에 닿은 뒤에 움직인다: 쓰기 탐지(3.13) → 대응(3.11) → 대응 뒤 정찰(3.17),
또는 읽기 정찰 탐지(3.18, MB_OOB/MB_RATE)도 실제로 Modbus 포트에 접속해야 잡힌다. 공격자가 보통 하는 순서는
**스캔(열린 포트 찾기) → 그중 하나를 공격**이다. 허니팟은 그 스캔 단계에서 미리 잡는다:

실제 서비스가 없는 포트에 가짜 리스너를 둔다(기본 2323 가짜 텔넷 · 2404 가짜 IEC 60870-5-104 · 44818 가짜
EtherNet/IP — 전부 `recon.py` 의 실제 서비스 포트와 겹치지 않는, SCADA 환경에서 흔히 보이는 산업 포트).
정상 SCADA · 운전원은 이 포트에 올 이유가 전혀 없다 — **연결 한 번만으로 오탐이 거의 없는 신호**가 된다
(지도 밖 주소 읽기보다도 확실하다. 아직 아무 것도 보내지 않은 단계에서 잡을 수 있다는 뜻).

하는 일: 연결이 오면 즉시 보고하고, 배너 그래버(nmap -sV 등)에도 뭔가 있어 보이게 짧은 가짜 배너를 보낸 뒤
닫는다. **받은 데이터를 읽거나 실행하지 않는다** — 그 자체로는 공격받을 표면이 없다(TCP accept 뿐).
"""
from __future__ import annotations

import asyncio

BANNERS = {23: b"Telnet (RTU-GW)\r\nlogin: ", 2323: b"Telnet (RTU-GW)\r\nlogin: ",
           2404: b"\x68\x0e", 44818: b"\x6f\x00\x04\x00"}     # 그럴듯한 가짜 배너 (프로토콜 흉내, 실제 처리는 안 함)
DEFAULT_PORTS = (2323, 2404, 44818)


class Honeypot:
    def __init__(self, on_event=None):
        self.on_event = on_event or (lambda ev: None)   # 보고 (게이트웨이와 같은 콜백을 공유해도 된다)
        self._servers: list[asyncio.base_events.Server] = []

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, port: int) -> None:
        peer = writer.get_extra_info("peername")
        ip = peer[0] if peer else "unknown"
        self.on_event({"type": "HP_HIT", "detail": f"port={port} ip={ip}"[:64]})
        try:
            writer.write(BANNERS.get(port, b"\r\n"))
            await writer.drain()
        except OSError:
            pass
        finally:
            writer.close()

    async def serve(self, host: str, ports=DEFAULT_PORTS) -> None:
        """포트마다 리스너를 하나씩 띄우고 전부 끝날 때까지(= 서버가 꺼질 때까지) 기다린다."""
        self._servers = [await asyncio.start_server(lambda r, w, p=port: self._handle(r, w, p), host, port)
                          for port in ports]
        if self._servers:
            await asyncio.gather(*(s.serve_forever() for s in self._servers))

    async def shutdown(self) -> None:
        for s in self._servers:
            s.close()
            await s.wait_closed()
