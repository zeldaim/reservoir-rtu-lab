#!/usr/bin/env python3
"""라우터의 네트워크 센서 (IDS) - 방화벽 라우터가 지나가는 패킷을 읽어서 사건으로 서버에 보고한다.

  보고하는 사건 (서버 규칙은 server/app/modbus_detect.py):
    MB_WRITE     Modbus 쓰기 함수 (FC05 · 06 · 15 · 16)   "fc5 a1 v1 ip=<출발지>"      - 기존 규칙(허용 목록 · 운전 시간)이 그대로 쓴다
    NET_SCAN     한 출발지가 짧은 시간에 서로 다른 포트 여러 개에 SYN   "ports=12 ip=<출발지>"
    NET_LATERAL  허용되지 않은 출발지(IT 망의 침해된 PC 등)가 OT 망으로 연결 시도  "ip=<출발지> dst=<목적지>"
  **방화벽이 막았더라도 센서는 본다**: 패킷은 라우터 인터페이스로 들어온 시점에 읽고, 막는 것은 nftables 다. 막힌 시도도 탐지가 된다.

구현: AF_PACKET 원시 소켓으로 이더넷 프레임을 직접 해석한다 (scapy 없음). 나가는 패킷은 건너뛰어 같은 패킷을 두 번 세지 않는다.
한계: IPv4 · TCP 만 본다. 암호화된 트래픽은 내용을 못 본다 (Modbus 는 평문). 패킷을 놓칠 수 있다(버퍼 초과). 정상 흉내 공격은 못 잡는다(3.18).
출력: 서버 보고 + JSON 줄 파일(EVENT_LOG) - Wazuh 가 읽을 수 있는 형식.
"""
from __future__ import annotations

import ipaddress
import json
import os
import socket
import struct
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "modbus"))

MB_PORT = 502
WRITE_FCS = {5, 6, 15, 16}
SCAN_PORTS, SCAN_WINDOW_S, SCAN_REPORT_S = 8, 10.0, 30.0       # 10초에 서로 다른 포트 8개 이상 -> 스캔, 같은 출발지는 30초에 한 번만 보고
PACKET_OUTGOING = 4                                              # sockaddr_ll.pkttype


def parse_frame(frame: bytes):
    """이더넷 프레임 -> dict(src, dst, sport, dport, syn, ack, payload) 또는 None (IPv4 TCP 가 아니면)."""
    if len(frame) < 14 + 20 + 20 or frame[12:14] != b"\x08\x00":
        return None
    ihl = (frame[14] & 0x0F) * 4
    if frame[14] >> 4 != 4 or frame[14 + 9] != 6:
        return None
    src, dst = socket.inet_ntoa(frame[26:30]), socket.inet_ntoa(frame[30:34])
    t = 14 + ihl
    if len(frame) < t + 20:
        return None
    sport, dport = struct.unpack("!HH", frame[t:t + 4])
    off = (frame[t + 12] >> 4) * 4
    flags = frame[t + 13]
    total = struct.unpack("!H", frame[16:18])[0]
    payload = frame[t + off:14 + total] if total else frame[t + off:]
    return {"src": src, "dst": dst, "sport": sport, "dport": dport, "syn": bool(flags & 2) and not flags & 16,
            "payload": payload}


def modbus_write(payload: bytes):
    """Modbus TCP(MBAP + PDU) 쓰기면 (함수코드, 주소, 값) 아니면 None."""
    if len(payload) < 12 or payload[2:4] != b"\x00\x00":
        return None
    fc = payload[7]
    if fc not in WRITE_FCS:
        return None
    addr, val = struct.unpack("!HH", payload[8:12])
    if fc == 5:
        val = 1 if val == 0xFF00 else 0
    return fc, addr, val


class Sensor:
    """패킷을 먹으면 보고할 사건 목록을 돌려준다. 시계는 now 인자로 받아서 시험에서 마음대로 돌릴 수 있다."""

    def __init__(self, ot_net: str, it_net: str, allowed_to_ot: set[str]):
        self.ot, self.it = ipaddress.ip_network(ot_net), ipaddress.ip_network(it_net)
        self.allowed = set(allowed_to_ot)
        self.ports: dict[str, dict[int, float]] = {}                # 출발지 -> {목적 포트: 마지막 시각}
        self.last_scan: dict[str, float] = {}
        self.last_lateral: dict[str, float] = {}

    def feed(self, frame: bytes, now: float) -> list[dict]:
        p = parse_frame(frame)
        if p is None:
            return []
        out = []
        src, dst = p["src"], p["dst"]
        to_ot = ipaddress.ip_address(dst) in self.ot
        # 허용되지 않은 출발지가 OT 망으로 첫 연결(SYN)을 시도: IT 망 출발이면 '이동(lateral movement)', 그 밖이면 일반 스캔 판단에 맡긴다
        if p["syn"] and to_ot and src not in self.allowed and ipaddress.ip_address(src) in self.it:
            if now - self.last_lateral.get(src, -1e9) >= SCAN_REPORT_S:
                self.last_lateral[src] = now
                out.append({"type": "NET_LATERAL", "detail": f"ip={src} dst={dst}:{p['dport']}"[:64]})
        if p["syn"]:
            seen = self.ports.setdefault(src, {})
            seen[p["dport"]] = now
            for k in [k for k, t in seen.items() if now - t > SCAN_WINDOW_S]:
                del seen[k]
            if len(seen) >= SCAN_PORTS and now - self.last_scan.get(src, -1e9) >= SCAN_REPORT_S:
                self.last_scan[src] = now
                out.append({"type": "NET_SCAN", "detail": f"ports={len(seen)} ip={src}"})
        if p["dport"] == MB_PORT and p["payload"]:
            w = modbus_write(p["payload"])
            if w:
                out.append({"type": "MB_WRITE", "detail": f"fc{w[0]} a{w[1]} v{w[2]} ip={src}"})
        return out


def main() -> None:
    import gateway as gw_mod
    secrets = {"DEVICE_SECRET": os.environ["DEVICE_SECRET"], "SITE_ID": os.environ["SITE_ID"], "DEVICE_TOKEN": os.environ["DEVICE_TOKEN"]}
    url = os.environ["SERVER_URL"]
    log_path = Path(os.environ.get("EVENT_LOG", "/var/log/ot-ids/events.json"))
    log_path.parent.mkdir(parents=True, exist_ok=True)
    sensor = Sensor(os.environ.get("OT_NET", "192.168.10.0/24"), os.environ.get("IT_NET", "192.168.20.0/24"),
                    {x for x in os.environ.get("ALLOWED_TO_OT", "").split(",") if x})
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(3))
    print(f"IDS 시작: OT {sensor.ot} · IT {sensor.it} · OT 접근 허용 {sorted(sensor.allowed)} · 서버 {url}", flush=True)
    while True:
        frame, addr = sock.recvfrom(65535)
        if addr[2] == PACKET_OUTGOING:
            continue
        now = time.time()
        for ev in sensor.feed(frame, now):
            with log_path.open("a", encoding="utf-8") as f:                    # Wazuh 용 JSON 줄
                f.write(json.dumps({"ts": now, "source": "ot-ids", **ev}, ensure_ascii=False) + "\n")
            ok = gw_mod.post_with_retry(lambda e: gw_mod.post_event(url, secrets, e), ev)
            print("보고" if ok else "보고 실패", ev["type"], ev["detail"], flush=True)


if __name__ == "__main__":
    main()
