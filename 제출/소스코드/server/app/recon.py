"""대응 후 정찰(recon) - 차단한 출발지가 어떤 서비스를 열어 두었는지 허용 범위 안에서만 확인한다.

왜 범위를 제한하나 (중요):
  접속해 온 상대 서버를 허락 없이 스캔하는 것은 정보통신망법 제48조(정당한 권한 없는 침입 금지) 등과 충돌할 수 있다.
  "나를 공격했으니 되받아 스캔한다"(hack back)는 정당방위로 보기 어렵다. 그래서 이 모듈은
    1) 기본값으로 이 PC(루프백, 127.0.0.0/8)만 스캔한다. 실습용 공격자 컨테이너 · 내 랩 대역은 RECON_SCOPE 에 직접 적어야 한다.
    2) 범위 밖이면 패킷을 한 개도 보내지 않고 "RECON_REFUSED" 로 기록만 한다 (범위 검사가 스캔보다 먼저, 코드에서 강제).
    3) 꺼져 있는 것이 기본이다 (RECON_ENABLED=1 일 때만). 켜는 것은 운영자의 명시적 결정이다.
  패시브 정보(출발지 IP · 쓰기 시도 내용)는 이미 로그에 있어서 스캔 없이도 대응 판단에는 충분하다. 스캔은 리포트에 붙이는 참고 정보다.

하는 일: 작은 포트 목록에 TCP 연결만 시도한다 (connect 스캔: 연결되면 열림, 데이터는 보내지 않는다). 취약점 시도 · 로그인 시도 없음.
"""
from __future__ import annotations

import ipaddress
import os
import socket
from concurrent.futures import ThreadPoolExecutor

DEFAULT_SCOPE = "127.0.0.0/8"
# 포트 -> 흔히 쓰는 서비스 이름 (이 프로젝트 주변에서 보이는 것 위주)
PORTS = {22: "ssh", 80: "http", 443: "https", 502: "modbus", 1883: "mqtt", 3389: "rdp", 5020: "modbus(시연)", 8080: "http-alt",
         8090: "rtu-server", 27017: "mongodb"}
TIMEOUT_S = 0.4
MAX_DETAIL = 200


def enabled() -> bool:
    return os.environ.get("RECON_ENABLED", "") == "1"


def scope() -> list:
    raw = os.environ.get("RECON_SCOPE", DEFAULT_SCOPE)
    nets = []
    for s in raw.split(","):
        s = s.strip()
        if s:
            nets.append(ipaddress.ip_network(s, strict=False))
    return nets


def in_scope(ip: str, nets: list | None = None) -> bool:
    """ip 가 허용 범위 안에 있나. 해석할 수 없는 값(?, unknown, 호스트 이름 등)은 범위 밖이다."""
    nets = scope() if nets is None else nets
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in n for n in nets if n.version == addr.version)


def _probe(ip: str, port: int) -> bool:
    try:
        with socket.create_connection((ip, port), timeout=TIMEOUT_S):
            return True
    except OSError:
        return False


def scan(ip: str, ports: dict | None = None, probe=_probe) -> list[int]:
    """열린 포트 목록. 범위 검사는 호출하는 쪽(run)이 한다 - 이 함수는 순수 스캔."""
    ports = PORTS if ports is None else ports
    with ThreadPoolExecutor(max_workers=8) as ex:
        res = list(ex.map(lambda p: (p, probe(ip, p)), sorted(ports)))
    return [p for p, ok in res if ok]


def run(ip: str, nets: list | None = None, probe=_probe) -> dict:
    """범위를 먼저 확인하고, 안이면 스캔한다. -> {"action": RECON_SCAN | RECON_REFUSED, "target": ip, "detail": 문자열}."""
    if not in_scope(ip, nets):
        return {"action": "RECON_REFUSED", "target": ip,
                "detail": f"{ip} 는 정찰 허용 범위(RECON_SCOPE) 밖 → 스캔하지 않음 (허락 없는 상대 서버 스캔은 법적 위험)"[:MAX_DETAIL]}
    open_ports = scan(ip, probe=probe)
    names = ", ".join(f"{p}/{PORTS[p]}" for p in open_ports) or "열린 포트 없음"
    return {"action": "RECON_SCAN", "target": ip, "detail": f"{ip} 열린 포트 {len(open_ports)}/{len(PORTS)}: {names}"[:MAX_DETAIL]}
