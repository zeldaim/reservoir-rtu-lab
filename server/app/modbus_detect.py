"""Modbus TCP 접근 탐지 — 허용 목록(화이트리스트)에 없는 요청을 잡는다.

Modbus 는 인증도 암호화도 없다. 네트워크에서 502 포트에 닿기만 하면 누구나 코일(펌프 · 밸브 지령)을 쓸 수 있다.
그래서 방어는 "누가 무엇을 요청했나"를 게이트웨이가 보고 서버가 판정하는 쪽에서 한다.

게이트웨이(modbus/gateway.py)는 읽기 함수(1~4) 밖의 요청을 MB_WRITE 사건으로 서버에 보낸다.
  detail 형식 (최대 64자):  "fc5 a1 v0 ip=127.0.0.1"   = function code 5 · 주소 1 · 값 0 · 출발지
서버는 이 출발지가 쓰기 허용 목록(MODBUS_WRITERS 환경변수, 쉼표 구분 IP)에 있는지 본다.
기본값은 비어 있다 = 이 시설은 SCADA 가 읽기만 하므로 쓰기는 전부 의심.

한계: 출발지 IP 는 위조될 수 있고(같은 망 안에서), 허용 IP 에서 오는 악의적 쓰기는 못 거른다.
이 검사는 "읽기만 해야 하는 구간에 쓰기가 나타남"을 보는 것이지 쓰기의 내용이 맞는지는 보지 않는다
(내용은 grid.py 의 계량 일관성 검사가 따로 본다).
"""
from __future__ import annotations

import os
import re

from .detect import event_time

LOOKBACK_S = 600
DEDUPE_S = 600
MB_RE = re.compile(r"fc(\d+) a(\d+) v(\S*) ip=(\S+)")


def allowed_writers() -> set[str]:
    return {ip.strip() for ip in os.environ.get("MODBUS_WRITERS", "").split(",") if ip.strip()}


def unauthorized_writes(events: list[dict], now: float, allowed: set[str] | None = None) -> list[dict]:
    """최근 10분의 MB_WRITE 사건 중 허용 목록 밖 출발지의 쓰기를 출발지별로 하나씩 탐지."""
    allowed = allowed_writers() if allowed is None else allowed
    latest: dict[str, dict] = {}
    count: dict[str, int] = {}
    for e in events:
        if e.get("type") != "MB_WRITE" or now - event_time(e) > LOOKBACK_S:
            continue
        m = MB_RE.search(str(e.get("detail", "")))
        if not m:
            continue                                       # 형식이 틀린 사건은 무시
        fc, addr, val, ip = m.groups()
        if ip in allowed:
            continue
        count[ip] = count.get(ip, 0) + 1
        latest[ip] = {"fc": int(fc), "addr": int(addr), "val": val}
    return [{"kind": "MODBUS_UNAUTH_WRITE", "window": f"ip {ip}", "src_ip": ip, "count": count[ip], **w,
             "detail": f"비인가 Modbus 쓰기 {count[ip]}건: {ip} → fc{w['fc']} 주소 {w['addr']} 값 {w['val']} (읽기 전용 구간)"}
            for ip, w in latest.items()]
