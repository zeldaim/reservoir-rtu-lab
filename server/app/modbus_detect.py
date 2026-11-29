"""Modbus TCP 접근 탐지 — 허용 목록(화이트리스트)에 없는 요청을 잡는다.

Modbus 는 인증도 암호화도 없다. 네트워크에서 502 포트에 닿기만 하면 누구나 코일(펌프 · 밸브 지령)을 쓸 수 있다.
그래서 방어는 "누가 무엇을 요청했나"를 게이트웨이가 보고 서버가 판정하는 쪽에서 한다.

게이트웨이(modbus/gateway.py)는 읽기 함수(1~4) 밖의 요청을 MB_WRITE 사건으로 서버에 보낸다.
  detail 형식 (최대 64자):  "fc5 a1 v0 ip=127.0.0.1"   = function code 5 · 주소 1 · 값 0 · 출발지
                            뒤에 " denied" 가 붙으면 게이트웨이가 허용 목록 밖 출발지라서 실행 전에 거부한 쓰기 (기본 거부)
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
MB_RE = re.compile(r"fc(\d+) a(\d+) v(\S*) ip=(\S+)( denied)?")
READ_RE = re.compile(r"(?:oob|rate) n=(\d+) ip=(\S+)")
HP_RE = re.compile(r"port=(\d+) ip=(\S+)")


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
        fc, addr, val, ip, denied = m.groups()
        if ip in allowed:
            continue
        count[ip] = count.get(ip, 0) + 1
        latest[ip] = {"fc": int(fc), "addr": int(addr), "val": val, "denied": bool(denied) and latest.get(ip, {}).get("denied", True)}
    # denied = 보고된 쓰기가 전부 게이트웨이에서 실행 전에 거부됨 (기본 거부, 3.21). 하나라도 통과했으면 False.
    return [{"kind": "MODBUS_UNAUTH_WRITE", "window": f"ip {ip}", "src_ip": ip, "count": count[ip], **w,
             "detail": f"비인가 Modbus 쓰기 {count[ip]}건: {ip} → fc{w['fc']} 주소 {w['addr']} 값 {w['val']} "
                       + ("(게이트웨이가 실행 전 거부 - 값 변경 없음)" if w["denied"] else "(읽기 전용 구간 - 통과함)")}
            for ip, w in latest.items()]


def _read_alerts(events: list[dict], now: float, etype: str, kind: str, text: str) -> list[dict]:
    latest: dict[str, int] = {}
    for e in events:
        if e.get("type") != etype or now - event_time(e) > LOOKBACK_S:
            continue
        m = READ_RE.search(str(e.get("detail", "")))
        if m:
            latest[m.group(2)] = max(latest.get(m.group(2), 0), int(m.group(1)))
    return [{"kind": kind, "window": f"ip {ip}", "src_ip": ip, "count": n, "detail": f"{text} {ip} (n={n})"} for ip, n in latest.items()]


def recon_reads(events: list[dict], now: float) -> list[dict]:
    """지도 밖(존재하지 않는) 주소를 읽은 출발지 - 쓰기 없이 읽기만 하는 정찰. 게이트웨이의 MB_OOB 사건. 알림만(읽기는 막지 않는다)."""
    return _read_alerts(events, now, "MB_OOB", "MODBUS_RECON", "Modbus 정찰 의심: 존재하지 않는 주소 읽기")


def flood(events: list[dict], now: float) -> list[dict]:
    """1분에 RATE_MAX(게이트웨이 기본 300)건을 넘게 요청한 출발지 - 폭주 · 서비스 방해 의심. 게이트웨이의 MB_RATE 사건."""
    return _read_alerts(events, now, "MB_RATE", "MODBUS_FLOOD", "Modbus 요청 폭주 의심: 분당 요청 과다")


def honeypot_hits(events: list[dict], now: float) -> list[dict]:
    """허니팟(decoy, honeypot.py) 포트에 접속한 출발지 - 실제 서비스가 없는 포트라 오탐이 거의 없다 (3.20).
    게이트웨이의 HP_HIT 사건. 접속만으로 탐지되므로 쓰기 탐지보다 앞 단계(스캐닝)에서 잡는다."""
    latest: dict[str, set[int]] = {}
    for e in events:
        if e.get("type") != "HP_HIT" or now - event_time(e) > LOOKBACK_S:
            continue
        m = HP_RE.search(str(e.get("detail", "")))
        if not m:
            continue
        port, ip = m.groups()
        latest.setdefault(ip, set()).add(int(port))
    return [{"kind": "HONEYPOT_HIT", "window": f"ip {ip}", "src_ip": ip, "count": len(ports),
             "detail": f"허니팟 접속: {ip} → 포트 {sorted(ports)} (실제 서비스 없음 - 정찰/공격 의심)"}
            for ip, ports in latest.items()]
