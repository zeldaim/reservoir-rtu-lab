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


# ── Virtual OT 테스트베드용 규칙 (3.26) ──
SCAN_RE = re.compile(r"ports=(\d+) ip=(\S+)")


def port_scans(events: list[dict], now: float) -> list[dict]:
    """네트워크 센서(testbed/router/ids.py)가 보고한 포트 스캔 - 한 출발지가 짧은 시간에 서로 다른 포트 여러 개에 연결 시도.
    허니팟(HP_HIT)은 특정 가짜 포트를 건드려야 걸리지만, 이것은 패킷 수준에서 '여러 포트를 훑는 행동' 자체를 본다."""
    best: dict[str, int] = {}
    for e in events:
        if e.get("type") != "NET_SCAN" or now - event_time(e) > LOOKBACK_S:
            continue
        m = SCAN_RE.search(str(e.get("detail", "")))
        if m:
            best[m.group(2)] = max(best.get(m.group(2), 0), int(m.group(1)))
    return [{"kind": "PORT_SCAN", "window": f"ip {ip}", "src_ip": ip, "count": n,
             "detail": f"포트 스캔: {ip} 가 서로 다른 포트 {n}개에 연결 시도 (네트워크 센서)"} for ip, n in best.items()]


def operating_hours() -> tuple[int, int, int]:
    """(시작 시, 끝 시, 시간대 오프셋). 환경변수 OP_HOURS="6-22" · OP_TZ_H=9 (기본: 06~22시, KST)."""
    a, _, b = os.environ.get("OP_HOURS", "6-22").partition("-")
    return int(a), int(b), int(os.environ.get("OP_TZ_H", "9"))


def offhours_writes(events: list[dict], now: float, allowed: set[str] | None = None, hours: tuple[int, int, int] | None = None) -> list[dict]:
    """정상 운전 시간 밖의 제어 명령. **허용 목록에 있는 출발지**(관제 PC)가 새벽에 쓰는 경우를 본다 - 허용 목록 밖은
    unauthorized_writes 가 이미 잡는다. 계정 · PC 가 탈취돼 허용 출발지에서 오는 공격은 시간대가 유일한 단서일 수 있다."""
    allowed = allowed_writers() if allowed is None else allowed
    start, end, tz = hours or operating_hours()
    latest: dict[str, dict] = {}
    for e in events:
        if e.get("type") != "MB_WRITE" or now - event_time(e) > LOOKBACK_S:
            continue
        m = MB_RE.search(str(e.get("detail", "")))
        if not m or m.group(4) not in allowed:
            continue
        hour = int(((event_time(e) + tz * 3600) % 86400) // 3600)
        if start <= hour < end:
            continue
        latest[m.group(4)] = {"hour": hour, "fc": int(m.group(1)), "addr": int(m.group(2))}
    return [{"kind": "MODBUS_OFFHOURS", "window": f"ip {ip}", "src_ip": ip, **w,
             "detail": f"운전 시간 밖 제어 명령: 허용된 출발지 {ip} 가 {w['hour']}시에 fc{w['fc']} 주소 {w['addr']} 쓰기 (정상 {start}~{end}시)"}
            for ip, w in latest.items()]


# ── 2026-12-08: 비정상 폴링 · 통신 품질 · 공정(물질수지) · 설정값 위험 (testbed/router/ids.py 의 새 사건) ──
POLL_RE = re.compile(r"fc(\d+) ip=(\S+) dst=(\S+)")
COMM_RE = re.compile(r"(?:ms|n)=(\d+) rtu=(\S+)")
BAL_RE = re.compile(r"res=(-?\d+) exp=(-?\d+) act=(-?\d+) rtu=(\S+)")


def unknown_pollers(events: list[dict], now: float) -> list[dict]:
    """허용 목록 밖 출발지가 RTU 를 읽는다 (NET_POLL). 쓰기 없는 정찰 · 몰래 감시. 읽기는 막지 않고 알린다 - 감시 장비를 잘못 막으면 운전이 눈을 잃는다."""
    latest: dict[str, tuple[str, str]] = {}
    for e in events:
        if e.get("type") != "NET_POLL" or now - event_time(e) > LOOKBACK_S:
            continue
        m = POLL_RE.search(str(e.get("detail", "")))
        if m:
            latest[m.group(2)] = (m.group(1), m.group(3))
    return [{"kind": "MODBUS_UNKNOWN_POLLER", "window": f"ip {ip}", "src_ip": ip, "dst": dst,
             "detail": f"허용 목록 밖 Modbus 읽기: {ip} → {dst} (fc{fc}) - 정찰 · 무단 감시 의심"} for ip, (fc, dst) in latest.items()]


def comm_degraded(events: list[dict], now: float) -> list[dict]:
    """SCADA ↔ RTU 응답 지연(MB_RESP_SLOW) · 무응답(MB_NO_RESP). 장애와 공격(서비스 방해) 둘 다 원인이 될 수 있어 알림만 한다.
    RTU 는 서버 · SCADA 없이도 자체 제어를 계속한다 - 운전원이 알아야 할 것은 '지금 화면 값이 늦거나 멈췄다'는 것."""
    worst: dict[tuple[str, str], int] = {}
    for e in events:
        t = e.get("type")
        if t not in ("MB_RESP_SLOW", "MB_NO_RESP") or now - event_time(e) > LOOKBACK_S:
            continue
        m = COMM_RE.search(str(e.get("detail", "")))
        if m:
            key = (m.group(2), "slow" if t == "MB_RESP_SLOW" else "loss")
            worst[key] = max(worst.get(key, 0), int(m.group(1)))
    return [{"kind": "COMM_DEGRADED", "window": f"rtu {rtu} {how}", "rtu": rtu, "count": v,
             "detail": (f"통신 지연: {rtu} 응답 {v}ms (기준 500ms)" if how == "slow" else f"통신 단절: {rtu} 요청 {v}건 무응답 (3초)")}
            for (rtu, how), v in worst.items()]


def mass_balance(events: list[dict], now: float) -> list[dict]:
    """수위 변화가 유입 - 유출 유량으로 설명되지 않는다 (PROC_BALANCE). 수위 센서 고장 · 위조 또는 유량계 고장 · 누수.
    고장과 공격을 이 신호만으로는 구분 못 해서 알림 + 현장 점검으로 넘긴다."""
    latest: dict[str, tuple[int, int, int]] = {}
    for e in events:
        if e.get("type") != "PROC_BALANCE" or now - event_time(e) > PROCESS_LOOKBACK_S:
            continue
        m = BAL_RE.search(str(e.get("detail", "")))
        if m:
            latest[m.group(4)] = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    return [{"kind": "PROCESS_MASS_BALANCE", "window": f"rtu {rtu}", "rtu": rtu, "count": abs(res),
             "detail": f"물질수지 위반: {rtu} 수위 변화 {act}cm, 유량으로 계산한 변화 {exp}cm (차 {res}cm) - 센서 고장 · 위조 의심"}
            for rtu, (res, exp, act) in latest.items()]


# 공정 이상(물질수지 · 모델)은 '상태'라서 10분 중복 제거가 다음 사고를 가렸다: 센서 위조(S1) 뒤 몇 분 안에 생긴 센서 고장(F1)이
# 같은 창 키 "rtu X" 에 묻힘 (12-08 2차 설계 중 발견). 센서 쪽이 이미 RTU 별 60초에 한 번만 보내므로 서버도 60초로 맞춘다.
# 결과: 이상이 계속되면 1분마다 다시 탐지 · 대응(안전 모드 TTL 연장, 조작반 확인 뒤에도 남아 있으면 다시 격리).
PROCESS_DEDUPE_S = 60
# 되돌아보는 범위도 중복 제거 창과 같아야 한다: 600초를 보면 60초 뒤 '이미 끝난' 같은 센서 사건을 새 탐지로 다시 세서
# 안전 모드 · 센서 격리를 다시 건다 (12-08 시연 녹화에서 발견 - S1 이 끝나고 98초 뒤 같은 숫자로 재탐지).
# 이상이 계속되면 센서가 60초마다 새 사건을 보내므로 계속 탐지된다.
PROCESS_LOOKBACK_S = PROCESS_DEDUPE_S
MODEL_RE = re.compile(r"res=(-?\d+) pred=(-?\d+) act=(-?\d+) rtu=(\S+)")
BAD_RE = re.compile(r"(\S+) ip=(\S+)")
REJ_RE = re.compile(r"(LEVEL_\w+) (-?\d+) by (\S+)")


def model_mismatch(events: list[dict], now: float) -> list[dict]:
    """예측 모델 불일치 (PROC_MODEL, 2026-12-08 2차): 펌프 · 밸브 상태로 예측한 수위 변화와 측정 수위가 다르다.
    유량계를 쓰지 않으므로 RTU 가 수위 · 유량을 서로 맞게 함께 속여도 잡는다. 정상 범위 안의 위조(임계치 우회)가 대상."""
    latest: dict[str, tuple[int, int, int]] = {}
    for e in events:
        if e.get("type") != "PROC_MODEL" or now - event_time(e) > PROCESS_LOOKBACK_S:
            continue
        m = MODEL_RE.search(str(e.get("detail", "")))
        if m:
            latest[m.group(4)] = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    return [{"kind": "PROCESS_MODEL_MISMATCH", "window": f"rtu {rtu}", "rtu": rtu, "count": abs(res),
             "detail": f"모델 예측 불일치: {rtu} 측정 변화 {act}cm, 펌프 · 밸브로 예측한 변화 {pred}cm (차 {res}cm) - 센서 위조 · 고장 의심"}
            for rtu, (res, pred, act) in latest.items()]


def command_injections(events: list[dict], now: float) -> list[dict]:
    """명령 주입 (2차): 형식이 잘못된 Modbus 요청(네트워크 센서 MB_BAD) 또는 장치가 범위 밖이라 거부한 설정값(RTU 의 CFG_REJECT).
    정상 SCADA 는 둘 다 만들지 않는다. 출발지 하나당 하나로 묶는다."""
    latest: dict[str, str] = {}
    for e in events:
        t = e.get("type")
        if t not in ("MB_BAD", "CFG_REJECT") or now - event_time(e) > LOOKBACK_S:
            continue
        d = str(e.get("detail", ""))
        if t == "MB_BAD" and (m := BAD_RE.search(d)):
            latest[m.group(2)] = f"형식 위반 Modbus 요청({m.group(1)})"
        elif t == "CFG_REJECT" and (m := REJ_RE.search(d)):
            latest[m.group(3)] = f"범위 밖 설정값 {m.group(1)}={m.group(2)} (장치가 거부)"
    return [{"kind": "MODBUS_INJECTION", "window": f"ip {ip}", "src_ip": ip,
             "detail": f"명령 주입 시도: {ip} - {why}"} for ip, why in latest.items()]


def comm_losses(events: list[dict], now: float) -> list[dict]:
    """RTU 가 서버 heartbeat 를 잃고 독립 안전 제어로 전환했다 (COMM_LOSS, 2차). 끊긴 동안은 보고가 못 오므로 복구 뒤 큐에서 도착한다."""
    out: dict[str, dict] = {}
    for e in events:
        if e.get("type") != "COMM_LOSS" or now - event_time(e) > LOOKBACK_S:
            continue
        dev = str(e.get("device_id", "rtu"))
        out[dev] = {"kind": "RTU_COMM_LOSS", "window": f"dev {dev}", "detail": f"통신 단절: {dev} 독립 안전 제어 전환 ({e.get('detail', '')})"}
    return list(out.values())


SP_MAX_CM = 195                                                  # RTU 설정값 허용 범위 상한 (testbed/rtu_emulator SP_MAX, 펌웨어와 같음)


def setpoint_risk_cm() -> int:
    """수위 상한 설정값이 이 값 이상이면 위험 (기본 185 = 넘침 보호 HH 190 의 5cm 아래). 환경변수 SP_RISK_CM."""
    return int(os.environ.get("SP_RISK_CM", "185"))


def setpoint_risks(events: list[dict], now: float, limit: int | None = None) -> list[dict]:
    """수위 상한(홀딩 레지스터 0)을 넘침 보호 바로 아래로 올리는 쓰기 - '허용 범위 안'이라 장치는 받아들이지만 안전 여유를 없앤다
    (임계치 우회). 출발지가 허용 목록 안이어도 잡는다. 거부된 쓰기(denied)는 뺀다."""
    limit = setpoint_risk_cm() if limit is None else limit
    latest: dict[str, int] = {}
    for e in events:
        if e.get("type") != "MB_WRITE" or now - event_time(e) > LOOKBACK_S:
            continue
        m = MB_RE.search(str(e.get("detail", "")))
        if not m or m.group(5) or int(m.group(1)) not in (6, 16) or m.group(2) != "0" or not m.group(3).isdigit():
            continue
        if limit <= int(m.group(3)) <= SP_MAX_CM:                # 장치 허용 범위(최대 195) 밖은 장치가 거부한다 - 그것은 명령 주입(MODBUS_INJECTION)
            latest[m.group(4)] = int(m.group(3))
    return [{"kind": "MODBUS_SETPOINT_RISK", "window": f"ip {ip}", "src_ip": ip, "count": v,
             "detail": f"위험한 설정값: {ip} 가 수위 상한을 {v}cm 로 (기준 {limit}cm 이상 = 넘침 보호 여유 없음)"} for ip, v in latest.items()]


LAT_RE = re.compile(r"ip=(\S+) dst=(\S+)")


def lateral_moves(events: list[dict], now: float) -> list[dict]:
    """허용되지 않은 IT 망 출발지가 OT 망으로 연결을 시도 (네트워크 센서의 NET_LATERAL). IT 가 침해된 뒤 OT 로 옮겨 가려는 경로의 신호.
    방화벽이 막았더라도 시도 자체가 탐지된다."""
    latest: dict[str, str] = {}
    for e in events:
        if e.get("type") != "NET_LATERAL" or now - event_time(e) > LOOKBACK_S:
            continue
        m = LAT_RE.search(str(e.get("detail", "")))
        if m:
            latest[m.group(1)] = m.group(2)
    return [{"kind": "LATERAL_MOVE", "window": f"ip {ip}", "src_ip": ip, "dst": dst,
             "detail": f"IT → OT 이동 시도: {ip} → {dst} (허용된 통로 아님 - IT 구역 침해 의심)"} for ip, dst in latest.items()]
