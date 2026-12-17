"""자동 대응 (7단계) — 탐지가 새로 생기면 정해 둔 대응(플레이북)을 실행하고 기록한다.

  MODBUS_UNAUTH_WRITE  → 출발지 차단(BLOCK_SOURCE) + 현장 안전 모드(SAFE_MODE)
  POWER_MISMATCH       → 현장 안전 모드 (계량을 못 믿는 동안 쓰기를 전부 막는다. 출발지가 없어 차단은 못 함)
  PLANT_RELATION_BREAK → 현장 안전 모드 + 운전원 알림 (센서 값을 믿을 수 없는 동안 약품 투입 덮어쓰기 같은 쓰기를 막는다)
  PLANT_SENSOR_TAMPER  → 운전원 알림만 (고장일 수도 있어서 자동으로 막지 않는다)
  SLOW_BRUTEFORCE      → 알림 기록만 (NOTIFY). PIN 시도는 장치 현장 입력이라 서버가 막을 수단이 없다
  AGENT_FAST_RETRY · CREDENTIAL_SPRAY · NEW_CREDENTIAL_FAST_USE · MACHINE_TEMPO (agent_tempo.py)
                       → 출발지 차단 + 운전원 알림. 안전 모드는 걸지 않는다 (망 신호만으로 현장 쓰기를 멈추지 않는다)

의미:
  차단     = 그 출발지 IP 의 Modbus 쓰기 요청을 게이트웨이가 거부한다 (읽기는 그대로).
  안전 모드 = 출발지와 상관없이 Modbus 쓰기를 전부 거부한다. 장치 요약(summary)에도 safe_mode 로 알린다.
  둘 다 TTL(기본 15분)이 지나면 저절로 풀린다. 운전원은 DELETE /blocklist/{ip} · /safe_mode 로 바로 풀 수 있다.

안전장치 (자동 대응이 오히려 사고를 만들지 않게):
  - TTL 이 있다 — 영구 차단 없음. 오탐으로 갇혀도 15분 뒤 풀린다.
  - 차단하지 않을 출발지 목록 MODBUS_NEVER_BLOCK (쉼표 구분 IP 또는 대역, 예: 관제 PC 10.0.0.5, 운전원 · 게이트웨이 대역 10.0.1.0/24).
    목록에 있으면 차단 대신 기록만 남긴다. 대역은 12-13 추가 (외부 검증 2-7: 출발지를 위조해 운전원 PC 를 차단시키는 서비스 거부 방지).
  - 사람이 풀 수 있다 (운전원 토큰).
  - 대응은 읽기를 막지 않는다 — 수위 · 밸브 상태 감시는 계속 된다.

한계: 출발지 IP 는 위조될 수 있다(같은 망 안). IP 차단은 그 위조에 약하다. 같은 이유로 차단만으로 충분하다고 보지 않고 안전 모드를 함께 쓴다.
"""
from __future__ import annotations

import ipaddress
import os

from . import recon

BLOCK_TTL_S = 15 * 60
SAFE_TTL_S = 15 * 60
AGENT_KINDS = ("AGENT_FAST_RETRY", "CREDENTIAL_SPRAY", "NEW_CREDENTIAL_FAST_USE", "MACHINE_TEMPO")   # agent_tempo.py
SENSOR_ISOLATE_KINDS = ("PROCESS_MODEL_MISMATCH",)   # 이 탐지로 걸린 안전 모드는 장치에 '센서 격리'도 알린다 (summary.sensor_isolate)


def never_block() -> set[str]:
    return {ip.strip() for ip in os.environ.get("MODBUS_NEVER_BLOCK", "").split(",") if ip.strip()}


def is_protected(target: str, protected: set[str]) -> bool:
    """target 이 목록의 IP 와 같거나 목록의 대역(CIDR) 안에 있으면 True. 형식이 잘못된 항목 · 대상은 문자열 비교만 한다."""
    if target in protected:
        return True
    try:
        addr = ipaddress.ip_address(target)
    except ValueError:
        return False
    for entry in protected:
        if "/" not in entry:
            continue
        try:
            if addr in ipaddress.ip_network(entry, strict=False):
                return True
        except ValueError:
            continue
    return False


def plan(det: dict) -> list[dict]:
    """탐지 하나 → 실행할 대응 목록 (순수 함수 — 시험하기 쉽게 저장소를 건드리지 않는다)."""
    kind = det.get("kind")
    if kind == "MODBUS_UNAUTH_WRITE":
        return [{"action": "BLOCK_SOURCE", "target": det.get("src_ip", "?"), "ttl": BLOCK_TTL_S,
                 "detail": f"비인가 쓰기 {det.get('count', 1)}건 → {det.get('src_ip')} 쓰기 차단 {BLOCK_TTL_S // 60}분"},
                {"action": "SAFE_MODE", "target": "site", "ttl": SAFE_TTL_S,
                 "detail": f"비인가 Modbus 쓰기 탐지 → 안전 모드 {SAFE_TTL_S // 60}분 (모든 쓰기 거부)"}]
    if kind == "POWER_MISMATCH":
        return [{"action": "SAFE_MODE", "target": "site", "ttl": SAFE_TTL_S,
                 "detail": f"계량 불일치 → 안전 모드 {SAFE_TTL_S // 60}분 (계량 · 상태를 믿을 수 없는 동안 쓰기 거부)"}]
    if kind == "HONEYPOT_HIT":            # 3.20 — 실제 서비스가 없는 포트라 쓰기를 기다리지 않고 바로 차단 + 안전 모드
        return [{"action": "BLOCK_SOURCE", "target": det.get("src_ip", "?"), "ttl": BLOCK_TTL_S,
                 "detail": f"허니팟 접속 {det.get('count', 1)}개 포트 → {det.get('src_ip')} 쓰기 차단 {BLOCK_TTL_S // 60}분 (공격 전 선제 차단)"},
                {"action": "SAFE_MODE", "target": "site", "ttl": SAFE_TTL_S,
                 "detail": f"허니팟 접속 탐지 → 안전 모드 {SAFE_TTL_S // 60}분 (스캐닝 단계에서 선제 대응)"}]
    if kind == "PORT_SCAN":               # 3.26 - 스캔은 공격 준비 단계: 그 출발지를 막되(방화벽이 집행) 안전 모드까지는 걸지 않는다
        return [{"action": "BLOCK_SOURCE", "target": det.get("src_ip", "?"), "ttl": BLOCK_TTL_S,
                 "detail": f"포트 스캔 → {det.get('src_ip')} 차단 {BLOCK_TTL_S // 60}분 (공격 전 단계에서 차단)"}]
    if kind == "LATERAL_MOVE":            # 3.26 - IT 의 침해 의심 PC: 그 출발지를 막고(방화벽이 집행) 운전원에게 알린다
        return [{"action": "BLOCK_SOURCE", "target": det.get("src_ip", "?"), "ttl": BLOCK_TTL_S,
                 "detail": f"IT → OT 이동 시도 → {det.get('src_ip')} 차단 {BLOCK_TTL_S // 60}분 (IT 구역 침해 의심 - 해당 PC 점검 필요)"},
                {"action": "NOTIFY", "target": "operator", "ttl": 0, "detail": f"{det.get('detail', kind)}"}]
    if kind in AGENT_KINDS:               # 12-16 - AI 에이전트 속도의 공격(FBI PSA261205 신호). 출발지 차단 + 알림, 안전 모드는 걸지 않는다:
        # 공정 쪽 증거가 없는 망 신호만으로 현장 쓰기를 전부 멈추면, 보안 자동 대응이 설비 운전을 방해한다 (안전 계층과 분리)
        extra = " → 이 토큰은 노출된 것으로 보고 교체할 것 (자동 폐기 기능은 없다)" if kind == "NEW_CREDENTIAL_FAST_USE" else ""
        return [{"action": "BLOCK_SOURCE", "target": det.get("src_ip", "?"), "ttl": BLOCK_TTL_S,
                 "detail": f"에이전트 속도 공격({kind}) → {det.get('src_ip')} 차단 {BLOCK_TTL_S // 60}분"},
                {"action": "NOTIFY", "target": "operator", "ttl": 0, "detail": f"{det.get('detail', kind)}{extra}"}]
    if kind == "MODBUS_OFFHOURS":         # 3.26 - 허용된 출발지라 차단하지 않는다 (탈취 여부를 사람이 확인)
        return [{"action": "NOTIFY", "target": "operator", "ttl": 0,
                 "detail": f"{det.get('detail', kind)} → 운전원 확인 필요 (허용된 출발지라 자동 차단하지 않음)"}]
    if kind == "MODBUS_UNKNOWN_POLLER":   # 12-08 2차 - 허용 목록 밖 출발지는 차단. 감시 장비(SCADA 등)는 MODBUS_NEVER_BLOCK 에 넣어 보호
        return [{"action": "BLOCK_SOURCE", "target": det.get("src_ip", "?"), "ttl": BLOCK_TTL_S,
                 "detail": f"허용 목록 밖 폴링 → {det.get('src_ip')} 차단 {BLOCK_TTL_S // 60}분 (감시 장비라면 MODBUS_NEVER_BLOCK 에 등록)"},
                {"action": "NOTIFY", "target": "operator", "ttl": 0, "detail": f"{det.get('detail', kind)}"}]
    if kind == "PROCESS_MODEL_MISMATCH":  # 12-08 2차 - 센서를 못 믿는다: 센서 격리(장치 의심 래치 → 펌프 정지) + 안전 모드
        return [{"action": "SAFE_MODE", "target": "site", "ttl": SAFE_TTL_S,
                 "detail": f"모델 불일치 → 안전 모드 {SAFE_TTL_S // 60}분 + 센서 격리 (장치가 이 수위로 펌프를 돌리지 않음, 조작반 확인으로만 해제)"},
                {"action": "NOTIFY", "target": "operator", "ttl": 0,
                 "detail": f"{det.get('detail', kind)} → 수위 센서 현장 점검 (넘침은 별도 고수위 스위치, 배수 부족은 운전원 판단)"}]
    if kind == "MODBUS_INJECTION":        # 12-08 2차 - 정상 장비가 만들지 않는 요청 → 차단 + 감사 기록 (요청 자체는 장치 · 센서가 이미 거부)
        return [{"action": "BLOCK_SOURCE", "target": det.get("src_ip", "?"), "ttl": BLOCK_TTL_S,
                 "detail": f"명령 주입 → {det.get('src_ip')} 차단 {BLOCK_TTL_S // 60}분 (요청은 이미 거부됨, 감사 기록)"},
                {"action": "NOTIFY", "target": "operator", "ttl": 0, "detail": f"{det.get('detail', kind)}"}]
    if kind == "RTU_COMM_LOSS":           # 12-08 2차 - 장치가 이미 스스로 안전 쪽으로 갔다. 서버는 기록하고 운전원이 끊긴 구간을 확인
        return [{"action": "NOTIFY", "target": "operator", "ttl": 0,
                 "detail": f"{det.get('detail', kind)} → 운전원 알림 (끊긴 동안 RTU 는 기본 설정값 자동 운전 · 원격 쓰기 거부)"}]
    if kind == "COMM_DEGRADED":           # 12-08 - 장애 · 공격 구분 불가. RTU 는 자체 제어를 계속한다
        return [{"action": "NOTIFY", "target": "operator", "ttl": 0,
                 "detail": f"{det.get('detail', kind)} → 운전원 알림 (SCADA 값이 늦거나 멈춤 - RTU 자체 제어는 계속, 현장 확인)"}]
    if kind == "PROCESS_MASS_BALANCE":    # 12-08 - 센서를 못 믿지만 고장일 수 있어 자동으로 막지 않는다
        return [{"action": "NOTIFY", "target": "operator", "ttl": 0,
                 "detail": f"{det.get('detail', kind)} → 수위 센서 · 유량계 현장 점검 (넘침은 별도 고수위 스위치가 막는다)"}]
    if kind == "MODBUS_SETPOINT_RISK":    # 12-08 - 허용된 출발지일 수 있어 차단 대신 알림 (되돌리기는 운전원)
        return [{"action": "NOTIFY", "target": "operator", "ttl": 0,
                 "detail": f"{det.get('detail', kind)} → 운전원이 설정값을 기본값으로 되돌리고 출발지 확인"}]
    if kind in ("MODBUS_RECON", "MODBUS_FLOOD"):
        return [{"action": "NOTIFY", "target": "operator", "ttl": 0,
                 "detail": f"{det.get('detail', kind)} → 운전원 알림 (읽기는 막지 않는다 - 감시 계속)"}]
    if kind == "PLANT_RELATION_BREAK":    # 3.39 - 계량 불일치(POWER_MISMATCH)와 같은 논리: 측정을 못 믿는 동안은 제어 쓰기를 막는다
        return [{"action": "SAFE_MODE", "target": "site", "ttl": SAFE_TTL_S,
                 "detail": f"센서 관계 깨짐 → 안전 모드 {SAFE_TTL_S // 60}분 (측정을 믿을 수 없는 동안 쓰기 거부)"},
                {"action": "NOTIFY", "target": "operator", "ttl": 0, "detail": f"{det.get('detail', kind)} → 센서 점검 필요"}]
    if kind == "PLANT_BASELINE_DEVIATION":  # 3.44 - 실제 수질이 평소와 크게 다르면 측정을 못 믿는 동안 쓰기를 막고 사람이 본다
        return [{"action": "SAFE_MODE", "target": "site", "ttl": SAFE_TTL_S,
                 "detail": f"평소 범위 이탈 → 안전 모드 {SAFE_TTL_S // 60}분 (측정을 믿을 수 없는 동안 쓰기 거부)"},
                {"action": "NOTIFY", "target": "operator", "ttl": 0, "detail": f"{det.get('detail', kind)} → 센서 점검 필요"}]
    if kind == "PLANT_SENSOR_TAMPER":     # 3.39 - 고장과 구분이 안 되어 사람이 본다
        return [{"action": "NOTIFY", "target": "operator", "ttl": 0,
                 "detail": f"{det.get('detail', kind)} → 운전원 확인 필요 (고장일 수도 있어 자동으로 막지 않음)"}]
    if kind == "DEVICE_AUTH_REJECT":      # 장치 구간 위조 · 재전송 시도 - 이미 거부됐으니 막을 것은 없고 사람이 알아야 한다
        return [{"action": "NOTIFY", "target": "operator", "ttl": 0,
                 "detail": f"{det.get('detail', kind)} → 운전원 알림 (요청은 이미 거부됨, 장치 비밀값 · 토큰 유출 여부 확인)"}]
    if kind == "SLOW_BRUTEFORCE":
        return [{"action": "NOTIFY", "target": "operator", "ttl": 0,
                 "detail": "느린 무차별 대입 탐지 → 운전원 알림 (서버가 막을 수단 없음, 현장 확인 필요)"}]
    return []


def apply(store, site_id: str, det: dict, now: float, protected: set[str] | None = None, probe=None) -> list[dict]:
    """계획을 실행하고 대응 기록을 남긴다. 실행한 대응 목록을 돌려준다."""
    protected = never_block() if protected is None else protected
    done = []
    for act in plan(det):
        if act["action"] == "BLOCK_SOURCE":
            if is_protected(act["target"], protected) or act["target"] in ("?", "unknown"):
                act = {**act, "action": "BLOCK_SKIPPED", "detail": f"{act['target']} 는 차단하지 않는 출발지(목록 밖이거나 알 수 없음) → 기록만"}
            else:
                store.add_block(site_id, act["target"], now + act["ttl"], det["kind"])
        elif act["action"] == "SAFE_MODE":
            store.set_safe_mode(site_id, now + act["ttl"], det["kind"])
        store.add_response(site_id, act["action"], act["target"], act["detail"])
        done.append(act)
    # 정찰(선택): 차단 뒤 그 출발지가 열어 둔 서비스를 허용 범위 안에서만 확인 (recon.py - 기본 꺼짐, 범위 밖이면 스캔 안 함)
    if det.get("kind") == "MODBUS_UNAUTH_WRITE" and recon.enabled() and det.get("src_ip") not in (None, "?", "unknown"):
        r = recon.run(det["src_ip"], probe=probe or recon._probe)
        store.add_response(site_id, r["action"], r["target"], r["detail"])
        done.append(r)
    return done
