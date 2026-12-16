"""탐지 · 대응 · 보고서 처리 — 모놀리스(role=all)와 분리된 서비스(detection · response · report)가 같은 코드를 쓴다.

예전에는 main.py 의 요청 핸들러 안에 있었다. 서비스를 나누면서 그대로 꺼내 왔다 (동작 변경 없음).
어디서 부르는가: all → 수신 요청 안에서 곧바로 · 분리 → detection/response 워커가 스트림에서 꺼내 부른다.
"""
from __future__ import annotations

import logging
import os
import time

from . import detect, grid, modbus_detect, plant_detect, respond
from . import report as reportmod

log = logging.getLogger("rtu")

# 서버 탐지도 사건처럼 보고서에 넘긴다 — 규칙 · AI 보고서가 함께 판단 (장치 사건과 구분되게 SRV_ 접두어)
SRV_TYPE = {"POWER_MISMATCH": "SRV_POWER", "MODBUS_UNAUTH_WRITE": "SRV_MODBUS", "MODBUS_RECON": "SRV_MODBUS",
            "MODBUS_FLOOD": "SRV_MODBUS", "HONEYPOT_HIT": "SRV_HONEY", "SLOW_BRUTEFORCE": "SRV_BRUTE",
            "PORT_SCAN": "SRV_NET", "LATERAL_MOVE": "SRV_NET", "MODBUS_OFFHOURS": "SRV_OFFHOURS",
            "AGENT_FAST_RETRY": "SRV_AGENT", "CREDENTIAL_SPRAY": "SRV_AGENT", "NEW_CREDENTIAL_FAST_USE": "SRV_AGENT", "MACHINE_TEMPO": "SRV_AGENT"}


def clean(v) -> str:
    """로그에 넣을 값에서 줄바꿈을 없앤다 - 출발지 · 사이트 이름 · 장치 문구는 밖에서 온 값이라 한 줄을 여러 줄로 위조할 수 있다 (CWE-117)."""
    return str(v).replace("\r", "").replace("\n", " ")[:200]


def run_detectors(store, site_id: str, now: float) -> list[tuple[dict, float]]:
    """최근 24시간 사건에 탐지기 전부를 돌려 (탐지, 중복 제거 창) 목록을 돌려준다. 저장은 하지 않는다."""
    recent = store.events(site_id, now - 24 * 3600, limit=5000)
    found = [(d, detect.DEDUPE_S) for d in detect.slow_bruteforce(recent, now)]                  # 4단계 a: 느린 무차별 대입
    found += [(d, grid.DEDUPE_S) for d in grid.power_mismatch(recent, now)]                    # 발전 · 양수: 계산 전력 ↔ 계량 보고
    found += [(d, modbus_detect.DEDUPE_S) for d in modbus_detect.unauthorized_writes(recent, now)]   # Modbus 비인가 쓰기
    found += [(d, modbus_detect.DEDUPE_S) for d in modbus_detect.recon_reads(recent, now)]            # 읽기 정찰 (지도 밖 주소)
    found += [(d, modbus_detect.DEDUPE_S) for d in modbus_detect.flood(recent, now)]                  # 요청 폭주
    found += [(d, modbus_detect.DEDUPE_S) for d in modbus_detect.honeypot_hits(recent, now)]          # 허니팟 접속 (3.20)
    found += [(d, modbus_detect.DEDUPE_S) for d in modbus_detect.port_scans(recent, now)]            # 네트워크 센서의 포트 스캔 (3.26)
    found += [(d, modbus_detect.DEDUPE_S) for d in modbus_detect.offhours_writes(recent, now)]        # 운전 시간 밖 제어 명령 (3.26)
    found += [(d, modbus_detect.DEDUPE_S) for d in modbus_detect.lateral_moves(recent, now)]          # IT -> OT 이동 시도 (3.26)
    found += [(d, modbus_detect.DEDUPE_S) for d in modbus_detect.unknown_pollers(recent, now)]        # 허용 목록 밖 폴링 (12-08)
    found += [(d, modbus_detect.DEDUPE_S) for d in modbus_detect.comm_degraded(recent, now)]          # 통신 지연 · 단절 (12-08)
    found += [(d, modbus_detect.PROCESS_DEDUPE_S) for d in modbus_detect.mass_balance(recent, now)]   # 물질수지 위반 (12-08)
    found += [(d, modbus_detect.DEDUPE_S) for d in modbus_detect.setpoint_risks(recent, now)]         # 넘침 보호 바로 아래 설정값 (12-08)
    found += [(d, modbus_detect.PROCESS_DEDUPE_S) for d in modbus_detect.model_mismatch(recent, now)] # 예측 모델 불일치 (12-08 2차)
    found += [(d, modbus_detect.DEDUPE_S) for d in modbus_detect.command_injections(recent, now)]     # 명령 주입 (12-08 2차)
    found += [(d, modbus_detect.DEDUPE_S) for d in modbus_detect.comm_losses(recent, now)]            # 통신 단절 독립 운전 (12-08 2차)
    found += [(d, plant_detect.DEDUPE_S) for d in plant_detect.sensor_tamper(recent, now)]            # 정수장 센서 단선 · 급변 반복 (3.39)
    found += [(d, plant_detect.DEDUPE_S) for d in plant_detect.relation_break(recent, now)]           # 정수장 센서 관계 깨짐 (3.39)
    found += [(d, plant_detect.DEDUPE_S) for d in plant_detect.baseline_deviation(recent, now)]       # 실제 데이터 기준선에서 벗어남 (3.44)
    return found


def detect_new(store, site_id: str, now: float) -> list[dict]:
    """탐지기를 돌려 **새로 생긴** 탐지만 저장하고 돌려준다 (같은 탐지는 창 안에서 한 번만)."""
    new = []
    for det, dedupe in run_detectors(store, site_id, now):
        if store.add_detection(site_id, det, dedupe):
            log.warning("detection site=%s %s", clean(site_id), clean(det["detail"]))
            new.append(det)
    return new


def shadow_mode() -> bool:
    """섀도 모드(실제 연결 2단계, docs/실제연결_단계.md): 탐지 · 사건은 그대로 만들되 자동 대응(차단 · 안전 모드)과 알림은 하지 않는다.
    새 현장에서 운전원 판정으로 규칙별 오탐률을 재는 동안 운영을 건드리지 않기 위해서다. 환경변수 SHADOW_MODE=1."""
    return os.environ.get("SHADOW_MODE", "") == "1"


def respond_to(store, site_id: str, det: dict, now: float) -> list[dict]:
    """탐지 하나에 대한 자동 대응(7단계)을 실행하고 기록한다. 실행한 대응 목록을 돌려준다.
    섀도 모드면 실행하지 않고 '했을 대응'만 SHADOW 기록으로 남긴다 (빈 목록을 돌려주므로 알림 스트림에도 안 간다)."""
    if shadow_mode():
        would = ", ".join(a["action"] for a in respond.plan(det)) or "없음"
        store.add_response(site_id, "SHADOW", det.get("kind", "?"), f"섀도 모드: 실행 안 함 (했을 대응: {would})"[:200])
        log.info("shadow site=%s kind=%s would=%s", clean(site_id), clean(det.get("kind")), clean(would))
        return []
    acts = respond.apply(store, site_id, det, now)
    for act in acts:
        log.warning("response site=%s %s %s", clean(site_id), clean(act["action"]), clean(act["detail"]))
    return acts


def build_report(store, site_id: str, minutes: int, ai_client=None) -> dict:
    """최근 minutes 분의 사건 · 탐지 · 대응을 모아 보고서를 만들고 저장한다."""
    since = time.time() - max(1, min(minutes, 1440)) * 60
    events = store.events(site_id, since)
    # 모르는 탐지 종류를 예전처럼 '느린 무차별 대입'으로 부르면 보고서가 틀린 말을 한다 (3.26 에서 발견) - 일반 서버 탐지(SRV_OTHER)로 둔다
    events += [{"device_t": int(d["created_at"]), "detail": d["detail"], "type": SRV_TYPE.get(d["kind"], "SRV_OTHER")}
               for d in store.detections(site_id, since)]
    events += [{"device_t": int(r["created_at"]), "type": "SRV_RESP", "detail": f"{r['action']} {r['detail']}"}
               for r in store.responses(site_id, since)]
    engine, rep = reportmod.make_report(events, client=ai_client)
    store.save_report(site_id, engine, rep)
    return {"engine": engine, "events": len(events), "report": rep}
