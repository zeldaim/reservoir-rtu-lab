"""RTU(ESP32) 가 서버로 보낸 PLANT_TEL 사건을 읽어 정수장 에뮬레이터의 센서 값으로 쓴다 (측정 사슬 연결, 3.37). 시뮬레이션이다.

  센서(가변저항) -> ESP32 ADC -> logic.PlantSensors -> PLANT_TEL 사건 -> 서버 -> (이 파일) -> 에뮬레이터 레지스터 -> Modbus -> SCADA · 탐지

에뮬레이터는 pH(AIT-802) · 탁도(AIT-801) · 염소(AIT-803) 세 태그에 한해 시뮬레이션 값 대신 RTU 가 잰 값을 보고한다.
나머지 16개 태그는 공정 모델 그대로다. 그래서 가변저항을 돌려 한 센서만 속이면 센서 사이의 물리 관계가 깨지고, 관계 탐지(detect.py)가 잡는다.
RTU 가 끊기면(마지막 PLANT_TEL 이 STALE_S 보다 오래됨) 조용히 낡은 값을 쓰지 않고 시뮬레이션 값으로 되돌린다.
"""
from __future__ import annotations

import json
import re
import urllib.request

STALE_S = 90
TAGS = {"ph": "AIT-802", "ntu": "AIT-801", "cl": "AIT-803"}
_PAT = re.compile(r"(ph|ntu|cl)=(-|[0-9.]+)")


def parse_tel(detail: str) -> dict[str, float]:
    """'ph=7.20 ntu=0.400 cl=-' -> {'AIT-802': 7.2, 'AIT-801': 0.4}  ('-' 는 센서 이상이라 뺀다)."""
    return {TAGS[k]: float(v) for k, v in _PAT.findall(detail or "") if v != "-"}


def latest(events: list[dict], now: float) -> dict[str, float]:
    """사건 목록에서 가장 최근 PLANT_TEL 의 값. 없거나 STALE_S 보다 오래됐으면 빈 딕셔너리."""
    tel = [e for e in events if e.get("type") == "PLANT_TEL"]
    if not tel:
        return {}
    last = max(tel, key=lambda e: e["received_at"])
    return parse_tel(last["detail"]) if now - last["received_at"] <= STALE_S else {}


def fetch_events(base_url: str, site: str, token: str, minutes: int = 5, timeout: float = 5.0) -> list[dict]:
    req = urllib.request.Request(f"{base_url.rstrip('/')}/api/v1/sites/{site}/events?minutes={minutes}",
                                 headers={"Authorization": f"Bearer {token}"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.load(r)["events"]


def sync(em, events: list[dict], now: float) -> dict[str, float]:
    """에뮬레이터에 RTU 값을 반영한다 (없으면 시뮬레이션으로 되돌림). 반영한 값을 돌려준다."""
    vals = latest(events, now)
    em.set_external(vals)
    return vals
