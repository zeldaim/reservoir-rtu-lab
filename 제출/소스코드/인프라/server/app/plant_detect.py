"""정수장 센서 탐지 (3.39) - 운전 화면이 보여 주는 값이 아니라 "값을 믿어도 되는가"를 본다.

  PLANT_SENSOR_TAMPER   장치가 센서 이상(PSENS_ERR 단선 · 단락)이나 불가능한 변화(PLANT_JMP)를 짧은 시간에 반복해 보고했다.
                        고장일 수도 있어서 대응은 운전원 알림까지다 (respond.py).
  PLANT_BASELINE_DEVIATION  실제 공공데이터 모드의 모니터가 "이 시설의 평소 값에서 벗어남"(PLANT_BASE 사건)을 보고했다 - 규정 범위 안에서도 잡힌다 (plant/real_detect.py).
  PLANT_RELATION_BREAK  정수장 모니터(plant/monitor.py)가 센서 사이의 물리 관계 깨짐(PLANT_REL 사건)을 보고했다.
                        한 센서만 속이면 다른 센서들과 모순이 생긴다 - 임계값 안에 있어도 잡힌다 (plant/detect.py).

규칙이지 ML 이 아니다: 사건 종류와 횟수로 설명되는 탐지는 규칙이 정확하고 왜 잡혔는지 말할 수 있다. (관계 자체를 배우는 쪽은 plant/detect.py)
한계: 장치가 사건을 보내지 못하면(통신 차단) 이 규칙은 볼 게 없다. 기준값은 시연용 가정값이다.
"""
from __future__ import annotations

from .detect import event_time

LOOKBACK_S = 10 * 60
TAMPER_MIN = 2                     # 10분에 이 건수 이상이어야 (한 번의 접촉 불량은 흔하다)
DEDUPE_S = 10 * 60
REL_LOOKBACK_S = 5 * 60


def sensor_tamper(events: list[dict], now: float) -> list[dict]:
    hits = [e for e in events if e.get("type") in ("PSENS_ERR", "PLANT_JMP") and now - event_time(e) <= LOOKBACK_S]
    if len(hits) < TAMPER_MIN:
        return []
    err = sum(1 for e in hits if e["type"] == "PSENS_ERR")
    jmp = len(hits) - err
    last = max(hits, key=event_time)
    return [{"kind": "PLANT_SENSOR_TAMPER", "window": "10분", "count": len(hits), "psens_err": err, "plant_jmp": jmp,
             "detail": f"정수장 센서 이상 {len(hits)}건 (단선 · 단락 {err}, 불가능한 변화 {jmp}) - 마지막: {last.get('detail', '')}"}]


def relation_break(events: list[dict], now: float) -> list[dict]:
    hits = [e for e in events if e.get("type") == "PLANT_REL" and now - event_time(e) <= REL_LOOKBACK_S]
    if not hits:
        return []
    last = max(hits, key=event_time)
    return [{"kind": "PLANT_RELATION_BREAK", "window": "5분", "count": len(hits),
             "detail": f"센서 사이의 물리 관계가 깨짐 ({last.get('detail', '')}) - 값이 임계값 안이어도 한 센서가 속여졌을 수 있다"}]


def baseline_deviation(events: list[dict], now: float) -> list[dict]:
    hits = [e for e in events if e.get("type") == "PLANT_BASE" and now - event_time(e) <= REL_LOOKBACK_S]
    if not hits:
        return []
    last = max(hits, key=event_time)
    return [{"kind": "PLANT_BASELINE_DEVIATION", "window": "5분", "count": len(hits),
             "detail": f"센서 값이 이 시설의 평소 범위에서 벗어남 ({last.get('detail', '')}) - 규정 범위 안이어도 조작 · 고장일 수 있다"}]
