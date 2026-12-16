#!/usr/bin/env python3
"""배수지 RTU 상태 대시보드(Grafana) JSON 을 만든다 (2026-12-08, 장치 → 서버 → 관제 연동).

  python tools/gen_reservoir_dashboard.py      → monitoring/grafana/dashboards/rtu-reservoir.json

값은 server/tools/detections_exporter.py 가 서버에 저장된 서명 사건에서 계산한다 (rtu_level_cm · rtu_valve_open · ...).
장치는 수위를 주기적으로 보내지 않으므로(제어가 바뀔 때 · 경보 · 급변 때만) 수위 패널 제목에 그 사실을 적는다.
"""
import json
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "monitoring" / "grafana" / "dashboards" / "rtu-reservoir.json"
DS = {"type": "prometheus", "uid": "prom"}
_id = iter(range(1, 100))


def panel(title, typ, pos, targets, desc="", defaults=None, overrides=None, options=None, transformations=None):
    p = {"id": next(_id), "title": title, "type": typ, "gridPos": dict(zip("xywh", pos)), "datasource": DS,
         "targets": [{"refId": chr(65 + i), **t} for i, t in enumerate(targets)],
         "fieldConfig": {"defaults": defaults or {}, "overrides": overrides or []}}
    if desc:
        p["description"] = desc
    if options:
        p["options"] = options
    if transformations:
        p["transformations"] = transformations
    return p


def steps(*pairs):
    return {"mode": "absolute", "steps": [{"color": c, "value": v} for v, c in pairs]}


LEVEL_STEPS = steps((None, "red"), (20, "orange"), (50, "green"), (170, "orange"), (190, "red"))   # 고갈 20 · 하한 50 · 상한 170 · 넘침 190
ONOFF = lambda off, on: [{"type": "value", "options": {"0": {"text": off, "color": "text"}, "1": {"text": on, "color": "blue"}}}]  # noqa: E731


def table(title, expr, pos, desc):
    return panel(title, "table", pos, [{"expr": f"{expr} * 1000", "legendFormat": "", "format": "table", "instant": True}], desc,
                 overrides=[{"matcher": {"id": "byName", "options": "Value"},
                             "properties": [{"id": "unit", "value": "dateTimeAsLocal"}, {"id": "displayName", "value": "시각"}]}],
                 options={"sortBy": [{"displayName": "시각", "desc": True}]},
                 transformations=[{"id": "organize", "options": {"excludeByName": {"Time": True, "__name__": True, "job": True, "instance": True},
                                                                   "indexByName": {"Value": 0}}}])


LEVEL_SRC = [{"expr": 'rtu_level_cm{job="rtu-server-detections"}', "legendFormat": "RTU 보고값 (서버)"},
             {"expr": 'rtu_level_cm{job="rtu-sidecar"}', "legendFormat": "Modbus 응답값 (사이드카)"}]   # 이름 없으면 rtu_level_cm{instance=...} 로 보였다 (12-17)


panels = [
    panel("수위 (마지막 보고, cm)", "gauge", (0, 0, 6, 8), [{**t, "instant": True} for t in LEVEL_SRC],
          "장치가 마지막으로 보고한 수위. 장치는 30초마다(LEVEL_TEL, 12-10 추가) 그리고 제어가 바뀔 때(170cm 이상 배수 · 50cm 이하 급수) · 경보 · 급변 때 수위를 보낸다. 위 = RTU 가 서버에 보고한 값, 아래 = SCADA 가 Modbus 로 읽을 때 RTU 가 돌려준 값(사이드카가 응답에서 꺼냄). 두 길이 따로라 크게 다르면 보고 지연 · 한쪽 위조를 의심한다.",
          {"unit": "suffix: cm", "min": 0, "max": 200, "thresholds": LEVEL_STEPS, "noValue": "보고 없음"},
          options={"showThresholdMarkers": True, "showThresholdLabels": False}),   # 두 계기가 세로로 붙어 문턱 숫자(170 · 200)가 겹쳤다 - 색 띠만 남김
    panel("유출 밸브", "stat", (6, 0, 3, 4), [{"expr": "rtu_valve_open", "instant": True}], "마지막 CONTROL 사건",
          {"mappings": ONOFF("닫힘", "열림"), "noValue": "-"}, options={"colorMode": "background", "graphMode": "none"}),
    panel("양수 펌프", "stat", (9, 0, 3, 4), [{"expr": "rtu_pump_on", "instant": True}], "마지막 CONTROL 사건",
          {"mappings": ONOFF("꺼짐", "켜짐"), "noValue": "-"}, options={"colorMode": "background", "graphMode": "none"}),
    panel("모터 인터록", "stat", (6, 4, 3, 4), [{"expr": "rtu_interlock", "instant": True}], "모터 과열로 펌프 강제 정지 중인가 (INTERLOCK 사건)",
          {"mappings": [{"type": "value", "options": {"0": {"text": "정상", "color": "green"}, "1": {"text": "강제 정지", "color": "red"}}}]},
          options={"colorMode": "background", "graphMode": "none"}),
    panel("마지막 수신 뒤", "stat", (9, 4, 3, 4), [{"expr": "time() - rtu_device_last_event_time", "instant": True}],
          "서버가 이 장치의 서명 사건을 마지막으로 받은 뒤 지난 시간. 오래되면 장치 · 통신 · 터널을 확인",
          {"unit": "s", "decimals": 0, "thresholds": steps((None, "green"), (120, "orange"), (600, "red")), "noValue": "받은 사건 없음"},
          options={"colorMode": "value", "graphMode": "none"}),
    panel("장치가 직접 잡은 보안 경보 (24시간)", "stat", (12, 0, 6, 8),
          [{"expr": 'rtu_device_events_24h{type=~"LOCKOUT|KEY_LOCKED|INTRUSION|LEVEL_JUMP|ALARM"}', "legendFormat": "{{type}}", "instant": True}],
          "장치 안에서 판단해 보낸 경보 - 잠금(PIN 5회 실패) · 침입(PIN 없이 움직임) · 수위 급변 · 수위 경보. 서버는 이것을 다시 탐지로 만들지 않는다",
          {"noValue": "경보 없음", "thresholds": steps((None, "green"), (1, "orange"))},
          options={"colorMode": "background", "graphMode": "none", "textMode": "value_and_name"}),
    panel("서버 탐지 (24시간)", "stat", (18, 0, 6, 8), [{"expr": "rtu_detections_24h", "legendFormat": "{{kind}}", "instant": True}],
          "사건을 오래 모아 봐야 보이는 것만 서버가 탐지한다 (예: 장치 잠금 기준 밑으로 천천히 시도 → 30분 10회 SLOW_BRUTEFORCE)",
          {"noValue": "탐지 없음", "thresholds": steps((None, "green"), (1, "red"))},
          options={"colorMode": "background", "graphMode": "none", "textMode": "value_and_name"}),
    panel("수위 추이 - 보고된 값 (30초마다 + 제어 변경 · 경보 · 급변 때)", "timeseries", (0, 8, 14, 8),
          LEVEL_SRC,
          "연속 측정이 아니다: 보고 사이에는 직전 값을 계단처럼 이어 그린다. 점선 = 하한 50 · 상한 170 · 넘침 190",
          {"unit": "suffix: cm", "min": 0, "max": 200, "thresholds": steps((None, "transparent"), (50, "orange"), (170, "orange"), (190, "red")),
           "custom": {"lineInterpolation": "stepAfter", "thresholdsStyle": {"mode": "dashed"}, "lineWidth": 2}}),
    panel("장치 사건 (24시간, 종류별)", "bargauge", (14, 8, 10, 8), [{"expr": "rtu_device_events_24h", "legendFormat": "{{type}}", "instant": True}],
          "서버가 서명 · 시각 · 일련번호를 확인하고 저장한 장치 사건 수", {"noValue": "사건 없음"},
          options={"orientation": "horizontal", "displayMode": "basic"}),
    table("최근 장치 사건 (10건 - 서명 확인 뒤 저장된 것)", "rtu_device_event_recent", (0, 16, 24, 11),
          "Wokwi 장치가 HTTPS 로 보낸 사건. 시각은 서버가 받은 시각"),
    table("최근 서버 탐지 (10건)", "rtu_detection_recent", (0, 27, 12, 8), "서버 규칙이 만든 탐지"),
    table("최근 대응 (10건)", "rtu_response_recent", (12, 27, 12, 8), "탐지에 따른 자동 대응 · 운전원 해제"),
]

dash = {"title": "배수지 RTU 상태 (장치 → 서버 → 관제)", "uid": "rtu-reservoir", "schemaVersion": 39, "version": 1, "refresh": "5s",
        "time": {"from": "now-30m", "to": "now"}, "tags": ["rtu", "reservoir"],
        "description": "Wokwi 장치(배수지 RTU)가 서명해 보낸 사건으로 계산한 배수지 상태 · 서버 탐지 · 대응. 값 계산: server/tools/detections_exporter.py",
        "panels": panels}

if __name__ == "__main__":
    OUT.write_text(json.dumps(dash, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    print(OUT, len(panels), "panels")
