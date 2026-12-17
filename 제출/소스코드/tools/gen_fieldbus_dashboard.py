#!/usr/bin/env python3
"""Grafana 대시보드 "필드버스 실시간 (공격 · 방어)" 를 만든다 → monitoring/grafana/dashboards/fieldbus-live.json

지표 출처: python fieldbus/live/server.py --metrics-port 9106 (monitoring/prometheus.yml 의 fieldbus-live 잡). 값은 시뮬레이션이다.
  python tools/gen_fieldbus_dashboard.py [--check]
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "monitoring" / "grafana" / "dashboards" / "fieldbus-live.json"
DS = {"type": "prometheus", "uid": "prom"}


def panel(pid, title, kind, x, y, w, h, targets, desc="", defaults=None, options=None, overrides=None):
    return {"id": pid, "title": title, "type": kind, "gridPos": {"x": x, "y": y, "w": w, "h": h}, "datasource": DS,
            "targets": [dict(refId=chr(65 + i), **t) for i, t in enumerate(targets)],
            "fieldConfig": {"defaults": defaults or {}, "overrides": overrides or []}, "description": desc, "options": options or {}}


def stat(pid, title, x, expr, mappings, desc, w=4):
    return panel(pid, title, "stat", x, 0, w, 4, [{"expr": expr, "instant": True}], desc,
                 {"mappings": [{"type": "value", "options": mappings}], "noValue": "-"}, {"colorMode": "background", "graphMode": "none"})


def build() -> dict:
    ts = {"custom": {"lineWidth": 3, "fillOpacity": 0, "showPoints": "never"}}
    panels = [
        stat(1, "방어 모드", 0, 'label_replace(label_replace(label_replace(fieldbus_defense_mode == 1, "m", "인증 없음", "mode", "none"), "m", "공유키", "mode", "shared"), "m", "ECU 별 키", "mode", "per_ecu")',
             {}, "지금 구역의 메시지 인증 방식 (인증 없음 · 공유키 · ECU 별 키)", w=4),
        stat(2, "센서 ECU", 4, "fieldbus_sensor_state",
             {"0": {"text": "정상", "color": "green"}, "1": {"text": "오류 수동", "color": "orange"}, "2": {"text": "BUS-OFF", "color": "red"}},
             "CAN 오류 제한: 송신 오류 카운터 128 이상 오류 수동, 256 이상 버스에서 떨어짐"),
        stat(3, "펌프 (안전 로직)", 8, "fieldbus_pump_allowed",
             {"0": {"text": "차단", "color": "red"}, "1": {"text": "허용", "color": "green"}}, "액추에이터 ECU 안전 로직의 판정"),
        panel(4, "물질수지 잔차 (60초)", "stat", 12, 0, 4, 4, [{"expr": "fieldbus_mass_balance_residual_m", "instant": True}],
              "들어온 물 - 나간 물로 계산한 수위 변화와 보고된 수위 변화의 차이. 한계 ±0.05 m",
              {"unit": "lengthm", "decimals": 3, "thresholds": {"mode": "absolute", "steps": [{"color": "red", "value": None}, {"color": "green", "value": -0.05}, {"color": "red", "value": 0.05}]}},
              {"colorMode": "background", "graphMode": "area"}),
        panel(5, "MAC 거부 (2분)", "stat", 16, 0, 4, 4, [{"expr": 'sum(increase(fieldbus_mac_rejected_total[2m]))', "instant": True}],
              "게이트웨이 · 액추에이터가 메시지 인증 실패로 버린 프레임 수", {"decimals": 0, "thresholds": {"mode": "absolute", "steps": [{"color": "green", "value": None}, {"color": "red", "value": 1}]}},
              {"colorMode": "background", "graphMode": "area"}),
        panel(6, "버스오프 (2분)", "stat", 20, 0, 4, 4, [{"expr": "increase(fieldbus_bus_off_total[2m])", "instant": True}],
              "센서 ECU 가 버스에서 떨어진 횟수", {"decimals": 0, "thresholds": {"mode": "absolute", "steps": [{"color": "green", "value": None}, {"color": "red", "value": 1}]}},
              {"colorMode": "background", "graphMode": "area"}),
        panel(7, "수위: 실제 vs 게이트웨이가 받은 값", "timeseries", 0, 4, 12, 10,
              [{"expr": "fieldbus_level_real_m", "legendFormat": "실제 (공정 모델)"}, {"expr": "fieldbus_level_reported_m", "legendFormat": "게이트웨이가 받은 값"}],
              "둘이 벌어지면 누군가 거짓 수위를 보내고 있다. 받은 값 선이 끊기면 센서 보고가 끊긴 것",
              dict(ts, unit="lengthm", decimals=2),
              overrides=[{"matcher": {"id": "byName", "options": "실제 (공정 모델)"}, "properties": [{"id": "color", "value": {"mode": "fixed", "fixedColor": "blue"}}]},
                         {"matcher": {"id": "byName", "options": "게이트웨이가 받은 값"}, "properties": [{"id": "color", "value": {"mode": "fixed", "fixedColor": "red"}},
                                                                                                    {"id": "custom.lineStyle", "value": {"fill": "dash", "dash": [10, 6]}}]}]),
        panel(8, "물질수지 잔차와 한계", "timeseries", 12, 4, 12, 10,
              [{"expr": "fieldbus_mass_balance_residual_m", "legendFormat": "잔차"}, {"expr": "-fieldbus_mass_balance_limit_m", "legendFormat": "한계"}],
              "잔차가 한계 아래로 내려가면 FIELD_MASS_BALANCE 경보. 털린 센서가 자기 키로 서명해도 이건 속이기 어렵다",
              dict(ts, unit="lengthm", decimals=2),
              overrides=[{"matcher": {"id": "byName", "options": "한계"}, "properties": [{"id": "color", "value": {"mode": "fixed", "fixedColor": "orange"}},
                                                                                       {"id": "custom.lineStyle", "value": {"fill": "dash", "dash": [4, 4]}}]}]),
        panel(9, "경보 (분당, 종류별)", "timeseries", 0, 14, 12, 9, [{"expr": "sum by (type) (rate(fieldbus_alerts_total[1m])) * 60", "legendFormat": "{{type}}"}],
              "CAN-IDS · 안전 로직 · 물질수지가 낸 경보", dict(ts, unit="short", decimals=0, custom={"lineWidth": 2, "fillOpacity": 25, "showPoints": "never", "stacking": {"mode": "normal"}, "drawStyle": "bars"})),
        panel(10, "센서 ECU 송신 오류 카운터 (TEC)", "timeseries", 12, 14, 12, 9, [{"expr": "fieldbus_sensor_tec", "legendFormat": "TEC"}],
              "공격 장치가 센서 프레임을 깨면 8 씩 오른다. 256 = 버스오프",
              dict(ts, max=260, min=0, thresholds={"mode": "absolute", "steps": [{"color": "green", "value": None}, {"color": "orange", "value": 128}, {"color": "red", "value": 256}]},
                   custom={"lineWidth": 3, "fillOpacity": 20, "showPoints": "never", "thresholdsStyle": {"mode": "line"}})),
    ]
    panels[0]["targets"][0]["legendFormat"] = "{{m}}"
    panels[0]["options"] = {"colorMode": "background", "graphMode": "none", "textMode": "name", "reduceOptions": {"calcs": ["lastNotNull"]}}
    panels[0]["fieldConfig"]["defaults"] = {"color": {"mode": "fixed", "fixedColor": "blue"}, "noValue": "-"}
    return {"title": "필드버스 실시간 (공격 · 방어)", "uid": "fieldbus-live", "schemaVersion": 39, "version": 1, "refresh": "5s",
            "time": {"from": "now-5m", "to": "now"}, "tags": ["rtu", "fieldbus"],
            "description": "가상 CAN 필드버스 시뮬레이션(fieldbus/live/server.py --metrics-port 9106)의 지표. 실물 CAN 이 아니다. 생성: tools/gen_fieldbus_dashboard.py",
            "panels": panels}


def render() -> str:
    return json.dumps(build(), ensure_ascii=False, indent=1) + "\n"


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    text = render()
    if "--check" in argv:
        ok = OUT.exists() and OUT.read_text(encoding="utf-8") == text
        print("OK: 최신" if ok else f"다름: python tools/gen_fieldbus_dashboard.py 로 다시 만들 것 ({OUT})")
        return 0 if ok else 1
    OUT.write_text(text, encoding="utf-8", newline="\n")
    print(f"썼음: {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
