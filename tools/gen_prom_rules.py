#!/usr/bin/env python3
"""사이드카 정책(modbus/sidecar_policy.example.json)에서 Prometheus 경보 룰을 만든다 -> monitoring/rules.yml

룰은 손으로 쓰지 않고 정책에서 생성한다: 공정 안전 범위(envelope)의 수위 기준과 역할의 쓰기 제한이 바뀌면 룰이 같이 바뀐다.
지표는 modbus/sidecar.py 의 Metrics (rtu_modbus_requests_total · rtu_modbus_denied_total · rtu_level_cm · rtu_safe_mode · rtu_blocked_sources).

  python tools/gen_prom_rules.py [정책.json] [출력.yml]
룰 시험(promtool): monitoring/rules_test.yml 이 합성 시계열로 각 경보가 켜지고 꺼지는지 확인한다.
한계: 임계값은 정책 · 시연용 가정값이다(1분 요청 기준 300건은 3.18 의 합성 평가 값). 실제 기준선은 운영 데이터로 다시 정해야 한다.
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
policy_path = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "modbus" / "sidecar_policy.example.json"
out_path = Path(sys.argv[2]) if len(sys.argv) > 2 else ROOT / "monitoring" / "rules.yml"
cfg = json.loads(policy_path.read_text(encoding="utf-8"))
env = {"LL": 20, "LOW": 50, "HIGH": 170, "HH": 190, **cfg.get("envelope", {})}
RATE_PER_MIN = 300


def rule(name, expr, for_, severity, summary):
    return f"""      - alert: {name}
        expr: {expr}
        for: {for_}
        labels: {{severity: {severity}}}
        annotations:
          summary: "{summary}"
"""


rules = [
    rule("RtuLevelOverflowRisk", f"rtu_level_cm >= {env['HH']}", "30s", "critical", f"수위 {env['HH']}cm 이상 (넘침 위험)"),
    rule("RtuLevelDryRisk", f"rtu_level_cm <= {env['LL']}", "30s", "critical", f"수위 {env['LL']}cm 이하 (고갈 위험)"),
    rule("RtuUnsafeCommandDenied", 'increase(rtu_modbus_denied_total{reason=~"unsafe:.*"}[5m]) > 0', "0m", "warning",
         "공정 안전 범위를 벗어나는 명령이 거부됨 (허용된 신원의 실수 또는 탈취 의심)"),
    rule("RtuWriteRateLimited", 'increase(rtu_modbus_denied_total{reason="rate"}[5m]) > 0', "0m", "warning", "분당 쓰기 제한에 걸림 (자동화 오작동 또는 탈취 의심)"),
    rule("RtuUnauthorizedWriteAttempt", 'increase(rtu_modbus_denied_total{reason=~"no_role|fc|addr"}[5m]) > 0', "0m", "critical",
         "권한 없는 신원의 쓰기 시도 (역할 · 함수 · 주소 위반)"),
    rule("RtuSafeModeOn", "rtu_safe_mode == 1", "0m", "warning", "안전 모드 활성 (모든 쓰기 거부 중)"),
    rule("RtuSourcesBlocked", "rtu_blocked_sources > 0", "0m", "warning", "차단된 출발지가 있음"),
    rule("RtuRequestSpike", f"sum(rate(rtu_modbus_requests_total[1m])) * 60 > {RATE_PER_MIN}", "1m", "warning",
         f"분당 요청 {RATE_PER_MIN}건 초과 (폭주 · 정찰 의심)"),
    rule("RtuMetricsMissing", "absent(rtu_level_cm) or up{job=\"rtu-sidecar\"} == 0", "1m", "warning", "사이드카 지표가 안 들어옴 (사이드카 중단 또는 수위를 못 읽음)"),
]
out_path.parent.mkdir(parents=True, exist_ok=True)
out_path.write_text(f"""# 자동 생성 - tools/gen_prom_rules.py (정책: {policy_path.name}). 직접 고치지 말고 정책을 고친 뒤 다시 생성한다.
groups:
  - name: rtu-sidecar
    rules:
{''.join(rules)}""", encoding="utf-8")
print(f"{len(rules)} 룰 -> {out_path}")
