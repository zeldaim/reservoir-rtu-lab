#!/usr/bin/env python3
"""RTU 관제 서버의 탐지 · 대응 기록을 Prometheus 지표로 내보낸다 (3.45). Grafana 보안 대시보드가 이걸 본다. 표준 라이브러리만 쓴다.

  RTU_OPERATOR_TOKEN=... python server/tools/detections_exporter.py --server http://127.0.0.1:8090 --site site-a --metrics-port 9105

서버 API(GET /detections · /responses, 운전원 토큰, 읽기 전용)를 주기적으로 읽는다. 서버는 건드리지 않는다.
지표: rtu_detections_24h{kind}                       최근 24시간 탐지 개수
      rtu_detection_recent{kind,detail}              최근 10건 (값 = 생성 시각, 초) - Grafana 표용
      rtu_response_recent{action,target,detail}      최근 10건 대응 (값 = 생성 시각, 초)
      rtu_exporter_ok                               마지막 읽기 성공 여부 (0 이면 서버를 못 읽는 중 - 값이 낡았다는 뜻)
배수지 상태 (12-08, 장치 → 서버 → 관제 연동 - 서버가 받은 서명 사건에서 계산, 대시보드 rtu-reservoir):
      rtu_device_state_known                        수위를 한 번이라도 받았나 (0 이면 아래 수위 값은 없다)
      rtu_level_cm · rtu_level_reported_at          마지막으로 보고된 수위와 받은 시각. LEVEL_TEL(30초마다, 12-10 추가) ·
                                                    제어가 바뀔 때(CONTROL L173 ...) · 경보(ALARM HH 190cm) · 급변(LEVEL_JUMP 99->111cm) 때만
      rtu_valve_open · rtu_pump_on · rtu_interlock  마지막 CONTROL / INTERLOCK 사건 기준
      rtu_device_last_event_time                    장치 사건을 마지막으로 받은 시각 (끊김 확인용)
      rtu_device_events_24h{type}                   최근 24시간 장치 사건 개수
      rtu_device_event_recent{type,detail}          최근 10건 (값 = 받은 시각, 초)
"""
from __future__ import annotations

import argparse
import json
import os
import re
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

RECENT = 10
DETAIL_MAX = 110


def esc(v) -> str:
    return str(v).replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")[:DETAIL_MAX]


CONTROL_RE = re.compile(r"L(\d+) valve (open|shut) pump (on|off)")     # server/app/grid.py 와 같은 형식
INTERLOCK_RE = re.compile(r"pump (forced off|allowed)")
LEVEL_RES = {"ALARM": re.compile(r"(\d+)cm"), "LEVEL_JUMP": re.compile(r"->(\d+)cm")}


def render_device(events: list[dict]) -> list[str]:
    """장치 사건 -> 배수지 상태 지표. 받은 순서(received_at)로 마지막 값을 쓴다 (장치 시각은 장치마다 기준이 달라 섞지 않는다)."""
    level = valve = pump = at = None
    interlock = False
    types: dict[str, int] = {}
    ordered = sorted(events, key=lambda x: float(x.get("received_at") or 0))
    for e in ordered:
        t, d = str(e.get("type", "?")), str(e.get("detail", ""))
        types[t] = types.get(t, 0) + 1
        if t in ("CONTROL", "LEVEL_TEL") and (m := CONTROL_RE.search(d)):   # LEVEL_TEL = 30초마다 보내는 수위 (12-10)
            level, valve, pump, at = int(m.group(1)), m.group(2) == "open", m.group(3) == "on", e.get("received_at")
        elif t in LEVEL_RES and (m := LEVEL_RES[t].search(d)):
            level, at = int(m.group(1)), e.get("received_at")
        elif t == "INTERLOCK" and (m := INTERLOCK_RE.search(d)):
            interlock = m.group(1) == "forced off"
    out = ["# TYPE rtu_device_state_known gauge", f"rtu_device_state_known {0 if level is None else 1}"]
    if level is not None:
        out += [f"rtu_level_cm {level}", f"rtu_level_reported_at {at or 0}"]
    if valve is not None:
        out += [f"rtu_valve_open {int(valve)}", f"rtu_pump_on {int(pump)}"]
    out.append(f"rtu_interlock {int(interlock)}")
    if ordered:
        out.append(f"rtu_device_last_event_time {float(ordered[-1].get('received_at') or 0)}")
    out.append("# TYPE rtu_device_events_24h gauge")
    out += [f'rtu_device_events_24h{{type="{esc(k)}"}} {n}' for k, n in sorted(types.items())]
    out.append("# TYPE rtu_device_event_recent gauge")
    for e in ordered[-RECENT:]:
        out.append(f'rtu_device_event_recent{{type="{esc(e.get("type", "?"))}",detail="{esc(e.get("detail", ""))}"}} {e.get("received_at", 0)}')
    return out


def render(detections: list[dict], responses: list[dict], ok: bool = True, events: list[dict] | None = None) -> str:
    out = ["# TYPE rtu_exporter_ok gauge", f"rtu_exporter_ok {1 if ok else 0}", "# TYPE rtu_detections_24h gauge"]
    kinds: dict[str, int] = {}
    for d in detections:
        kinds[d.get("kind", "?")] = kinds.get(d.get("kind", "?"), 0) + 1
    out += [f'rtu_detections_24h{{kind="{esc(k)}"}} {n}' for k, n in sorted(kinds.items())]
    out.append("# TYPE rtu_detection_recent gauge")
    for d in sorted(detections, key=lambda x: x.get("created_at", 0))[-RECENT:]:
        out.append(f'rtu_detection_recent{{kind="{esc(d.get("kind", "?"))}",detail="{esc(d.get("detail", ""))}"}} {d.get("created_at", 0)}')
    out.append("# TYPE rtu_response_recent gauge")
    for r in sorted(responses, key=lambda x: x.get("created_at", 0))[-RECENT:]:
        out.append(f'rtu_response_recent{{action="{esc(r.get("action", "?"))}",target="{esc(r.get("target", ""))}",detail="{esc(r.get("detail", ""))}"}} {r.get("created_at", 0)}')
    if events is not None:
        out += render_device(events)
    return "\n".join(out) + "\n"


def _get(server: str, path: str, token: str):
    req = urllib.request.Request(server.rstrip("/") + path, headers={"Authorization": f"Bearer {token}"})
    return json.loads(urllib.request.urlopen(req, timeout=8).read())


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--server", default="http://127.0.0.1:8090")
    ap.add_argument("--site", default="site-a")
    ap.add_argument("--metrics-port", type=int, default=9105)
    ap.add_argument("--metrics-host", default="127.0.0.1", help="지표를 여는 주소 (컨테이너 안에서 다른 컨테이너의 Prometheus 가 긁게 하려면 0.0.0.0)")
    ap.add_argument("--interval", type=float, default=5.0)
    a = ap.parse_args()
    token = os.environ.get("RTU_OPERATOR_TOKEN", "")
    state = {"text": render([], [], ok=False)}

    def poll():
        while True:
            try:
                det = _get(a.server, f"/api/v1/sites/{a.site}/detections?minutes=1440", token)["detections"]
                res = _get(a.server, f"/api/v1/sites/{a.site}/responses", token)["responses"]
                evs = _get(a.server, f"/api/v1/sites/{a.site}/events?minutes=1440", token)["events"]
                state["text"] = render(det, res, True, evs)
            except Exception as e:                                   # 서버를 못 읽으면 ok=0 으로 알린다 (낡은 값을 조용히 내보내지 않는다)
                state["text"] = render([], [], False)
                print("읽기 실패:", type(e).__name__, flush=True)
            time.sleep(a.interval)

    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            body = state["text"].encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; version=0.0.4")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *x):
            pass
    threading.Thread(target=poll, daemon=True).start()
    print(f"지표 http://{a.metrics_host}:{a.metrics_port}/metrics (서버 {a.server} · 사이트 {a.site})", flush=True)
    ThreadingHTTPServer((a.metrics_host, a.metrics_port), H).serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
