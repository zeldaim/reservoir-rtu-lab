#!/usr/bin/env python3
"""RTU 관제 서버의 탐지 · 대응 기록을 Prometheus 지표로 내보낸다 (3.45). Grafana 보안 대시보드가 이걸 본다. 표준 라이브러리만 쓴다.

  RTU_OPERATOR_TOKEN=... python server/tools/detections_exporter.py --server http://127.0.0.1:8090 --site site-a --metrics-port 9105

서버 API(GET /detections · /responses, 운전원 토큰, 읽기 전용)를 주기적으로 읽는다. 서버는 건드리지 않는다.
지표: rtu_detections_24h{kind}                       최근 24시간 탐지 개수
      rtu_detection_recent{kind,detail}              최근 10건 (값 = 생성 시각, 초) - Grafana 표용
      rtu_response_recent{action,target,detail}      최근 10건 대응 (값 = 생성 시각, 초)
      rtu_exporter_ok                               마지막 읽기 성공 여부 (0 이면 서버를 못 읽는 중 - 값이 낡았다는 뜻)
"""
from __future__ import annotations

import argparse
import json
import os
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

RECENT = 10
DETAIL_MAX = 110


def esc(v) -> str:
    return str(v).replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")[:DETAIL_MAX]


def render(detections: list[dict], responses: list[dict], ok: bool = True) -> str:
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
    return "\n".join(out) + "\n"


def _get(server: str, path: str, token: str):
    req = urllib.request.Request(server.rstrip("/") + path, headers={"Authorization": f"Bearer {token}"})
    return json.loads(urllib.request.urlopen(req, timeout=8).read())


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--server", default="http://127.0.0.1:8090")
    ap.add_argument("--site", default="site-a")
    ap.add_argument("--metrics-port", type=int, default=9105)
    ap.add_argument("--interval", type=float, default=5.0)
    a = ap.parse_args()
    token = os.environ.get("RTU_OPERATOR_TOKEN", "")
    state = {"text": render([], [], ok=False)}

    def poll():
        while True:
            try:
                det = _get(a.server, f"/api/v1/sites/{a.site}/detections?minutes=1440", token)["detections"]
                res = _get(a.server, f"/api/v1/sites/{a.site}/responses", token)["responses"]
                state["text"] = render(det, res, True)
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
    print(f"지표 http://127.0.0.1:{a.metrics_port}/metrics (서버 {a.server} · 사이트 {a.site})", flush=True)
    ThreadingHTTPServer(("127.0.0.1", a.metrics_port), H).serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
