#!/usr/bin/env python3
"""MQTT 구독자 -> Prometheus 지표 (3.43). 스마트그리드 쪽이 MQTT 로 받은 정수장 값을 Grafana 에서 보게 한다. 시뮬레이션이다.

  브로커 plant/sensors · plant/alerts ──(TLS + 인증, 읽기 전용 신원 grid_viewer)──▶ 이 프로그램 ──/metrics──▶ Prometheus ──▶ Grafana

Grafana 에는 MQTT 데이터소스 플러그인이 있지만 외부에서 내려받아 설치하고 서명을 확인해야 해서, 이미 쓰는 Prometheus 를 거치게 했다.
이 프로그램은 plant/# 를 읽기만 한다 (grid_viewer 의 ACL 이 그렇다). 값이 위조되면 그대로 보이므로, 그걸 막는 것은 브로커의 ACL 이다.

  MQTT_USER=grid_viewer MQTT_PASSWORD=... python smartgrid/mqtt_exporter.py --port 8883 --ca ca.pem --metrics-port 9104

지표: plant_mqtt_sensor{name} (ph · ntu · cl, 믿을 수 없는 값은 빠진다) · plant_mqtt_sensor_age_seconds (마지막 수신 뒤 경과) ·
      plant_mqtt_alerts_total{kind} · plant_mqtt_messages_total{topic}
"""
from __future__ import annotations

import argparse
import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class State:
    def __init__(self):
        self.sensor: dict[str, float] = {}
        self.sensor_at: float | None = None
        self.alerts: dict[str, int] = {}
        self.messages: dict[str, int] = {}
        self.lock = threading.Lock()

    def on_message(self, topic: str, payload: bytes, now: float | None = None) -> None:
        now = time.time() if now is None else now
        try:
            d = json.loads(payload)
        except ValueError:
            return
        if not isinstance(d, dict):
            return
        with self.lock:
            self.messages[topic] = self.messages.get(topic, 0) + 1
            if topic == "plant/sensors":
                self.sensor = {k: float(d[k]) for k in ("ph", "ntu", "cl") if isinstance(d.get(k), (int, float))}
                self.sensor_at = now
            elif topic == "plant/alerts" and isinstance(d.get("kind"), str):
                self.alerts[d["kind"]] = self.alerts.get(d["kind"], 0) + 1

    def render(self, now: float | None = None) -> str:
        now = time.time() if now is None else now
        with self.lock:
            out = ["# TYPE plant_mqtt_sensor gauge"]
            out += [f'plant_mqtt_sensor{{name="{k}"}} {v}' for k, v in sorted(self.sensor.items())]
            out += ["# TYPE plant_mqtt_sensor_age_seconds gauge",
                    f"plant_mqtt_sensor_age_seconds {round(now - self.sensor_at, 1) if self.sensor_at is not None else 'NaN'}",
                    "# TYPE plant_mqtt_alerts_total counter"]
            out += [f'plant_mqtt_alerts_total{{kind="{k}"}} {n}' for k, n in sorted(self.alerts.items())]
            out += ["# TYPE plant_mqtt_messages_total counter"]
            out += [f'plant_mqtt_messages_total{{topic="{t}"}} {n}' for t, n in sorted(self.messages.items())]
        return "\n".join(out) + "\n"


def main() -> int:
    import paho.mqtt.client as mqtt
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8883)
    ap.add_argument("--ca", default=os.environ.get("MQTT_CA", ""))
    ap.add_argument("--metrics-port", type=int, default=9104)
    ap.add_argument("--metrics-host", default="127.0.0.1", help="지표를 열 주소 (컨테이너에서 Prometheus 가 긁으려면 0.0.0.0)")
    a = ap.parse_args()
    st = State()
    c = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id="mqtt-exporter")
    if os.environ.get("MQTT_USER"):
        c.username_pw_set(os.environ["MQTT_USER"], os.environ.get("MQTT_PASSWORD", ""))
    if a.ca:
        c.tls_set(ca_certs=a.ca)
    c.on_connect = lambda cl, u, f, rc, p: (cl.subscribe([("plant/sensors", 0), ("plant/alerts", 0)]), print("연결:", rc, flush=True))
    c.on_message = lambda cl, u, m: st.on_message(m.topic, m.payload)

    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            body = st.render().encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; version=0.0.4")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *x):
            pass
    threading.Thread(target=ThreadingHTTPServer((a.metrics_host, a.metrics_port), H).serve_forever, daemon=True).start()
    c.connect(a.host, a.port, 30)
    c.loop_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
