#!/usr/bin/env python3
"""정수장 브리지 - RTU 관제 서버의 정수장 센서 값과 탐지를 MQTT 로 내보낸다 (3.42). 시뮬레이션이다.

  RTU 관제 서버 ◀──조회(운전원 토큰)── 이 브리지 ──MQTT──▶ 브로커 ──▶ 스마트그리드 쪽 구독자 (예: Grafana MQTT 연결)

  plant/sensors   {"source","site","ph","ntu","cl","age_s"}               최근 PLANT_TEL (RTU 가 잰 pH · 탁도 · 염소, 믿을 수 없으면 null)
  plant/alerts    {"source","site","kind","detail","ts"}                  서버가 만든 PLANT_* 탐지 (센서 이상 반복 · 센서 관계 깨짐)

기존 `grid/data`(전력 계량, bridge.py → Flask)와 토픽도 형식도 섞지 않는다 - 서버의 전력 불일치 탐지가 그 형식을 읽기 때문이다.

  python smartgrid/plant_bridge.py --once --mqtt-port 1884
환경: OPERATOR_TOKEN (서버 조회) · MQTT_USER · MQTT_PASSWORD · MQTT_CA (인증 + TLS 를 켰을 때, --mqtt-port 8883)

보안: 브로커에 인증이 없으면 누구나 `plant/sensors` 에 위조 값을 발행할 수 있다. 브로커를 ACL 로 막은 설정(`mosquitto_secure.conf`)과
그 효과를 재현하는 시연은 `mqtt_security_demo.py`. 이 브리지의 QoS1 발행 성공(`published`)은 **브로커가 받았다는 뜻이지, ACL 이 허용해서
구독자에게 갔다는 뜻이 아니다** (MQTT 3.1.1 은 ACL 로 거부한 발행에도 PUBACK 을 준다) - 전달은 구독자 쪽에서 확인한다.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request

SENSOR_TOPIC = "plant/sensors"
ALERT_TOPIC = "plant/alerts"
PLANT_KINDS = {"PLANT_SENSOR_TAMPER", "PLANT_RELATION_BREAK", "PLANT_BASELINE_DEVIATION"}
_TEL = re.compile(r"(ph|ntu|cl)=(-|[0-9.]+)")


def sensors_payload(site: str, events: list[dict], now: float | None = None) -> dict | None:
    """가장 최근 PLANT_TEL 한 건으로 만든다. 없으면 None (모르는 값을 0 으로 채워 보내지 않는다)."""
    tel = [e for e in events if e.get("type") == "PLANT_TEL"]
    if not tel:
        return None
    last = max(tel, key=lambda e: e.get("received_at", 0))
    vals = {k: (None if v == "-" else float(v)) for k, v in _TEL.findall(str(last.get("detail", "")))}
    now = time.time() if now is None else now
    return {"source": "plant-bridge", "site": site, "ph": vals.get("ph"), "ntu": vals.get("ntu"), "cl": vals.get("cl"),
            "age_s": round(now - float(last.get("received_at", now)), 1)}


def new_alerts(site: str, detections: list[dict], seen: set) -> list[dict]:
    """아직 안 보낸 PLANT_* 탐지만 (생성 시각으로 구분)."""
    out = []
    for d in detections:
        key = (d.get("kind"), d.get("created_at"))
        if d.get("kind") in PLANT_KINDS and key not in seen:
            seen.add(key)
            out.append({"source": "plant-bridge", "site": site, "kind": d["kind"], "detail": d.get("detail", ""), "ts": d.get("created_at")})
    return out


def run_once(fetch_events, fetch_detections, publish, site: str, seen: set, now: float | None = None) -> list[tuple[str, dict]]:
    sent = []
    s = sensors_payload(site, fetch_events(), now)
    if s is not None:
        publish(SENSOR_TOPIC, s)
        sent.append((SENSOR_TOPIC, s))
    for a in new_alerts(site, fetch_detections(), seen):
        publish(ALERT_TOPIC, a)
        sent.append((ALERT_TOPIC, a))
    return sent


def _get(server: str, path: str, token: str):
    req = urllib.request.Request(server.rstrip("/") + path, headers={"Authorization": f"Bearer {token}"})
    return json.loads(urllib.request.urlopen(req, timeout=10).read())


def make_publisher(host: str, port: int, user: str = "", password: str = "", ca: str = ""):
    import paho.mqtt.client as mqtt                    # 시험(주입한 publish)에는 필요 없다
    c = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id="plant-bridge")
    if user:
        c.username_pw_set(user, password)
    if ca:
        c.tls_set(ca_certs=ca)                        # 브로커 인증서를 이 CA 로 확인한다 (가짜 브로커에 값을 보내지 않게)
    c.connect(host, port, 30)
    c.loop_start()

    def pub(topic: str, payload: dict) -> bool:
        info = c.publish(topic, json.dumps(payload, ensure_ascii=False), qos=1)
        info.wait_for_publish(5)
        return info.is_published()
    return pub


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rtu-server", default="http://127.0.0.1:8090")
    ap.add_argument("--site", default="site-a")
    ap.add_argument("--mqtt-host", default="127.0.0.1")
    ap.add_argument("--mqtt-port", type=int, default=1883)
    ap.add_argument("--mqtt-ca", default=os.environ.get("MQTT_CA", ""), help="브로커 인증서를 확인할 CA 파일 (TLS 포트 8883 을 쓸 때)")
    ap.add_argument("--interval", type=float, default=5.0)
    ap.add_argument("--once", action="store_true")
    a = ap.parse_args()
    token = os.environ.get("OPERATOR_TOKEN", "")
    pub = make_publisher(a.mqtt_host, a.mqtt_port, os.environ.get("MQTT_USER", ""), os.environ.get("MQTT_PASSWORD", ""), a.mqtt_ca)
    seen: set = set()
    while True:
        try:
            sent = run_once(lambda: _get(a.rtu_server, f"/api/v1/sites/{a.site}/events?minutes=10", token)["events"],
                            lambda: _get(a.rtu_server, f"/api/v1/sites/{a.site}/detections", token)["detections"], pub, a.site, seen)
            print("발행:", [(t, p.get("kind") or {k: p.get(k) for k in ("ph", "ntu", "cl")}) for t, p in sent] or "보낼 것 없음", flush=True)
        except (urllib.error.URLError, OSError, KeyError, ValueError) as e:
            print("실패:", e, flush=True)
            if a.once:
                return 1
        if a.once:
            return 0
        time.sleep(a.interval)


if __name__ == "__main__":
    sys.exit(main())
