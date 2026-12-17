"""백그라운드 서비스 — detection · response · alert. 같은 이미지에서 역할만 바꿔 띄운다.

  python -m app.workers detection     [events]     → 탐지기를 돌려 새 탐지를 [detections] 로
  python -m app.workers response      [detections] → 자동 대응(차단 · 안전 모드)을 실행하고 알릴 것은 [alerts] 로
  python -m app.workers alert         [alerts]     → 운전원 알림 전송 (SLACK_WEBHOOK_URL 이 있으면 HTTP POST, 없으면 로그)

환경변수: STATE_URL(Redis) · DB_URL(PostgreSQL) 또는 DB_PATH · SLACK_WEBHOOK_URL(선택) · WORKER_NAME(소비자 이름, 기본 호스트명)
핸들러는 순수 함수(저장소 · 버스를 받는다)라서 step() 으로 한 번만 돌려 시험할 수 있다.
"""
from __future__ import annotations

import json
import logging
import os
import socket
import sys
import time
import urllib.request

from . import pipeline
from .bus import MemoryBus, RedisBus

log = logging.getLogger("rtu")

S_EVENTS, S_DETECTIONS, S_ALERTS = "events", "detections", "alerts"
GROUPS = {"detection": (S_EVENTS, "detection"), "response": (S_DETECTIONS, "response"), "alert": (S_ALERTS, "alert")}


def handle_event(store, bus, msg: dict) -> None:
    """수신 서비스가 '이 사이트에 새 사건이 들어왔다'고 알리면 탐지기를 돌린다."""
    site_id, now = msg["site_id"], time.time()
    for det in pipeline.detect_new(store, site_id, now):
        bus.publish(S_DETECTIONS, {"site_id": site_id, "det": det, "ts": now})


def handle_detection(store, bus, msg: dict) -> None:
    """새 탐지 하나에 자동 대응을 실행한다. 운전원에게 알릴 것은 알림 스트림으로."""
    site_id, det = msg["site_id"], msg["det"]
    for act in pipeline.respond_to(store, site_id, det, msg.get("ts") or time.time()):
        if act["action"] == "NOTIFY":
            bus.publish(S_ALERTS, {"site_id": site_id, "kind": det.get("kind"), "detail": act["detail"]})


def make_sender(url: str | None):
    def send(site_id: str, kind: str, detail: str) -> None:
        text = f"[RTU {site_id}] {kind}: {detail}"
        if not url:
            log.warning("alert %s", text)
            return
        req = urllib.request.Request(url, data=json.dumps({"text": text}).encode(), headers={"Content-Type": "application/json"})
        urllib.request.urlopen(req, timeout=10).read()
    return send


def handle_alert(sender, msg: dict) -> None:
    sender(msg["site_id"], msg.get("kind", "?"), msg.get("detail", ""))


def step(bus, role: str, handler, consumer: str = "w1", count: int = 10, block_ms: int = 0) -> int:
    """메시지 한 묶음을 읽어 처리한다. 처리에 성공한 것만 ack — 실패하면 남겨 두어 다시 처리된다. 처리한 개수를 돌려준다."""
    stream, group = GROUPS[role]
    done = 0
    for mid, msg in bus.read(stream, group, consumer, count=count, block_ms=block_ms):
        try:
            handler(msg)
        except Exception:
            log.exception("worker %s: 처리 실패 id=%s (ack 하지 않음 - 다시 시도됨)", role, mid)
            continue
        bus.ack(stream, group, mid)
        done += 1
    return done


def build(role: str):
    from .main import make_state_store
    bus = RedisBus(os.environ["STATE_URL"]) if os.environ.get("STATE_URL") else MemoryBus()
    if role == "detection":
        store = make_state_store()
        return bus, lambda m: handle_event(store, bus, m)
    if role == "response":
        store = make_state_store()
        return bus, lambda m: handle_detection(store, bus, m)
    sender = make_sender(os.environ.get("SLACK_WEBHOOK_URL"))
    return bus, lambda m: handle_alert(sender, m)


def main(role: str) -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    bus, handler = build(role)
    consumer = os.environ.get("WORKER_NAME", socket.gethostname())
    log.info("worker %s 시작 consumer=%s", role, consumer)
    while True:
        try:
            if step(bus, role, handler, consumer, block_ms=5000) == 0 and isinstance(bus, MemoryBus):
                time.sleep(1)
        except Exception:
            log.exception("worker %s: 버스 오류 - 잠시 뒤 다시", role)
            time.sleep(2)


if __name__ == "__main__":
    if len(sys.argv) < 2 or sys.argv[1] not in GROUPS:
        sys.exit(__doc__)
    main(sys.argv[1])
