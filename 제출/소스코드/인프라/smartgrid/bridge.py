#!/usr/bin/env python3
"""브리지 — RTU 관제 서버의 수위 · 밸브 · 전력 상태를 스마트그리드 스택(Flask /publish → MongoDB + MQTT)으로 보낸다.

  ESP32 RTU ──HTTPS(서명)──▶ RTU 관제 서버 ◀──조회(운전원 토큰)── 이 브리지 ──HTTP──▶ smartgrid Flask ──▶ MongoDB · MQTT grid/data

  python smartgrid/bridge.py --once          한 번만 보내고 끝 (시험용)
  python smartgrid/bridge.py --interval 5    5초마다 보낸다
환경: OPERATOR_TOKEN (RTU 서버의 운전원 토큰, 읽기 전용 조회에만 쓴다)

보안 관점: RTU → 서버 구간은 토큰 + HMAC 서명 + 시각 + 일련번호로 지키지만, 이 브리지 → Flask 구간은 smartgrid 스택에
인증이 없어서 **누구나 같은 주소로 위조 데이터를 넣을 수 있다**. 그래서 payload 에 출처(source)를 적어 두지만 이건 스스로 쓴
표시일 뿐 인증이 아니다 (위조 가능). 브리지는 읽기만 하고 RTU 로 되돌려 쓰지 않는다.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "server"))
from app import grid  # noqa: E402  (modbus 게이트웨이와 같은 상태 계산 함수)


def build_payload(site: str, st: dict) -> dict:
    return {"source": "rtu-bridge", "site": site, "level_cm": st["level"], "valve_open": st["valve"], "pump_on": st["pump"],
            "gen_kw": round(st["gen"], 1), "pump_kw": round(st["pump_kw"], 1)}


def run_once(fetch_events, post, site: str):
    """RTU 서버에서 최근 사건을 읽어 상태를 만들고 smartgrid 로 보낸다. 상태를 모르면(CONTROL 사건 없음) 보내지 않고 None."""
    st = grid.current_state(fetch_events())
    if not st["known"]:
        return None
    payload = build_payload(site, st)
    post(payload)
    return payload


def _fetch(server: str, site: str, token: str):
    def f():
        req = urllib.request.Request(f"{server}/api/v1/sites/{site}/events?minutes=60", headers={"Authorization": f"Bearer {token}"})
        return json.loads(urllib.request.urlopen(req, timeout=10).read())["events"]
    return f


def _post(flask: str):
    def p(payload: dict):
        req = urllib.request.Request(f"{flask}/publish", data=json.dumps(payload).encode(), method="POST",
                                     headers={"Content-Type": "application/json"})
        r = json.loads(urllib.request.urlopen(req, timeout=10).read())
        if r.get("status") != "ok":               # Flask 는 실패해도 HTTP 200 으로 답한다 — 본문을 봐야 안다
            raise RuntimeError(f"smartgrid 저장 실패: {r.get('error')}")
        return r
    return p


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rtu-server", default="http://127.0.0.1:8090")
    ap.add_argument("--flask", default="http://127.0.0.1:5000")
    ap.add_argument("--site", default="site-a")
    ap.add_argument("--interval", type=float, default=5.0)
    ap.add_argument("--once", action="store_true")
    a = ap.parse_args()
    token = os.environ.get("OPERATOR_TOKEN", "")
    fetch, post = _fetch(a.rtu_server, a.site, token), _post(a.flask)
    while True:
        try:
            sent = run_once(fetch, post, a.site)
            print("보냄:" if sent else "상태를 아직 모름 - 보내지 않음", sent or "", flush=True)
        except (urllib.error.URLError, OSError, RuntimeError, KeyError, ValueError) as e:
            print("실패:", e, flush=True)
            if a.once:
                return 1
        if a.once:
            return 0
        time.sleep(a.interval)


if __name__ == "__main__":
    sys.exit(main())
