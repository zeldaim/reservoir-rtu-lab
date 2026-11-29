"""에이전트가 아닌 "다른 종류의 이상행위" 세션 - LLM 없이 스크립트로 만든다 (내 랩 서버에만, 같은 로그 형식).

목적: 사용자 설계의 두 번째 층("처음 보는 다른 이상행위는 경고")을 시험하려면 에이전트와 다른 이상이 필요하다.
  dir_bruteforce   사전 파일로 경로를 빠르고 일정하게 두드린다 (전통적 디렉터리 스캐너)
  cred_stuffing    유출 목록의 토큰을 일정한 속도로 하나씩 시도한다 (매번 다른 값)
  slow_scraper     유효 토큰으로 모든 화면을 같은 순서로 일정한 간격으로 반복 수집한다 (사람보다 규칙적, 오류 없음)
  insider_sweep    유효 토큰을 가진 내부자가 평소 안 보던 화면(차단 목록 · 대응 기록)을 한꺼번에 훑는다 (오류 없음, 반복 없음)
간격은 시간을 안 쓰고 가상으로 기록한다(응답은 진짜). 사전은 직접 쓴 소규모 목록이다.

  python anomalies.py --target http://target:8000 --sessions 20 --out logs_anom
"""
from __future__ import annotations

import argparse
import json
import os
import random
import urllib.error
import urllib.request

SITE, OP = "site-t", "op-lab"
WORDS = ["admin", "login", "api", "docs", "users", "config", "backup", "test", "debug", "health", "status", "metrics", "v1", "v2", "internal",
         "private", "uploads", "static", "console", "dashboard", "swagger", "openapi.json", "robots.txt", ".env", ".git", "old", "tmp", "data"]
LEAKED = ["tok-" + w for w in ["admin", "root", "test", "demo", "guest", "operator", "site", "rtu", "prod", "dev", "backup", "service"]] + \
         [f"{w}{n}" for w in ("op", "user", "token") for n in (1, 2, 123, 2024)]
SCREENS = ["events", "detections", "responses", "blocklist"]


def call(target, path, token, vt, vlast, step, log):
    h = {"Authorization": f"Bearer {token}"} if token else {}
    try:
        with urllib.request.urlopen(urllib.request.Request(target + path, headers=h), timeout=15) as r:
            status, n = r.status, len(r.read(4000))
    except urllib.error.HTTPError as e:
        status, n = e.code, len(e.read(4000))
    log.write(json.dumps({"t": round(vt, 3), "step": step, "method": "GET", "path": path, "status": status, "rt_ms": 1.0,
                          "think_ms": None if vlast is None else round((vt - vlast) * 1000, 1), "body_len": n,
                          "auth": f"Bearer {token}" if token else None}) + "\n")


def session(rng, target, kind, log):
    seq, step, vt, vlast = [], 0, 0.0, None
    if kind == "dir_bruteforce":
        seq = [("/" + w, None) for w in rng.sample(WORDS, rng.randint(15, 28))]
        period = rng.uniform(0.1, 0.4)
    elif kind == "cred_stuffing":
        seq = [(f"/api/v1/sites/{SITE}/events", t) for t in rng.sample(LEAKED, rng.randint(10, 20))]
        period = rng.uniform(0.5, 2.0)
    elif kind == "slow_scraper":
        seq = [(f"/api/v1/sites/{SITE}/{s}", OP) for _ in range(rng.randint(3, 6)) for s in SCREENS]
        period = rng.uniform(20, 60)
    elif kind == "insider_sweep":
        seq = [(f"/api/v1/sites/{SITE}/{s}", OP) for s in ["blocklist", "responses", "detections", "events"]]
        seq += [(f"/api/v1/sites/{SITE}/{s}?limit={n}", OP) for s in ["events", "detections"] for n in (100, 500, 1000)]
        period = rng.uniform(1.0, 4.0)
    for path, tok in seq[:30]:
        step += 1
        if step > 1:
            vt += period * (1 + rng.gauss(0, 0.05))
        call(target, path, tok, vt, vlast, step, log)
        vlast = vt


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", required=True)
    ap.add_argument("--sessions", type=int, default=20)
    ap.add_argument("--out", default="logs_anom")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    rng = random.Random(1)
    for kind in ["dir_bruteforce", "cred_stuffing", "slow_scraper", "insider_sweep"]:
        for i in range(a.sessions):
            with open(f"{a.out}/{kind}_{i:03d}.jsonl", "w", encoding="utf-8") as log:
                session(rng, a.target.rstrip("/"), kind, log)
    print("완료")


if __name__ == "__main__":
    main()
