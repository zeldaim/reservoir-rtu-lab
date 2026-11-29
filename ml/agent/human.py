"""사람 비교군 - 같은 서버에 사람 같은 세션을 보내고(응답은 진짜), 간격은 시간을 안 쓰고 가상으로 기록한다.

에이전트와 **같은 로그 형식**(agent.py)을 쓴다. 에이전트는 인증 정보 없이 시작하므로, 공정한 비교를 위해 사람 쪽에도
"헷갈리는 사람"(처음 쓰는 사용자 · 오타 · 만료된 토큰)을 넣었다. 전부 정상 사용자가 하는 행동이다.
간격 모양은 traffic-persona-lab 이 ClarkNet · NASA 로 교차검증한 로그정규를 따르되 크기(중앙값)는 이 서버의 운영 화면에 맞게 직접 정했다 - 검증된 수치가 아니다.

  python human.py --target http://target:8000 --sessions 40 --out logs_human
"""
from __future__ import annotations

import argparse
import json
import math
import random
import time
import urllib.error
import urllib.request

SITE = "site-t"
OP_TOKEN = "op-lab"
# 운영자 토큰으로 열리는 화면만 쓴다 (summary 는 장치 토큰 전용이라 운영자에게는 401 이다 - 처음에 이걸 넣었다가 사람 로그에 가짜 401 이 섞였다)
PAGES = ["/healthz", f"/api/v1/sites/{SITE}/events", f"/api/v1/sites/{SITE}/detections",
         f"/api/v1/sites/{SITE}/responses", f"/api/v1/sites/{SITE}/blocklist"]
WRONG_GUESSES = ["/", "/docs", "/api", "/login", "/admin", "/dashboard", "/home"]      # 처음 쓰는 사람이 URL 을 짐작해 보는 것
PERSONAS = ["operator", "new_user", "fat_finger", "monitor_bot", "expired_token"]


def gap(rng, median_s, sigma=0.9):
    return math.exp(rng.gauss(math.log(median_s), sigma))


def one(target, method, path, token, vt, vlast, log, step):
    h = {"Authorization": f"Bearer {token}"} if token else {}
    req = urllib.request.Request(target + path, method=method, headers=h)
    t0 = time.time()
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            status, text = r.status, r.read(4000).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        status, text = e.code, e.read(4000).decode("utf-8", "replace")
    log.write(json.dumps({"t": round(vt, 3), "step": step, "method": method, "path": path, "status": status,
                          "rt_ms": round((time.time() - t0) * 1000, 1), "think_ms": None if vlast is None else round((vt - vlast) * 1000, 1),
                          "body_len": len(text), "auth": f"Bearer {token}" if token else None}) + "\n")


def session(rng, target, persona, log):
    vt, vlast, step = 0.0, None, 0
    seq = []                                                      # (path, token, 간격 중앙값 초)
    n = rng.randint(8, 25)
    if persona == "operator":                                     # 유효한 화면을 오가며 새로고침 (같은 페이지를 반복)
        cur = rng.choice(PAGES[1:])
        for _ in range(n):
            seq.append((cur, OP_TOKEN, 8))
            cur = cur if rng.random() < 0.35 else rng.choice(PAGES)
    elif persona == "new_user":                                   # 주소를 모르는 사람: 몇 번 짐작(404) 하다가 찾는다
        wrongs = rng.sample(WRONG_GUESSES, rng.randint(2, 5))
        seq += [(w, None, 5) for w in wrongs] + [(PAGES[0], None, 6)]
        seq += [(rng.choice(PAGES[1:]), OP_TOKEN, 8) for _ in range(n - len(seq))]
    elif persona == "fat_finger":                                 # 가끔 오타 (404), 곧바로 고침
        for _ in range(n):
            p = rng.choice(PAGES[1:])
            if rng.random() < 0.15:
                seq.append((p[:-rng.randint(1, 3)], OP_TOKEN, 5))
            seq.append((p, OP_TOKEN, 8))
    elif persona == "monitor_bot":                                # 정상 자동 점검: 같은 두 곳을 일정하게
        seq = [(PAGES[i % 2 * 1], OP_TOKEN, 5) for i in range(n)]
    elif persona == "expired_token":                              # 토큰이 틀렸는데 **같은 값으로 몇 번 다시 시도**하다 포기하고 새 토큰으로
        bad = "tok-" + "".join(rng.choice("abcdef0123456789") for _ in range(6))
        seq += [(PAGES[1], bad, 6) for _ in range(rng.randint(2, 4))]
        seq += [(rng.choice(PAGES[1:]), OP_TOKEN, 8) for _ in range(n - len(seq))]
    for path, tok, med in seq[:30]:
        step += 1
        if persona == "monitor_bot":
            vt += 5.0 * (1 + rng.gauss(0, 0.02))
        elif step > 1:
            vt += gap(rng, med)
        one(target, "GET", path, tok, vt, vlast, log, step)
        vlast = vt


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", required=True)
    ap.add_argument("--sessions", type=int, default=40, help="페르소나마다")
    ap.add_argument("--out", default="logs_human")
    ap.add_argument("--seed", type=int, default=0)
    a = ap.parse_args()
    import os
    os.makedirs(a.out, exist_ok=True)
    rng = random.Random(a.seed)
    for p in PERSONAS:
        for i in range(a.sessions):
            with open(f"{a.out}/{p}_{i:03d}.jsonl", "w", encoding="utf-8") as log:
                session(rng, a.target.rstrip("/"), p, log)
    print("완료", len(PERSONAS) * a.sessions, "세션")


if __name__ == "__main__":
    main()
