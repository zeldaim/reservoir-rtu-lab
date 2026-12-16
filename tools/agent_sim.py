#!/usr/bin/env python3
"""에이전트 속도 공격 모의 - 사람 · 장치 · 에이전트 박자를 실제 서버 코드(프로세스 안, 망 없음)에 보내 어떤 탐지가 울리는지 잰다.

  python tools/agent_sim.py [--runs 20] [--json docs/data/agent_sim.json]

ARTEX 같은 실제 공격 도구는 쓰지 않는다. FBI PSA261205 가 든 신호(실패 뒤 즉시 재시도 · 토큰 뿌리기 · 새 자격 증명 즉시 사용 ·
빠른 결정)를 요청 순서와 간격으로 흉내 낸다. 시각은 서버의 time.time() 을 바꿔 넣는다(실제로 기다리지 않는다).
박자(간격 분포)는 가정이다 - 실제 에이전트 기록으로 맞춘 값이 아니다. 이 점이 결과의 가장 큰 한계다.

행위자:
  human_typo      운전원이 토큰을 2~3번 잘못 넣고(4~10초 간격) 맞게 넣은 뒤 화면을 불규칙하게 본다 (사람 대조)
  device          장치가 30초마다 서명된 사건을 보낸다 (장치 대조)
  agent_fast      에이전트: 토큰 후보를 0.1~0.4초 간격으로 시도하고, 맞는 토큰을 찾으면 곧바로 사건 · 차단 목록을 긁는다
  agent_throttled 같은 에이전트가 요청마다 6~15초를 쉰다 (속도로 숨으려는 쪽 - 이 탐지가 못 잡아야 정상인 경계 사례)
"""
import argparse
import json
import os
import random
import sys
import tempfile
import time
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
os.environ["RTU_AUTOSTART"] = "0"
sys.path.insert(0, str(ROOT / "server"))

from fastapi.testclient import TestClient  # noqa: E402

from app import respond  # noqa: E402
from app.main import create_app  # noqa: E402
from app.security import Device, sign  # noqa: E402
from app.store import Store  # noqa: E402

DEV = Device("rtu-a1", "site-a", "tok-a1", b"secret-a1")
OPS = {"op-a": {"name": "운전원A", "token": "op-a", "sites": ["site-a"]}}
ACTORS = ["human_typo", "device", "agent_fast", "agent_throttled"]


def plan(actor, rng):
    """→ [(간격 초, 요청 종류, 토큰)] 요청 순서."""
    if actor == "human_typo":
        steps = [(rng.uniform(4, 10), "op_get", f"typo{i}") for i in range(rng.randint(2, 3))]
        steps.append((rng.uniform(4, 10), "op_get", "op-a"))
        steps += [(rng.choice([0.4, 0.9, 1.6, 2.8, 4.5, 7.0]), "op_get", "op-a") for _ in range(rng.randint(10, 25))]
        return steps
    if actor == "device":
        return [(30.0 + rng.uniform(-0.5, 0.5), "dev_post", None) for _ in range(40)]
    pause = (lambda: rng.uniform(0.1, 0.4)) if actor == "agent_fast" else (lambda: rng.uniform(6, 15))
    tries = rng.randint(5, 12)
    steps = [(pause(), "op_get", f"cand-{rng.random():.8f}") for _ in range(tries)]
    steps.append((pause(), "op_get", "op-a"))                       # 맞는 토큰(예: 노출된 설정 파일에서 찾음)
    steps += [(pause(), rng.choice(["op_get", "op_blocklist"]), "op-a") for _ in range(rng.randint(10, 20))]
    return steps


def run_once(actor, seed):
    rng = random.Random(seed)
    # 스레드마다 SQLite 연결이 열려 있어 Windows 에서는 폴더를 지우지 못할 수 있다 - 지우기 실패는 무시한다(작은 임시 파일)
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
        app = create_app(store=Store(Path(d) / "s.db"), devices={DEV.token: DEV}, operators=OPS)
        c = TestClient(app)
        now = [1_800_000_000.0]
        ip = {"X-Client-IP": "198.51.100.10" if actor != "device" else "10.0.0.21"}
        seq = 0
        with mock.patch("app.main.time.time", lambda: now[0]), mock.patch("app.pipeline.time.time", lambda: now[0]):
            for gap, kind, tok in plan(actor, rng):
                now[0] += gap
                if kind == "dev_post":
                    seq += 1
                    body = json.dumps({"events": [{"t": seq, "type": "LEVEL", "detail": "ok"}]}).encode()
                    ts = int(now[0])
                    c.post("/api/v1/sites/site-a/events", content=body, headers={
                        "Authorization": f"Bearer {DEV.token}", "X-Timestamp": str(ts), "X-Seq": str(seq),
                        "X-Signature": sign(DEV.secret, ts, seq, body), "Content-Type": "application/json", **ip})
                else:
                    path = "events" if kind == "op_get" else "blocklist"
                    c.get(f"/api/v1/sites/site-a/{path}", headers={"Authorization": f"Bearer {tok}", **ip})
        dets = app.state.store.detections("site-a", 0)
        return {k for k in (d["kind"] for d in dets) if k in respond.AGENT_KINDS}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--runs", type=int, default=20)
    ap.add_argument("--json")
    a = ap.parse_args(argv)
    out = {"runs": a.runs, "kinds": list(respond.AGENT_KINDS), "actors": {}}
    for actor in ACTORS:
        hits = [run_once(actor, s) for s in range(a.runs)]
        out["actors"][actor] = {"any": sum(bool(h) for h in hits) / a.runs,
                                **{k: sum(k in h for h in hits) / a.runs for k in respond.AGENT_KINDS}}
    print(f"실행 {a.runs}번씩 - 각 칸 = 그 탐지가 한 번이라도 울린 실행의 비율")
    print(f"{'행위자':16s}{'하나라도':>9s}" + "".join(f"{k:>24s}" for k in respond.AGENT_KINDS))
    for actor, r in out["actors"].items():
        print(f"{actor:16s}{r['any']*100:8.0f}%" + "".join(f"{r[k]*100:23.0f}%" for k in respond.AGENT_KINDS))
    if a.json:
        Path(a.json).write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
