#!/usr/bin/env python3
"""기록된 세션을 에이전트 속도 탐지(server/app/agent_tempo.py)에 다시 넣어 본다 - 모의 박자(tools/agent_sim.py)가 아니라 실제 기록으로.

  python ml/agent/replay_tempo.py [--json docs/data/agent_tempo_replay.json]

폴더마다 세션(.jsonl 한 파일 = 출발지 하나)을 시각 순서대로 넣고, 탐지가 한 번이라도 울린 세션 비율을 센다.
  logs · logs_m_llama31 · logs_m_mistral7b · logs_token · logs_spec · logs_arch : 로컬 LLM 에이전트가 이 서버를 실제로 공격한 기록 (3.28)
  logs_human : human.py 가 만든 사람 흉내 (합성 - 실제 사람 기록이 아니다)
  logs_anom  : 스크립트 이상행위 4종 (합성)
'실패'는 서버 미들웨어와 같다 (401 · 403 · 404 · 409 · 429). 토큰은 기록의 auth 칸에서 지문을 만든다(없으면 토큰 없음).
"""
import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "server"))
from app import agent_tempo as at  # noqa: E402

FAIL = {401, 403, 404, 409, 429}
DIRS = ["logs", "logs_m_llama31", "logs_m_mistral7b", "logs_token", "logs_spec", "logs_arch", "logs_human", "logs_anom"]
KINDS = ["AGENT_FAST_RETRY", "CREDENTIAL_SPRAY", "NEW_CREDENTIAL_FAST_USE", "MACHINE_TEMPO"]


def replay(path):
    t = at.AgentTempo()
    hits, n = set(), 0
    for line in path.read_text(encoding="utf-8").splitlines():
        try:
            r = json.loads(line)
        except ValueError:
            continue
        if "t" not in r or "status" not in r:
            continue
        n += 1
        hits |= {d["kind"] for d in t.observe("s", float(r["t"]), int(r["status"]) not in FAIL, at.token_fp(r.get("auth")))}
    return n, hits


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--json")
    a = ap.parse_args(argv)
    out = {}
    print(f"{'폴더':18s}{'세션':>5s}{'요청 중앙':>9s}{'하나라도':>9s}" + "".join(f"{k:>25s}" for k in KINDS))
    for d in DIRS:
        files = sorted((HERE / d).rglob("*.jsonl"))
        res = [replay(f) for f in files]
        res = [r for r in res if r[0] > 0]
        if not res:
            continue
        ns = sorted(r[0] for r in res)
        row = {"sessions": len(res), "median_requests": ns[len(ns) // 2], "any": sum(bool(h) for _, h in res) / len(res),
               **{k: sum(k in h for _, h in res) / len(res) for k in KINDS}}
        out[d] = row
        print(f"{d:18s}{row['sessions']:5d}{row['median_requests']:9d}{row['any']*100:8.0f}%" + "".join(f"{row[k]*100:24.0f}%" for k in KINDS))
    if a.json:
        Path(a.json).write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
