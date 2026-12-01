#!/usr/bin/env python3
"""Falco JSON 로그 + post_exploit.sh 결과 → 행동마다 '성공했나 · Falco 가 봤나(어느 룰)' 표 (문서 3.49).

  docker logs falco-rtu 2>/dev/null > falco.log
  python tools/kernel/falco_summary.py --falco falco.log --steps before.jsonl [--md out.md]

경보를 행동에 붙이는 법: 행동 시작 시각부터 다음 행동 시작 전까지, 같은 컨테이너(container.name)에서 난 경보.
"""
from __future__ import annotations

import argparse
import json
from datetime import datetime


def ts(s: str) -> float:
    s = s.rstrip("Z").split(".")[0]
    return datetime.fromisoformat(s).timestamp()


def load_alerts(path: str) -> list[dict]:
    out = []
    for line in open(path, encoding="utf-8", errors="replace"):
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            a = json.loads(line)
        except json.JSONDecodeError:
            continue
        f = a.get("output_fields", {})
        out.append({"t": ts(a["time"]), "rule": a.get("rule"), "priority": a.get("priority"),
                    "container": f.get("container.name"), "cmd": f.get("proc.cmdline")})
    return out


def attach(steps: list[dict], alerts: list[dict]) -> list[dict]:
    rows = []
    for i, s in enumerate(steps):
        t0 = ts(s["t"]) - 1
        t1 = ts(steps[i + 1]["t"]) - 1 if i + 1 < len(steps) else t0 + 30
        hit = sorted({a["rule"] for a in alerts if t0 <= a["t"] < t1 and (a["container"] or "").endswith(s["container"])})
        rows.append({**s, "falco": hit})
    return rows


def to_md(rows: list[dict], title: str) -> str:
    lines = [f"### {title}", "", "| 행동 | 성공 | Falco 경보 |", "|---|---|---|"]
    for r in rows:
        lines.append(f"| {r['id']} {r['desc']} | {'**성공**' if r['ok'] else '실패'} | {', '.join(r['falco']) or '-'} |")
    seen = sum(1 for r in rows if r["falco"])
    done = sum(1 for r in rows if r["ok"])
    lines += ["", f"성공 {done}/{len(rows)} · Falco 가 본 행동 {seen}/{len(rows)}"]
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--falco", required=True)
    ap.add_argument("--steps", required=True)
    ap.add_argument("--title", default="결과")
    ap.add_argument("--md")
    a = ap.parse_args()
    steps = [json.loads(l) for l in open(a.steps, encoding="utf-8") if l.strip()]
    md = to_md(attach(steps, load_alerts(a.falco)), a.title)
    print(md)
    if a.md:
        open(a.md, "w", encoding="utf-8").write(md + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
