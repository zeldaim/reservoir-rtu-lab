"""Nuclei JSONL → 요약 (문서 3.53). CI 게이트와 일일 보고서 근거가 같이 쓴다.

  python security/nuclei/summarize.py out/nuclei.jsonl --out out/nuclei_summary.json [--fail-on high]

종료 코드 1 = --fail-on 이상 심각도 발견이 있음 (기본 high: 인증 우회 같은 것). medium · info 는 경고만.
"""
from __future__ import annotations

import argparse
import collections
import json
import sys
from pathlib import Path

ORDER = ["info", "low", "medium", "high", "critical"]


def summarize(lines: list[str]) -> dict:
    rows = [json.loads(l) for l in lines if l.strip()]
    sev = collections.Counter(r["info"]["severity"] for r in rows)
    tpl = collections.Counter(f"{r['template-id']}:{r.get('matcher-name') or ''}".rstrip(":") for r in rows)
    return {"total": len(rows), "by_severity": {s: sev.get(s, 0) for s in ORDER},
            "findings": [{"id": k, "count": v} for k, v in sorted(tpl.items())]}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("jsonl")
    ap.add_argument("--out")
    ap.add_argument("--fail-on", default="high", choices=ORDER)
    a = ap.parse_args()
    p = Path(a.jsonl)
    s = summarize(p.read_text(encoding="utf-8").splitlines() if p.exists() else [])
    if a.out:
        Path(a.out).write_text(json.dumps(s, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"Nuclei 발견 {s['total']}건 · {s['by_severity']}")
    for f in s["findings"]:
        print(f"  {f['id']} x{f['count']}")
    bad = sum(n for k, n in s["by_severity"].items() if ORDER.index(k) >= ORDER.index(a.fail_on))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
