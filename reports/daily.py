"""일일 보고서 - 근거 수집 → (로컬 LLM) 서술 → 검증 → 저장. 매일 한 번 돈다 (문서 3.52).

  python reports/daily.py [--out-dir DIR] [--no-llm] [--evidence 이미_모은.json]

저장: <out-dir>/daily/<날짜>/{evidence.json, report.json, report.md}  (out-dir 기본: RTU_REPORT_DIR, 없으면 ~/rtu_reports)
같은 날 다시 돌리면 덮어쓴다. 종합보고서(comprehensive.py)는 이 폴더들의 evidence.json 을 근거로 쓴다.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import collect  # noqa: E402
import core  # noqa: E402

KEY = ["E-CI-TESTS-PASSED", "E-SEC-VULN-TOTAL", "E-SEC-VULN-HIGH", "E-SEC-VULN-FIXABLE-HIGH", "E-KERNEL-KEV-AFFECTED",
       "E-NUCLEI-TOTAL", "E-NUCLEI-HIGH", "E-API-COUNT", "E-API-UNAUTH", "E-KISA-EVIDENCE", "E-SRV-DETECTIONS-24H", "E-SRV-RESPONSES-24H", "E-DEPS-OPEN-PRS"]


def out_dir(arg: str | None) -> Path:
    return Path(arg or os.environ.get("RTU_REPORT_DIR") or Path.home() / "rtu_reports")


def build(evidence_doc: dict, use_llm: bool = True) -> dict:
    ev = evidence_doc["items"]
    ix = core.index(ev)
    lvl, reasons = core.status(ev)
    engine, err = "rules", None
    raw = core.rule_narrative(ev, reasons)
    if use_llm:
        user = (f"오늘의 상태(코드가 정함): {core.STATUS_KO[lvl]}\n이유: {json.dumps(reasons, ensure_ascii=False)}\n"
                f"<evidence>\n{json.dumps(ev, ensure_ascii=False)}\n</evidence>")
        try:
            raw = core.ollama(user)
            engine = f"local:{raw.pop('_model', '?')}"
        except Exception as e:  # noqa: BLE001 - LLM 장애가 보고서를 막으면 안 된다
            err = f"{type(e).__name__}: {e}"[:200]
    claims, rej1 = core.validate(raw.get("claims", []), ix)
    actions, rej2 = core.validate(raw.get("next_actions", []), ix)
    head = str(raw.get("headline", "")).strip()
    all_nums = set().union(*(core.numbers(f"{e.get('value', '')} {e.get('label', '')}") for e in ev)) if ev else set()
    if not head or core.numbers(head) - all_nums:
        head = f"오늘 상태 {core.STATUS_KO[lvl]} - " + (reasons[0]["why"] if reasons else "규칙에 걸린 것 없음")
    if engine != "rules" and not claims:                     # LLM 문장이 전부 버려지면 규칙 기반 문장으로
        claims, _ = core.validate(core.rule_narrative(ev, reasons)["claims"], ix)
        engine += " (문장 전부 거부 → 규칙 기반)"
    return {"date": evidence_doc.get("date") or evidence_doc["collected_at"][:10], "collected_at": evidence_doc["collected_at"], "status": lvl, "reasons": reasons,
            "headline": head, "claims": claims, "next_actions": actions, "rejected": rej1 + rej2, "engine": engine, "llm_error": err,
            "key": {k: ix[k]["value"] for k in KEY if k in ix and not ix[k].get("missing")},
            "missing": [e for e in ev if e.get("missing")]}


def render(r: dict, ev: list[dict]) -> str:
    ix = core.index(ev)
    cite = lambda ids: " ".join(f"`{i}`" for i in ids)      # noqa: E731
    L = [f"# RTU 일일 보안 보고서 {r['date']}", "", f"**상태: {core.STATUS_KO[r['status']]}** · {r['headline']}", ""]
    if r["reasons"]:
        L += ["## 상태 이유 (코드 규칙)", ""] + [f"- [{core.STATUS_KO[x['level']]}] {x['why']} {cite(x['evidence'])}" for x in r["reasons"]] + [""]
    L += ["## 핵심 수치", "", "| 근거 | 항목 | 값 |", "|---|---|---|"]
    L += [f"| `{k}` | {ix[k]['label']} | {v} |" for k, v in r["key"].items()]
    L += ["", "## 서술 (검증을 통과한 문장만)", ""] + [f"- {c['text']} {cite(c['evidence'])}" for c in r["claims"]]
    if r["next_actions"]:
        L += ["", "## 다음 조치", ""] + [f"- {c['text']} {cite(c['evidence'])}" for c in r["next_actions"]]
    if r["missing"]:
        L += ["", "## 확인하지 못한 것", ""] + [f"- `{m['id']}` {m['why']}" for m in r["missing"]]
    L += ["", f"_엔진: {r['engine']}" + (f" · LLM 오류: {r['llm_error']}" if r["llm_error"] else "") +
          f" · 문장 {len(r['claims']) + len(r['next_actions']) + len(r['rejected'])}개 중 검증 거부 {len(r['rejected'])}개"
          + "".join(f"\n  - 거부: {x.get('text', '')[:80]} → {x['rejected']}" for x in r["rejected"][:10]) + "_"]
    return "\n".join(L) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out-dir")
    ap.add_argument("--no-llm", action="store_true")
    ap.add_argument("--evidence", help="이미 모은 근거 파일 (시험 · 재현용)")
    a = ap.parse_args()
    doc = json.loads(Path(a.evidence).read_text(encoding="utf-8")) if a.evidence else collect.collect()
    r = build(doc, use_llm=not a.no_llm)
    d = out_dir(a.out_dir) / "daily" / r["date"]
    d.mkdir(parents=True, exist_ok=True)
    (d / "evidence.json").write_text(json.dumps(doc, ensure_ascii=False, indent=1), encoding="utf-8")
    (d / "report.json").write_text(json.dumps(r, ensure_ascii=False, indent=1), encoding="utf-8")
    (d / "report.md").write_text(render(r, doc["items"]), encoding="utf-8")
    print(f"{d / 'report.md'} · 상태 {core.STATUS_KO[r['status']]} · 엔진 {r['engine']} · 거부 {len(r['rejected'])} · {datetime.now():%H:%M}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
