"""종합보고서 - 쌓인 일일 근거(daily/<날짜>/evidence.json)로 기간 추세를 코드가 계산하고, 로컬 LLM 이 그 추세를 인용해 서술한다 (문서 3.52).

  python reports/comprehensive.py [--out-dir DIR] [--from 2026-12-01] [--to 2026-12-31] [--no-llm]

저장: <out-dir>/comprehensive/<from>_<to>.{json,md}
근거 ID 는 기간 요약으로 새로 만든다: T-<지표>-FIRST · -LAST · -MIN · -MAX · -DAYS, S-<날짜>(그날 상태). 일일 근거 원본은 날짜 폴더에 그대로 남는다.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import core  # noqa: E402
import daily  # noqa: E402

TRACK = {"E-CI-TESTS-PASSED": "통과한 시험 수", "E-SEC-VULN-TOTAL": "알려진 취약점 전체", "E-SEC-VULN-HIGH": "High 취약점",
         "E-SEC-VULN-FIXABLE-HIGH": "수정 가능한 Critical/High", "E-KERNEL-KEV-AFFECTED": "운영 커널 해당 KEV",
         "E-NUCLEI-TOTAL": "Nuclei 발견", "E-API-COUNT": "API 수", "E-API-UNAUTH": "인증 없는 API", "E-KISA-EVIDENCE": "KISA 증거 항목",
         "E-SRV-DETECTIONS-24H": "하루 탐지 수", "E-SRV-RESPONSES-24H": "하루 자동 대응 수", "E-DEPS-OPEN-PRS": "열린 Dependabot PR"}


def load_days(root: Path, start: str | None, end: str | None) -> list[tuple[str, dict]]:
    out = []
    for d in sorted((root / "daily").glob("*/evidence.json")):
        day = d.parent.name
        if (start and day < start) or (end and day > end):
            continue
        out.append((day, json.loads(d.read_text(encoding="utf-8"))))
    return out


def summarize(days: list[tuple[str, dict]]) -> tuple[list[dict], dict]:
    """(기간 근거 목록, 표용 시계열). 숫자는 전부 여기서."""
    series = {k: [] for k in TRACK}
    ev = []
    for day, doc in days:
        ix = core.index(doc["items"])
        lvl, _ = core.status(doc["items"])
        ev.append({"id": f"S-{day}", "source": "daily", "label": f"{day} 상태", "value": core.STATUS_KO[lvl]})
        for k in TRACK:
            x = ix.get(k)
            if x and not x.get("missing") and isinstance(x.get("value"), (int, float)):
                series[k].append((day, x["value"]))
    for k, pts in series.items():
        if not pts:
            ev.append({"id": f"T-{k[2:]}", "source": "daily", "missing": True, "why": f"{TRACK[k]}: 기간 중 근거 없음"})
            continue
        vals = [v for _, v in pts]
        # 지표 하나 = 근거 하나 (처음엔 첫날 · 마지막 · 최소 · 최대 · 일수 5개로 쪼갰더니 LLM 이 문장마다 5개를 다 붙여 인용 한도에 걸렸다)
        ev.append({"id": f"T-{k[2:]}", "source": "daily", "label": TRACK[k],
                   "value": f"{vals[0]} → {vals[-1]} (최소 {min(vals)}, 최대 {max(vals)}, {len(vals)}일, {pts[0][0]}~{pts[-1][0]})",
                   "first": vals[0], "last": vals[-1]})
    return ev, series


SYSTEM = core.SYSTEM.replace("보고서 작성자다", "기간 종합보고서 작성자다").replace(
    "전체 상태(status)와 그 이유는 이미 코드가 정했다", "날마다의 상태(S-날짜)와 추세 숫자(T-)는 이미 코드가 정했다").replace(
    '"evidence": ["E-..."]', '"evidence": ["T-CI-TESTS-PASSED"]').replace(
    "근거 ID(evidence 의 id)를 1~4개 붙인다", "근거 ID 를 1~4개 붙인다. ID 는 evidence 에 있는 것을 글자 그대로 쓴다 (예: S-2026-12-01, T-SEC-VULN-HIGH - 앞에 E- 를 붙이지 않는다)")


def rule_trend(ev: list[dict], days: list[tuple[str, dict]]) -> list[dict]:
    """LLM 문장이 하나도 안 남을 때 - 바뀐 지표와 상태 분포를 코드로 문장화."""
    ix = core.index(ev)
    out = []
    for k, name in TRACK.items():
        t = ix.get(f"T-{k[2:]}")
        if t and not t.get("missing") and t["first"] != t["last"]:
            out.append({"text": f"{name}: {t['first']} → {t['last']}", "evidence": [t["id"]]})
    if not out:
        out.append({"text": "기간 중 추적 지표가 바뀌지 않았다", "evidence": [f"S-{days[-1][0]}"]})
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out-dir")
    ap.add_argument("--from", dest="start")
    ap.add_argument("--to", dest="end")
    ap.add_argument("--no-llm", action="store_true")
    a = ap.parse_args()
    root = daily.out_dir(a.out_dir)
    days = load_days(root, a.start, a.end)
    if not days:
        print("기간 안에 일일 근거가 없다 - reports/daily.py 를 먼저 돌릴 것")
        return 1
    ev, series = summarize(days)
    ix = core.index(ev)
    start, end = days[0][0], days[-1][0]
    raw, engine, err = {"claims": [], "next_actions": []}, "rules", None
    if not a.no_llm:
        try:
            ids = ", ".join(e["id"] for e in ev if not e.get("missing"))
            raw = core.ollama(f"기간 {start} ~ {end} ({len(days)}일)\n쓸 수 있는 근거 ID: {ids}\n"
                              f"<evidence>\n{json.dumps(ev, ensure_ascii=False)}\n</evidence>", system=SYSTEM)
            engine = f"local:{raw.pop('_model', '?')}"
        except Exception as e:  # noqa: BLE001
            err = f"{type(e).__name__}: {e}"[:200]
    claims, rej1 = core.validate(raw.get("claims", []), ix)
    actions, rej2 = core.validate(raw.get("next_actions", []), ix)
    if not claims:                                           # LLM 문장이 전부 거부되면 규칙 기반 추세 문장
        claims, _ = core.validate(rule_trend(ev, days), ix)
        engine += " (서술 문장 전부 거부 → 규칙 기반)" if engine != "rules" else ""
    statuses = [ix[f"S-{d}"]["value"] for d, _ in days]
    L = [f"# RTU 종합 보안 보고서 {start} ~ {end}", "",
         f"일일 보고서 {len(days)}일 · 상태 분포: " + " · ".join(f"{s} {statuses.count(s)}일" for s in ("위험", "주의", "정상") if statuses.count(s)), "",
         "## 추세 (코드가 계산)", "", "| 지표 | 첫날 | 마지막 날 | 최소 | 최대 | 근거 있는 날 |", "|---|---|---|---|---|---|"]
    for k, name in TRACK.items():
        pts = series[k]
        if pts:
            vals = [v for _, v in pts]
            L.append(f"| {name} | {vals[0]} | {vals[-1]} | {min(vals)} | {max(vals)} | {len(vals)} |")
        else:
            L.append(f"| {name} | - | - | - | - | 0 |")
    L += ["", "## 날짜별 상태", "", " · ".join(f"{d} {ix[f'S-{d}']['value']}" for d, _ in days), "",
          "## 서술 (검증을 통과한 문장만)", ""] + [f"- {c['text']} " + " ".join(f"`{i}`" for i in c["evidence"]) for c in claims]
    if actions:
        L += ["", "## 다음 조치", ""] + [f"- {c['text']} " + " ".join(f"`{i}`" for i in c["evidence"]) for c in actions]
    rej = rej1 + rej2
    L += ["", f"_엔진: {engine}" + (f" · LLM 오류: {err}" if err else "") + f" · 문장 {len(claims) + len(actions) + len(rej)}개 중 검증 거부 {len(rej)}개"
          + "".join(f"\n  - 거부: {x.get('text', '')[:80]} → {x['rejected']}" for x in rej[:10]) + "_",
          "", "_각 날짜의 원본 근거: daily/<날짜>/evidence.json · 일일 보고서: daily/<날짜>/report.md_"]
    out = root / "comprehensive"
    out.mkdir(parents=True, exist_ok=True)
    (out / f"{start}_{end}.md").write_text("\n".join(L) + "\n", encoding="utf-8")
    (out / f"{start}_{end}.json").write_text(json.dumps({"from": start, "to": end, "evidence": ev, "claims": claims, "next_actions": actions,
                                                          "rejected": rej, "engine": engine}, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"{out / f'{start}_{end}.md'} · {len(days)}일 · 엔진 {engine} · 거부 {len(rej)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
