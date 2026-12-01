"""보고서 대시보드 - 쌓인 daily/<날짜>/report.json 으로 index.html 한 장 (문서 3.52).

  python reports/dashboard.py [--out-dir DIR]     → <out-dir>/index.html  (더블클릭으로 열린다, 외부 파일 · 서버 없음)

run_daily.sh · daily-report 워크플로가 일일 보고서 뒤에 부른다. 숫자는 report.json 의 key(코드가 만든 값)만 쓴다.
보고서 안의 글자(근거 문자열 · LLM 문장)는 HTML 로 해석되지 않게 전부 이스케이프한다.
"""
from __future__ import annotations

import argparse
import html
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import daily  # noqa: E402

METRICS = [("E-CI-TESTS-PASSED", "통과한 시험", "up"), ("E-SEC-VULN-HIGH", "High 취약점", "down"),
           ("E-SEC-VULN-FIXABLE-HIGH", "수정 가능한 Critical/High", "down"), ("E-KERNEL-KEV-AFFECTED", "운영 커널 해당 KEV", "down"),
           ("E-NUCLEI-TOTAL", "Nuclei 발견", "down"), ("E-KISA-EVIDENCE", "KISA 증거 항목", "up"), ("E-API-UNAUTH", "인증 없는 API", "down"),
           ("E-SRV-DETECTIONS-24H", "하루 탐지", "down"), ("E-DEPS-OPEN-PRS", "열린 Dependabot PR", "down")]
COLOR = {"red": "#d7263d", "amber": "#e8a317", "green": "#2a9d55"}
KO = {"red": "위험", "amber": "주의", "green": "정상"}
e = html.escape


def spark(vals: list) -> str:
    pts = [v for v in vals if isinstance(v, (int, float))]
    if not pts:
        return '<span class="muted">근거 없음</span>'
    if len(pts) < 2:
        return '<span class="muted">추세는 이틀부터</span>'
    lo, hi = min(pts), max(pts)
    w, h, n = 160, 36, len(vals)
    xy = [(4 + i * (w - 8) / max(n - 1, 1), h - 4 - ((v - lo) / (hi - lo) * (h - 8) if hi > lo else (h - 8) / 2))
          for i, v in enumerate(vals) if isinstance(v, (int, float))]
    path = " ".join(f"{x:.1f},{y:.1f}" for x, y in xy)
    return (f'<svg viewBox="0 0 {w} {h}" width="{w}" height="{h}" role="img" aria-label="추세">'
            f'<polyline points="{path}" fill="none" stroke="currentColor" stroke-width="2"/>'
            f'<circle cx="{xy[-1][0]:.1f}" cy="{xy[-1][1]:.1f}" r="3" fill="currentColor"/></svg>')


def build(root: Path) -> str:
    reps = []
    for p in sorted((root / "daily").glob("*/report.json")):
        reps.append(json.loads(p.read_text(encoding="utf-8")))
    if not reps:
        return "<p>아직 일일 보고서가 없다 - reports/daily.py 를 먼저 돌릴 것</p>"
    last = reps[-1]
    days = "".join(f'<a class="day" href="daily/{e(r["date"])}/report.md" title="{e(r["date"])} {KO[r["status"]]}" '
                   f'style="background:{COLOR[r["status"]]}"><span>{e(r["date"][5:])}</span></a>' for r in reps[-60:])
    rows = ""
    for k, name, good in METRICS:
        vals = [r["key"].get(k) for r in reps]
        cur = last["key"].get(k, "-")
        prev = next((v for v in reversed(vals[:-1]) if v is not None), None)
        delta = ""
        if isinstance(cur, (int, float)) and isinstance(prev, (int, float)) and cur != prev:
            worse = (cur > prev) == (good == "down")
            delta = f'<span class="{"bad" if worse else "good"}">{cur - prev:+g}</span>'
        rows += f"<tr><td>{e(name)}</td><td class='n'>{e(str(cur))} {delta}</td><td>{spark(vals)}</td></tr>"
    why = "".join(f"<li><b>{KO[x['level']]}</b> {e(x['why'])}</li>" for x in last["reasons"]) or "<li>규칙에 걸린 것 없음</li>"
    claims = "".join(f"<li>{e(c['text'])} <code>{e(' '.join(c['evidence']))}</code></li>" for c in last["claims"])
    miss = "".join(f"<li><code>{e(m['id'])}</code> {e(m['why'])}</li>" for m in last["missing"])
    comp = sorted((root / "comprehensive").glob("*.md"))
    comp_links = "".join(f'<li><a href="comprehensive/{e(p.name)}">{e(p.stem.replace("_", " ~ "))}</a></li>' for p in comp[-10:]) or "<li>아직 없음 (일요일마다 7일치)</li>"
    return f"""<!doctype html><html lang="ko"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>RTU 보안 보고서</title><style>
:root{{color-scheme:light dark;--bg:light-dark(#fff,#111);--ink:light-dark(#111,#eee);--mut:light-dark(#666,#999);--rule:light-dark(#ddd,#333)}}
body{{margin:0;background:var(--bg);color:var(--ink);font:15px/1.6 system-ui,"Malgun Gothic",sans-serif}}
main{{max-width:1100px;margin:0 auto;padding:24px max(4vw,16px)}}
h1{{font-size:30px;margin:0 0 4px}}h2{{font-size:18px;margin:28px 0 8px;border-bottom:2px solid var(--ink);padding-bottom:4px}}
.status{{display:inline-block;color:#fff;font-weight:700;padding:2px 12px;border-radius:3px}}
.days{{display:flex;flex-wrap:wrap;gap:4px}}.day{{width:44px;height:34px;border-radius:3px;color:#fff;text-decoration:none;font-size:11px;display:flex;align-items:flex-end;justify-content:center;padding-bottom:2px}}
.grid{{display:grid;grid-template-columns:minmax(0,1.1fr) minmax(0,1fr);gap:32px}}@media(max-width:800px){{.grid{{grid-template-columns:minmax(0,1fr)}}}}
table{{border-collapse:collapse;width:100%}}td{{border-bottom:1px solid var(--rule);padding:6px 8px 6px 0;vertical-align:middle}}td.n{{white-space:nowrap;font-variant-numeric:tabular-nums;font-weight:700}}
.bad{{color:#d7263d;font-size:13px}}.good{{color:#2a9d55;font-size:13px}}.muted{{color:var(--mut);font-size:13px}}code{{font-size:12px;color:var(--mut);overflow-wrap:anywhere}}ul{{padding-left:20px}}
</style></head><body><main>
<h1>RTU 보안 보고서</h1>
<p><span class="status" style="background:{COLOR[last['status']]}">{KO[last['status']]}</span> {e(last['date'])} · {e(last['headline'])}</p>
<p class="muted">엔진 {e(last['engine'])} · 검증 거부 {len(last['rejected'])}개 · 보고서 {len(reps)}일치 · 상태와 숫자는 코드 규칙, 서술만 LLM (검증 통과분)</p>
<h2>날짜별 상태 (누르면 그날 보고서)</h2><div class="days">{days}</div>
<div class="grid"><div><h2>핵심 지표 (마지막 날 · 전날 대비 · 추세)</h2><table>{rows}</table></div>
<div><h2>오늘 상태 이유</h2><ul>{why}</ul><h2>오늘 서술</h2><ul>{claims or '<li>없음</li>'}</ul>
{f'<h2>확인하지 못한 것</h2><ul>{miss}</ul>' if miss else ''}<h2>종합보고서</h2><ul>{comp_links}</ul></div></div>
</main></body></html>"""


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out-dir")
    a = ap.parse_args()
    root = daily.out_dir(a.out_dir)
    (root / "index.html").write_text(build(root), encoding="utf-8")
    print(root / "index.html")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
