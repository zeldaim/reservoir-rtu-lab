#!/usr/bin/env python3
"""보안 보고서 한 장 (문서 3.50) - CI 산출물(SBOM · 취약점 · 배포 게이트 · API-BOM · 커널 KEV)을 사람이 읽는 Markdown 으로 묶는다.

  python tools/security_report.py --sbom sbom.cdx.json --vulns vulns.json --apibom spec/rtu_api_bom.cdx.json \
      [--kev kev.md] [--falco-rules ok|fail] [--out report.md]

없는 입력은 '이번 실행에 없음'으로 적는다 (조용히 빼지 않는다).
"""
from __future__ import annotations

import argparse
import collections
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "supply-chain"))


def load(p):
    return json.loads(Path(p).read_text(encoding="utf-8")) if p and Path(p).exists() else None


def sbom_part(sbom) -> list[str]:
    if not sbom:
        return ["SBOM: 이번 실행에 없음"]
    c = collections.Counter(x.get("type") for x in sbom.get("components", []))
    return [f"- 구성요소 {sum(c.values())}개 ({', '.join(f'{k} {v}' for k, v in c.most_common())}) · CycloneDX {sbom.get('specVersion')}"]


def vuln_part(vulns) -> tuple[list[str], bool]:
    if not vulns:
        return ["취약점 스캔: 이번 실행에 없음"], True
    import gate
    m = vulns.get("matches", [])
    sev = collections.Counter(x["vulnerability"]["severity"] for x in m)
    fixed = sum(1 for x in m if x["vulnerability"].get("fix", {}).get("state") == "fixed")
    d = gate.decide(vulns)
    ok = d["allow"]
    lines = [f"- 일치 {len(m)}건 · 심각도 {dict(sev)} · 수정 버전 있음 {fixed}건",
             f"- 배포 게이트(`supply-chain/gate.py`, 수정 가능한 Critical/High 가 있으면 차단): **{'통과' if ok else '차단'}**"
             f" · 수정 불가로 감수한 High 이상 {len(d['accepted_unfixable'])}건"]
    for it in d["blocking"][:10]:
        lines.append(f"  - 차단 사유: {it['severity']} {it['id']} {it['package']}")
    return lines, ok


def apibom_part(bom) -> list[str]:
    if not bom:
        return ["API-BOM: 이번 실행에 없음"]
    apis = bom["services"][0]["services"]
    lines = [f"- API {len(apis)}개 · 인증 없음 {sum(1 for s in apis if not s['authenticated'])}개", "",
             "| API | 인증 | 호출자 | 데이터 |", "|---|---|---|---|"]
    for s in apis:
        p = {x["name"]: x["value"] for x in s["properties"]}
        lines.append(f"| `{s['name']}` | {p['rtu:auth']} | {p['rtu:caller']} | {s['data'][0]['classification']} |")
    return lines


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--sbom")
    ap.add_argument("--vulns")
    ap.add_argument("--apibom", default=str(ROOT / "spec" / "rtu_api_bom.cdx.json"))
    ap.add_argument("--kev")
    ap.add_argument("--falco-rules", choices=["ok", "fail"])
    ap.add_argument("--out")
    a = ap.parse_args()
    vlines, ok = vuln_part(load(a.vulns))
    out = [f"# RTU 보안 보고서 ({datetime.now(timezone.utc):%Y-%m-%d %H:%M} UTC)", "",
           "## 1. 소프트웨어 구성 (SBOM)", *sbom_part(load(a.sbom)), "",
           "## 2. 알려진 취약점 · 배포 게이트", *vlines, "",
           "## 3. API 구성 (API-BOM)", *apibom_part(load(a.apibom)), "",
           "## 4. 커널", f"- Falco 룰(`tools/kernel/rtu_falco_rules.yaml`) 검증: {a.falco_rules or '이번 실행에 없음'}"]
    if a.kev and Path(a.kev).exists():
        out += ["- 운영 호스트 커널의 CISA KEV 커널 CVE 대조 (`tools/kernel/kev_kernel_check.py`):", "", Path(a.kev).read_text(encoding="utf-8")]
    else:
        out.append("- KEV 커널 대조: 이번 실행에 없음")
    out += ["", "_한계: 스캐너가 아는 취약점만 본다 · 심각도는 악용 가능성이 아니다 · 커널 판정은 버전 번호 기준이다 (배포판 백포트 반영 안 됨)._"]
    md = "\n".join(out) + "\n"
    print(md)
    if a.out:
        Path(a.out).write_text(md, encoding="utf-8")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
