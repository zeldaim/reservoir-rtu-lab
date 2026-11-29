#!/usr/bin/env python3
"""배포 게이트 - 취약점 스캔 결과(grype JSON)를 보고 이미지를 배포해도 되는지 판정한다. 막으면 종료 코드 1.

  python supply-chain/gate.py supply-chain/vulns-rtu-server-locked.json [--strict] [--waive CVE-1234,...]

기본 규칙 (조치할 수 있는 것만 막는다):
  - Critical · High 이면서 **수정 버전이 있는**(fixed) 취약점이 하나라도 있으면 배포 차단.
  - 수정 버전이 없는(not-fixed · wont-fix) High 는 막지 않고 **목록으로 남긴다** - 우리가 고칠 수 없고, 막으면 아무것도 배포할 수 없다.
    (베이스 이미지 OS 패키지가 대부분이다. 이 위험은 문서에 적고 베이스 이미지 갱신 때 다시 본다.)
  --strict   수정 여부와 무관하게 High 이상이 있으면 차단 (이 레포의 서버 이미지는 이 모드에서 차단된다 - 베이스 이미지 한계)
  --waive    사람이 검토하고 예외로 인정한 CVE (이유를 PR 에 남길 것). 예외도 출력에 표시한다.
이 게이트는 스캐너가 아는 취약점만 본다 (알려지지 않은 취약점 · 악성 의존성은 못 본다).
"""
from __future__ import annotations

import argparse
import json
import sys

BAD = ("Critical", "High")


def decide(vuln_json: dict, strict: bool = False, waive: set[str] | None = None) -> dict:
    waive = waive or set()
    actionable, accepted, waived = [], [], []
    for m in vuln_json.get("matches", []):
        v, a = m["vulnerability"], m["artifact"]
        if v["severity"] not in BAD:
            continue
        item = {"id": v["id"], "severity": v["severity"], "package": f"{a['name']} {a['version']}", "fix": v.get("fix", {}).get("state", "unknown"),
                "fixed_in": v.get("fix", {}).get("versions") or []}
        if v["id"] in waive:
            waived.append(item)
        elif item["fix"] == "fixed" or strict:
            actionable.append(item)
        else:
            accepted.append(item)
    return {"allow": not actionable, "strict": strict, "blocking": actionable, "accepted_unfixable": accepted, "waived": waived}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("vulns")
    ap.add_argument("--strict", action="store_true")
    ap.add_argument("--waive", default="")
    a = ap.parse_args()
    r = decide(json.load(open(a.vulns, encoding="utf-8")), a.strict, {x for x in a.waive.split(",") if x})
    print(f"배포 게이트: {'통과' if r['allow'] else '차단'} (strict={a.strict}) · 차단 사유 {len(r['blocking'])}건 · 수정 불가로 감수 {len(r['accepted_unfixable'])}건 · 예외 {len(r['waived'])}건")
    for it in r["blocking"][:10]:
        print(f"  차단 {it['severity']:8} {it['id']:18} {it['package']} (수정: {it['fixed_in'] or it['fix']})")
    sys.exit(0 if r["allow"] else 1)


if __name__ == "__main__":
    main()
