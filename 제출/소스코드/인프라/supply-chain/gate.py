#!/usr/bin/env python3
"""배포 게이트 - 취약점 스캔 결과(grype JSON)를 보고 이미지를 배포해도 되는지 판정한다. 막으면 종료 코드 1.

  python supply-chain/gate.py supply-chain/vulns-rtu-server-locked.json [--strict] [--waive CVE-1234,...]

기본 규칙 (조치할 수 있는 것만 막는다):
  - Critical · High 이면서 **수정 버전이 있는**(fixed) 취약점이 하나라도 있으면 배포 차단.
  - 수정 버전이 없는(not-fixed · wont-fix) High 는 막지 않고 **목록으로 남긴다** - 우리가 고칠 수 없고, 막으면 아무것도 배포할 수 없다.
    (베이스 이미지 OS 패키지가 대부분이다. 이 위험은 문서에 적고 베이스 이미지 갱신 때 다시 본다.)
  --strict   수정 여부와 무관하게 High 이상이 있으면 차단 (이 레포의 서버 이미지는 이 모드에서 차단된다 - 베이스 이미지 한계)
  --waive    사람이 검토하고 예외로 인정한 CVE (이유를 PR 에 남길 것). 예외도 출력에 표시한다.
  --waivers  예외 파일(JSON 목록). CVE 번호가 아니라 **패키지 + 이미지 안 위치**로 좁혀 인정한다 - 같은 CVE 가 다른 패키지에 있으면
             그대로 막고, 그 위치에 새 CVE 가 생겨도 같은 이유면 다시 적지 않는다. 항목마다 이유(reason)와 만료일(expires)이 있어야 하고,
             만료가 지나면 적용하지 않는다(다시 검토하게). 예: supply-chain/waivers.json
이 게이트는 스캐너가 아는 취약점만 본다 (알려지지 않은 취약점은 못 본다). 알려진 악성 패키지 이름은 설치 전에 malicious_check.py 가 따로 본다 - 새 악성 패키지는 둘 다 못 본다.
"""
from __future__ import annotations

import argparse
import datetime
import json
import sys

BAD = ("Critical", "High")


def active_waivers(waivers: list[dict] | None, image: str = "", today: datetime.date | None = None) -> list[dict]:
    """이 이미지에 걸리고 아직 만료되지 않은 예외만. 이유 · 만료일이 없는 항목은 받지 않는다(조용한 영구 예외를 막는다)."""
    today = today or datetime.date.today()
    out = []
    for w in waivers or []:
        if not (w.get("reason") and w.get("expires") and w.get("package") and w.get("path")):
            raise ValueError(f"예외 항목에 package · path · reason · expires 가 모두 있어야 한다: {w}")
        if w.get("image") and w["image"] != image:
            continue
        if datetime.date.fromisoformat(w["expires"]) >= today:
            out.append(w)
    return out


def waived_by(m: dict, waivers: list[dict]) -> dict | None:
    a = m["artifact"]
    paths = {loc.get("path") for loc in a.get("locations", [])}
    return next((w for w in waivers if w["package"] == a["name"] and w["path"] in paths), None)


def decide(vuln_json: dict, strict: bool = False, waive: set[str] | None = None, waivers: list[dict] | None = None) -> dict:
    waive = waive or set()
    actionable, accepted, waived = [], [], []
    for m in vuln_json.get("matches", []):
        v, a = m["vulnerability"], m["artifact"]
        if v["severity"] not in BAD:
            continue
        item = {"id": v["id"], "severity": v["severity"], "package": f"{a['name']} {a['version']}", "fix": v.get("fix", {}).get("state", "unknown"),
                "fixed_in": v.get("fix", {}).get("versions") or []}
        w = waived_by(m, waivers or [])
        if w:
            waived.append({**item, "reason": w["reason"], "expires": w["expires"]})
        elif v["id"] in waive:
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
    ap.add_argument("--waivers", default=None, help="예외 파일 (패키지 + 위치 + 이유 + 만료일)")
    ap.add_argument("--image", default="", help="예외 파일의 image 항목과 맞출 이름")
    a = ap.parse_args()
    data = json.load(open(a.vulns, encoding="utf-8"))
    ws = active_waivers(json.load(open(a.waivers, encoding="utf-8")) if a.waivers else [], a.image)
    r = decide(data, a.strict, {x for x in a.waive.split(",") if x}, ws)
    print(f"배포 게이트: {'통과' if r['allow'] else '차단'} (strict={a.strict}) · 차단 사유 {len(r['blocking'])}건 · 수정 불가로 감수 {len(r['accepted_unfixable'])}건 · 예외 {len(r['waived'])}건")
    db = (data.get("descriptor") or {}).get("db") or {}
    built = (db.get("status") or {}).get("built") or db.get("built")
    if built:  # 같은 코드라도 취약점 DB 가 바뀌면 결과가 바뀐다 - 어느 DB 로 판정했는지 남긴다
        print(f"취약점 DB: {built} · 스캐너 {(data.get('descriptor') or {}).get('version', '?')}")
    for it in r["blocking"][:10]:
        print(f"  차단 {it['severity']:8} {it['id']:18} {it['package']} (수정: {it['fixed_in'] or it['fix']})")
    for reason in sorted({it.get("reason") for it in r["waived"] if it.get("reason")}):
        n = sum(1 for it in r["waived"] if it.get("reason") == reason)
        print(f"  예외 {n}건: {reason}")
    sys.exit(0 if r["allow"] else 1)


if __name__ == "__main__":
    main()
