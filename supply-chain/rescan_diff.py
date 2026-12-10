#!/usr/bin/env python3
"""다시 스캔한 결과를 이전 기준선과 비교한다 - 코드가 그대로여도 취약점 DB 가 바뀌면 결과가 바뀐다(주간 재검증용).

  python supply-chain/rescan_diff.py --old supply-chain/vulns-rtu-server-locked.json --new out/vulns.json \
      [--old-sbom supply-chain/sbom-rtu-server-locked.cdx.json --new-sbom out/sbom.cdx.json] [--fail-on-new-fixable]

보여 주는 것: 새로 생긴 Critical/High · 사라진 것 · SBOM 구성요소의 추가/제거/버전 변경.
기본은 보고만 한다. `--fail-on-new-fixable` 은 **수정 버전이 있는 새 Critical/High**(또는 기존 발견에 수정 버전이 새로 나온 것)가 있을 때만 종료 코드 1.
(기준선은 커밋된 스캔 결과다. 서버를 다시 빌드해 기준선을 갱신하는 것은 사람이 한다 - 이 도구는 파일을 바꾸지 않는다.)
"""
from __future__ import annotations

import argparse
import json
import sys

BAD = ("Critical", "High")


def findings(doc: dict) -> dict:
    out = {}
    for m in doc.get("matches", []):
        v, a = m["vulnerability"], m["artifact"]
        if v["severity"] in BAD:
            out[(v["id"], a["name"], a["version"])] = {"sev": v["severity"], "fixed": v.get("fix", {}).get("state") == "fixed",
                                                        "fixed_in": v.get("fix", {}).get("versions") or []}
    return out


def components(sbom: dict) -> dict:
    return {(c["type"], c["name"]): c.get("version") for c in sbom.get("components", []) if c.get("type") in ("library", "application")}


def diff(old: dict, new: dict) -> dict:
    fo, fn = findings(old), findings(new)
    became = {k: fn[k] for k in fn.keys() & fo.keys() if fn[k]["fixed"] and not fo[k]["fixed"]}   # 같은 발견에 수정 버전이 새로 나왔다 - 가장 조치하기 쉬운 변화
    return {"new": {k: fn[k] for k in fn.keys() - fo.keys()}, "resolved": sorted(fo.keys() - fn.keys()), "became_fixable": became}


def sbom_diff(old: dict, new: dict) -> dict:
    co, cn = components(old), components(new)
    return {"added": sorted(cn.keys() - co.keys()), "removed": sorted(co.keys() - cn.keys()),
            "changed": sorted((k, co[k], cn[k]) for k in co.keys() & cn.keys() if co[k] != cn[k])}


def _db(doc: dict) -> str:
    d = (doc.get("descriptor") or {}).get("db") or {}
    return str((d.get("status") or {}).get("built") or d.get("built") or "?")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--old", required=True)
    ap.add_argument("--new", required=True)
    ap.add_argument("--old-sbom")
    ap.add_argument("--new-sbom")
    ap.add_argument("--fail-on-new-fixable", action="store_true")
    a = ap.parse_args(argv)
    old, new = json.load(open(a.old, encoding="utf-8")), json.load(open(a.new, encoding="utf-8"))
    d = diff(old, new)
    fixable = {**{k: v for k, v in d["new"].items() if v["fixed"]}, **d["became_fixable"]}
    print(f"재검증: 취약점 DB {_db(old)} → {_db(new)}")
    print(f"  Critical/High 새로 {len(d['new'])}건(수정 버전 있음 {sum(1 for v in d['new'].values() if v['fixed'])}) · 수정 버전이 새로 나옴 {len(d['became_fixable'])}건 · 사라짐 {len(d['resolved'])}건")
    for (vid, pkg, ver), v in sorted(d["became_fixable"].items())[:15]:
        print(f"  수정 나옴 {v['sev']:8} {vid:20} {pkg} {ver} → 수정: {', '.join(v['fixed_in'])}")
    for (vid, pkg, ver), v in sorted(d["new"].items())[:15]:
        print(f"  새로 {v['sev']:8} {vid:20} {pkg} {ver} → {'수정: ' + ', '.join(v['fixed_in']) if v['fixed'] else '수정 없음'}")
    if a.old_sbom and a.new_sbom:
        s = sbom_diff(json.load(open(a.old_sbom, encoding="utf-8")), json.load(open(a.new_sbom, encoding="utf-8")))
        print(f"  SBOM: 추가 {len(s['added'])} · 제거 {len(s['removed'])} · 버전 변경 {len(s['changed'])}")
        for k, o, n in s["changed"][:15]:
            print(f"    {k[1]}: {o} → {n}")
    return 1 if a.fail_on_new_fixable and fixable else 0


if __name__ == "__main__":
    sys.exit(main())
