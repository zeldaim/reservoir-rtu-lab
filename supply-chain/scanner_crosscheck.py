#!/usr/bin/env python3
"""같은 SBOM 을 grype 와 Trivy 에 넣은 결과를 맞춰 본다 - 스캐너마다 데이터베이스가 달라 서로 놓치는 것이 다르다.

  grype sbom:out/sbom.cdx.json -o json > out/vulns.json
  trivy sbom out/sbom.cdx.json --format json -o out/trivy.json
  python supply-chain/scanner_crosscheck.py out/vulns.json out/trivy.json [--json out/crosscheck.json] [--strict]

분류 (패키지 이름 + 버전이 같고 취약점 번호(별칭 포함 - CVE · GHSA)가 겹치면 같은 발견)
  both        두 스캐너가 모두 찾았다
  only-grype  grype 만 찾았다        only-trivy  Trivy 만 찾았다
  - 한쪽만 찾았다고 **오탐이라는 뜻이 아니다.** 한쪽 데이터베이스에 아직 없거나 항목을 다르게 묶은 것일 수 있다. 사람이 볼 목록이다.
  - 심각도는 스캐너마다 다르게 매긴다. 같은 발견인데 심각도가 다른 건수를 따로 센다.
기본은 보고만 한다(종료 코드 0). `--strict` 는 **수정 버전이 있는 Critical/High 를 한쪽만 찾은 경우** 종료 코드 1 -
배포 게이트(gate.py)는 grype 결과만 보므로, Trivy 만 찾은 조치 가능한 취약점은 게이트를 통과한다는 뜻이다.
"""
from __future__ import annotations

import argparse
import json
import re
import sys

BAD = ("CRITICAL", "HIGH")


def _key(name: str, ver: str) -> tuple[str, str]:
    """스캐너마다 표기가 다르다: 파이썬 이름은 PEP 503 으로, Go 표준 라이브러리 버전의 `go`/`v` 접두는 뗀다(grype go1.24 ↔ Trivy v1.24)."""
    return re.sub(r"[-_.]+", "-", name).lower(), re.sub(r"^(go|v)(?=\d)", "", ver)


def _dedupe(items: list[dict]) -> list[dict]:
    seen, out = set(), []
    for x in items:  # 같은 패키지 · 같은 취약점이 위치마다 여러 번 나오는 것을 하나로
        k = (x["pkg"], frozenset(x["ids"]))
        if k not in seen:
            seen.add(k)
            out.append(x)
    return out


def _grype(doc: dict) -> list[dict]:
    out = []
    for m in doc.get("matches", []):
        v, a = m["vulnerability"], m["artifact"]
        ids = {v["id"]} | {r["id"] for r in m.get("relatedVulnerabilities", []) if r.get("id")}
        out.append({"pkg": _key(a["name"], a["version"]), "ids": ids, "sev": v["severity"].upper(),
                    "fixed": v.get("fix", {}).get("state") == "fixed"})
    return out


def _trivy(doc: dict) -> list[dict]:
    out = []
    for res in doc.get("Results") or []:
        for v in res.get("Vulnerabilities") or []:
            ids = {v["VulnerabilityID"]} | set(v.get("VendorIDs") or [])
            out.append({"pkg": _key(v["PkgName"], v["InstalledVersion"]), "ids": ids, "sev": (v.get("Severity") or "UNKNOWN").upper(),
                        "fixed": bool(v.get("FixedVersion"))})
    return out


def compare(grype: list[dict], trivy: list[dict]) -> dict:
    grype, trivy = _dedupe(grype), _dedupe(trivy)
    by_pkg: dict = {}
    for t in trivy:
        by_pkg.setdefault(t["pkg"], []).append(t)
    matched_t: set[int] = set()
    both, only_g, sev_diff = [], [], 0
    for g in grype:
        hit = next((t for t in by_pkg.get(g["pkg"], []) if id(t) not in matched_t and t["ids"] & g["ids"]), None)
        if hit:
            matched_t.add(id(hit))
            both.append(g)
            sev_diff += g["sev"] != hit["sev"]
        else:
            only_g.append(g)
    only_t = [t for t in trivy if id(t) not in matched_t]
    return {"both": both, "only_grype": only_g, "only_trivy": only_t, "severity_differs": sev_diff}


def _row(x: dict) -> str:
    return f"{sorted(x['ids'])[0]:22} {x['pkg'][0]} {x['pkg'][1]} [{x['sev']}{', 수정 있음' if x['fixed'] else ''}]"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("grype_json")
    ap.add_argument("trivy_json")
    ap.add_argument("--json", default=None)
    ap.add_argument("--strict", action="store_true")
    a = ap.parse_args(argv)
    r = compare(_grype(json.load(open(a.grype_json, encoding="utf-8"))), _trivy(json.load(open(a.trivy_json, encoding="utf-8"))))
    print(f"스캐너 교차검증: 둘 다 {len(r['both'])} · grype 만 {len(r['only_grype'])} · Trivy 만 {len(r['only_trivy'])} · 같은 발견인데 심각도 다름 {r['severity_differs']}")
    risky = [x for k in ("only_grype", "only_trivy") for x in r[k] if x["sev"] in BAD and x["fixed"]]
    for name, key in (("grype 만", "only_grype"), ("Trivy 만", "only_trivy")):
        for x in [x for x in r[key] if x["sev"] in BAD][:8]:
            print(f"  {name} {_row(x)}")
    print(f"사람이 볼 것(수정 버전이 있는 Critical/High 를 한쪽만 찾음): {len(risky)}건")
    if a.json:
        json.dump({k: ([{**x, "ids": sorted(x["ids"]), "pkg": list(x["pkg"])} for x in v] if isinstance(v, list) else v) for k, v in r.items()},
                  open(a.json, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    return 1 if a.strict and risky else 0


if __name__ == "__main__":
    sys.exit(main())
