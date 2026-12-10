#!/usr/bin/env python3
"""SBOM 의 구성요소가 PURL(Package URL)로 식별되는가 - 스캐너가 취약점을 맞추는 열쇠라서, 없으면 막는다.

  python supply-chain/purl_check.py out/sbom.cdx.json

규칙
  - 라이브러리(type=library)는 모두 올바른 PURL(`pkg:<type>/<name>[@버전]`)이 있어야 한다. 하나라도 없거나 형식이 틀리면 종료 코드 1.
  - application · framework · 운영체제는 PURL 이 없어도 막지 않고 **목록으로 남긴다**(syft 가 바이너리에서 찾은 항목은 패키지 관리자 정보가 없는 경우가 있다).
  - file 은 패키지가 아니므로 대상이 아니다.
  - PURL 의 버전과 구성요소 버전이 다르면 경고만 한다(배포판마다 인코딩이 달라 오탐이 있다).
커밋된 펌웨어 SBOM(supply-chain/firmware/*.sbom.cdx.json)은 서명된 산출물이라 이 검사를 적용하지 않았다 - 거기 Arduino 라이브러리에는 PURL 이 없다(README 참고).
"""
from __future__ import annotations

import collections
import json
import re
import sys
import urllib.parse

PURL = re.compile(r"^pkg:[a-z][a-z0-9.+-]*/[^\s]+$")
MUST = ("library",)
LISTED = ("application", "framework", "operating-system", "platform", "container", "firmware")


def purl_type(purl: str) -> str:
    return purl[4:].split("/", 1)[0]


def check(sbom: dict) -> dict:
    missing, invalid, listed, warn = [], [], [], []
    by_type: collections.Counter = collections.Counter()
    libs = 0
    for c in sbom.get("components", []):
        t, p = c.get("type"), c.get("purl")
        name = f"{c.get('name')} {c.get('version') or ''}".strip()
        if t in MUST:
            libs += 1
            if not p:
                missing.append(name)
            elif not PURL.match(p):
                invalid.append(f"{name} → {p}")
            else:
                by_type[purl_type(p)] += 1
                ver = urllib.parse.unquote(p.split("@", 1)[1].split("?", 1)[0]) if "@" in p else None
                if ver and c.get("version") and ver != c["version"]:
                    warn.append(f"{name}: PURL 버전 {ver}")
        elif t in LISTED and not p:
            listed.append(f"{t}: {name}")
    return {"libraries": libs, "by_type": dict(by_type), "missing": missing, "invalid": invalid,
            "listed_without_purl": listed, "version_warnings": warn, "ok": libs > 0 and not (missing or invalid)}


def main(argv: list[str] | None = None) -> int:
    path = (argv or sys.argv[1:] or [""])[0]
    if not path:
        print(__doc__)
        return 2
    r = check(json.load(open(path, encoding="utf-8")))
    print(f"PURL 검사: {'통과' if r['ok'] else '실패'} · 라이브러리 {r['libraries']}개 중 PURL 있음 {sum(r['by_type'].values())}개 {r['by_type']}")
    for x in r["missing"][:20]:
        print(f"  PURL 없음   {x}")
    for x in r["invalid"][:20]:
        print(f"  형식 오류   {x}")
    for x, n in collections.Counter(r["listed_without_purl"]).items():
        print(f"  (참고) PURL 없는 {x}" + (f" ×{n}" if n > 1 else ""))
    for x in r["version_warnings"][:10]:
        print(f"  (경고) {x}")
    return 0 if r["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
