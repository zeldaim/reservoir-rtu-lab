#!/usr/bin/env python3
"""설치하기 **전에** 의존성 잠금 파일이 알려진 악성 패키지에 해당하는지 본다 (OpenSSF malicious-packages 데이터).

  git clone --depth 1 --filter=blob:none --sparse https://github.com/ossf/malicious-packages .malicious-db
  git -C .malicious-db sparse-checkout set osv/malicious/pypi
  python supply-chain/malicious_check.py --db .malicious-db/osv/malicious/pypi server/requirements.lock requirements-dev.lock

판정
  - 이름이 목록에 있고 버전 범위가 있거나 영향 버전 목록에 고정 버전이 들어 있으면 **차단**(종료 코드 1).
  - 이름은 같지만 영향 버전 목록에 고정 버전이 없으면 차단하지 않고 **목록으로 남긴다**(같은 이름의 다른 버전이 악성이었다 - 사람이 본다).
  - withdrawn(철회된) 항목은 무시한다.
이 검사는 **이미 알려진** 악성 패키지만 본다. 새로 올라온 악성 패키지 · 이름이 비슷한 패키지(typosquat)는 못 본다. 목록은 오프라인 사본이라 최신이 아닐 수 있다(주간 재검사에서 새로 받는다).
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

REQ = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*==\s*([^\s;\\#]+)")


def normalize(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()  # PEP 503


def parse_lock_strict(text: str) -> tuple[list[tuple[str, str]], list[str]]:
    """(고정 의존성, 읽지 못한 줄). 읽지 못한 줄은 `name @ url` · `-e` · `>=` 처럼 == 로 고정되지 않은 줄 등 -
    조용히 건너뛰면 검사가 비어 통과하므로 따로 돌려준다. 주석 · 해시 줄 · `-r`/`--index-url` 같은 옵션은 읽을 대상이 아니다."""
    out, unparsed = [], []
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith(("#", "--hash")):
            continue
        if s.startswith("-"):
            if s.startswith(("-e ", "--editable")):
                unparsed.append(s)
            continue
        m = REQ.match(line)
        if m:
            out.append((normalize(m.group(1)), m.group(2)))
        else:
            unparsed.append(s)
    return out, unparsed


def parse_lock(text: str) -> list[tuple[str, str]]:
    return parse_lock_strict(text)[0]


def load_db(db_dir, errors: list | None = None) -> dict[str, list[dict]]:
    """정규화한 패키지 이름 → [{id, versions(set|None)}]  (versions None = 범위/전체 버전이 영향).
    읽지 못한 파일은 errors 에 모은다 - 받다 만 체크아웃이 항목을 조용히 잃는 것을 막는다."""
    db: dict[str, list[dict]] = {}
    for f in Path(db_dir).rglob("*.json"):
        try:
            doc = json.loads(f.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            if errors is not None:
                errors.append(str(f))
            continue
        if doc.get("withdrawn"):
            continue
        for aff in doc.get("affected") or []:
            pkg = aff.get("package") or {}
            if (pkg.get("ecosystem") or "").lower() != "pypi" or not pkg.get("name"):
                continue
            versions = set(aff.get("versions") or [])
            db.setdefault(normalize(pkg["name"]), []).append(
                {"id": doc.get("id", f.stem), "versions": None if aff.get("ranges") or not versions else versions})
    return db


def check(pins: list[tuple[str, str]], db: dict[str, list[dict]]) -> tuple[list, list]:
    blocked, same_name = [], []
    for name, ver in pins:
        for e in db.get(name, []):
            hit = e["versions"] is None or ver in e["versions"]
            (blocked if hit else same_name).append((f"{name}=={ver}", e["id"]))
    return blocked, same_name


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("locks", nargs="+")
    ap.add_argument("--db", required=True, help="osv/malicious/pypi 디렉터리")
    a = ap.parse_args(argv)
    if not Path(a.db).is_dir():
        print(f"오류: 데이터베이스 디렉터리가 없다: {a.db}", file=sys.stderr)
        return 2
    bad_files: list[str] = []
    db = load_db(a.db, bad_files)
    if bad_files:
        print(f"오류: 읽지 못한 목록 파일 {len(bad_files)}개 (예: {bad_files[0]}) - 체크아웃이 깨졌을 수 있다. 통과시키지 않는다.", file=sys.stderr)
        return 2
    if not db:
        print("오류: 목록이 비어 있다 - 데이터를 못 받았을 수 있다. 비어 있는 목록으로는 통과시키지 않는다.", file=sys.stderr)
        return 2
    blocked, same_name, total = [], [], 0
    for lock in a.locks:
        pins, unparsed = parse_lock_strict(Path(lock).read_text(encoding="utf-8"))
        if not pins or unparsed:
            why = f"고정 의존성을 하나도 못 읽었다" if not pins else f"읽지 못한 줄 {len(unparsed)}개 (예: {unparsed[0]})"
            print(f"오류: {lock}: {why}. 검사가 비어 통과하는 것을 막는다.", file=sys.stderr)
            return 2
        total += len(pins)
        b, s = check(pins, db)
        blocked += [(lock, *x) for x in b]
        same_name += [(lock, *x) for x in s]
    print(f"악성 패키지 사전 차단: {'차단' if blocked else '통과'} · 고정 의존성 {total}개 · 알려진 악성 이름 {len(db)}개와 대조")
    for lock, pin, i in blocked:
        print(f"  차단 {pin:30} {i} ({lock})")
    for lock, pin, i in same_name:
        print(f"  확인 {pin:30} {i} - 같은 이름의 다른 버전이 악성이었다 ({lock})")
    return 1 if blocked else 0


if __name__ == "__main__":
    raise SystemExit(main())
