#!/usr/bin/env python3
"""requirements 의 고정 버전(name==ver)이 잠금 파일에도 그대로 있는지 (문서 3.51).

Dependabot 은 requirements.txt 만 고치고 *.lock 은 못 고친다. CI 는 잠금 파일로 설치하므로, 이 검사가 없으면
갱신 PR 의 CI 가 '예전 버전'을 시험하고 통과한다 (2026-12-01 Dependabot 첫 PR 에서 발견). 어긋나면 실패 → 사람이 다시 잠근다.

  python tools/check_locks.py
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PAIRS = [("server/requirements.txt", "server/requirements.lock"),
         ("server/requirements.txt", "requirements-dev.lock"),
         ("server/requirements-test.txt", "requirements-dev.lock"),
         ("modbus/requirements.txt", "requirements-dev.lock")]
PIN = re.compile(r"^([A-Za-z0-9_.\-]+)(?:\[[^\]]*\])?==([^\s;\\#]+)")


def pins(path: Path) -> dict[str, str]:
    out = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        m = PIN.match(line.strip())
        if m:
            out[m.group(1).lower().replace("_", "-")] = m.group(2)
    return out


def check(pairs=PAIRS, root: Path = ROOT) -> list[str]:
    probs = []
    for req, lock in pairs:
        want, have = pins(root / req), pins(root / lock)
        for name, ver in want.items():
            if have.get(name) != ver:
                probs.append(f"{req}: {name}=={ver} 인데 {lock} 에는 {have.get(name, '없음')}")
    return probs


def main() -> int:
    probs = check()
    if probs:
        print("잠금 파일이 requirements 와 다르다 - requirements-dev.txt 머리말의 pip-compile 명령으로 다시 잠글 것:")
        print("\n".join("  " + p for p in probs))
        return 1
    print(f"잠금 파일 일치 ({len(PAIRS)}쌍)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
