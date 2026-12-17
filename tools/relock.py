#!/usr/bin/env python3
"""requirements 의 고정 버전과 어긋난 패키지만 잠금 파일에서 다시 잠근다 (Dependabot 갱신 PR 용, 2026-12-18).

Dependabot 은 server/requirements.txt 만 고치고 *.lock 은 못 고친다. 그래서 갱신 PR 마다 tools/check_locks.py 가 실패했다.
이 도구는 check_locks 와 같은 비교로 어긋난 패키지 이름을 모아, 그 패키지만 `pip-compile --upgrade-package` 로 올린다
(나머지 고정은 그대로). .github/workflows/deps-lock.yml 이 Dependabot PR 에서 돌리고, 사람이 손으로 돌려도 된다.

  python tools/relock.py          # pip-tools 가 설치된 Python 3.12 에서 (CI 와 같은 버전)

--only-binary=:all: : 소스 배포본(sdist)을 받아 빌드하는 길을 막는다 - 빌드는 패키지 설치 코드를 실행하기 때문이다.
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from check_locks import PAIRS, ROOT, pins  # noqa: E402

# (작업 폴더, 입력, 출력, 추가 옵션) - 각 잠금 파일 머리말의 명령과 같게
LOCKS = [
    ("server", "requirements.txt", "requirements.lock", []),
    (".", "requirements-dev.txt", "requirements-dev.lock", ["--allow-unsafe"]),
]


def stale_packages(root: Path = ROOT) -> list[str]:
    names = set()
    for req, lock in PAIRS:
        want, have = pins(root / req), pins(root / lock)
        names |= {n for n, v in want.items() if have.get(n) != v}
    return sorted(names)


def main() -> int:
    names = stale_packages()
    if not names:
        print("잠금 파일 일치 - 다시 잠글 것 없음")
        return 0
    print("다시 잠금:", " ".join(names))
    up = [a for n in names for a in ("--upgrade-package", n)]
    for cwd, src, out, extra in LOCKS:
        cmd = ["pip-compile", "-q", "--generate-hashes", "--no-emit-index-url", "--strip-extras",
               "--pip-args", "--only-binary=:all:", *extra, *up, "--output-file", out, src]
        if cwd == "server":
            cmd.insert(cmd.index("--strip-extras"), "--no-annotate")
        subprocess.run(cmd, cwd=ROOT / cwd, check=True)
    left = stale_packages()
    if left:
        print("다시 잠근 뒤에도 어긋남:", " ".join(left))
        return 1
    print("잠금 파일 일치")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
