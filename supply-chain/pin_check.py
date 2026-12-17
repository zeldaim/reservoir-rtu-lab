"""외부 이미지 · 외부 소스 고정 검사 - 태그만 적힌 외부 이미지와 브랜치 이름으로 받는 소스를 막는다.

검사 대상 (git 이 추적하는 파일만 - git 이 없는 사본 폴더면 폴더 전체, 제출/ 사본과 .github/ 는 제외):
  Dockerfile*      FROM <이미지>               → 외부 이미지면 @sha256:<64자리> 가 있어야 한다
                   ARG <이름>_REF=<값>         → 40자리 커밋 해시여야 한다 (브랜치 · 태그는 움직인다)
  *.yml / *.yaml   image: <이미지>             → 위와 같음

통과하는 것: 다이제스트 고정 · 이 레포 안에서 빌드하는 로컬 이미지(pin_exceptions.json 의 local_images 패턴)
            · 같은 Dockerfile 의 앞 단계 이름(FROM base) · 이유를 적은 예외(pin_exceptions.json 의 exceptions)
못 보는 것: 빌드 중에 받는 것(apt · apk · pip · install.sh 안의 다운로드) · 셸 스크립트 안의 docker run · 레지스트리가 다이제스트를 지운 경우

사용: python supply-chain/pin_check.py [--root .] [--exceptions supply-chain/pin_exceptions.json] [--json out.json]
종료 코드: 0 통과 · 1 고정 안 된 항목 있음 · 2 입력 오류
"""
import argparse
import fnmatch
import json
import re
import subprocess
import sys
from pathlib import Path

DIGEST = re.compile(r"@sha256:[0-9a-f]{64}$")
COMMIT = re.compile(r"^[0-9a-f]{40}$")
FROM = re.compile(r"^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?", re.IGNORECASE)
ARG_REF = re.compile(r"^\s*ARG\s+([A-Za-z0-9_]*_REF)=(\S+)")
IMAGE = re.compile(r"^\s*-?\s*image:\s*[\"']?([^\"'\s#]+)")
SKIP_PREFIXES = ("제출/", ".github/")


def tracked_files(root):
    """git 저장소면 추적 파일만. git 저장소가 아니면(제출용 소스코드 묶음처럼 사본만 있는 폴더) 파일을 직접 훑는다
    - 숨은 폴더 · __pycache__ 는 뺀다. 사본에는 추적 안 된 파일이 없으므로 같은 대상을 본다."""
    root = Path(root)
    if not (root / ".git").exists():
        files = []
        for f in sorted(root.rglob("*")):
            rel = f.relative_to(root)
            if f.is_file() and not any(p.startswith(".") or p == "__pycache__" for p in rel.parts[:-1]):
                files.append(rel.as_posix())
        return [p for p in files if not p.startswith(SKIP_PREFIXES)]
    out = subprocess.run(["git", "-c", "core.quotepath=off", "ls-files", "-z"], cwd=root,
                         capture_output=True, check=True).stdout.decode("utf-8")
    return [p for p in out.split("\0") if p and not p.startswith(SKIP_PREFIXES)]


def scan_dockerfile(path, text):
    """(줄 번호, 종류, 값) 목록. 앞 단계 이름은 빼고 돌려준다."""
    stages, found = set(), []
    for n, line in enumerate(text.splitlines(), 1):
        m = FROM.match(line)
        if m:
            ref, alias = m.group(1), m.group(2)
            if ref.lower() not in stages and ref.lower() != "scratch":
                found.append((n, "image", ref))
            if alias:
                stages.add(alias.lower())
            continue
        m = ARG_REF.match(line)
        if m:
            found.append((n, "source-ref", f"{m.group(1)}={m.group(2)}"))
    return found


def scan_yaml(text):
    return [(n, "image", m.group(1)) for n, line in enumerate(text.splitlines(), 1) if (m := IMAGE.match(line))]


def judge(path, kind, value, local_patterns, exceptions):
    """(ok, 이유) - 이유는 사람이 읽는 한 줄."""
    for e in exceptions:
        if e["path"] == path and e["ref"] == value:
            return True, "예외: " + e["reason"]
    if kind == "source-ref":
        ref = value.split("=", 1)[1]
        return (True, "커밋 고정") if COMMIT.match(ref) else (False, "브랜치 · 태그 이름 - 40자리 커밋 해시로 고정할 것")
    if "$" in value:
        return False, "변수로 된 이미지 이름 - 검사할 수 없으니 다이제스트를 직접 적을 것"
    if DIGEST.search(value):
        return True, "다이제스트 고정"
    if any(fnmatch.fnmatchcase(value, p) for p in local_patterns):
        return True, "이 레포에서 빌드하는 로컬 이미지"
    return False, "태그만 있음 - 태그는 다른 이미지로 바뀔 수 있다. @sha256:<다이제스트> 를 붙일 것"


def check(root, exceptions_doc):
    local_patterns = exceptions_doc.get("local_images", [])
    exceptions = exceptions_doc.get("exceptions", [])
    rows = []
    for rel in tracked_files(root):
        name = rel.rsplit("/", 1)[-1]
        if name.startswith("Dockerfile") and not name.endswith(".bundle"):
            items = scan_dockerfile(rel, (root / rel).read_text(encoding="utf-8"))
        elif name.endswith((".yml", ".yaml")):
            items = scan_yaml((root / rel).read_text(encoding="utf-8"))
        else:
            continue
        for line, kind, value in items:
            ok, why = judge(rel, kind, value, local_patterns, exceptions)
            rows.append({"path": rel, "line": line, "kind": kind, "ref": value, "ok": ok, "why": why})
    used = {(r["path"], r["ref"]) for r in rows}
    stale = [e for e in exceptions if (e["path"], e["ref"]) not in used]
    return {"ok": all(r["ok"] for r in rows) and not stale, "rows": rows, "stale_exceptions": stale}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--root", default=".")
    ap.add_argument("--exceptions", default="supply-chain/pin_exceptions.json")
    ap.add_argument("--json")
    a = ap.parse_args(argv)
    root = Path(a.root).resolve()
    try:
        doc = json.loads((root / a.exceptions).read_text(encoding="utf-8"))
        r = check(root, doc)
    except (OSError, ValueError, subprocess.CalledProcessError) as e:
        print(f"입력 오류: {e}", file=sys.stderr)
        return 2
    bad = [x for x in r["rows"] if not x["ok"]]
    print(f"외부 참조 {len(r['rows'])}개 · 고정 안 됨 {len(bad)}개 · 쓰이지 않는 예외 {len(r['stale_exceptions'])}개")
    for x in bad:
        print(f"  막음  {x['path']}:{x['line']}  {x['ref']}  - {x['why']}")
    for e in r["stale_exceptions"]:
        print(f"  막음  예외가 가리키는 참조가 없다: {e['path']}  {e['ref']} (지우거나 고칠 것)")
    for x in r["rows"]:
        if x["ok"] and x["why"].startswith("예외"):
            print(f"  예외  {x['path']}:{x['line']}  {x['ref']}  - {x['why'][4:]}")
    if a.json:
        Path(a.json).write_text(json.dumps(r, ensure_ascii=False, indent=2), encoding="utf-8")
    return 0 if r["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
