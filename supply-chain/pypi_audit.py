#!/usr/bin/env python3
"""PyPI 의존성 소스 감사 - 잠금 파일의 휠을 받아 **실행하지 않고** 압축만 풀어서 본다. 매일 CI 가 돈다 (.github/workflows/pypi-audit.yml).

  python supply-chain/pypi_audit.py --out out/pypi-audit [잠금 파일 ...]       (기본: 레포의 잠금 파일 전부)

검사
  1 받기       pip download --require-hashes --only-binary=:all: (리눅스 x86_64 · CPython 3.12 - CI · 이미지와 같은 플랫폼). 해시가 안 맞으면 pip 가 멈춘다
  2 RECORD     휠 안 파일의 sha256 이 휠 자신의 RECORD 와 같은가 (디렉터리 항목은 제외)
  3 .pth       파이썬 시작 때 자동 실행되는 .pth 파일 - import 가 들어 있으면 차단
  4 패턴       난독화 실행(exec+base64 등) · 외부 유출 주소 · 비밀 파일 경로 · 셸 다운로드 · 긴 base64 문자열 (오탐이 많아 보고만)
  5 sdist 대조 순수 파이썬 휠의 .py 가 같은 버전 소스 배포본(sdist, PyPI 해시 확인)의 .py 와 같은가 - 휠에만 끼워 넣은 코드를 잡는다
  6 발행 증명   PyPI 무결성 API 의 Trusted Publishing 증명. 기준선(pypi_audit_baseline.json)에서 있던 증명이 사라지거나 저장소가 바뀌면 차단

판정: 2 · 3 · 5(허용 목록 밖) · 6 이면 종료 코드 1. 4 와 '증명 없음' 은 보고서에 목록으로만 남긴다.
못 보는 것: 컴파일된 바이너리(.so) 안의 코드, 설치 뒤 런타임 동작, sdist 자체에 들어간 악성 코드(소스 저장소와의 대조는 하지 않는다).
"""
from __future__ import annotations

import argparse
import base64
import csv
import hashlib
import io
import json
import re
import subprocess
import sys
import tarfile
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASELINE = Path(__file__).resolve().parent / "pypi_audit_baseline.json"
DEFAULT_LOCKS = ["requirements-dev.lock", "server/requirements.lock", "testbed/requirements.lock",
                 "ci/requirements/hw.lock", "ci/requirements/socketcan.lock", "ci/requirements/cyclonedx.lock", "ci/requirements/zizmor.lock"]
PLATFORMS = ["manylinux_2_28_x86_64", "manylinux_2_17_x86_64", "manylinux2014_x86_64", "manylinux1_x86_64"]
UA = {"User-Agent": "pypi-audit (reservoir-rtu-lab CI)"}

PATTERNS = {
    "exec_decode": rb"(exec|eval)\s*\(\s*(base64|zlib|marshal|codecs|bytes\.fromhex|__import__)",
    "import_obf": rb"__import__\(\s*['\"](base64|zlib|marshal|socket|subprocess)['\"]\s*\)",
    "marshal_loads": rb"marshal\.loads",
    "shell_dl": rb"(\bcurl\s+-|\bwget\s+http|Invoke-WebRequest|powershell\s+-e|certutil\s+-urlcache|bitsadmin)",
    "exfil_host": rb"(pastebin\.com|discord(app)?\.com/api/webhooks|api\.telegram\.org|ngrok\.io|transfer\.sh|requestbin|webhook\.site|interact\.sh|burpcollaborator)",
    "secrets_read": rb"(\.ssh/id_|\.aws/credentials|\.npmrc|\.pypirc|Login Data|wallet\.dat|\.git-credentials)",
    "env_dump": rb"(json\.dumps|requests\.post|urlopen)\([^)]*os\.environ",
    "long_b64": rb"['\"][A-Za-z0-9+/=]{800,}['\"]",
}
PATTERNS = {k: re.compile(v, re.I) for k, v in PATTERNS.items()}
SCAN_EXT = (".py", ".pth", ".js", ".sh", ".bat", ".ps1")


def get(url: str, accept: str | None = None) -> bytes:
    h = dict(UA)
    if accept:
        h["Accept"] = accept
    for i in range(3):
        try:
            return urllib.request.urlopen(urllib.request.Request(url, headers=h), timeout=60).read()
        except urllib.error.HTTPError:
            raise
        except OSError:
            if i == 2:
                raise
            time.sleep(2 * (i + 1))
    raise RuntimeError("unreachable")


def project(wheel_name: str) -> tuple[str, str]:
    name, ver = wheel_name.split("-")[:2]
    return re.sub(r"[-_.]+", "-", name).lower(), ver


def download(locks: list[Path], dest: Path) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    plat = [a for p in PLATFORMS for a in ("--platform", p)]
    for lock in locks:
        cmd = [sys.executable, "-m", "pip", "download", "-q", "--disable-pip-version-check", "--no-deps", "--require-hashes",
               "--only-binary=:all:", *plat, "--python-version", "3.12", "--implementation", "cp", "-d", str(dest), "-r", str(lock)]
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode:
            sys.exit(f"받기 실패 ({lock}):\n{r.stderr[-1500:]}")


def rec_hash(data: bytes) -> str:
    return "sha256=" + base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()


def scan_wheel(whl: Path) -> dict:
    z = zipfile.ZipFile(whl)
    names = [n for n in z.namelist() if not n.endswith("/")]
    r = {"record_bad": [], "pth": [], "patterns": [], "native": 0, "files": len(names)}
    rec = next((n for n in names if n.endswith(".dist-info/RECORD")), None)
    recmap = {}
    if rec:
        for row in csv.reader(io.StringIO(z.read(rec).decode("utf-8", "replace"))):
            if len(row) >= 2 and row[1]:
                recmap[row[0]] = row[1]
    else:
        r["record_bad"].append("RECORD 없음")
    for n in names:
        data = z.read(n)
        if rec and n != rec and n not in recmap and not n.endswith(".dist-info/RECORD.jws"):
            r["record_bad"].append(f"{n} (RECORD 에 없음)")
        elif n in recmap and recmap[n] != rec_hash(data):
            r["record_bad"].append(f"{n} (해시 다름)")
        if n.endswith(".pth"):
            r["pth"].append({"file": n, "import": bool(re.search(rb"^\s*import\s", data, re.M))})
        if n.endswith((".so", ".pyd", ".dll", ".dylib")) or ".so." in n:
            r["native"] += 1
        if n.endswith(SCAN_EXT):
            for key, p in PATTERNS.items():
                for m in p.finditer(data):
                    line = data.count(b"\n", 0, m.start()) + 1
                    r["patterns"].append({"rule": key, "file": n, "line": line,
                                          "ctx": data[max(0, m.start() - 60): m.end() + 60].decode("utf-8", "replace").replace("\n", " | ")[:200]})
    return r


VERSION_FILE_LINE = re.compile(rb"^\s*(__commit_id__|commit_id)\s*=.*$", re.M)


def digest(name: str, data: bytes) -> str:
    """파일 해시. setuptools-scm 등이 빌드 때 만드는 _version.py 는 커밋 ID 줄만 휠과 sdist 가 다르다 - 그 줄만 빼고 비교한다
    (그 밖의 줄이 다르면 여전히 '다름'이다)."""
    if name.endswith("_version.py"):
        data = VERSION_FILE_LINE.sub(b"", data)
    return hashlib.sha256(data).hexdigest()


def sdist_diff(whl: Path) -> dict:
    proj, ver = project(whl.name)
    meta = json.loads(get(f"https://pypi.org/pypi/{proj}/{ver}/json"))
    sd = [u for u in meta["urls"] if u["packagetype"] == "sdist"]
    if not sd:
        return {"status": "sdist 없음"}
    data = get(sd[0]["url"])
    if hashlib.sha256(data).hexdigest() != sd[0]["digests"]["sha256"]:
        return {"status": "sdist 해시 불일치", "bad": True}
    src: dict[str, bytes] = {}
    if sd[0]["filename"].endswith((".tar.gz", ".tgz")):
        with tarfile.open(fileobj=io.BytesIO(data)) as t:
            for m in t.getmembers():
                if m.isfile() and m.name.endswith(".py"):
                    src.setdefault(m.name.split("/", 1)[-1], t.extractfile(m).read())
    else:
        with zipfile.ZipFile(io.BytesIO(data)) as zz:
            for n in zz.namelist():
                if n.endswith(".py"):
                    src.setdefault(n.split("/", 1)[-1], zz.read(n))
    hashes = {k: digest(k, v) for k, v in src.items()}
    missing, changed = [], []
    z = zipfile.ZipFile(whl)
    for n in z.namelist():
        if not n.endswith(".py") or ".dist-info/" in n:
            continue
        cands = [k for k in src if k == n or k.endswith("/" + n)]
        if not cands:
            missing.append(n)
        elif digest(n, z.read(n)) not in {hashes[c] for c in cands}:
            changed.append(n)
    return {"status": "같음" if not (missing or changed) else "다름", "missing": missing, "changed": changed}


def provenance(whl: Path) -> dict:
    proj, ver = project(whl.name)
    try:
        d = json.loads(get(f"https://pypi.org/integrity/{proj}/{ver}/{whl.name}/provenance", "application/vnd.pypi.integrity.v1+json"))
    except urllib.error.HTTPError as e:
        return {"repo": None, "http": e.code}
    pubs = [b.get("publisher", {}) for b in d.get("attestation_bundles", [])]
    p = pubs[0] if pubs else {}
    return {"repo": p.get("repository"), "kind": p.get("kind"), "workflow": p.get("workflow")}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("locks", nargs="*")
    ap.add_argument("--out", default="out/pypi-audit")
    ap.add_argument("--update-baseline", action="store_true", help="이번 결과의 발행 증명 · 허용 목록을 기준선으로 저장")
    a = ap.parse_args()
    locks = [Path(x) for x in (a.locks or [str(ROOT / p) for p in DEFAULT_LOCKS])]
    out = Path(a.out)
    wheels = out / "wheels"
    download(locks, wheels)
    base = json.loads(BASELINE.read_text(encoding="utf-8")) if BASELINE.exists() else {"provenance": {}, "sdist_allow": [], "pattern_allow": []}
    allow_sdist = set(base.get("sdist_allow", []))
    allow_pat = {tuple(x) for x in base.get("pattern_allow", [])}

    rows, blocks, review = [], [], []
    new_prov = {}
    for whl in sorted(wheels.glob("*.whl")):
        proj, ver = project(whl.name)
        s = scan_wheel(whl)
        pure = whl.name.endswith("-none-any.whl") and s["native"] == 0
        sd = sdist_diff(whl) if pure else {"status": "바이너리 (대조 안 함)"}
        pv = provenance(whl)
        new_prov[proj] = pv["repo"]
        row = {"package": proj, "version": ver, "wheel": whl.name, "files": s["files"], "native": s["native"],
               "record_bad": s["record_bad"], "pth": s["pth"], "sdist": sd, "provenance": pv,
               "patterns": [p for p in s["patterns"] if (proj, p["rule"], p["file"]) not in allow_pat],
               "patterns_allowed": sum((proj, p["rule"], p["file"]) in allow_pat for p in s["patterns"])}
        rows.append(row)
        if s["record_bad"]:
            blocks.append(f"{proj} {ver}: RECORD 불일치 {s['record_bad'][:3]}")
        if any(p["import"] for p in s["pth"]):
            blocks.append(f"{proj} {ver}: import 가 든 .pth {[p['file'] for p in s['pth']]}")
        if sd.get("bad"):
            blocks.append(f"{proj} {ver}: {sd['status']}")
        diff = [f for f in sd.get("missing", []) + sd.get("changed", []) if f"{proj}:{f}" not in allow_sdist]
        if diff:
            blocks.append(f"{proj} {ver}: 휠의 .py 가 sdist 와 다르거나 없음 {diff[:5]}")
        old = base.get("provenance", {}).get(proj)
        if old and pv["repo"] != old:
            blocks.append(f"{proj} {ver}: 발행 증명 변화 (기준선 {old} -> {pv['repo'] or '없음'})")
        if row["patterns"]:
            review.append(f"{proj} {ver}: 패턴 {len(row['patterns'])}건 " + ", ".join(sorted({p['rule'] for p in row['patterns']})))

    if a.update_baseline:
        base["provenance"] = {k: v for k, v in sorted(new_prov.items()) if v}
        base["pattern_allow"] = sorted({(r["package"], p["rule"], p["file"]) for r in rows for p in r["patterns"]} | allow_pat)
        BASELINE.write_text(json.dumps(base, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")

    summary = {"measured_at": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()), "locks": [str(p.relative_to(ROOT)) if p.is_absolute() and ROOT in p.parents else str(p) for p in locks],
               "packages": len(rows), "blocks": blocks, "review": review, "rows": rows}
    (out / "pypi_audit.json").write_text(json.dumps(summary, ensure_ascii=False, indent=1), encoding="utf-8")
    (out / "pypi_audit.md").write_text(report_md(summary), encoding="utf-8")
    print(report_md(summary))
    sys.exit(1 if blocks else 0)


def report_md(s: dict) -> str:
    rows = s["rows"]
    with_prov = sum(1 for r in rows if r["provenance"]["repo"])
    same = sum(1 for r in rows if r["sdist"]["status"] == "같음")
    pure = sum(1 for r in rows if r["sdist"]["status"] in ("같음", "다름"))
    L = [f"# PyPI 의존성 소스 감사 - {s['measured_at']}", "",
         f"- 잠금 파일 {len(s['locks'])}개 · 패키지 {s['packages']}개 (해시 고정 · 바이너리 전용으로 받음, 실행하지 않음)",
         f"- 판정: **{'차단 ' + str(len(s['blocks'])) + '건' if s['blocks'] else '차단 없음'}** · 검토 {len(s['review'])}건",
         f"- 순수 파이썬 휠 {pure}개 중 sdist 와 같음 {same}개 · 발행 증명 있음 {with_prov}/{len(rows)}", ""]
    if s["blocks"]:
        L += ["## 차단", ""] + [f"- {b}" for b in s["blocks"]] + [""]
    if s["review"]:
        L += ["## 검토 (패턴 - 오탐일 수 있음, 확인 뒤 `--update-baseline` 으로 허용 목록에)", ""] + [f"- {b}" for b in s["review"]] + [""]
        for r in rows:
            for p in r["patterns"][:5]:
                L.append(f"  - `{r['package']}` {p['rule']} `{p['file']}:{p['line']}` - `{p['ctx'][:120].replace('`', '')}`")
        L.append("")
    L += ["## 패키지", "", "| 패키지 | 버전 | sdist 대조 | 발행 증명 | 네이티브 | 패턴(새/허용) |", "|---|---|---|---|---|---|"]
    for r in rows:
        pv = r["provenance"]["repo"] or "-"
        L.append(f"| {r['package']} | {r['version']} | {r['sdist']['status']} | {pv} | {r['native']} | {len(r['patterns'])}/{r['patterns_allowed']} |")
    L += ["", "못 보는 것: 컴파일된 바이너리 안의 코드 · 런타임 동작 · sdist 자체의 악성 코드 (supply-chain/pypi_audit.py 머리말)."]
    return "\n".join(L) + "\n"


if __name__ == "__main__":
    main()
