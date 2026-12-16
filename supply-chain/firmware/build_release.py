#!/usr/bin/env python3
"""펌웨어 공급망 도구 (3.23): 빌드 · SBOM · 서명 · 검증.   레포 루트에서 실행.

  python supply-chain/firmware/build_release.py keygen            서명 키 쌍 만들기 (개인키는 레포 밖, 공개키는 firmware/rtu_py/fw_pubkey.py)
  python supply-chain/firmware/build_release.py build --version 2 [--bundle dist/update]
                                                                  manifest(파일 해시) · SBOM(CycloneDX) 만들고 서명. --bundle 이면 장치용 update/ 폴더도 만든다
  python supply-chain/firmware/build_release.py verify [--version 2]
                                                                  서명(장치와 같은 순수 파이썬 검증기로) · 파일 해시를 소스 트리와 대조

서명 알고리즘: ECDSA P-256 + SHA-256 (장치에서 hashlib.sha256 만으로 검증 가능). 서명 대상 = manifest 파일의 바이트 그대로.
개인키: $FW_KEYDIR(기본 ~/.supply-chain-keys)/fw_signing.pem — **레포에 두지 않는다**. 비밀번호 없는 실습용 키다 (서버 공급망의 cosign 키와 같은 취급).
투명성 로그 없음: 서명이 "이 키로 서명됐고 바뀌지 않았다"만 증명하고 서명 시각은 증명하지 못한다.
"""
from __future__ import annotations

import argparse
import ast
import datetime
import hashlib
import json
import os
import re
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FW = ROOT / "firmware" / "rtu_py"
OUT = ROOT / "supply-chain" / "firmware"
KEYDIR = Path(os.environ.get("FW_KEYDIR", Path.home() / ".supply-chain-keys"))
KEY = KEYDIR / "fw_signing.pem"
sys.path.insert(0, str(FW))

# 업데이트로 바꿀 수 있는 파일 (updater.PROTECTED 에 있는 것 · 비밀값 · 시험은 뺀다)
UPDATABLE = ["main.py", "config.py", "compat.py", "logic.py", "sign.py", "netclient.py", "transport.py",
             "hal.py", "lcd1602.py", "ca_roots.py", "kwater_table.py"]      # kwater_table: 실제 정수장 수질 재생 표 (12-17)
BASELINE_ONLY = ["updater.py", "ecdsa_p256.py", "fw_pubkey.py"]       # 신뢰 기준 · 검증기: SBOM 에는 들어가지만 업데이트 묶음에는 못 들어간다
MICROPYTHON = "v1.28.0"                                               # Wokwi MicroPython 시리얼 배너에서 본 값 (firmware/rtu_py/README.md) - 장치에서 측정한 것이 아니라 시뮬레이터가 보여준 값
RUNTIME_NOTE = "Wokwi 시리얼 배너 (2026-11-29). 실제 보드의 버전은 별도 확인 필요"


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


# ── 키 ──
def keygen(force: bool) -> None:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    if KEY.exists() and not force:
        raise SystemExit(f"이미 있다: {KEY} (바꾸려면 --force. 키를 바꾸면 이미 배포된 장치는 새 서명을 못 믿는다 - 장치에 공개키를 다시 올려야 한다)")
    KEYDIR.mkdir(parents=True, exist_ok=True)
    priv = ec.generate_private_key(ec.SECP256R1())
    KEY.write_bytes(priv.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    nums = priv.public_key().public_numbers()
    (FW / "fw_pubkey.py").write_text(
        "# fw_pubkey.py - 펌웨어 서명 공개키 (신뢰 기준). 업데이트로 바꿀 수 없다 (updater.PROTECTED). 생성: supply-chain/firmware/build_release.py keygen\n"
        "# 공개 값이라 레포에 둔다. 개인키는 빌드 PC 의 레포 밖에만 있다.\n"
        f"PUBKEY = (0x{nums.x:064X}, 0x{nums.y:064X})\n", encoding="utf-8")
    (OUT / "fw_signing.pub.pem").write_bytes(priv.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    print(f"키 생성: 개인키 {KEY} (레포 밖) · 공개키 firmware/rtu_py/fw_pubkey.py, supply-chain/firmware/fw_signing.pub.pem")


def sign(message: bytes) -> bytes:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
    if not KEY.exists():
        raise SystemExit(f"서명 키가 없다: {KEY} - 먼저 keygen")
    priv = serialization.load_pem_private_key(KEY.read_bytes(), password=None)
    r, s = decode_dss_signature(priv.sign(message, ec.ECDSA(hashes.SHA256())))
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


# ── SBOM ──
def imports_of(path: Path) -> set[str]:
    out = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            out |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            out.add(node.module.split(".")[0])
    return out


def sbom_py(version: int, files: dict[str, bytes], built_at: str) -> dict:
    local = {Path(n).stem for n in files}
    builtin = sorted({m for n in files if n.endswith(".py") for m in imports_of(FW / n)} - local)
    comps = [{"type": "file", "bom-ref": f"file:{n}", "name": n, "hashes": [{"alg": "SHA-256", "content": sha256_hex(d)}],
              "properties": [{"name": "updatable", "value": str(n in UPDATABLE).lower()}]} for n, d in sorted(files.items())]
    comps.append({"type": "firmware", "bom-ref": "runtime:micropython", "name": "micropython", "version": MICROPYTHON,
                  "properties": [{"name": "version-evidence", "value": RUNTIME_NOTE}]})
    for m in builtin:     # MicroPython 에 내장된 모듈 - 별도 설치가 없고 버전은 런타임에 묶인다 (pip 의존성이 없다)
        comps.append({"type": "library", "bom-ref": f"builtin:{m}", "name": m, "version": MICROPYTHON,
                      "properties": [{"name": "provenance", "value": "MicroPython 내장 모듈 (펌웨어에 별도 설치 없음)"}]})
    return {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1, "metadata": {
        "timestamp": built_at, "tools": {"components": [{"type": "application", "name": "supply-chain/firmware/build_release.py"}]},
        "component": {"type": "firmware", "bom-ref": "app:rtu-py", "name": "rtu-py", "version": str(version)},
        "properties": [{"name": "scope", "value": "장치 펌웨어(MicroPython). 서버 컨테이너 SBOM 은 supply-chain/sbom-rtu-server-locked.cdx.json"},
                       {"name": "vulnerability-scan", "value": "하지 않음 - 파이썬 소스 + MicroPython 내장 모듈뿐이라 스캐너가 볼 패키지가 없다. 런타임(MicroPython) 취약점은 버전 공지를 따로 확인해야 한다"}]},
        "components": comps, "dependencies": [{"ref": "app:rtu-py", "dependsOn": [c["bom-ref"] for c in comps]}]}


def _cpp_versions() -> dict[str, str]:
    """firmware/rtu/libraries.versions.txt: 컴파일로 확인한 라이브러리 버전 {이름: 버전}. 없으면 비어 있다(= 버전 미고정)."""
    path = ROOT / "firmware" / "rtu" / "libraries.versions.txt"
    out: dict[str, str] = {}
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            kind, rest = line.split(" ", 1)
            name, _, ver = rest.rpartition(" ")
            out[name] = ver
    return out


CPP_SOURCES = ["rtu.ino", "sensor_guard.c", "sensor_guard.h", "safety_types.h", "kwater_table.h"]      # 스케치 폴더 안의 우리 소스 (sensor_guard · safety_types 는 embedded-security 의 복사본)
VERSION_EVIDENCE = "arduino-cli 1.6.0 · esp32 코어 3.2.0 으로 컴파일해 확인한 버전 (firmware/rtu/libraries.versions.txt, WSL 2026-12-03). Wokwi 가 실제로 받는 버전과 같다는 보장은 없다"


def sbom_cpp(built_at: str) -> dict:
    ver = _cpp_versions()
    libs = [l.strip() for l in (ROOT / "firmware" / "rtu" / "libraries.txt").read_text(encoding="utf-8").splitlines() if l.strip() and not l.startswith("#")]
    comps = []
    for n in CPP_SOURCES:
        data = (ROOT / "firmware" / "rtu" / n).read_bytes().replace(bytes([13, 10]), bytes([10]))      # CRLF -> LF 정규화 (Windows 사본과 리눅스 CI 가 같은 해시)
        comps.append({"type": "file", "bom-ref": f"file:{n}", "name": n, "hashes": [{"alg": "SHA-256", "content": sha256_hex(data)}]})
    for l in libs:
        pinned = l in ver
        props = [{"name": "pinned", "value": str(pinned).lower()}]
        props.append({"name": "version-evidence", "value": VERSION_EVIDENCE} if pinned else {"name": "note", "value": "libraries.versions.txt 에 버전이 없다 - 재현 불가"})
        comps.append({"type": "library", "bom-ref": f"lib:{l}", "name": l, "version": ver.get(l, "unspecified"), "properties": props})
    core = ver.get("arduino-esp32")
    comps.append({"type": "framework", "bom-ref": "core:arduino-esp32", "name": "arduino-esp32", "version": core or "unspecified",
                  "properties": [{"name": "pinned", "value": str(bool(core)).lower()},
                                 {"name": "version-evidence" if core else "note", "value": VERSION_EVIDENCE if core else "Wokwi 가 고르는 보드 패키지 버전 - 고정하지 못했다"}]})
    return {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1, "metadata": {
        "timestamp": built_at, "component": {"type": "firmware", "bom-ref": "app:rtu-cpp", "name": "rtu-cpp", "version": "unversioned"},
        "properties": [{"name": "scope", "value": "C++ 원형 펌웨어(+ C 센서 가드 복사본). 라이브러리 버전은 컴파일로 확인한 값이며 Wokwi 가 받는 버전과의 일치는 보장하지 않는다"}]},
        "components": comps, "dependencies": [{"ref": "app:rtu-cpp", "dependsOn": [c["bom-ref"] for c in comps]}]}


# ── 빌드 · 검증 ──
def build(version: int, bundle: str | None) -> None:
    built_at = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    files = {n: (FW / n).read_bytes() for n in UPDATABLE + BASELINE_ONLY}
    sbom = canonical(sbom_py(version, files, built_at))
    manifest = {"schema": 1, "product": "rtu-py", "version": version, "built_at": built_at,
                "runtime": f"micropython {MICROPYTHON} (declared)", "sbom_sha256": sha256_hex(sbom),
                "files": [{"path": n, "size": len(files[n]), "sha256": sha256_hex(files[n])} for n in UPDATABLE]}
    mbytes = canonical(manifest)
    sig = sign(mbytes)
    OUT.mkdir(parents=True, exist_ok=True)
    stem = OUT / f"rtu-py-v{version}"
    Path(f"{stem}.manifest.json").write_bytes(mbytes)
    Path(f"{stem}.manifest.sig").write_text(sig.hex() + "\n", encoding="ascii")
    Path(f"{stem}.sbom.cdx.json").write_bytes(sbom)
    (OUT / "rtu-cpp.sbom.cdx.json").write_bytes(canonical(sbom_cpp(built_at)))
    print(f"v{version}: 파일 {len(UPDATABLE)}개(업데이트 대상) + {len(BASELINE_ONLY)}개(기준 · 검증기) · manifest {sha256_hex(mbytes)[:16]}… · 서명 {len(sig)}바이트")
    if bundle:
        b = Path(bundle)
        if b.exists():
            shutil.rmtree(b)
        b.mkdir(parents=True)
        for n in UPDATABLE:
            (b / n).write_bytes(files[n])
        (b / "manifest.json").write_bytes(mbytes)
        (b / "manifest.sig").write_text(sig.hex() + "\n", encoding="ascii")
        print(f"장치용 묶음: {b} (장치의 update/ 폴더로 복사하면 다음 부팅에 확인 · 적용)")
    verify(version)


def verify(version: int | None) -> None:
    import ecdsa_p256
    import fw_pubkey
    mans = sorted(OUT.glob("rtu-py-v*.manifest.json"), key=lambda p: int(re.search(r"v(\d+)", p.name).group(1)))
    if not mans:
        raise SystemExit("manifest 없음 - 먼저 build")
    m_path = OUT / f"rtu-py-v{version}.manifest.json" if version else mans[-1]
    mbytes = m_path.read_bytes()
    sig = bytes.fromhex(m_path.with_suffix("").with_suffix(".manifest.sig").read_text().strip()) if False else bytes.fromhex(Path(str(m_path)[:-len(".manifest.json")] + ".manifest.sig").read_text().strip())
    ok_sig = ecdsa_p256.verify(fw_pubkey.PUBKEY, mbytes, sig)       # 장치에 들어가는 것과 같은 검증기
    m = json.loads(mbytes)
    bad = [f["path"] for f in m["files"] if sha256_hex((FW / f["path"]).read_bytes()) != f["sha256"]]
    sbom_path = Path(str(m_path)[:-len(".manifest.json")] + ".sbom.cdx.json")
    sbom_ok = sbom_path.exists() and sha256_hex(sbom_path.read_bytes()) == m["sbom_sha256"]
    print(f"[검증] v{m['version']}  서명(장치 검증기) {'OK' if ok_sig else 'FAIL'} · SBOM 해시 {'OK' if sbom_ok else 'FAIL'} · "
          f"소스 트리와 해시 {'일치' if not bad else '불일치 ' + ', '.join(bad) + ' (소스를 고쳤다면 새 버전을 build 해야 한다)'}")
    if not (ok_sig and sbom_ok and not bad):
        sys.exit(1)


def main() -> None:
    ap = argparse.ArgumentParser()
    sp = ap.add_subparsers(dest="cmd", required=True)
    k = sp.add_parser("keygen"); k.add_argument("--force", action="store_true")
    b = sp.add_parser("build"); b.add_argument("--version", type=int, required=True); b.add_argument("--bundle")
    v = sp.add_parser("verify"); v.add_argument("--version", type=int)
    a = ap.parse_args()
    if a.cmd == "keygen":
        keygen(a.force)
    elif a.cmd == "build":
        build(a.version, a.bundle)
    else:
        verify(a.version)


if __name__ == "__main__":
    main()
