"""ECU 펌웨어 SBOM 과 업데이트 수락 판정 (S3) - 취약하거나 낡거나 고정되지 않은 구성요소가 든 업데이트를 거부한다.

기존 것을 재사용한다: 서명 검증기(firmware/rtu_py/ecdsa_p256.py + fw_pubkey.py), SBOM 형식(CycloneDX), 롤백 규칙(updater.verify_bundle 과 같은 `ver <= cur` 거부).
새로 한 것: SBOM 의 구성요소를 권고(advisories.json)와 대조해 취약 버전을 막는 규칙, 버전이 고정되지 않은 구성요소를 막는 규칙.

한계(숨기지 않는다):
  * 권고 파일의 항목은 **시험용(DEMO-)이다.** 실제 CVE 데이터베이스와 연결하지 않았다. 실제 운영이라면 OSV · NVD 같은 출처를 같은 형식으로 채워야 한다.
  * 구성요소 목록은 SBOM 이 정직하다는 가정 위에 있다. SBOM 해시는 manifest 에 묶여 서명되지만, 빌드 때 구성요소를 빠뜨리면 이 검사는 모른다.
  * ECU 번들(매니페스트) 서명 도구는 만들지 않았다 - 개인키가 필요한 build_release.py 확장은 하지 않았다. 판정 로직은 서명 검증 함수를 주입받아 시험한다
    (실제 검증기는 이미 서명된 rtu-py v2 manifest 로 시험했다).
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ADVISORIES = ROOT / "supply-chain" / "firmware" / "advisories.json"
ECU_SBOM = ROOT / "supply-chain" / "firmware" / "fieldbus-ecu.sbom.cdx.json"
ECU_VERSION = "1.0"
ECU_FILES = ["bus.py", "codec.py", "secoc.py", "safety.py", "ecu_sensor.py", "ecu_actuator.py", "electrical.py", "keys.py"]      # fieldbus/ 안 (secoc · safety 는 공유 구현을 불러오는 껍데기)
ECU_SHARED = ["ecu_secoc.py", "ecu_safety.py", "sign.py"]       # firmware/rtu_py/ 안: PC 와 장치가 같이 쓰는 실제 구현 (sign.py = HMAC 제공)


def ecu_source_files() -> dict[str, bytes]:
    """SBOM 에 넣을 소스 {이름: 바이트}. 공유 구현은 'shared/' 접두사로 구분한다."""
    files = {n: (ROOT / "fieldbus" / n).read_bytes() for n in ECU_FILES}
    files.update({"shared/" + n: (ROOT / "firmware" / "rtu_py" / n).read_bytes() for n in ECU_SHARED})
    return files


def parse_version(v: str) -> tuple[int, ...] | None:
    """'1.2.3' -> (1, 2, 3). 숫자로 읽을 수 없으면 None (= 버전이 고정되지 않았다: 'unspecified', 'latest' 등)."""
    try:
        return tuple(int(p) for p in str(v).lstrip("v").split("."))
    except ValueError:
        return None


def load_advisories(path: Path = ADVISORIES) -> list[dict]:
    return json.loads(path.read_text(encoding="utf-8"))["advisories"]


def find_vulnerable(components: list[dict], advisories: list[dict]) -> list[dict]:
    """[{component, version, advisory, severity}]. 권고의 fixed_in 보다 낮은 버전이면 취약."""
    hits = []
    for c in components:
        cv = parse_version(c.get("version", ""))
        for a in advisories:
            if a["component"] != c.get("name") or cv is None:
                continue
            if cv < parse_version(a["fixed_in"]):
                hits.append({"component": c["name"], "version": c["version"], "advisory": a["id"], "severity": a["severity"], "fixed_in": a["fixed_in"]})
    return hits


def unpinned(components: list[dict]) -> list[str]:
    """파일 구성요소를 뺀 라이브러리 · 런타임 중 버전이 숫자로 고정되지 않은 것."""
    return [c["name"] for c in components if c.get("type") != "file" and parse_version(c.get("version", "")) is None]


def lf(data: bytes) -> bytes:
    """줄바꿈을 LF 로 정규화한다 - Windows 작업 사본(CRLF)과 리눅스 CI(LF)에서 같은 해시가 나오게."""
    return data.replace(b"\r\n", b"\n")


def ecu_sbom(version: str, dependencies: dict[str, str], files: dict[str, bytes] | None = None, runtime: tuple[str, str] | None = None) -> bytes:
    """ECU 펌웨어 SBOM(CycloneDX). dependencies = {이름: 버전}. files 를 안 주면 fieldbus/ 의 ECU 소스를 읽는다. 시각 · 경로 같은 비결정 값은 넣지 않는다(같은 소스면 같은 SBOM)."""
    if files is None:
        files = ecu_source_files()
    comps = [{"type": "file", "bom-ref": f"file:{n}", "name": n, "hashes": [{"alg": "SHA-256", "content": hashlib.sha256(lf(d)).hexdigest()}]}
             for n, d in sorted(files.items())]
    if runtime:
        comps.append({"type": "framework", "bom-ref": f"runtime:{runtime[0]}", "name": runtime[0], "version": runtime[1],
                      "properties": [{"name": "version-evidence", "value": "선언값 (CI 의 setup-python 버전). 실제 ECU 칩의 런타임이 아니다 - 이 ECU 는 파이썬 모델이다"}]})
    comps += [{"type": "library", "bom-ref": f"lib:{n}", "name": n, "version": v} for n, v in sorted(dependencies.items())]
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
           "metadata": {"component": {"type": "firmware", "bom-ref": "app:ecu", "name": "fieldbus-ecu", "version": version}},
           "components": comps}
    return json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def decide(manifest_bytes: bytes, signature: bytes, sbom_bytes: bytes, current_version: int, verify_sig,
           advisories: list[dict] | None = None, strict_unpinned: bool = True) -> tuple[bool, list[str]]:
    """업데이트를 받아도 되는가. (허용 여부, 거부 사유 목록). 사유가 하나라도 있으면 거부.

    verify_sig(message: bytes, signature: bytes) -> bool 은 장치의 서명 검증기다 (예: ecdsa_p256.verify(PUBKEY, m, s)).
    """
    reasons: list[str] = []
    if not verify_sig(manifest_bytes, signature):
        return False, ["서명 불일치"]                      # 서명이 틀리면 내용은 더 보지 않는다
    try:
        m = json.loads(manifest_bytes)
        ver = int(m["version"])
    except (ValueError, KeyError, TypeError):
        return False, ["manifest 형식 오류"]
    if ver <= current_version:
        reasons.append(f"롤백 차단: v{ver} <= 현재 v{current_version}")
    if hashlib.sha256(sbom_bytes).hexdigest() != m.get("sbom_sha256"):
        return False, reasons + ["SBOM 해시가 manifest 와 다르다"]
    try:
        comps = json.loads(sbom_bytes)["components"]
    except (ValueError, KeyError):
        return False, reasons + ["SBOM 형식 오류"]
    for h in find_vulnerable(comps, advisories if advisories is not None else load_advisories()):
        reasons.append(f"취약 구성요소: {h['component']} {h['version']} ({h['advisory']}, {h['severity']}, {h['fixed_in']} 이상으로)")
    if strict_unpinned:
        reasons += [f"버전 미고정 구성요소: {n}" for n in unpinned(comps)]
    return not reasons, reasons


# ── 명령줄: SBOM 만들기 · 점검 ──
def write_ecu_sbom(path: Path = ECU_SBOM) -> bytes:
    data = ecu_sbom(ECU_VERSION, {}, runtime=("cpython", "3.12"))
    path.write_bytes(data)
    return data


def check_sbom(path: Path, strict_unpinned: bool = True) -> list[str]:
    """SBOM 의 구성요소를 권고와 대조한다. 문제 목록(비어 있으면 통과)."""
    comps = json.loads(path.read_bytes())["components"]
    probs = [f"취약 구성요소: {h['component']} {h['version']} ({h['advisory']}, {h['severity']}, {h['fixed_in']} 이상으로)" for h in find_vulnerable(comps, load_advisories())]
    if strict_unpinned:
        probs += [f"버전 미고정 구성요소: {n}" for n in unpinned(comps)]
    return probs


def main(argv: list[str]) -> int:
    """  python -m fieldbus.ecu_update sbom            ECU SBOM 을 supply-chain/firmware/ 에 쓴다
      python -m fieldbus.ecu_update check [경로...]  SBOM 들을 권고와 대조 (기본: 저장소의 SBOM 전부). 문제가 있으면 종료 코드 1"""
    cmd = argv[0] if argv else "check"
    if cmd == "sbom":
        write_ecu_sbom()
        print(f"쓴 파일: {ECU_SBOM.relative_to(ROOT)}")
        return 0
    paths = [Path(a) for a in argv[1:]] or sorted((ROOT / "supply-chain" / "firmware").glob("*.sbom.cdx.json"))
    bad = 0
    for p in paths:
        probs = check_sbom(p)
        print(f"{'FAIL' if probs else 'OK  '} {p.name}" + "".join(f"\n     - {x}" for x in probs))
        bad += bool(probs)
    return 1 if bad else 0


if __name__ == "__main__":
    import sys
    sys.exit(main(sys.argv[1:]))
