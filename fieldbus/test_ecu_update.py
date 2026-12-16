"""필드버스 4단계 시험: ECU 펌웨어 SBOM · 취약/구 버전 업데이트 거부 (S3). 서명 검증은 기존 장치 검증기로 확인한다."""
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "firmware" / "rtu_py"))

import ecdsa_p256  # noqa: E402  (장치에 들어가는 순수 파이썬 검증기)
import fw_pubkey  # noqa: E402

from fieldbus import ecu_update as eu  # noqa: E402

SBOM_DIR = ROOT / "supply-chain" / "firmware"
ADV = eu.load_advisories()


def _bundle(version=3, deps=None, tamper_sbom=False):
    sbom = eu.ecu_sbom("1.0", deps if deps is not None else {"can-stack-lite": "1.2.0", "mini-hmac": "2.0.1"})
    manifest = json.dumps({"version": version, "sbom_sha256": hashlib.sha256(sbom).hexdigest()}, sort_keys=True).encode()
    return manifest, (sbom + b" " if tamper_sbom else sbom)


ALWAYS_OK = lambda m, s: True      # noqa: E731  (서명 단계는 따로 시험한다)
ALWAYS_BAD = lambda m, s: False    # noqa: E731


def test_version_parsing():
    assert eu.parse_version("1.2.3") == (1, 2, 3) and eu.parse_version("v2") == (2,)
    assert eu.parse_version("unspecified") is None and eu.parse_version("latest") is None


def test_clean_update_is_accepted():
    m, sbom = _bundle()
    assert eu.decide(m, b"", sbom, 2, ALWAYS_OK, ADV) == (True, [])


def test_vulnerable_component_is_rejected_with_advisory_id():
    m, sbom = _bundle(deps={"can-stack-lite": "1.1.9", "mini-hmac": "2.0.1"})
    ok, why = eu.decide(m, b"", sbom, 2, ALWAYS_OK, ADV)
    assert not ok and any("DEMO-2026-0001" in r and "can-stack-lite" in r for r in why)


def test_boundary_fixed_version_is_accepted_and_just_below_is_not():
    for v, expect in (("1.2.0", True), ("1.1.99", False), ("2.0.0", True), ("0.9", False)):
        m, sbom = _bundle(deps={"can-stack-lite": v, "mini-hmac": "2.0.1"})
        assert eu.decide(m, b"", sbom, 2, ALWAYS_OK, ADV)[0] is expect, v


def test_multiple_problems_are_all_reported():
    m, sbom = _bundle(version=1, deps={"can-stack-lite": "1.0", "mini-hmac": "1.9"})
    ok, why = eu.decide(m, b"", sbom, 2, ALWAYS_OK, ADV)
    assert not ok and len(why) == 3 and any("롤백" in r for r in why)


def test_rollback_to_same_or_older_version_is_rejected_even_when_clean():
    for ver in (1, 2):
        m, sbom = _bundle(version=ver)
        ok, why = eu.decide(m, b"", sbom, 2, ALWAYS_OK, ADV)
        assert not ok and "롤백" in why[0]


def test_unpinned_component_is_rejected_in_strict_mode_only():
    m, sbom = _bundle(deps={"can-stack-lite": "unspecified", "mini-hmac": "2.0.1"})
    ok, why = eu.decide(m, b"", sbom, 2, ALWAYS_OK, ADV)
    assert not ok and any("미고정" in r for r in why)
    assert eu.decide(m, b"", sbom, 2, ALWAYS_OK, ADV, strict_unpinned=False)[0] is True


def test_bad_signature_short_circuits():
    m, sbom = _bundle()
    assert eu.decide(m, b"", sbom, 2, ALWAYS_BAD, ADV) == (False, ["서명 불일치"])


def test_sbom_swapped_after_signing_is_rejected():
    m, sbom = _bundle(tamper_sbom=True)
    ok, why = eu.decide(m, b"", sbom, 2, ALWAYS_OK, ADV)
    assert not ok and "SBOM 해시" in why[-1]


def test_malformed_inputs_are_rejected_not_crashed():
    assert eu.decide(b"not json", b"", b"{}", 2, ALWAYS_OK, ADV)[0] is False
    m = json.dumps({"version": 3, "sbom_sha256": hashlib.sha256(b"x").hexdigest()}).encode()
    assert eu.decide(m, b"", b"x", 2, ALWAYS_OK, ADV)[0] is False                # SBOM 이 JSON 이 아니다


def test_real_device_verifier_accepts_signed_v3_manifest_and_rejects_tampering():
    """서명 검증이 가짜가 아님을 확인: 이미 서명된 rtu-py v3 manifest 를 장치 검증기로 (2026-12-03 키 교체 뒤의 릴리스)."""
    mbytes = (SBOM_DIR / "rtu-py-v3.manifest.json").read_bytes()
    sig = bytes.fromhex((SBOM_DIR / "rtu-py-v3.manifest.sig").read_text().strip())
    verify = lambda m, s: ecdsa_p256.verify(fw_pubkey.PUBKEY, m, s)    # noqa: E731
    assert verify(mbytes, sig) is True
    assert verify(mbytes.replace(b'"version":3', b'"version":9'), sig) is False
    sbom = (SBOM_DIR / "rtu-py-v3.sbom.cdx.json").read_bytes()
    ok, why = eu.decide(mbytes, sig, sbom, 2, verify, ADV, strict_unpinned=False)
    assert ok, why                                                      # 실제 서명된 v3 는 (v2 가 현재일 때) 규칙을 통과한다
    assert eu.decide(mbytes, sig, sbom, 3, verify, ADV)[0] is False     # 같은 버전 = 롤백 차단
    assert eu.decide(mbytes[:-1] + b" ", sig, sbom, 2, verify, ADV) == (False, ["서명 불일치"])


def test_cpp_sbom_is_now_pinned_to_the_versions_we_compiled_with():
    """예전에는 라이브러리 5개가 버전 미고정이라 게이트가 실패했다(진짜 발견). 컴파일로 확인한 버전을 기록해 해소했다 - 단 Wokwi 가 받는 버전과의 일치는 보장하지 않는다."""
    comps = json.loads((SBOM_DIR / "rtu-cpp.sbom.cdx.json").read_bytes())["components"]
    assert eu.unpinned(comps) == []
    libs = {c["name"]: c["version"] for c in comps if c["type"] in ("library", "framework")}
    assert libs["arduino-esp32"] == "3.2.0" and libs["ESP32Servo"] == "3.2.1" and libs["DHT sensor library"] == "1.4.7"
    ev = [p["value"] for c in comps if c["type"] in ("library", "framework") for p in c["properties"] if p["name"] == "version-evidence"]
    assert ev and all("보장은 없다" in e for e in ev)                  # 한계가 SBOM 에 같이 적혀 있다


def test_committed_cpp_sbom_matches_the_current_firmware_sources():
    """rtu.ino · sensor_guard 복사본이 바뀌었는데 SBOM 을 다시 만들지 않으면 실패한다 (supply-chain/firmware/build_release.py 의 sbom_cpp)."""
    comps = json.loads((SBOM_DIR / "rtu-cpp.sbom.cdx.json").read_bytes())["components"]
    files = {c["name"]: c["hashes"][0]["content"] for c in comps if c["type"] == "file"}
    assert set(files) == {"rtu.ino", "sensor_guard.c", "sensor_guard.h", "safety_types.h", "kwater_table.h"}
    for name, h in files.items():
        data = eu.lf((ROOT / "firmware" / "rtu" / name).read_bytes())
        assert hashlib.sha256(data).hexdigest() == h, f"{name} 이 SBOM 과 다르다 - SBOM 을 다시 만들 것"


def test_gate_passes_every_committed_firmware_sbom():
    for name in ("fieldbus-ecu", "rtu-py-v3", "rtu-cpp"):
        path = eu.ECU_SBOM if name == "fieldbus-ecu" else SBOM_DIR / f"{name}.sbom.cdx.json"
        assert eu.check_sbom(path) == [], name


def test_ecu_sbom_lists_every_ecu_source_with_matching_hash():
    comps = json.loads(eu.ecu_sbom("1.0", {}))["components"]
    assert {c["name"] for c in comps} == set(eu.ECU_FILES) | {"shared/" + n for n in eu.ECU_SHARED}
    for c in comps:
        path = ROOT / "firmware" / "rtu_py" / c["name"][len("shared/"):] if c["name"].startswith("shared/") else ROOT / "fieldbus" / c["name"]
        assert c["hashes"][0]["content"] == hashlib.sha256(eu.lf(path.read_bytes())).hexdigest()


def test_advisory_file_is_marked_as_demo_and_ids_are_unique():
    raw = json.loads((SBOM_DIR / "advisories.json").read_text(encoding="utf-8"))
    assert "DEMO" in raw["_note"] and all(a["id"].startswith("DEMO-") for a in raw["advisories"])
    assert len({a["id"] for a in raw["advisories"]}) == len(raw["advisories"])


# ── SBOM 관리: 저장소의 SBOM 이 소스와 맞는가 · 권고 대조 게이트 ──
def test_committed_ecu_sbom_matches_the_current_sources():
    """ECU 소스를 고쳤는데 SBOM 을 다시 만들지 않으면 실패한다: python -m fieldbus.ecu_update sbom"""
    expect = eu.ecu_sbom(eu.ECU_VERSION, {}, runtime=("cpython", "3.12"))
    have = eu.lf(eu.ECU_SBOM.read_bytes())
    assert have == expect, "ECU SBOM 이 소스와 다르다 - python -m fieldbus.ecu_update sbom 으로 다시 만들 것"


def test_ecu_sbom_is_deterministic_and_line_ending_independent():
    a = eu.ecu_sbom("1.0", {}, files={"x.py": b"a\nb\n"})
    b = eu.ecu_sbom("1.0", {}, files={"x.py": b"a\r\nb\r\n"})
    assert a == b and b"timestamp" not in a


def test_gate_cli_exit_codes(tmp_path, capsys):
    assert eu.main(["check", str(eu.ECU_SBOM)]) == 0
    bad = tmp_path / "bad.sbom.cdx.json"
    bad.write_text(json.dumps({"components": [{"type": "library", "name": "can-stack-lite", "version": "1.0.0"}]}))
    assert eu.main(["check", str(bad)]) == 1
    assert "DEMO-2026-0001" in capsys.readouterr().out


def test_latest_signed_release_matches_the_current_device_firmware_sources():
    """서명된 릴리스(manifest)가 지금 펌웨어 소스와 일치한다. 펌웨어를 고치고 재서명하지 않으면 실패한다.
    (2026-12-03 이전에는 이런 시험이 없어 11-30 의 펌웨어 변경 뒤 v2 서명이 소스와 어긋난 채로 며칠간 아무도 몰랐다.)
    줄바꿈은 LF 로 정규화해 Windows 작업 사본과 리눅스 CI 가 같은 결과가 나오게 한다."""
    mans = sorted(SBOM_DIR.glob("rtu-py-v*.manifest.json"), key=lambda p: int(p.name.split("-v")[1].split(".")[0]))      # 정규식 대신 문자열로 버전을 읽는다
    assert mans, "릴리스가 없다"
    m = json.loads(mans[-1].read_bytes())
    assert m["files"]
    for f in m["files"]:
        data = eu.lf((ROOT / "firmware" / "rtu_py" / f["path"]).read_bytes())
        assert hashlib.sha256(data).hexdigest() == f["sha256"], f"{f['path']} 가 서명된 릴리스 v{m['version']} 와 다르다 - python supply-chain/firmware/build_release.py build --version {m['version'] + 1}"
