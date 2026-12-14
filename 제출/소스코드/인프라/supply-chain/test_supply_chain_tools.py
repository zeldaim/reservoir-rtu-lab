"""공급망 보조 도구 시험 - PURL 검사 · 악성 패키지 사전 차단 · VEX · 스캐너 교차검증 · 재검증 비교. 합성 입력으로 판정을 확인한다."""
import datetime
import json

import pytest

import malicious_check
import purl_check
import rescan_diff
import scanner_crosscheck
import vex


# ── PURL ──
def test_purl_missing_library_fails_but_application_only_listed():
    sbom = {"components": [
        {"type": "library", "name": "starlette", "version": "1.10.0", "purl": "pkg:pypi/starlette@1.10.0"},
        {"type": "library", "name": "mystery", "version": "1"},                       # PURL 없음 → 실패
        {"type": "application", "name": "gosu"},                                        # 목록에만
        {"type": "file", "name": "a.py"},                                               # 대상 아님
    ]}
    r = purl_check.check(sbom)
    assert r["ok"] is False and r["missing"] == ["mystery 1"] and r["listed_without_purl"] == ["application: gosu"]
    assert r["by_type"] == {"pypi": 1}


def test_purl_invalid_format_and_version_warning():
    r = purl_check.check({"components": [{"type": "library", "name": "x", "version": "1", "purl": "pypi/x@1"}]})
    assert r["ok"] is False and r["invalid"]
    r = purl_check.check({"components": [{"type": "library", "name": "libc6", "version": "2.36-9+deb12u7", "purl": "pkg:deb/debian/libc6@2.36-9%2Bdeb12u7?arch=amd64"}]})
    assert r["ok"] is True and r["version_warnings"] == []        # %2B 는 풀어서 비교한다
    r = purl_check.check({"components": [{"type": "library", "name": "x", "version": "2", "purl": "pkg:pypi/x@1"}]})
    assert r["ok"] is True and r["version_warnings"]               # 버전이 다르면 경고만


def test_committed_server_sbom_has_purl_on_every_library():
    from pathlib import Path
    sbom = json.loads((Path(__file__).parent / "sbom-rtu-server-locked.cdx.json").read_text(encoding="utf-8"))
    assert purl_check.check(sbom)["ok"] is True                    # 커밋된 실제 SBOM 에 적용


# ── 악성 패키지 사전 차단 ──
def _db(tmp_path, entries):
    for i, e in enumerate(entries):
        (tmp_path / f"{i}.json").write_text(json.dumps(e), encoding="utf-8")
    return malicious_check.load_db(tmp_path)


def osv(name, versions=None, ranges=None, withdrawn=None, i="MAL-1"):
    aff = {"package": {"ecosystem": "PyPI", "name": name}}
    if versions:
        aff["versions"] = versions
    if ranges:
        aff["ranges"] = ranges
    doc = {"id": i, "affected": [aff]}
    if withdrawn:
        doc["withdrawn"] = withdrawn
    return doc


def test_parse_lock_handles_hashes_markers_and_normalization():
    text = "requests==2.33.0 \\\n    --hash=sha256:abc\nEvil_Pkg==1.0 ; python_version>'3'\n# c\n-r other.txt\nfoo[bar]==2\n"
    assert malicious_check.parse_lock(text) == [("requests", "2.33.0"), ("evil-pkg", "1.0"), ("foo", "2")]


def test_malicious_blocks_range_or_listed_version_but_only_notes_other_versions(tmp_path):
    db = _db(tmp_path, [osv("evil-all", ranges=[{"type": "ECOSYSTEM"}], i="MAL-A"), osv("evil-one", versions=["1.0"], i="MAL-B")])
    blocked, same = malicious_check.check([("evil-all", "9"), ("evil-one", "1.0"), ("evil-one", "2.0"), ("fine", "1")], db)
    assert [b[1] for b in blocked] == ["MAL-A", "MAL-B"]
    assert [s[0] for s in same] == ["evil-one==2.0"]


def test_withdrawn_entries_are_ignored(tmp_path):
    db = _db(tmp_path, [osv("was-flagged", ranges=[{"type": "ECOSYSTEM"}], withdrawn="2026-01-01T00:00:00Z")])
    assert malicious_check.check([("was-flagged", "1")], db)[0] == []


def test_empty_database_never_passes(tmp_path, capsys):
    lock = tmp_path / "r.lock"
    lock.write_text("requests==1\n")
    assert malicious_check.main([str(lock), "--db", str(tmp_path)]) == 2   # 데이터를 못 받았는데 통과시키면 안 된다


def test_main_exit_codes(tmp_path):
    (tmp_path / "db").mkdir()
    (tmp_path / "db" / "a.json").write_text(json.dumps(osv("evil", ranges=[{"type": "ECOSYSTEM"}])))
    bad, ok = tmp_path / "bad.lock", tmp_path / "ok.lock"
    bad.write_text("evil==1\n")
    ok.write_text("requests==1\n")
    assert malicious_check.main([str(bad), "--db", str(tmp_path / "db")]) == 1
    assert malicious_check.main([str(ok), "--db", str(tmp_path / "db")]) == 0


# ── VEX ──
def match(vid, name, purl, path, sev="High"):
    return {"vulnerability": {"id": vid, "severity": sev, "fix": {"state": "fixed", "versions": ["1.2"]}},
            "artifact": {"name": name, "version": "1.0", "purl": purl, "locations": [{"path": path}]}}


WAIVER = {"image": "rtu/postgres", "package": "stdlib", "path": "/usr/local/bin/gosu", "reason": "gosu 는 실행되지 않는다",
          "expires": "2099-01-01", "reviewed": "2026-12-07", "vex_justification": "vulnerable_code_not_in_execute_path"}


def test_vex_only_exports_waived_matches_with_their_justification():
    data = {"matches": [match("CVE-1", "stdlib", "pkg:golang/stdlib@1.24", "/usr/local/bin/gosu"),
                        match("CVE-2", "stdlib", "pkg:golang/stdlib@1.24", "/usr/bin/other")]}     # 위치가 다름 → 예외 아님
    doc = vex.build(data, [WAIVER], "pkg:oci/postgres", "t", "2026-12-10T00:00:00Z")
    assert doc["@context"] == "https://openvex.dev/ns/v0.2.0"
    assert [s["vulnerability"]["name"] for s in doc["statements"]] == ["CVE-1"]
    s = doc["statements"][0]
    assert s["status"] == "not_affected" and s["justification"] == "vulnerable_code_not_in_execute_path"
    # 패키지 PURL 자체를 제품으로 낸 형태(Trivy 가 SBOM 에서 적용하는 형태)와 이미지 제품 + 하위 구성요소 형태를 함께 낸다
    assert s["products"] == [{"@id": "pkg:golang/stdlib@1.24"},
                             {"@id": "pkg:oci/postgres", "subcomponents": [{"@id": "pkg:golang/stdlib@1.24"}]}]
    assert "2099-01-01" in s["impact_statement"]


def test_vex_refuses_waiver_without_justification():
    w = {k: v for k, v in WAIVER.items() if k != "vex_justification"}
    with pytest.raises(ValueError, match="vex_justification"):
        vex.build({"matches": [match("CVE-1", "stdlib", "pkg:golang/stdlib@1.24", "/usr/local/bin/gosu")]}, [w], "p", "a", "t")
    w["vex_justification"] = "because I said so"
    with pytest.raises(ValueError):
        vex.build({"matches": [match("CVE-1", "stdlib", "pkg:golang/stdlib@1.24", "/usr/local/bin/gosu")]}, [w], "p", "a", "t")


def test_vex_expired_waiver_is_not_exported():
    import gate
    expired = {**WAIVER, "expires": "2020-01-01"}
    assert gate.active_waivers([expired], "rtu/postgres", today=datetime.date(2026, 12, 10)) == []


def test_committed_waivers_all_carry_a_valid_justification():
    from pathlib import Path
    for w in json.loads((Path(__file__).parent / "waivers.json").read_text(encoding="utf-8")):
        assert w.get("vex_justification") in vex.JUSTIFICATIONS


# ── 스캐너 교차검증 ──
def gm(vid, name, ver, sev, state="fixed", related=()):
    return {"vulnerability": {"id": vid, "severity": sev, "fix": {"state": state}}, "artifact": {"name": name, "version": ver},
            "relatedVulnerabilities": [{"id": r} for r in related]}


def tv(vid, name, ver, sev, fixed="1.1"):
    return {"VulnerabilityID": vid, "PkgName": name, "InstalledVersion": ver, "Severity": sev, "FixedVersion": fixed}


def test_crosscheck_matches_by_alias_and_reports_one_sided_findings():
    grype = scanner_crosscheck._grype({"matches": [
        gm("GHSA-xxxx", "starlette", "0.41", "High", related=["CVE-2025-1"]),     # grype 는 GHSA, Trivy 는 CVE 로 보고
        gm("CVE-9", "openssl", "3.0", "Critical"),                                  # grype 만
    ]})
    trivy = scanner_crosscheck._trivy({"Results": [{"Vulnerabilities": [
        tv("CVE-2025-1", "starlette", "0.41", "MEDIUM"),                            # 같은 발견, 심각도만 다름
        tv("CVE-7", "zlib", "1.2", "HIGH"),                                         # Trivy 만
    ]}]})
    r = scanner_crosscheck.compare(grype, trivy)
    assert (len(r["both"]), len(r["only_grype"]), len(r["only_trivy"]), r["severity_differs"]) == (1, 1, 1, 1)


def test_crosscheck_strict_flags_fixable_high_seen_by_one_scanner(tmp_path):
    g, t = tmp_path / "g.json", tmp_path / "t.json"
    g.write_text(json.dumps({"matches": []}))
    t.write_text(json.dumps({"Results": [{"Vulnerabilities": [tv("CVE-7", "zlib", "1.2", "HIGH")]}]}))
    assert scanner_crosscheck.main([str(g), str(t)]) == 0                 # 보고만
    assert scanner_crosscheck.main([str(g), str(t), "--strict"]) == 1     # 게이트가 못 보는 조치 가능 취약점
    t.write_text(json.dumps({"Results": [{"Vulnerabilities": [tv("CVE-7", "zlib", "1.2", "HIGH", fixed="")]}]}))
    assert scanner_crosscheck.main([str(g), str(t), "--strict"]) == 0     # 수정 버전이 없으면 조치 불가 → 막지 않음


# ── 재검증 비교 ──
def test_rescan_diff_new_resolved_and_sbom_drift(tmp_path):
    old = {"matches": [match("CVE-1", "a", "p", "/x"), match("CVE-2", "b", "p", "/y")]}
    new = {"matches": [match("CVE-2", "b", "p", "/y"), match("CVE-3", "c", "p", "/z"), match("CVE-4", "d", "p", "/w", sev="Low")]}
    d = rescan_diff.diff(old, new)
    assert list(d["new"]) == [("CVE-3", "c", "1.0")] and d["resolved"] == [("CVE-1", "a", "1.0")]    # Low 는 대상 아님
    s = rescan_diff.sbom_diff({"components": [{"type": "library", "name": "x", "version": "1"}, {"type": "library", "name": "y", "version": "1"}]},
                              {"components": [{"type": "library", "name": "x", "version": "2"}, {"type": "library", "name": "z", "version": "1"}]})
    assert s["added"] == [("library", "z")] and s["removed"] == [("library", "y")] and s["changed"] == [(("library", "x"), "1", "2")]
    o, n = tmp_path / "o.json", tmp_path / "n.json"
    o.write_text(json.dumps(old))
    n.write_text(json.dumps(new))
    base = ["--old", str(o), "--new", str(n)]
    assert rescan_diff.main(base) == 0
    assert rescan_diff.main(base + ["--fail-on-new-fixable"]) == 1


# ── 코드 리뷰 반영 (fail-open 방지) ──
def test_lock_lines_that_cannot_be_read_fail_closed(tmp_path):
    pins, un = malicious_check.parse_lock_strict("good==1.0 \\n    --hash=sha256:a\n-r other.txt\n--index-url https://x\n# c\n-e .\nfoo @ https://x/y.whl\nbar>=1\n")
    assert pins == [("good", "1.0")] and un == ["-e .", "foo @ https://x/y.whl", "bar>=1"]
    (tmp_path / "db").mkdir()
    (tmp_path / "db" / "a.json").write_text(json.dumps(osv("evil", ranges=[{"type": "ECOSYSTEM"}])))
    for text in ("", "# only comments\n", "foo @ https://x/y.whl\n", "good==1\nbar>=1\n"):   # 0개 · 읽지 못한 줄이 있으면 통과시키지 않는다
        lock = tmp_path / "x.lock"
        lock.write_text(text)
        assert malicious_check.main([str(lock), "--db", str(tmp_path / "db")]) == 2, text


def test_unreadable_database_file_fails_closed(tmp_path):
    db = tmp_path / "db"
    db.mkdir()
    (db / "ok.json").write_text(json.dumps(osv("evil", ranges=[{"type": "ECOSYSTEM"}])))
    (db / "truncated.json").write_text('{"id": "MAL-9", "affected": [')       # 받다 만 파일
    lock = tmp_path / "r.lock"
    lock.write_text("requests==1\n")
    assert malicious_check.main([str(lock), "--db", str(db)]) == 2


def test_purl_empty_sbom_fails():
    assert purl_check.check({"components": []})["ok"] is False
    assert purl_check.check({"components": [{"type": "file", "name": "a.py"}]})["ok"] is False


def test_vex_requires_purl_and_skips_severities_the_gate_does_not_waive():
    import copy
    no_purl = match("CVE-1", "stdlib", "pkg:golang/stdlib@1.24", "/usr/local/bin/gosu")
    del no_purl["artifact"]["purl"]
    with pytest.raises(ValueError, match="PURL"):
        vex.build({"matches": [no_purl]}, [WAIVER], "p", "a", "t")           # 패키지로 좁힐 수 없으면 이미지 전체 면제가 되므로 거부
    low = copy.deepcopy(match("CVE-2", "stdlib", "pkg:golang/stdlib@1.24", "/usr/local/bin/gosu", sev="Medium"))
    assert vex.build({"matches": [low]}, [WAIVER], "p", "a", "t")["statements"] == []
    stmt = vex.build({"matches": [match("CVE-1", "stdlib", "pkg:golang/stdlib@1.24", "/usr/local/bin/gosu")]}, [WAIVER], "p", "a", "t")["statements"][0]
    assert "/usr/local/bin/gosu" in stmt["impact_statement"]                    # 위치는 문장에 남긴다


def test_rescan_diff_reports_fix_becoming_available(tmp_path):
    def m_(fixed):
        x = match("CVE-1", "a", "p", "/x")
        x["vulnerability"]["fix"] = {"state": "fixed" if fixed else "not-fixed", "versions": ["2.0"] if fixed else []}
        return x
    old, new = {"matches": [m_(False)]}, {"matches": [m_(True)]}
    d = rescan_diff.diff(old, new)
    assert d["new"] == {} and list(d["became_fixable"]) == [("CVE-1", "a", "1.0")]
    o, n = tmp_path / "o.json", tmp_path / "n.json"
    o.write_text(json.dumps(old))
    n.write_text(json.dumps(new))
    assert rescan_diff.main(["--old", str(o), "--new", str(n), "--fail-on-new-fixable"]) == 1


def test_crosscheck_normalizes_names_versions_and_dedupes():
    grype = scanner_crosscheck._grype({"matches": [
        gm("CVE-1", "Typing_Extensions", "4.1", "High"),
        gm("CVE-1", "Typing_Extensions", "4.1", "High"),                           # 위치만 다른 같은 발견
        gm("CVE-2", "stdlib", "go1.24.1", "High"),
    ]})
    trivy = scanner_crosscheck._trivy({"Results": [{"Vulnerabilities": [
        tv("CVE-1", "typing-extensions", "4.1", "HIGH"),
        tv("CVE-2", "stdlib", "v1.24.1", "HIGH"),
    ]}]})
    r = scanner_crosscheck.compare(grype, trivy)
    assert (len(r["both"]), len(r["only_grype"]), len(r["only_trivy"])) == (2, 0, 0)


# ── PyPI 소스 감사 (pypi_audit.py) - 합성 휠로 판정만 본다 (네트워크 없음) ──
import base64 as _b64
import hashlib as _hl
import zipfile as _zf

import pypi_audit


def _wheel(tmp_path, files: dict, record_override: dict | None = None, name="demo-1.0-py3-none-any.whl"):
    rec = []
    for n, d in files.items():
        h = "sha256=" + _b64.urlsafe_b64encode(_hl.sha256(d).digest()).rstrip(b"=").decode()
        rec.append(f"{n},{(record_override or {}).get(n, h)},{len(d)}")
    rec.append("demo-1.0.dist-info/RECORD,,")
    p = tmp_path / name
    with _zf.ZipFile(p, "w") as z:
        for n, d in files.items():
            z.writestr(n, d)
        z.writestr("demo-1.0.dist-info/RECORD", "\n".join(rec))
    return p


def test_audit_clean_wheel_has_no_findings(tmp_path):
    r = pypi_audit.scan_wheel(_wheel(tmp_path, {"demo/__init__.py": b"x = 1\n"}))
    assert r["record_bad"] == [] and r["pth"] == [] and r["patterns"] == []


def test_audit_record_hash_mismatch_and_unlisted_file(tmp_path):
    p = _wheel(tmp_path, {"demo/__init__.py": b"x = 1\n"}, {"demo/__init__.py": "sha256=AAAA"})
    with _zf.ZipFile(p, "a") as z:
        z.writestr("demo/extra.py", b"y = 2\n")                        # RECORD 에 없는 파일 (휠을 나중에 고친 흔적)
    bad = pypi_audit.scan_wheel(p)["record_bad"]
    assert any("해시 다름" in b for b in bad) and any("extra.py" in b for b in bad)


def test_audit_pth_with_import_is_flagged(tmp_path):
    r = pypi_audit.scan_wheel(_wheel(tmp_path, {"evil.pth": b"import os; os.system('id')\n", "ok.pth": b"some/path\n"}))
    assert {p["file"]: p["import"] for p in r["pth"]} == {"evil.pth": True, "ok.pth": False}


def test_audit_obfuscated_exec_and_exfil_patterns(tmp_path):
    code = b"import base64\nexec(base64.b64decode('cHJpbnQoMSk='))\nu = 'https://discord.com/api/webhooks/1/x'\n"
    rules = {p["rule"] for p in pypi_audit.scan_wheel(_wheel(tmp_path, {"demo/__init__.py": code}))["patterns"]}
    assert {"exec_decode", "exfil_host"} <= rules


def test_audit_version_file_ignores_only_commit_id_line():
    a = b"__version__ = '1.0'\n__commit_id__ = commit_id = None\n"
    b = b"__version__ = '1.0'\n__commit_id__ = commit_id = 'g316fbfaf2'\n"
    c = b"__version__ = '1.0'\n__commit_id__ = commit_id = None\nimport os\n"
    assert pypi_audit.digest("pkg/_version.py", a) == pypi_audit.digest("pkg/_version.py", b)
    assert pypi_audit.digest("pkg/_version.py", a) != pypi_audit.digest("pkg/_version.py", c)
    assert pypi_audit.digest("pkg/other.py", a) != pypi_audit.digest("pkg/other.py", b)    # 다른 파일은 그대로 비교
