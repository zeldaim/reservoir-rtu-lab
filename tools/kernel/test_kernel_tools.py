"""커널 분석 도구 시험 (문서 3.49) - 네트워크 없이 실제 레코드 구조를 줄인 픽스처로."""
import kev_kernel_check as k
import falco_summary as f

GIT = {"version": "27ce405039bfe6d3f4143415c638f56a3df77dca", "lessThan": "e7ea60184e1e88a3c9e437b3265cbb6439aa7e26",
       "status": "affected", "versionType": "git"}


def rec(*blocks):
    return {"containers": {"cna": {"affected": list(blocks)}}}


# CVE-2024-50302 구조: 앞 블록은 git 커밋 범위, 뒤 블록이 semver. 처음 버전은 커밋 해시를 버전으로 읽어 '영향 있음'으로 잘못 판정했다
CVE_2024_50302 = rec(
    {"product": "Linux", "defaultStatus": "unaffected",
     "versions": [GIT, {"version": "b2b6cadad699d44a8a5b2a60f3d960e00d6fb3b7", "status": "affected", "versionType": "git"},
                  {"version": "3.10.16", "lessThan": "3.11", "status": "affected", "versionType": "semver"}]},
    {"product": "Linux", "defaultStatus": "affected",
     "versions": [{"version": "3.12", "status": "affected"},
                  {"version": "0", "lessThan": "3.12", "status": "unaffected", "versionType": "semver"},
                  {"version": "6.11.8", "lessThanOrEqual": "6.11.*", "status": "unaffected", "versionType": "semver"},
                  {"version": "6.12", "lessThanOrEqual": "*", "status": "unaffected", "versionType": "original_commit_for_fix"}]})

# CVE-2026-53362 구조: 6.18 계열은 6.18.38 에서 수정
CVE_2026_53362 = rec(
    {"product": "Linux", "defaultStatus": "affected",
     "versions": [{"version": "6.0", "status": "affected"},
                  {"version": "0", "lessThan": "6.0", "status": "unaffected", "versionType": "semver"},
                  {"version": "6.18.38", "lessThanOrEqual": "6.18.*", "status": "unaffected", "versionType": "semver"},
                  {"version": "7.2", "lessThanOrEqual": "*", "status": "unaffected", "versionType": "original_commit_for_fix"}]})


def test_git_commit_ranges_are_not_read_as_versions():
    assert k.judge(CVE_2024_50302, "6.18.33")[0] == "not_affected"      # 메인라인 6.12 에서 수정


def test_stable_series_fix_after_this_kernel_means_affected():
    assert k.judge(CVE_2026_53362, "6.18.33")[0] == "affected"
    assert k.judge(CVE_2026_53362, "6.18.38")[0] == "not_affected"
    assert k.judge(CVE_2026_53362, "5.15.100")[0] == "not_affected"     # 취약 코드가 들어오기 전


def test_old_record_without_cna_versions_is_unknown_not_guessed():
    assert k.judge(rec({"product": "kernel", "versions": [{"version": "n/a", "status": "affected"}]}), "6.18.33")[0] == "unknown"


def test_nvd_ranges():
    nvd = {"vulnerabilities": [{"cve": {"configurations": [{"nodes": [{"cpeMatch": [
        {"vulnerable": True, "criteria": "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*", "versionStartIncluding": "5.8", "versionEndExcluding": "5.16.11"}]}]}]}}]}
    assert k.judge_nvd(nvd, "6.18.33")[0] == "not_affected"
    assert k.judge_nvd(nvd, "5.10.1")[0] == "affected"
    assert k.judge_nvd({"vulnerabilities": []}, "6.18.33")[0] == "unknown"


def test_falco_alerts_attach_to_the_step_window_and_survive_compose_rename():
    steps = [{"id": "A1", "desc": "x", "container": "rtu-api-1", "t": "2026-12-01T09:00:00Z", "ok": True},
             {"id": "A2", "desc": "y", "container": "rtu-api-1", "t": "2026-12-01T09:00:10Z", "ok": True}]
    alerts = [{"t": f.ts("2026-12-01T09:00:01Z"), "rule": "R1", "container": "rtu-api-1"},
              {"t": f.ts("2026-12-01T09:00:12Z"), "rule": "R2", "container": "bcc72e01eb44_rtu-api-1"},   # compose 재생성 때 붙는 이름
              {"t": f.ts("2026-12-01T09:00:12Z"), "rule": "R3", "container": "rtu-nginx-1"}]
    rows = f.attach(steps, alerts)
    assert rows[0]["falco"] == ["R1"] and rows[1]["falco"] == ["R2"]
