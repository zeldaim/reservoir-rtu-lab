"""배포 게이트 시험 - 합성 스캔 결과로 판정을 확인하고, 커밋된 실제 스캔 결과에도 적용한다."""
import json
from pathlib import Path

import gate


def m(vid, sev, state, name="pkg", ver="1.0", fixed=None):
    return {"vulnerability": {"id": vid, "severity": sev, "fix": {"state": state, "versions": fixed or []}}, "artifact": {"name": name, "version": ver}}


def test_fixable_high_blocks_deployment():
    r = gate.decide({"matches": [m("CVE-A", "High", "fixed", "starlette", "0.41.3", ["0.47.2"])]})
    assert r["allow"] is False and r["blocking"][0]["fixed_in"] == ["0.47.2"]            # 조치할 수 있는 High -> 배포 차단


def test_unfixable_high_is_accepted_but_listed_and_strict_blocks_it():
    data = {"matches": [m("CVE-B", "High", "wont-fix", "ncurses"), m("CVE-C", "Medium", "fixed")]}
    r = gate.decide(data)
    assert r["allow"] is True and len(r["accepted_unfixable"]) == 1 and r["blocking"] == []   # 고칠 수 없는 건 막지 않고 남긴다 · Medium 은 대상 아님
    assert gate.decide(data, strict=True)["allow"] is False


def test_waiver_is_applied_and_still_reported():
    r = gate.decide({"matches": [m("CVE-D", "Critical", "fixed")]}, waive={"CVE-D"})
    assert r["allow"] is True and r["waived"][0]["id"] == "CVE-D"


def test_committed_server_scan_passes_default_and_fails_strict():
    p = Path(__file__).resolve().parent / "vulns-rtu-server-locked.json"
    data = json.load(open(p, encoding="utf-8"))
    assert gate.decide(data)["allow"] is True                        # 파이썬 의존성의 수정 가능한 High 는 0건 (3.11 에서 fastapi 를 올려 없앴다)
    assert gate.decide(data, strict=True)["allow"] is False          # 베이스 이미지의 수정 불가 High 가 있다 - 숨기지 않는다
