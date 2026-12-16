"""API-BOM 생성기 (tools/apibom.py, 문서 3.50): 모든 라우트가 인증 분류를 갖고, 새 API · 좀비 · 시연용 경로를 잡는다."""
import os
import sys
from pathlib import Path

os.environ["RTU_AUTOSTART"] = "0"
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "server"))

import apibom  # noqa: E402


def test_every_route_in_code_is_classified_and_nothing_is_stale():
    assert apibom.classify(apibom.routes()) == []


def test_new_unclassified_route_fails_the_check():
    found = apibom.routes() + [("POST", "/api/v1/sites/{site_id}/debug")]
    assert any("분류 안 된 API" in p for p in apibom.classify(found))


def test_lab_only_bola_route_is_flagged_when_enabled():
    found = apibom.routes(vuln_bola=True)
    assert any("시연용 취약 경로" in p for p in apibom.classify(found))


def test_bom_is_cyclonedx_services_with_auth_on_every_api():
    bom = apibom.build(apibom.routes(), "0.1.0")
    assert bom["bomFormat"] == "CycloneDX" and bom["specVersion"] == "1.6"
    apis = bom["services"][0]["services"]
    assert len(apis) == len(apibom.AUTH)
    unauth = [s["name"] for s in apis if not s["authenticated"]]
    assert sorted(unauth) == ["GET /console", "GET /console/", "GET /console/{name}", "GET /healthz"]   # 인증 없음 = 살아 있음 + 정적 화면 파일(데이터 없음)뿐
    lowering = [s["name"] for s in apis if s["name"].startswith("DELETE")]
    assert all(dict((p["name"], p["value"]) for p in s["properties"])["rtu:auth"] == "operator"
               for s in apis if s["name"] in lowering)
