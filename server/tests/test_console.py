"""관제 화면 API 시험 — 여러 사이트 개요 · 사건 처리 · 사이트 권한."""
import os
import sys
import time
from pathlib import Path

import pytest

os.environ["RTU_AUTOSTART"] = "0"
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from fastapi.testclient import TestClient  # noqa: E402

from app.cases import CaseError, next_state  # noqa: E402
from app.main import create_app  # noqa: E402
from app.security import Device  # noqa: E402
from app.store import Store  # noqa: E402

DEVS = [Device("rtu-a1", "site-a", "tok-a1", b"s"), Device("rtu-b1", "site-b", "tok-b1", b"s")]
OPS = {"op-a": {"name": "운전원A", "token": "op-a", "sites": ["site-a"]},
       "op-ab": {"name": "관제B", "token": "op-ab", "sites": ["site-a", "site-b"]}}
H = {"A": {"Authorization": "Bearer op-a"}, "AB": {"Authorization": "Bearer op-ab"}}
CSRF = {"X-RTU-Console": "1"}


@pytest.fixture
def client(tmp_path):
    return TestClient(create_app(store=Store(tmp_path / "t.db"), devices={d.token: d for d in DEVS}, operators=OPS))


def det(client, site, detail="x"):
    client.app.state.store.add_detection(site, {"kind": "K", "window": detail, "detail": detail}, dedupe_s=0)
    return client.app.state.store.case_queue(site, 0)[0]["id"]


def test_overview_needs_operator(client):
    assert client.get("/api/v1/console/overview").status_code == 401
    assert client.get("/api/v1/console/overview", headers={"Authorization": "Bearer tok-a1"}).status_code == 401   # 장치 토큰은 운전원 아님


def test_overview_lists_only_own_sites(client):
    det(client, "site-b")
    client.app.state.store.add_events("site-a", "rtu-a1", 1, [{"t": 1, "type": "BOOT", "detail": ""}])
    a = client.get("/api/v1/console/overview", headers=H["A"]).json()
    assert [s["site_id"] for s in a["sites"]] == ["site-a"]
    assert a["sites"][0]["devices"] == [{"device_id": "rtu-a1", "last_seen": pytest.approx(time.time(), abs=60), "state": "ok"}]
    ab = client.get("/api/v1/console/overview", headers=H["AB"]).json()
    b = next(s for s in ab["sites"] if s["site_id"] == "site-b")
    assert b["devices"][0]["state"] == "never" and b["new_cases"] == 1 and b["open_cases"] == 1


def test_overview_marks_device_stale_after_four_missed_reports(client):
    st = client.app.state.store
    st.add_events("site-a", "rtu-a1", 1, [{"t": 1, "type": "LEVEL_TEL", "detail": ""}])
    with st.db:
        st.db.execute("UPDATE events SET received_at = received_at - 100")  # 100초 전 = 보고 3번 놓침 → 아직 정상
    o = client.get("/api/v1/console/overview", headers=H["A"]).json()
    assert o["stale_s"] == 120 and o["sites"][0]["devices"][0]["state"] == "ok"
    with st.db:
        st.db.execute("UPDATE events SET received_at = received_at - 30")   # 130초 전 → 끊김 의심
    assert client.get("/api/v1/console/overview", headers=H["A"]).json()["sites"][0]["devices"][0]["state"] == "stale"


def test_cases_merge_sites_and_filter(client):
    ia, ib = det(client, "site-a", "a"), det(client, "site-b", "b")
    rows = client.get("/api/v1/console/cases", headers=H["AB"]).json()["cases"]
    assert {r["site_id"] for r in rows} == {"site-a", "site-b"}
    assert [r["site_id"] for r in client.get("/api/v1/console/cases", headers=H["A"]).json()["cases"]] == ["site-a"]
    r = client.post(f"/api/v1/sites/site-b/cases/{ib}", headers=H["AB"], json={"action": "close", "resolution": "test"})
    assert r.status_code == 200 and r.json()["status"] == "closed"
    open_ = client.get("/api/v1/console/cases", headers=H["AB"]).json()["cases"]
    assert [x["id"] for x in open_] == [ia]                              # 기본은 열린 사건만
    assert len(client.get("/api/v1/console/cases?status=all", headers=H["AB"]).json()["cases"]) == 2
    assert client.get("/api/v1/console/cases?status=bogus", headers=H["AB"]).status_code == 400


def test_case_update_other_site_forbidden_and_recorded(client):
    ib = det(client, "site-b")
    r = client.post(f"/api/v1/sites/site-b/cases/{ib}", headers=H["A"], json={"action": "ack"})
    assert r.status_code == 403                                          # 운전원A 는 site-b 담당 아님
    kinds = [c["det"]["kind"] for c in client.app.state.store.case_queue("site-b", 0)]
    assert "CROSS_SITE_DENIED" in kinds                                  # 당한 사이트 쪽에 기록 (기존 BOLA 방어와 같은 길)


def test_case_id_from_other_site_is_404(client):
    ib = det(client, "site-b")
    assert client.post(f"/api/v1/sites/site-a/cases/{ib}", headers=H["AB"], json={"action": "ack"}).status_code == 404
    assert client.get(f"/api/v1/sites/site-a/cases/{ib}", headers=H["AB"]).status_code == 404


def test_case_rules_via_api(client):
    ia = det(client, "site-a")
    url = f"/api/v1/sites/site-a/cases/{ia}"
    assert client.post(url, headers=H["A"], json={"action": "close"}).status_code == 400            # 판정 없음
    assert client.post(url, headers=H["A"], json={"action": "nuke"}).status_code == 400
    assert client.post(url, headers=H["A"], content=b"not json").status_code == 400
    assert client.post(url, headers=H["A"], json={"action": "ack"}).status_code == 200
    assert client.post(url, headers=H["A"], json={"action": "ack"}).status_code == 409             # 두 번 확인
    assert client.post(url, headers=H["A"], json={"action": "note", "note": "x" * 501}).status_code == 400
    c = client.get(url, headers=H["A"]).json()
    assert c["case"]["status"] == "ack" and c["log"][0]["operator"] == "운전원A"


@pytest.mark.parametrize("cur,action,kw,want", [
    (None, "ack", {}, "ack"),
    (None, "close", {"resolution": "benign"}, "closed"),
    ({"status": "ack", "assignee": "A", "resolution": None}, "assign", {"assignee": "B"}, "ack"),
    ({"status": "closed", "assignee": "A", "resolution": "test"}, "reopen", {}, "ack"),
    ({"status": "closed", "assignee": "A", "resolution": "test"}, "note", {"note": "추가"}, "closed"),
])
def test_next_state_allowed(cur, action, kw, want):
    assert next_state(cur, action, "op", **kw)[0]["status"] == want


@pytest.mark.parametrize("cur,action,kw", [
    ({"status": "ack"}, "ack", {}),
    ({"status": "closed"}, "assign", {"assignee": "B"}),
    ({"status": "closed"}, "close", {"resolution": "test"}),
    (None, "reopen", {}),
    (None, "note", {}),
    (None, "assign", {"assignee": "  "}),
    (None, "close", {"resolution": "maybe"}),
])
def test_next_state_rejected(cur, action, kw):
    with pytest.raises(CaseError):
        next_state(cur, action, "op", **kw)


# ── 관제 화면 로그인 (세션 쿠키) ──
@pytest.fixture
def web(tmp_path):
    """https 로 부른다 — 세션 쿠키가 Secure 라서 http 로는 브라우저(그리고 httpx)가 다시 보내지 않는다."""
    return TestClient(create_app(store=Store(tmp_path / "w.db"), devices={d.token: d for d in DEVS}, operators=OPS),
                      base_url="https://testserver")




def test_login_sets_hardened_cookie(web):
    r = web.post("/api/v1/console/login", headers=CSRF, json={"token": "op-ab"})
    assert r.status_code == 200 and r.json()["operator"] == "관제B"
    sc = r.headers["set-cookie"].lower()
    assert sc.startswith("__host-rtu_console=") and "httponly" in sc and "secure" in sc and "samesite=strict" in sc and "path=/" in sc
    assert "op-ab" not in r.headers["set-cookie"]                         # 토큰 원문은 쿠키에 없다
    assert web.get("/api/v1/console/me").json()["sites"] == ["site-a", "site-b"]
    assert web.get("/api/v1/console/overview").status_code == 200


def test_login_wrong_token(web):
    assert web.post("/api/v1/console/login", headers=CSRF, json={"token": "nope"}).status_code == 401
    assert web.post("/api/v1/console/login", headers={**CSRF, "Content-Type": "application/json"}, content=b"{").status_code == 400
    assert web.get("/api/v1/console/me").status_code == 401


def test_login_is_rate_limited(web):
    codes = [web.post("/api/v1/console/login", json={"token": f"g{i}"}, headers={**CSRF, "X-Client-IP": "7.7.7.7"}).status_code for i in range(40)]
    assert 429 in codes and codes[0] == 401


def test_cookie_write_needs_csrf_header(web):
    web.post("/api/v1/console/login", headers=CSRF, json={"token": "op-a"})
    ia = det(web, "site-a")
    url = f"/api/v1/sites/site-a/cases/{ia}"
    assert web.post(url, json={"action": "ack"}).status_code == 403                 # 쿠키만 있고 전용 헤더 없음 = 다른 사이트가 만든 요청
    assert web.post(url, json={"action": "ack"}, headers=CSRF).status_code == 200
    assert web.delete("/api/v1/sites/site-a/safe_mode").status_code == 403         # 기존 운전원 API 도 같은 규칙
    assert web.delete("/api/v1/sites/site-a/safe_mode", headers=CSRF).status_code == 200


def test_cookie_session_keeps_site_scope(web):
    web.post("/api/v1/console/login", headers=CSRF, json={"token": "op-a"})
    assert web.get("/api/v1/sites/site-b/events").status_code == 403


def test_logout_kills_session_server_side(web):
    web.post("/api/v1/console/login", headers=CSRF, json={"token": "op-a"})
    sid = web.cookies.get("__Host-rtu_console")
    assert web.post("/api/v1/console/logout", headers=CSRF).status_code == 200
    web.cookies.set("__Host-rtu_console", sid, domain="testserver")              # 훔쳐 둔 쿠키를 다시 써도
    assert web.get("/api/v1/console/me").status_code == 401                        # 서버에서 지웠으니 안 된다


def test_forged_cookie_rejected(web):
    web.cookies.set("__Host-rtu_console", "made-up", domain="testserver")
    assert web.get("/api/v1/console/me").status_code == 401


def test_session_stores_hash_not_sid(web):
    web.post("/api/v1/console/login", headers=CSRF, json={"token": "op-a"})
    sid = web.cookies.get("__Host-rtu_console")
    sess = web.app.state.shared._sess
    assert sid not in sess and all("op-a" not in v[0] for v in sess.values())


def test_static_console_served_with_csp(web):
    r = web.get("/console/")
    assert r.status_code == 200 and "배수지 RTU 관제" in r.text
    csp = r.headers["content-security-policy"]
    assert "script-src 'self'" in csp and "unsafe-inline" not in csp and "frame-ancestors 'none'" in csp
    assert web.get("/console/app.js").headers["content-type"].startswith("text/javascript")
    assert web.get("/console/..%2Fmain.py").status_code == 404
    assert web.get("/console/main.py").status_code == 404
    assert web.get("/console", follow_redirects=False).status_code == 308


def test_console_js_never_uses_innerhtml():
    """탐지 내용은 공격자 문자열이다 — 화면 코드가 HTML 로 해석하는 길을 쓰지 않는지 소스에서 확인."""
    src = (Path(__file__).resolve().parents[1] / "app" / "console_static" / "app.js").read_text(encoding="utf-8")
    for bad in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"):
        assert bad not in src, bad


def test_console_routes_not_in_openapi(web):
    paths = web.app.openapi()["paths"]
    assert not any(p.startswith("/console") for p in paths)
    assert "/api/v1/console/overview" in paths


def test_console_routes_only_on_operator_role(tmp_path):
    app = create_app(store=Store(tmp_path / "i.db"), devices={d.token: d for d in DEVS}, operators=OPS, role="ingest")
    c = TestClient(app, base_url="https://testserver")
    assert c.get("/console/").status_code == 404 and c.post("/api/v1/console/login", headers=CSRF, json={"token": "op-a"}).status_code == 404


def test_login_and_logout_need_csrf_header(web):
    """다른 사이트의 text/plain 폼으로 공격자 세션 심기(로그인 CSRF) · 강제 로그아웃을 막는다."""
    assert web.post("/api/v1/console/login", json={"token": "op-a"}).status_code == 403              # 헤더 없음
    assert web.post("/api/v1/console/login", headers={**CSRF, "Content-Type": "text/plain"},
                    content=b'{"token":"op-a"}').status_code == 403                                      # 폼이 보낼 수 있는 형식
    assert web.post("/api/v1/console/login", headers=CSRF, json={"token": "op-a"}).status_code == 200
    assert web.post("/api/v1/console/logout").status_code == 403
    assert web.get("/api/v1/console/me").status_code == 200                                            # 세션 그대로


def test_open_cases_not_pushed_out_by_flood(client):
    """탐지를 대량으로 쏟아내도 처리 안 된 옛 사건이 '열린 사건'에서 빠지지 않는다 (12-16 보안 검토)."""
    st = client.app.state.store
    st.add_detection("site-a", {"kind": "REAL", "window": "real", "detail": "진짜 경보"}, dedupe_s=0)
    real = st.case_queue("site-a", 0)[0]["id"]
    for i in range(260):
        did = det(client, "site-a", f"noise{i}")
        st.update_case("site-a", did, "x", "close", resolution="test")
    st.db.execute("UPDATE detections SET created_at = created_at - 40 * 86400 WHERE id = ?", (real,)); st.db.commit()   # 창 밖으로 오래됨
    ids = [c["id"] for c in client.get("/api/v1/console/cases", headers=H["A"]).json()["cases"]]
    assert ids == [real]
    ov = client.get("/api/v1/console/overview", headers=H["A"]).json()["sites"][0]
    assert ov["open_cases"] == 1 and ov["new_cases"] == 1


# ── 판정 기반 규칙별 오탐률 ──
from app.cases import rule_quality, wilson  # noqa: E402


def test_wilson_interval():
    assert wilson(0, 0) is None
    lo, hi = wilson(0, 5)
    assert lo == 0 and 0.4 < hi < 0.5                  # 5건 중 0건이어도 위쪽은 40% 넘게 열려 있다
    lo, hi = wilson(50, 100)
    assert 0.40 < lo < 0.41 and 0.59 < hi < 0.60


def test_rule_quality_math():
    rows = [("A", "closed", "false_positive", 3), ("A", "closed", "true_positive", 1), ("A", "closed", "benign", 1),
            ("A", "closed", "test", 5), ("A", "new", None, 2), ("A", "ack", None, 1),
            ("B", "closed", "true_positive", 20), ("C", "new", None, 4)]
    q = {r["kind"]: r for r in rule_quality(rows)}
    a = q["A"]
    assert a["total"] == 13 and a["open"] == 3 and a["judged"] == 5 and a["test"] == 5
    assert a["fp_rate"] == 0.6 and a["noise_rate"] == 0.8                 # 시험은 분모에서 빠진다
    assert a["judged_ratio"] == 5 / 8 and a["small_sample"] is True
    assert q["B"]["fp_rate"] == 0 and q["B"]["small_sample"] is False
    assert q["C"]["fp_rate"] is None and q["C"]["fp_ci"] is None
    assert [r["kind"] for r in rule_quality(rows)] == ["A", "B", "C"]   # 오탐률 높은 순, 판정 없는 규칙은 뒤


def _judge(client, site, kind, resolutions):
    st = client.app.state.store
    for i, res in enumerate(resolutions):
        st.add_detection(site, {"kind": kind, "window": f"{kind}{i}{res}", "detail": ""}, dedupe_s=0)
        did = st.case_queue(site, 0, kind=kind)[0]["id"]
        if res:
            st.update_case(site, did, "op", "close", resolution=res)


def test_rule_quality_api_merges_own_sites_only(client):
    _judge(client, "site-a", "SHADOW_API_PROBE", ["false_positive", "true_positive", None])
    _judge(client, "site-b", "SHADOW_API_PROBE", ["false_positive"])
    a = client.get("/api/v1/console/rule_quality", headers=H["A"]).json()
    r = a["rules"][0]
    assert a["sites"] == ["site-a"] and (r["kind"], r["judged"], r["false_positive"], r["open"]) == ("SHADOW_API_PROBE", 2, 1, 1)
    ab = client.get("/api/v1/console/rule_quality", headers=H["AB"]).json()["rules"][0]
    assert (ab["judged"], ab["false_positive"]) == (3, 2)                 # 맡은 사이트 둘을 합친다
    only_b = client.get("/api/v1/console/rule_quality?site=site-b", headers=H["AB"]).json()["rules"][0]
    assert (only_b["judged"], only_b["false_positive"]) == (1, 1)


def test_rule_quality_other_site_forbidden(client):
    assert client.get("/api/v1/console/rule_quality?site=site-b", headers=H["A"]).status_code == 403
    assert client.get("/api/v1/console/rule_quality").status_code == 401


def test_cases_kind_filter(client):
    _judge(client, "site-a", "PORT_SCAN", [None, None])
    _judge(client, "site-a", "HONEYPOT_HIT", [None])
    rows = client.get("/api/v1/console/cases?kind=PORT_SCAN", headers=H["A"]).json()["cases"]
    assert len(rows) == 2 and {r["det"]["kind"] for r in rows} == {"PORT_SCAN"}
    assert len(client.get("/api/v1/console/cases?kind=PORT_SCAN&status=all", headers=H["A"]).json()["cases"]) == 2
    assert client.get("/api/v1/console/cases?kind=bad%20kind", headers=H["A"]).status_code == 400


def test_rule_quality_sorts_by_interval_lower_bound():
    """판정 4건 중 2건(50%)은 판정 15건 중 6건(40%)보다 불확실하다 - 아래 끝으로 정렬해 확실히 나쁜 규칙이 먼저."""
    rows = [("SMALL", "closed", "false_positive", 2), ("SMALL", "closed", "true_positive", 2),
            ("BIG", "closed", "false_positive", 6), ("BIG", "closed", "true_positive", 9)]
    assert [r["kind"] for r in rule_quality(rows)] == ["BIG", "SMALL"]


# ── 관제 앱: 점검 · 보고서 · 대시보드 플러그인 (hub.py) ──
import json as _json  # noqa: E402

from app import console as consolemod, hub  # noqa: E402


def _write(p, obj):
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(_json.dumps(obj, ensure_ascii=False), encoding="utf-8")


@pytest.fixture
def reports(tmp_path, monkeypatch):
    root = tmp_path / "rep"
    for day, st, passed, kev in (("2026-12-14", "green", 1000, 2), ("2026-12-16", "amber", 1041, 3)):
        _write(root / "daily" / day / "evidence.json", {"date": day, "items": [
            {"id": "E-CI-TESTS-PASSED", "source": "ci", "label": "통과한 시험 수", "value": str(passed)},
            {"id": "E-KERNEL-KEV-AFFECTED", "source": "ci", "label": "운영 커널 KEV", "value": str(kev)},
            {"id": "E-REPO-HEAD", "source": "repo", "label": "현재 커밋", "value": "abc" + day[-2:]}] +
            ([{"id": "M-SERVER", "source": "server", "missing": True, "why": "미설정"}] if day.endswith("16") else [])})
        _write(root / "daily" / day / "report.json", {"date": day, "status": st, "headline": f"{day} 상태",
               "reasons": [{"level": "amber", "why": "KEV", "evidence": ["E-KERNEL-KEV-AFFECTED"]}] if st == "amber" else [],
               "claims": [], "engine": "rules"})
    _write(root / "comprehensive" / "2026-12-07_2026-12-13.json", {"from": "2026-12-07", "to": "2026-12-13", "evidence": [], "claims": []})
    (root / "daily" / "not-a-date").mkdir()
    (tmp_path / "secret.json").write_text('{"leak": true}', encoding="utf-8")
    monkeypatch.setenv("CONSOLE_REPORT_DIR", str(root))
    return root


def test_reports_list_and_daily(client, reports):
    r = client.get("/api/v1/console/reports", headers=H["A"]).json()
    assert [d["date"] for d in r["daily"]] == ["2026-12-16", "2026-12-14"]        # 최신부터, 날짜 모양이 아닌 폴더는 뺀다
    assert r["daily"][0]["status"] == "amber" and r["comprehensive"][0]["name"] == "2026-12-07_2026-12-13"
    d = client.get("/api/v1/console/reports/daily/2026-12-16", headers=H["A"]).json()
    assert d["report"]["headline"] == "2026-12-16 상태" and len(d["evidence"]) == 4
    c = client.get("/api/v1/console/reports/comprehensive/2026-12-07_2026-12-13", headers=H["A"]).json()
    assert c["from"] == "2026-12-07"
    assert client.get("/api/v1/console/reports/daily/2026-01-01", headers=H["A"]).status_code == 404


@pytest.mark.parametrize("path", ["/api/v1/console/reports/daily/..%2F..%2Fsecret", "/api/v1/console/reports/daily/not-a-date",
                                  "/api/v1/console/reports/comprehensive/..%2Fsecret", "/api/v1/console/reports/comprehensive/x"])
def test_reports_path_traversal_rejected(client, reports, path):
    r = client.get(path, headers=H["A"])
    assert r.status_code == 404 and "leak" not in r.text


def test_report_symlink_out_of_root_not_read(reports, tmp_path):
    day = reports / "daily" / "2026-12-17"
    day.mkdir()
    try:
        (day / "report.json").symlink_to(tmp_path / "secret.json")
    except OSError:
        pytest.skip("심볼릭 링크를 만들 수 없는 환경")
    assert hub.daily(reports, "2026-12-17") is None                     # 폴더 밖을 가리키는 링크는 따라가지 않는다


def test_checks_latest_prev_history_and_flags(client, reports):
    c = client.get("/api/v1/console/checks", headers=H["A"]).json()
    assert c["latest"] == "2026-12-16" and c["status"] == "amber" and c["dates"] == ["2026-12-14", "2026-12-16"]
    by = {i["id"]: i for i in c["items"]}
    kev = by["E-KERNEL-KEV-AFFECTED"]
    assert (kev["value"], kev["prev"], kev["flagged"]) == ("3", "2", True)
    assert [h["value"] for h in kev["history"]] == ["2", "3"]
    assert by["M-SERVER"]["missing"] is True and by["M-SERVER"]["prev"] is None
    assert c["items"][0]["id"] == "E-KERNEL-KEV-AFFECTED"                 # 오늘 상태를 정한 항목이 맨 위


def test_reports_need_login_and_config(client, monkeypatch):
    assert client.get("/api/v1/console/reports").status_code == 401
    monkeypatch.delenv("CONSOLE_REPORT_DIR", raising=False)
    assert client.get("/api/v1/console/reports", headers=H["A"]).status_code == 404
    assert client.get("/api/v1/console/me", headers=H["A"]).json()["reports"] is False


def test_oversized_report_not_read(reports):
    big = reports / "daily" / "2026-12-16" / "report.json"
    big.write_text('{"x": "' + "a" * (hub.MAX_JSON + 10) + '"}', encoding="utf-8")
    assert hub.daily(reports, "2026-12-16")["report"] is None


def test_default_plugins_and_csp_frame_src(tmp_path, monkeypatch):
    monkeypatch.delenv("CONSOLE_PLUGINS", raising=False)
    c = TestClient(create_app(store=Store(tmp_path / "p.db"), devices={d.token: d for d in DEVS}, operators=OPS))
    ids = [p["id"] for p in c.get("/api/v1/console/me", headers=H["A"]).json()["plugins"]]
    assert "grafana-plant" in ids and "scada-hmi" in ids
    csp = c.get("/console/").headers["content-security-policy"]
    for origin in ("http://127.0.0.1:3000", "http://127.0.0.1:8095", "http://127.0.0.1:8110", "http://127.0.0.1:8097", "http://127.0.0.1:9090"):
        assert origin in csp
    assert "frame-ancestors 'none'" in csp and "unsafe-inline" not in csp


def test_plugins_from_env_are_validated(tmp_path, monkeypatch):
    monkeypatch.setenv("CONSOLE_PLUGINS", _json.dumps([
        {"id": "ok", "name": "좋음", "url": "https://dash.example.test/d/x"},
        {"id": "js", "url": "javascript:alert(1)"},                         # 스크립트 주소
        {"id": "bad id!", "url": "https://a.test/"},
        {"id": "quote", "url": "https://a.test/'; script-src *"},            # CSP 문자열 끼워넣기
        {"id": "ok", "url": "https://dup.test/"},                            # 같은 id
        {"name": "no id"}]))
    ps = hub.plugins()
    assert [p["id"] for p in ps] == ["ok"] and hub.frame_origins(ps) == ["https://dash.example.test"]
    c = TestClient(create_app(store=Store(tmp_path / "q.db"), devices={d.token: d for d in DEVS}, operators=OPS))
    csp = c.get("/console/").headers["content-security-policy"]
    assert csp.endswith("frame-src https://dash.example.test") and "script-src 'self';" in csp


def test_no_plugins_means_frame_src_none(tmp_path, monkeypatch):
    monkeypatch.setenv("CONSOLE_PLUGINS", "[]")
    c = TestClient(create_app(store=Store(tmp_path / "r.db"), devices={d.token: d for d in DEVS}, operators=OPS))
    assert c.get("/console/").headers["content-security-policy"].endswith("frame-src 'none'")
    assert consolemod.csp([]).endswith("frame-src 'none'")



def test_checks_survive_malformed_files(client, reports):
    """모양이 틀린 보고서 파일 하나가 점검 화면 전체를 500 으로 만들지 않는다 (12-16 보안 검토)."""
    _write(reports / "daily" / "2026-12-15" / "evidence.json", {"items": None})
    _write(reports / "daily" / "2026-12-16" / "report.json", {"status": "amber", "reasons": ["문자열", {"evidence": "E-X"}, {"evidence": [1, "E-CI-TESTS-PASSED"]}]})
    _write(reports / "daily" / "2026-12-14" / "evidence.json", {"items": [{"id": ["list"]}, {"id": "E-CI-TESTS-PASSED", "source": 7, "value": "1"},
                                                                       {"id": "E-REPO-HEAD", "source": "repo", "value": "x"}]})
    r = client.get("/api/v1/console/checks", headers=H["A"])
    assert r.status_code == 200
    by = {i["id"]: i for i in r.json()["items"]}
    assert by["E-CI-TESTS-PASSED"]["flagged"] is True                    # 모양이 맞는 근거만 센다
    assert client.get("/api/v1/console/reports/daily/2026-12-15", headers=H["A"]).json()["evidence"] == []


def test_report_listing_is_capped(reports):
    for k in range(hub.MAX_DAYS + 5):
        (reports / "daily" / f"2025-{1 + k // 28:02d}-{1 + k % 28:02d}").mkdir(exist_ok=True)
    assert len(hub.list_reports(reports)["daily"]) == hub.MAX_DAYS
