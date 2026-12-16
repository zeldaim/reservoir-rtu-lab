"""실제 연결 3단계 - 개인 계정 · 2단계 인증(TOTP) · 역할 · 섀도 모드 시험."""
import os
import sys
import time
from pathlib import Path

import pytest

os.environ["RTU_AUTOSTART"] = "0"
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from fastapi.testclient import TestClient  # noqa: E402

from app import accounts, pipeline  # noqa: E402
from app.main import create_app  # noqa: E402
from app.security import Device  # noqa: E402
from app.store import Store  # noqa: E402

CSRF = {"X-RTU-Console": "1"}
SECRET = accounts.new_totp_secret()
ACCTS = {
    "kim": {"name": "김운전", "user": "kim", "role": "operator", "sites": ["site-a"],
            "password_hash": accounts.hash_password("pw-kim"), "totp_secret": SECRET},
    "lee": {"name": "이조회", "user": "lee", "role": "viewer", "sites": ["site-a"], "password_hash": accounts.hash_password("pw-lee")},
}
DEVS = [Device("rtu-a1", "site-a", "tok-a1", b"s")]


def now_code(secret=SECRET, offset=0):
    return accounts.totp(secret, int(time.time() // accounts.STEP_S) + offset)


@pytest.fixture
def web(tmp_path):
    return TestClient(create_app(store=Store(tmp_path / "a.db"), devices={d.token: d for d in DEVS}, operators={},
                                 user_accounts=ACCTS), base_url="https://testserver")


def login(web, **body):
    return web.post("/api/v1/console/login", headers=CSRF, json=body)


# ── 단위: 비밀번호 · TOTP ──
def test_password_hash_roundtrip_and_salt():
    h1, h2 = accounts.hash_password("x"), accounts.hash_password("x")
    assert h1 != h2 and h1.startswith("scrypt:") and "$" not in h1                 # 소금이 달라 같은 비밀번호도 다른 해시
    assert accounts.check_password(h1, "x") and not accounts.check_password(h1, "y")
    assert not accounts.check_password(None, "x") and not accounts.check_password("garbage", "x")


def test_totp_rfc6238_vector():
    # RFC 6238 부록 B (SHA-1, 비밀 "12345678901234567890", T=59 → 94287082 의 끝 6자리)
    import base64
    sec = base64.b32encode(b"12345678901234567890").decode()
    assert accounts.totp(sec, 59 // 30) == "287082"
    assert accounts.totp_step(sec, "287082", now=59) == 1
    assert accounts.totp_step(sec, "287082", now=59 + 30 * 3) is None   # 세 칸 지나면 무효
    assert accounts.totp_step(sec, "12345", now=59) is None


def test_unknown_role_falls_back_to_viewer():
    assert accounts.role_of({}) == "operator"
    assert accounts.role_of({"role": "admni"}) == "viewer"       # 오타가 권한을 넓히지 않는다


# ── 로그인 ──
def test_account_login_needs_password_and_otp(web):
    assert login(web, user="kim", password="pw-kim").status_code == 401                  # 코드 없음
    assert login(web, user="kim", password="nope", otp=now_code()).status_code == 401     # 비밀번호 틀림
    assert login(web, user="ghost", password="pw-kim", otp=now_code()).status_code == 401
    r = login(web, user="kim", password="pw-kim", otp=now_code())
    assert r.status_code == 200 and r.json()["role"] == "operator"
    me = web.get("/api/v1/console/me").json()
    assert me["operator"] == "김운전" and me["role"] == "operator"


def test_otp_cannot_be_reused(web):
    code = now_code()
    assert login(web, user="kim", password="pw-kim", otp=code).status_code == 200
    web.cookies.clear()
    assert login(web, user="kim", password="pw-kim", otp=code).status_code == 401         # 훔쳐본 코드 재사용


def test_account_name_is_not_a_bearer_token(web):
    assert web.get("/api/v1/console/me", headers={"Authorization": "Bearer kim"}).status_code == 401


# ── 역할 ──
def test_viewer_reads_but_cannot_change(web):
    web.app.state.store.add_detection("site-a", {"kind": "K", "window": "w", "detail": "d"}, dedupe_s=0)
    cid = web.app.state.store.case_queue("site-a", 0)[0]["id"]
    assert login(web, user="lee", password="pw-lee").status_code == 200                   # 2단계 인증을 안 켠 계정
    assert web.get("/api/v1/console/me").json()["role"] == "viewer"
    assert web.get("/api/v1/console/cases").status_code == 200
    r = web.post(f"/api/v1/sites/site-a/cases/{cid}", headers=CSRF, json={"action": "ack"})
    assert r.status_code == 403 and r.json()["detail"] == "role"
    assert web.delete("/api/v1/sites/site-a/safe_mode", headers=CSRF).status_code == 403


def test_operator_case_log_records_person(web):
    web.app.state.store.add_detection("site-a", {"kind": "K", "window": "w", "detail": "d"}, dedupe_s=0)
    cid = web.app.state.store.case_queue("site-a", 0)[0]["id"]
    assert login(web, user="kim", password="pw-kim", otp=now_code()).status_code == 200
    r = web.post(f"/api/v1/sites/site-a/cases/{cid}", headers=CSRF, json={"action": "ack"})
    assert r.status_code == 200
    log = web.get(f"/api/v1/sites/site-a/cases/{cid}").json()
    assert "김운전" in str(log)                                                          # 공용 토큰이 아니라 그 사람 이름


# ── 섀도 모드 ──
def test_shadow_mode_records_but_does_not_act(tmp_path, monkeypatch):
    st = Store(tmp_path / "s.db")
    det = {"kind": "MODBUS_UNAUTH_WRITE", "src_ip": "10.9.9.9", "detail": "x", "window": "w"}
    monkeypatch.setenv("SHADOW_MODE", "1")
    assert pipeline.respond_to(st, "site-a", det, time.time()) == []
    rs = st.responses("site-a", 0)
    assert [r["action"] for r in rs] == ["SHADOW"] and "BLOCK_SOURCE" in rs[0]["detail"]
    assert st.active_blocks("site-a", time.time()) == []                                     # 실제 차단 없음
    monkeypatch.setenv("SHADOW_MODE", "0")
    assert pipeline.respond_to(st, "site-a", det, time.time())                           # 끄면 원래대로


# ── 보안 검토(12-17) 반영 ──
def test_account_locks_after_repeated_failures(web):
    for _ in range(accounts.LOCK_FAILS):
        assert login(web, user="lee", password="wrong").status_code == 401
    assert login(web, user="lee", password="pw-lee").status_code == 401            # 맞아도 잠김
    web.app.state.shared.session_del("fail:" + __import__("hashlib").sha256(b"lee").hexdigest())
    assert login(web, user="lee", password="pw-lee").status_code == 200


def test_password_change_ends_existing_sessions(tmp_path):
    acct = dict(ACCTS["lee"])
    c1 = TestClient(create_app(store=Store(tmp_path / "p.db"), operators={}, user_accounts={"lee": acct}), base_url="https://testserver")
    assert login(c1, user="lee", password="pw-lee").status_code == 200
    sid = c1.cookies.get("__Host-rtu_console")
    new = {**acct, "password_hash": accounts.hash_password("new-pw")}
    c2 = TestClient(create_app(store=Store(tmp_path / "p.db"), operators={}, user_accounts={"lee": new}, state=c1.app.state.shared),
                    base_url="https://testserver")
    c2.cookies.set("__Host-rtu_console", sid)
    assert c2.get("/api/v1/console/me").status_code == 401                          # 같은 세션 ID 라도 비밀번호가 바뀌면 끊김


def test_otp_claim_is_atomic():
    from app.shared_state import MemoryState
    s = MemoryState()
    assert s.session_claim("k", 90) is True and s.session_claim("k", 90) is False


def test_require_totp_drops_accounts_without_2fa(monkeypatch):
    monkeypatch.setenv("REQUIRE_TOTP", "1")
    assert set(accounts.load(list(ACCTS.values()))) == {"kim"}
