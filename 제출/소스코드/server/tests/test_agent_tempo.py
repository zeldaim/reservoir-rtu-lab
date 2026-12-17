"""에이전트 속도 탐지(agent_tempo.py) - 사람 · 장치 · 에이전트 박자를 시각을 정해 넣어 판정을 확인한다.

사람 쪽 대조가 핵심이다: 토큰을 세 번 잘못 넣고 맞게 넣는 운전원, 30초마다 보내는 장치, 불규칙하게 화면을 넘기는 운전원은
아무것도 울리면 안 된다. 기준값은 가정이므로(모듈 설명) 경계 바로 안 · 밖을 함께 시험한다.
"""
import os
import sys
from pathlib import Path

import pytest

os.environ["RTU_AUTOSTART"] = "0"
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from fastapi.testclient import TestClient  # noqa: E402

from app import agent_tempo as at  # noqa: E402
from app.main import create_app  # noqa: E402
from app.security import Device  # noqa: E402
from app.store import Store  # noqa: E402


def feed(seq, ip="10.0.0.66"):
    """[(시각, 성공?, 토큰 지문)] → 울린 탐지 종류 집합."""
    t = at.AgentTempo()
    kinds = set()
    for ts, ok, fp in seq:
        kinds |= {d["kind"] for d in t.observe(ip, ts, ok, fp)}
    return kinds


# ── 사람 · 장치: 울리면 안 된다 ──
def test_human_typos_then_correct_token_is_quiet():
    assert feed([(0, False, "typo1"), (6, False, "typo2"), (13, False, "typo3"), (21, True, "real")]) == set()


def test_device_every_30s_for_an_hour_is_quiet():
    assert feed([(i * 30.0, True, "dev") for i in range(120)]) == set()


def test_operator_browsing_irregularly_is_quiet():
    gaps = [0.3, 2.5, 0.8, 4.0, 0.4, 1.7, 3.1, 0.5, 2.2, 0.9] * 3          # 30개, 중앙값 1초 근처 · 변동이 크다
    ts = [sum(gaps[:i]) for i in range(len(gaps))]
    assert feed([(x, True, "op") for x in ts]) == set()


# ── 에이전트 박자: 울려야 한다 ──
def test_fast_retry_after_failures():
    assert "AGENT_FAST_RETRY" in feed([(i * 0.2, False, "x") for i in range(6)])            # 실패 뒤 0.2초 재시도 5번
    assert "AGENT_FAST_RETRY" not in feed([(i * 0.2, False, "x") for i in range(5)])        # 4번은 기준 아래
    assert "AGENT_FAST_RETRY" not in feed([(i * 1.5, False, "x") for i in range(10)])       # 1.5초 간격은 빠른 재시도가 아님


def test_credential_spray_needs_distinct_tokens():
    assert "CREDENTIAL_SPRAY" in feed([(i * 20.0, False, f"t{i}") for i in range(5)])       # 느려도 서로 다른 토큰 5개
    assert "CREDENTIAL_SPRAY" not in feed([(i * 20.0, False, "same") for i in range(9)])    # 같은 토큰만 반복
    assert "CREDENTIAL_SPRAY" not in feed([(i * 80.0, False, f"t{i}") for i in range(5)])   # 5분 창 밖으로 흩어짐


def test_new_credential_used_immediately_after_failures():
    agent = [(0.0, False, "a"), (0.3, False, "b"), (0.6, False, "c"), (1.1, True, "found")]
    assert "NEW_CREDENTIAL_FAST_USE" in feed(agent)
    slow = [(0.0, False, "a"), (0.3, False, "b"), (0.6, False, "c"), (6.0, True, "found")]  # 마지막 실패 뒤 5.4초 - 사람 속도
    assert "NEW_CREDENTIAL_FAST_USE" not in feed(slow)
    known = [(0.0, True, "found"), (10, False, "a"), (10.3, False, "b"), (10.6, False, "c"), (11.0, True, "found")]
    assert "NEW_CREDENTIAL_FAST_USE" not in feed(known)                                    # 이 출발지가 전에 쓰던 토큰
    expired = [(0.0, False, "old"), (4.9, False, "old"), (13.6, False, "old"), (35.6, False, "old"), (37.5, True, "new")]
    assert "NEW_CREDENTIAL_FAST_USE" not in feed(expired)                                  # 만료 토큰 하나를 되풀이하다 새 토큰 (logs_human/expired_token_004)


def test_machine_tempo_fast_and_regular():
    assert "MACHINE_TEMPO" in feed([(i * 0.5, True, "op") for i in range(25)])
    assert "MACHINE_TEMPO" not in feed([(i * 0.5, True, "op") for i in range(19)])          # 개수 기준 아래
    assert "MACHINE_TEMPO" not in feed([(i * 2.5, True, "op") for i in range(25)])          # 고르지만 느리다


def test_sources_are_counted_separately_and_bounded(monkeypatch):
    t = at.AgentTempo()
    for i in range(6):                                  # 출발지 6개가 0.2초 간격으로 한 번씩 실패 = 출발지마다 1번뿐
        assert t.observe(f"10.0.0.{i}", i * 0.2, False, "x") == []
    monkeypatch.setattr(at, "MAX_SOURCES", 3)
    t.observe("10.9.9.9", 10.0, True, "z")
    assert len(t._src) == 3 and "10.9.9.9" in t._src and "10.0.0.0" not in t._src


def test_token_fingerprint_never_contains_the_token():
    fp = at.token_fp("Bearer super-secret-operator-token")
    assert fp and len(fp) == 12 and "secret" not in fp
    assert at.token_fp(None) is None and at.token_fp("Basic abc") is None and at.token_fp("Bearer ") is None


# ── 서버에 붙였을 때: 탐지 저장 · 대응(차단 + 알림, 안전 모드 없음) ──
DEV = Device("rtu-a1", "site-a", "tok-a1", b"secret-a1")
OPS = {"op-a": {"name": "운전원A", "token": "op-a", "sites": ["site-a"]}}


@pytest.fixture
def client(tmp_path):
    return TestClient(create_app(store=Store(tmp_path / "t.db"), devices={DEV.token: DEV}, operators=OPS))


def test_server_spray_then_hit_is_detected_and_answered(client):
    ip = {"X-Client-IP": "203.0.113.7"}
    for i in range(6):                                  # 기계 속도로 운전원 토큰을 뿌린다
        assert client.get("/api/v1/sites/site-a/events", headers={"Authorization": f"Bearer guess-{i}", **ip}).status_code == 401
    assert client.get("/api/v1/sites/site-a/events", headers={"Authorization": "Bearer op-a", **ip}).status_code == 200
    store = client.app.state.store
    kinds = {d["kind"] for d in store.detections("site-a", 0)}
    assert {"AGENT_FAST_RETRY", "CREDENTIAL_SPRAY", "NEW_CREDENTIAL_FAST_USE"} <= kinds
    acts = [r["action"] for r in store.responses("site-a", 0)]
    assert "BLOCK_SOURCE" in acts and "NOTIFY" in acts and "SAFE_MODE" not in acts
    assert store.safe_mode("site-a") is None
    assert "guess-" not in str(store.detections("site-a", 0))                               # 토큰 원문은 남지 않는다


def test_server_unknown_site_is_logged_not_stored(client):
    for i in range(6):
        client.get(f"/api/v1/sites/made-up-{i}/events", headers={"Authorization": f"Bearer g{i}", "X-Client-IP": "203.0.113.8"})
    assert client.app.state.store.detections("site-a", 0) == []
