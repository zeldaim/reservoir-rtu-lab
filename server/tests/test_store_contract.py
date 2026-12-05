"""저장소 계약 시험 — 어떤 구현이든(SQLite · PostgreSQL) 같은 동작을 해야 한다.

BACKENDS 에 구현을 추가하면 아래 시험이 전부 그 구현에도 돌아간다 (3단계: PgStore).
"""
import inspect
import os
import sys
import time

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from app.store import Store  # noqa: E402
from app.store_api import StoreAPI  # noqa: E402


def sqlite_store(tmp_path):
    return Store(tmp_path / "c.db")


BACKENDS = {"sqlite": sqlite_store}


@pytest.fixture(params=list(BACKENDS))
def st(request, tmp_path):
    return BACKENDS[request.param](tmp_path)


def test_implements_every_contract_method(st):
    for name, _ in inspect.getmembers(StoreAPI, inspect.isfunction):
        if not name.startswith("_"):
            assert callable(getattr(st, name)), name


def test_events_roundtrip_and_seq(st):
    assert st.last_seq() == {}
    assert st.add_events("s1", "d1", 5, [{"t": 1, "type": "BOOT", "detail": "x"}, {"t": 2, "type": "LOGIN_FAIL", "detail": "y"}]) == 2
    assert st.last_seq() == {"d1": 5}
    st.add_events("s1", "d1", 6, [{"t": 3, "type": "BOOT", "detail": "z"}])
    assert st.last_seq() == {"d1": 6}                          # 장치별 마지막 일련번호만 남는다
    got = st.events("s1", 0)
    assert [e["type"] for e in got] == ["BOOT", "LOGIN_FAIL", "BOOT"]
    assert st.events("other", 0) == []                         # 사이트가 다르면 안 보인다


def test_events_limit_keeps_newest(st):
    for i in range(1, 8):
        st.add_events("s1", "d1", i, [{"t": i, "type": "T", "detail": str(i)}])
    got = st.events("s1", 0, limit=3)
    assert [e["detail"] for e in got] == ["5", "6", "7"]       # 최근 limit 건, 시간 순서


def test_events_truncate_long_fields(st):
    st.add_events("s1", "d1", 1, [{"t": 1, "type": "T" * 40, "detail": "d" * 200}])
    e = st.events("s1", 0)[0]
    assert len(e["type"]) == 16 and len(e["detail"]) == 64


def test_detection_dedupe(st):
    det = {"kind": "K", "window": "w", "detail": "first"}
    assert st.add_detection("s1", det, dedupe_s=60) is True
    assert st.add_detection("s1", det, dedupe_s=60) is False   # 창 안의 같은 탐지는 남기지 않는다
    assert st.add_detection("s1", {**det, "window": "w2"}, dedupe_s=60) is True
    assert st.add_detection("s2", det, dedupe_s=60) is True    # 사이트가 다르면 별개
    assert st.add_detection("s1", det, dedupe_s=0) is True     # 0 이면 항상 남긴다
    got = st.detections("s1", 0)
    assert got[0]["kind"] == "K" and got[0]["detail"] == "first" and "created_at" in got[0]


def test_reports(st):
    assert st.latest_report("s1") is None
    st.save_report("s1", "rules", {"risk_level": "LOW", "lcd_line": "a"})
    st.save_report("s1", "ai", {"risk_level": "HIGH", "lcd_line": "b"})
    r = st.latest_report("s1")
    assert r["engine"] == "ai" and r["risk_level"] == "HIGH" and r["lcd_line"] == "b"
    assert st.latest_report("s2") is None


def test_blocks(st):
    now = time.time()
    st.add_block("s1", "1.2.3.4", now + 100, "r1")
    st.add_block("s1", "1.2.3.4", now + 50, "r2")              # 더 짧은 시각으로 덮어쓰지 않는다
    b = st.active_blocks("s1", now)
    assert len(b) == 1 and b[0]["ip"] == "1.2.3.4" and b[0]["until"] == pytest.approx(now + 100) and b[0]["reason"] == "r2"
    assert st.active_blocks("s1", now + 200) == []             # 만료
    assert st.remove_block("s1", "1.2.3.4") is True
    assert st.remove_block("s1", "1.2.3.4") is False


def test_safe_mode(st):
    now = time.time()
    assert st.safe_mode("s1", now) is None
    st.set_safe_mode("s1", now + 100, "a")
    st.set_safe_mode("s1", now + 10, "b")
    sm = st.safe_mode("s1", now)
    assert sm["until"] == pytest.approx(now + 100) and sm["reason"] == "b"
    assert st.safe_mode("s1", now + 200) is None
    assert st.clear_safe_mode("s1") is True
    assert st.clear_safe_mode("s1") is False


def test_responses(st):
    st.add_response("s1", "BLOCK", "1.2.3.4", "d1")
    st.add_response("s1", "UNBLOCK", "1.2.3.4", "d2")
    got = st.responses("s1", 0)
    assert [r["action"] for r in got] == ["BLOCK", "UNBLOCK"]
    assert st.responses("s2", 0) == []
