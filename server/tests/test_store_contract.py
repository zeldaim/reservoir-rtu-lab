"""저장소 계약 시험 — 어떤 구현이든(SQLite · PostgreSQL) 같은 동작을 해야 한다.

BACKENDS 에 구현을 추가하면 아래 시험이 전부 그 구현에도 돌아간다 (3단계: PgStore).
"""
import inspect
import os
import sys
import time
import uuid

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from app.store import Store  # noqa: E402
from app.store_api import StoreAPI  # noqa: E402


PG_URL = os.environ.get("TEST_PG_URL", "postgresql://rtu:rtu-dev-only@127.0.0.1:5432/rtu_test")


def _pg_ok():
    if os.environ.get("REQUIRE_SERVICES"):      # CI: 서비스가 없으면 건너뛰지 말고 실패 (조용히 빠지는 것 방지)
        return True
    try:
        import psycopg
        psycopg.connect(PG_URL, connect_timeout=2).close()
        return True
    except Exception:
        return False


def sqlite_store(tmp_path):
    return Store(tmp_path / "c.db"), lambda: None


def pg_store(tmp_path):
    from app.store_pg import PgStore
    s = PgStore(PG_URL, schema="t" + uuid.uuid4().hex[:10])     # 시험마다 새 스키마 → 서로 섞이지 않는다
    return s, s.drop_schema


BACKENDS = {"sqlite": sqlite_store,
            "postgres": pg_store}


@pytest.fixture(params=["sqlite", pytest.param("postgres", marks=pytest.mark.skipif(not _pg_ok(), reason="PostgreSQL 없음"))])
def st(request, tmp_path):
    store, cleanup = BACKENDS[request.param](tmp_path)
    yield store
    cleanup()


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


@pytest.mark.skipif(not _pg_ok(), reason="PostgreSQL 없음")
def test_pg_reconnects_after_connection_is_killed():
    """DB 가 연결을 끊어도(파드 재시작 · 순간 단절) 다음 호출이 스스로 다시 연결해서 성공한다."""
    import psycopg
    from app.store_pg import PgStore
    s = PgStore(PG_URL, schema="t" + uuid.uuid4().hex[:10])
    try:
        s.add_events("s1", "d1", 1, [{"t": 1, "type": "T", "detail": "x"}])
        pid = s.conn.info.backend_pid
        with psycopg.connect(PG_URL, autocommit=True) as admin:
            admin.execute("SELECT pg_terminate_backend(%s)", (pid,))      # 서버가 이 연결을 죽인다
        s.add_events("s1", "d1", 2, [{"t": 2, "type": "T", "detail": "y"}])  # 끊긴 연결로 시도 → 재연결 → 성공
        assert s.last_seq() == {"d1": 2} and len(s.events("s1", 0)) == 2
    finally:
        s.drop_schema()


@pytest.mark.skipif(not _pg_ok(), reason="PostgreSQL 없음")
def test_pg_recreates_schema_when_database_was_wiped():
    """DB 가 비워진 채 다시 떠도(emptyDir 파드) 테이블이 다시 만들어진다."""
    import psycopg
    from app.store_pg import PgStore
    schema = "t" + uuid.uuid4().hex[:10]
    s = PgStore(PG_URL, schema=schema)
    try:
        s.add_events("s1", "d1", 1, [{"t": 1, "type": "T", "detail": "x"}])
        with psycopg.connect(PG_URL, autocommit=True) as admin:
            admin.execute(psycopg.sql.SQL("DROP SCHEMA {} CASCADE").format(psycopg.sql.Identifier(schema)))  # calling-ok: 시험 - 식별자 인용
            admin.execute("SELECT pg_terminate_backend(%s)", (s.conn.info.backend_pid,))
        assert s.last_seq() == {}                                         # 재연결 + 스키마 재생성, 데이터는 비어 있음
        s.add_events("s1", "d1", 5, [{"t": 1, "type": "T", "detail": "z"}])
        assert s.last_seq() == {"d1": 5}
    finally:
        s.drop_schema()


# ── PostgreSQL 만의 약속: 여러 워커가 동시에 같은 탐지를 넣어도 한 번만 남는다 (advisory lock) ──
@pytest.mark.skipif(not _pg_ok(), reason="PostgreSQL 없음")
def test_pg_concurrent_detection_dedupe_exactly_one():
    import threading
    from app.store_pg import PgStore
    schema = "t" + uuid.uuid4().hex[:10]
    s0 = PgStore(PG_URL, schema=schema)
    try:
        wins, barrier = [], threading.Barrier(16)

        def worker():                                         # 스레드마다 자기 연결 = 워커 하나
            barrier.wait()
            wins.append(s0.add_detection("s1", {"kind": "K", "window": "w", "detail": "d"}, dedupe_s=60))

        ts = [threading.Thread(target=worker) for _ in range(16)]
        [t.start() for t in ts]
        [t.join() for t in ts]
        assert wins.count(True) == 1 and len(s0.detections("s1", 0)) == 1
    finally:
        s0.drop_schema()


@pytest.mark.skipif(not _pg_ok(), reason="PostgreSQL 없음")
def test_pg_event_and_seq_are_one_transaction():
    """사건 삽입이 실패하면 일련번호도 올라가지 않는다 (반만 저장되지 않음)."""
    from app.store_pg import PgStore
    s = PgStore(PG_URL, schema="t" + uuid.uuid4().hex[:10])
    try:
        with pytest.raises(Exception):
            s.add_events("s1", "d1", 5, [{"t": "not-a-number", "type": "T", "detail": "x"}])    # device_t 는 BIGINT
        assert s.last_seq() == {} and s.events("s1", 0) == []
    finally:
        s.drop_schema()


# ── 관제 사건 처리 (cases.py) ──
def test_case_lifecycle(st):
    from app.cases import CaseError
    st.add_detection("s1", {"kind": "K", "window": "w", "status": 401, "detail": "a"}, dedupe_s=0)
    st.add_detection("s1", {"kind": "K", "window": "w", "detail": "b"}, dedupe_s=0)
    q = st.case_queue("s1", 0)
    assert [c["det"]["detail"] for c in q] == ["b", "a"]                  # 최신순
    assert all(c["case"]["status"] == "new" for c in q)
    assert q[1]["det"]["status"] == 401                                  # 탐지 본문의 같은 이름 키가 처리 상태에 덮이지 않는다
    did = q[1]["id"]
    assert st.update_case("s1", did, "A", "ack")["assignee"] == "A"     # 확인한 사람이 담당
    with pytest.raises(CaseError):
        st.update_case("s1", did, "B", "ack")                           # 이미 확인됨
    with pytest.raises(CaseError):
        st.update_case("s1", did, "A", "close")                         # 판정 없이 종결 안 됨
    r = st.update_case("s1", did, "A", "close", resolution="false_positive", note="점검 작업")
    assert r["status"] == "closed" and r["resolution"] == "false_positive"
    assert st.update_case("s1", did, "B", "reopen")["status"] == "ack"
    c = st.case("s1", did)
    assert [x["action"] for x in c["log"]] == ["ack", "close", "reopen"] and "점검 작업" in c["log"][1]["note"]
    assert c["case"]["resolution"] is None                               # 다시 열면 판정은 지운다


def test_case_is_site_scoped(st):
    st.add_detection("s1", {"kind": "K", "window": "w", "detail": "a"}, dedupe_s=0)
    did = st.case_queue("s1", 0)[0]["id"]
    assert st.case("s2", did) is None                                    # 다른 사이트 이름으로는 안 보이고
    assert st.update_case("s2", did, "X", "ack") is None                 # 못 바꾼다
    assert st.case_queue("s1", 0)[0]["case"]["status"] == "new"


def test_device_last_seen(st):
    assert st.device_last_seen("s1") == {}
    st.add_events("s1", "d1", 1, [{"t": 1, "type": "T", "detail": ""}])
    st.add_events("s1", "d2", 1, [{"t": 1, "type": "T", "detail": ""}])
    st.add_events("s2", "d9", 1, [{"t": 1, "type": "T", "detail": ""}])
    seen = st.device_last_seen("s1")
    assert set(seen) == {"d1", "d2"} and all(abs(v - time.time()) < 60 for v in seen.values())


def test_open_cases_and_counts_ignore_window(st):
    for i in range(5):
        st.add_detection("s1", {"kind": "K", "window": f"w{i}", "detail": str(i)}, dedupe_s=0)
    ids = [c["id"] for c in st.case_queue("s1", 0)]                      # 최신순 4,3,2,1,0
    st.update_case("s1", ids[0], "A", "close", resolution="test")
    st.update_case("s1", ids[1], "A", "ack")
    assert [c["id"] for c in st.open_cases("s1")] == ids[1:]             # 종결만 빠지고 최신순
    assert [c["id"] for c in st.open_cases("s1", limit=2)] == ids[1:3]
    assert st.case_counts("s1") == {"new": 3, "ack": 1, "closed": 1}
    assert st.case_counts("other") == {"new": 0, "ack": 0, "closed": 0}
    assert st.open_cases("other") == []


def test_verdict_stats_and_kind_filter(st):
    for k, n in (("A", 3), ("B", 2)):
        for i in range(n):
            st.add_detection("s1", {"kind": k, "window": f"{k}{i}", "detail": ""}, dedupe_s=0)
    st.add_detection("s2", {"kind": "A", "window": "x", "detail": ""}, dedupe_s=0)
    a_ids = [c["id"] for c in st.case_queue("s1", 0, kind="A")]
    assert len(a_ids) == 3 and len(st.case_queue("s1", 0, kind="B")) == 2 and st.case_queue("s1", 0, kind="Z") == []
    st.update_case("s1", a_ids[0], "op", "close", resolution="false_positive")
    st.update_case("s1", a_ids[1], "op", "close", resolution="true_positive")
    assert [c["id"] for c in st.open_cases("s1", kind="A")] == [a_ids[2]]
    assert len(st.open_cases("s1")) == 3                                  # kind 없으면 전부
    got = sorted(st.verdict_stats("s1", 0), key=lambda r: (r[0], r[1], r[2] or ""))
    assert got == [("A", "closed", "false_positive", 1), ("A", "closed", "true_positive", 1), ("A", "new", None, 1), ("B", "new", None, 2)]
    assert st.verdict_stats("s1", time.time() + 60) == []                 # 기간 밖
