"""공유 상태 시험 — 워커를 늘려도 재전송 방어 · 레이트 리밋이 유지되는가 (문서 3.47 의 약점).

MemoryState 와 RedisState 가 같은 계약 시험을 받는다. Redis 가 없으면 Redis 쪽만 건너뛴다
(TEST_REDIS_URL, 기본 redis://127.0.0.1:6379/15 — 시험마다 임의 접두어를 써서 서로 섞이지 않는다).
"""
import os
import sys
import threading
import time
import uuid

import pytest

os.environ["RTU_AUTOSTART"] = "0"          # app.main 을 불러올 때 /data/rtu.db 를 열지 않게 (다른 시험 파일과 같은 설정)

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from app import ratelimit  # noqa: E402
from app.shared_state import MemoryState, RedisState  # noqa: E402

REDIS_URL = os.environ.get("TEST_REDIS_URL", "redis://127.0.0.1:6379/15")


def _redis_ok():
    if os.environ.get("REQUIRE_SERVICES"):      # CI: 서비스가 없으면 건너뛰지 말고 실패 (조용히 빠지는 것 방지)
        return True
    try:
        import redis
        redis.Redis.from_url(REDIS_URL, socket_timeout=1).ping()
        return True
    except Exception:
        return False


NEED_REDIS = pytest.mark.skipif(not _redis_ok(), reason="Redis 없음")


def make(kind):
    return MemoryState() if kind == "memory" else RedisState(REDIS_URL, prefix="t" + uuid.uuid4().hex[:8])


@pytest.fixture(params=["memory", pytest.param("redis", marks=NEED_REDIS)])
def state(request):
    return make(request.param)


def test_claim_only_forward(state):
    assert state.last_seq("d1") == 0
    assert state.claim_seq("d1", 5) is True
    assert state.claim_seq("d1", 5) is False          # 같은 번호 (재전송)
    assert state.claim_seq("d1", 4) is False          # 더 작은 번호
    assert state.claim_seq("d1", 6) is True
    assert state.last_seq("d1") == 6
    assert state.last_seq("d2") == 0                  # 장치별로 따로


def test_rollback_only_if_still_mine(state):
    state.claim_seq("d1", 5)
    state.claim_seq("d1", 6)
    state.rollback_seq("d1", 5, 4)                    # 이미 6 까지 올라갔으면 5 의 되돌리기는 무시
    assert state.last_seq("d1") == 6
    state.rollback_seq("d1", 6, 5)
    assert state.last_seq("d1") == 5
    assert state.claim_seq("d1", 6) is True           # 되돌린 번호로 재시도 가능


def test_rate_limit_window(state):
    now = 1000.0
    assert not any(state.rate_hit("1.1.1.1", now + i * 0.01) for i in range(ratelimit.MAX_HITS))
    assert state.rate_hit("1.1.1.1", now + 0.5) is True       # 한도 초과
    assert state.rate_hit("2.2.2.2", now + 0.5) is False      # 출발지별로 따로
    assert state.rate_hit("1.1.1.1", now + ratelimit.WINDOW_S + 1) is False   # 창이 지나면 풀린다


def test_concurrent_claim_exactly_one_wins(state):
    """같은 번호를 스레드 32개가 동시에 주장 → 정확히 하나만 True (원자성)."""
    wins, barrier = [], threading.Barrier(32)

    def go():
        barrier.wait()
        wins.append(state.claim_seq("dev", 100))

    ts = [threading.Thread(target=go) for _ in range(32)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert wins.count(True) == 1


@NEED_REDIS
def test_two_workers_share_state():
    """워커 A 가 받은 번호를 워커 B 도 안다 = 워커를 늘려도 재전송이 막힌다. 메모리 상태는 이게 안 된다."""
    prefix = "t" + uuid.uuid4().hex[:8]
    a, b = RedisState(REDIS_URL, prefix), RedisState(REDIS_URL, prefix)
    assert a.claim_seq("d1", 7) is True
    assert b.claim_seq("d1", 7) is False
    ma, mb = MemoryState(), MemoryState()                       # 대조: 워커마다 메모리면 둘 다 통과한다
    assert ma.claim_seq("d1", 7) is True and mb.claim_seq("d1", 7) is True


@NEED_REDIS
def test_seed_from_db_survives_redis_flush():
    prefix = "t" + uuid.uuid4().hex[:8]
    s = RedisState(REDIS_URL, prefix)
    s.seed({"d1": 9})
    assert s.claim_seq("d1", 9) is False and s.claim_seq("d1", 10) is True
    s.seed({"d1": 3})                                          # 더 작은 값으로는 내려가지 않는다
    assert s.last_seq("d1") == 10


# ── 종단 간: 서버(워커) 두 개에 같은 서명 요청을 보낸다 ──
def _two_servers(tmp_path, state_a, state_b):
    from fastapi.testclient import TestClient
    from app.main import create_app
    from app.security import Device
    from app.store import Store
    dev = Device("rtu-a1", "site-a", "tok-a1", b"secret-a1")
    mk = lambda st: TestClient(create_app(store=Store(tmp_path / "t.db"), devices={dev.token: dev}, operators={}, state=st))
    return mk(state_a), mk(state_b), dev


def _send(client, dev, seq):
    import json, time
    from app.security import sign
    body = json.dumps({"events": [{"t": 1, "type": "FAIL", "detail": "x"}]}).encode()
    ts = int(time.time())
    return client.post("/api/v1/sites/site-a/events", content=body, headers={
        "Authorization": f"Bearer {dev.token}", "X-Timestamp": str(ts), "X-Seq": str(seq),
        "X-Signature": sign(dev.secret, ts, seq, body)}).status_code


@NEED_REDIS
def test_replay_across_two_workers_blocked_with_redis(tmp_path):
    prefix = "t" + uuid.uuid4().hex[:8]
    a, b, dev = _two_servers(tmp_path, RedisState(REDIS_URL, prefix), RedisState(REDIS_URL, prefix))
    assert _send(a, dev, 1) == 200
    assert _send(b, dev, 1) == 409                    # 다른 워커로 같은 요청 재전송 → 막힘


def test_replay_across_two_workers_passes_with_memory_state(tmp_path):
    """대조(문제의 재현): 상태가 워커마다 메모리면 같은 요청이 두 번 통과한다 = 3.47 의 약점."""
    a, b, dev = _two_servers(tmp_path, MemoryState(), MemoryState())
    assert _send(a, dev, 1) == 200
    assert _send(b, dev, 1) == 200


@NEED_REDIS
def test_store_failure_rolls_back_seq(tmp_path):
    prefix = "t" + uuid.uuid4().hex[:8]
    st = RedisState(REDIS_URL, prefix)
    a, _, dev = _two_servers(tmp_path, st, st)
    orig = a.app.state.store.add_events
    a.app.state.store.add_events = lambda *x, **k: (_ for _ in ()).throw(RuntimeError("db down"))
    with pytest.raises(RuntimeError):                  # 서버는 500 으로 실패한다 (TestClient 는 예외를 그대로 던진다)
        _send(a, dev, 1)
    assert st.last_seq("rtu-a1") == 0                  # 저장 실패 → 번호가 소모되지 않았다
    a.app.state.store.add_events = orig
    assert _send(a, dev, 1) == 200                     # 같은 번호로 재시도 성공


@NEED_REDIS
def test_redis_wipe_does_not_reopen_replay_window():
    """Redis 가 비워져도(파드 재시작) 이미 받은 번호는 DB 기준으로 다시 채워져서 재전송이 막힌다."""
    prefix = "t" + uuid.uuid4().hex[:8]
    s = RedisState(REDIS_URL, prefix)
    db = {"d1": 7}
    s.source = lambda: dict(db)
    s.seed()
    assert s.claim_seq("d1", 7) is False                # 시작할 때 DB 로 채워짐
    assert s.claim_seq("d1", 8) is True
    db["d1"] = 8                                        # (저장소에는 8 까지 들어갔다)
    for k in s.r.scan_iter(match=f"{prefix}:*"):        # Redis 가 재시작해 비워진 상황
        s.r.delete(k)
    assert s.claim_seq("d1", 8) is False                # 비워진 직후에도 8 은 다시 통과하지 못한다
    assert s.claim_seq("d1", 9) is True
    for k in s.r.scan_iter(match=f"{prefix}:*"):
        s.r.delete(k)
    assert s.last_seq("d1") == 8                        # 읽기도 DB 기준으로 되살아난다


def test_console_session_roundtrip_and_expiry(state):
    assert state.session_get("k") is None
    state.session_put("k", "fp1", ttl_s=60)
    assert state.session_get("k") == "fp1"
    state.session_del("k")
    assert state.session_get("k") is None
    state.session_put("short", "fp2", ttl_s=1)
    time.sleep(1.3)
    assert state.session_get("short") is None                  # 만료되면 사라진다 (Redis 는 EX, 메모리는 시각 비교)


@NEED_REDIS
def test_console_session_shared_between_workers():
    prefix = "t" + uuid.uuid4().hex[:8]
    a, b = RedisState(REDIS_URL, prefix), RedisState(REDIS_URL, prefix)
    a.session_put("k", "fp", ttl_s=60)
    assert b.session_get("k") == "fp"                          # 워커 A 에서 로그인 → 워커 B 에서도 유효
    b.session_del("k")
    assert a.session_get("k") is None                          # 로그아웃도 모든 워커에 바로
