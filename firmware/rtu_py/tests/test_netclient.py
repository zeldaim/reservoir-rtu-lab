"""전송 정책 시험 - 통신을 가짜로 바꿔 끼워서 상태별 처리(성공 / 거절 / 재시도 / 백오프)를 본다."""
import asyncio

import netclient


class Cfg:
    """시험용으로 시간을 짧게 줄인 설정."""
    NET_BATCH_MAX = 3
    NET_BACKOFF_MAX_MS = 30000
    NET_KEEPALIVE_MS = 150
    NET_COLLECT_MS = 40
    FAKE_NET_MS = 10


class Scripted:
    """미리 정한 상태 코드를 차례로 돌려주는 가짜 통신. 받은 묶음을 기록한다."""

    def __init__(self, statuses, ensure_ok=True):
        self.statuses, self.batches, self.pings, self.resyncs, self.ensure_ok = list(statuses), [], 0, 0, ensure_ok

    async def ensure(self): return self.ensure_ok
    async def keepalive(self): self.pings += 1
    async def resync_time(self): self.resyncs += 1

    async def post_events(self, batch):
        self.batches.append(list(batch))
        s = self.statuses.pop(0) if self.statuses else 200
        if isinstance(s, Exception):
            raise s
        return s


def run(coro_factory, seconds):
    async def main():
        task = asyncio.ensure_future(coro_factory())
        await asyncio.sleep(seconds)
        task.cancel()
    asyncio.run(main())


def setup(statuses, n_events, **kw):
    q, st, out = netclient.EventQueue(20), netclient.NetStats(), []
    for i in range(n_events):
        q.put((i, "FAIL", "e%d" % i))
    tr = Scripted(statuses, **kw)
    w = netclient.NetWorker(q, tr, st, out.append, Cfg)
    return q, st, out, tr, w


def test_batches_up_to_max_and_counts_sent():
    q, st, out, tr, w = setup([200, 200], 5)
    run(w.run, 0.6)
    assert [len(b) for b in tr.batches] == [3, 2] and st.sent == 5 and st.last_status == 200
    assert any("NET 보냄 3건" in l for l in out)


def test_rejected_batch_is_dropped_not_retried():
    q, st, out, tr, w = setup([403, 200], 4)
    run(w.run, 0.6)
    assert [len(b) for b in tr.batches] == [3, 1]          # 403 묶음은 버리고 다음 사건을 보냄
    assert st.sent == 1 and st.fail == 1 and any("NET 거절 status=403" in l for l in out)


def test_server_error_keeps_batch_and_retries_with_backoff():
    q, st, out, tr, w = setup([500, 503, 200], 2)
    run(w.run, 4.0)
    assert [len(b) for b in tr.batches] == [2, 2, 2] and st.sent == 2 and st.fail == 2   # 같은 묶음을 그대로 다시
    assert any("1초 뒤 다시" in l for l in out) and any("2초 뒤 다시" in l for l in out)  # 1초 -> 2초


def test_401_triggers_time_resync():
    q, st, out, tr, w = setup([401, 200], 1)
    run(w.run, 2.5)
    assert tr.resyncs == 1 and st.sent == 1


def test_exception_is_treated_as_connection_failure():
    q, st, out, tr, w = setup([OSError("boom"), 200], 1)
    run(w.run, 2.5)
    assert st.sent == 1 and st.fail == 1 and any("NET 예외 OSError" in l for l in out)


def test_not_ready_network_does_not_send_and_counts_fail():
    q, st, out, tr, w = setup([], 1, ensure_ok=False)
    run(w.run, 0.5)
    assert tr.batches == [] and st.fail >= 1 and len(q) == 0     # 묶음은 들고 있다 (큐에서는 꺼냄)


def test_idle_sends_keepalive():
    q, st, out, tr, w = setup([], 0)
    run(w.run, 0.5)
    assert tr.pings >= 2 and tr.batches == []


def test_queue_drops_when_full_and_get_times_out():
    q = netclient.EventQueue(2)
    assert q.put(1) and q.put(2) and not q.put(3)

    async def go():
        assert await q.get(10) == 1 and await q.get(10) == 2 and await q.get(30) is None
    asyncio.run(go())
