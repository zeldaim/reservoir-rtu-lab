# netclient.py - 사건 전송 정책 (묶어 보내기 · 다시 시도 · 거절 처리) + 가짜 전송
#
# "어떻게 보낼지"(HTTPS 통신)는 transport.py 가 맡고, 여기서는 "무엇을 언제 어떻게 다시 보낼지"만 정한다.
# 그래서 통신 부분을 가짜로 바꿔 끼워 PC 에서 시험할 수 있다 (tests/test_netclient.py).
import config
from compat import sleep_ms, ticks_diff, ticks_ms


class EventQueue:
    """제어 쪽이 사건을 넣고 net 작업이 꺼내 가는 대기열. 가득 차면 기다리지 않고 버린다 (제어가 우선)."""

    def __init__(self, cap):
        self.cap = cap
        self.items = []

    def put(self, ev):
        if len(self.items) >= self.cap:
            return False
        self.items.append(ev)
        return True

    def __len__(self):
        return len(self.items)

    async def get(self, timeout_ms):
        """사건 하나를 꺼낸다. timeout_ms 동안 없으면 None. 기다리는 동안 다른 작업이 돈다."""
        start = ticks_ms()
        while True:
            if self.items:
                return self.items.pop(0)
            if ticks_diff(ticks_ms(), start) >= timeout_ms:
                return None
            await sleep_ms(20)


class NetStats:
    """STAT 줄에 나오는 전송 통계."""

    def __init__(self):
        self.sent = 0          # 서버가 받은 사건 수
        self.fail = 0          # 실패한 전송 시도 수
        self.last_ms = 0       # 마지막 전송에 걸린 시간 (연결 포함)
        self.last_status = 0   # 마지막 HTTP 상태 (음수 = 연결 실패)
        self.conn_new = 0      # 새로 맺은 연결 수 (재사용이 되면 거의 안 늘어난다)
        self.pings = 0         # 연결 유지 요청 성공 수


class FakeTransport:
    """비밀값(rtu_secrets.py)이 없을 때의 가짜 전송: 2초 걸리는 전송을 흉내 낸다.
    통신이 느려도 제어가 멈추지 않는지 시험하려는 용도다 (실제로는 아무데도 보내지 않는다)."""

    def __init__(self, cfg=config):
        self.c = cfg
        self.real = False

    async def ensure(self):
        return True

    async def post_events(self, batch):
        await sleep_ms(self.c.FAKE_NET_MS)
        return 200

    async def keepalive(self):
        pass

    async def resync_time(self):
        pass


class NetWorker:
    """net 작업 본체. 사건을 모아(최대 NET_BATCH_MAX 건) 서명해서 보내고, 결과에 따라 처리한다.

    상태별 처리 (서버 security.py 의 응답에 맞춘 것):
      200                       성공 - 묶음을 비운다
      400 403 409 413           다시 보내도 안 되는 거절(본문 · 사이트 · 번호) - 이 묶음을 버리고 기록한다. 사건은 장치 log 에 남아 있다
      401 429 5xx 연결 실패     묶음을 그대로 두고 점점 늦게 다시 보낸다 (1초 -> 2초 -> ... 최대 30초)
      401 은 시각이 틀렸을 수 있어서 시각도 다시 맞춘다
    """

    def __init__(self, queue, transport, stats, out=print, cfg=config):
        self.queue, self.transport, self.stats, self.out, self.c = queue, transport, stats, out, cfg

    async def run(self):
        c, stats = self.c, self.stats
        backoff = 1000
        batch = []
        while True:
            if not batch:                                    # 사건을 기다리다 오래 없으면 연결 유지 요청
                ev = await self.queue.get(c.NET_KEEPALIVE_MS)
                if ev is None:
                    await self.transport.keepalive()
                    continue
                batch.append(ev)
            while len(batch) < c.NET_BATCH_MAX:              # 짧게 더 기다려서 묶는다
                ev = await self.queue.get(c.NET_COLLECT_MS)
                if ev is None:
                    break
                batch.append(ev)

            if not await self.transport.ensure():            # Wi-Fi · 시각이 아직 안 됐다
                stats.fail += 1
                await sleep_ms(backoff)
                backoff = min(backoff * 2, c.NET_BACKOFF_MAX_MS)
                continue

            conn_before = stats.conn_new
            t0 = ticks_ms()
            try:
                status = await self.transport.post_events(batch)
            except Exception as e:                           # 통신 중 예외는 연결 실패로 취급
                self.out("NET 예외 %s: %s" % (type(e).__name__, e))
                status = -1
            stats.last_ms = ticks_diff(ticks_ms(), t0)
            stats.last_status = status

            if status == 200:
                stats.sent += len(batch)
                if getattr(self.transport, "real", True):
                    how = "새 연결" if stats.conn_new != conn_before else "연결 재사용"
                else:
                    how = "가짜 전송"                          # 비밀값이 없을 때: 실제로는 아무데도 보내지 않았다
                self.out("NET 보냄 %d건 status=200 %dms (%s)" % (len(batch), stats.last_ms, how))
                batch = []
                backoff = 1000
            elif status in (400, 403, 409, 413):
                stats.fail += 1
                self.out("NET 거절 status=%d - 이 묶음 %d건 버림 (장치 log 에는 있음)" % (status, len(batch)))
                batch = []
            else:
                stats.fail += 1
                self.out("NET 실패 status=%d %dms - %d초 뒤 다시 (%d건 대기)" % (
                    status, stats.last_ms, backoff // 1000, len(batch)))
                if status == 401:
                    await self.transport.resync_time()       # 시각이 틀렸을 수 있다
                await sleep_ms(backoff)
                backoff = min(backoff * 2, c.NET_BACKOFF_MAX_MS)
