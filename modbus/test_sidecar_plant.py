"""사이드카에 붙인 정수장 관제 모니터 시험 (3.41): 사이드카가 RTU 에 직접 센서 레지스터를 읽어 모니터에 넣고, 지표로 점수를 내보낸다."""
import asyncio
import socket
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from sidecar import SidecarPolicy  # noqa: E402
from sidecar_proxy import SidecarProxy  # noqa: E402

REGS = list(range(100, 120))                                   # 가짜 RTU 가 돌려줄 입력 레지스터 20개


class StubMonitor:
    """PlantMonitor 의 겉모습만 가진 가짜 (numpy 없이 시험한다)."""
    thr, last_score, reports = 5.0, 0.0, 0

    def __init__(self):
        self.seen = []

    def observe(self, ir):
        self.seen.append(list(ir))
        self.last_score = 1.5 + len(self.seen)
        return False


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


async def rtu_handler(r, w):
    try:
        while True:
            head = await r.readexactly(7)
            tid, _pid, length, uid = struct.unpack(">HHHB", head)
            pdu = await r.readexactly(length - 1)
            fc, addr, qty = pdu[0], *struct.unpack(">HH", pdu[1:5])
            if fc == 4 and addr == 0 and qty == 20:
                body = struct.pack(">BB20H", 4, 40, *REGS)
            else:
                body = struct.pack(">BB", fc | 0x80, 2)
            w.write(struct.pack(">HHHB", tid, 0, len(body) + 1, uid) + body)
            await w.drain()
    except (asyncio.IncompleteReadError, ConnectionError):
        pass


def make_proxy(port):
    policy = SidecarPolicy({"roles": {"monitor": {"match": ["*"], "fc": [1, 3, 4]}}})
    return SidecarProxy(("127.0.0.1", port), policy, poll_level_enabled=False)


def test_poll_plant_feeds_the_monitor_with_the_rtu_registers_and_exports_the_score():
    async def run():
        port = free_port()
        up = await asyncio.start_server(rtu_handler, "127.0.0.1", port)
        proxy = make_proxy(port)
        mon = StubMonitor()
        proxy.set_plant_monitor(mon)
        task = asyncio.ensure_future(proxy.poll_plant(every=0.02))
        await asyncio.sleep(0.3)
        task.cancel()
        up.close()
        return proxy, mon
    proxy, mon = asyncio.run(run())
    assert len(mon.seen) >= 3 and mon.seen[0] == REGS                    # RTU 의 레지스터 20개가 그대로 모니터에 들어갔다
    text = proxy.metrics.render()
    assert "plant_monitor_score " in text and "plant_monitor_threshold 5.0" in text and "plant_monitor_reports_total 0" in text


def test_metrics_have_no_plant_lines_without_a_monitor():
    assert "plant_monitor" not in make_proxy(1).metrics.render()


def test_poll_plant_survives_an_rtu_that_answers_with_an_exception():
    async def run():
        async def bad(r, w):                                         # 항상 예외 응답
            try:
                while True:
                    head = await r.readexactly(7)
                    _tid, _p, length, uid = struct.unpack(">HHHB", head)
                    pdu = await r.readexactly(length - 1)
                    w.write(struct.pack(">HHHBBB", 2, 0, 3, uid, pdu[0] | 0x80, 2))
                    await w.drain()
            except (asyncio.IncompleteReadError, ConnectionError):
                pass
        port = free_port()
        up = await asyncio.start_server(bad, "127.0.0.1", port)
        proxy = make_proxy(port)
        mon = StubMonitor()
        proxy.set_plant_monitor(mon)
        task = asyncio.ensure_future(proxy.poll_plant(every=0.02))
        await asyncio.sleep(0.2)
        alive = not task.done()
        task.cancel()
        up.close()
        return alive, mon
    alive, mon = asyncio.run(run())
    assert alive and mon.seen == []
