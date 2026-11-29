"""허니팟 시험 — 실제 TCP 소켓으로 접속해서 보고가 나가는지, 데이터를 읽거나 실행하지 않는지 확인한다."""
import asyncio
import socket

from honeypot import BANNERS, Honeypot


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def run(coro):
    return asyncio.run(coro)


def test_connection_is_reported_immediately_before_any_data_is_sent():
    async def body():
        seen = []
        hp = Honeypot(on_event=seen.append)
        port = free_port()
        task = asyncio.create_task(hp.serve("127.0.0.1", [port]))
        try:
            w = None
            for _ in range(50):                                        # 뜰 때까지
                try:
                    _, w = await asyncio.open_connection("127.0.0.1", port)
                    break
                except OSError:
                    await asyncio.sleep(0.05)
            await asyncio.sleep(0.1)
            assert seen == [{"type": "HP_HIT", "detail": f"port={port} ip=127.0.0.1"}]  # 데이터 보내기 전에 이미 보고됨
            w.close()
        finally:
            await hp.shutdown()
            task.cancel()
    run(body())


def test_each_port_reports_its_own_hit_and_sends_a_decoy_banner():
    async def body():
        seen = []
        hp = Honeypot(on_event=seen.append)
        ports = [free_port(), free_port()]
        task = asyncio.create_task(hp.serve("127.0.0.1", ports))
        try:
            await asyncio.sleep(0.2)
            for p in ports:
                r, w = await asyncio.open_connection("127.0.0.1", p)
                data = await r.read(100)
                assert data == BANNERS.get(p, b"\r\n")                  # 알 수 없는(임의) 포트는 기본 배너
                w.close()
            await asyncio.sleep(0.1)
            assert sorted(e["detail"] for e in seen) == sorted(f"port={p} ip=127.0.0.1" for p in ports)
        finally:
            await hp.shutdown()
            task.cancel()
    run(body())


def test_sending_garbage_data_is_ignored_not_executed():
    """허니팟은 받은 데이터를 읽지 않는다 - 뭘 보내도(가짜 공격 페이로드) 보고 내용은 접속 하나 그대로다."""
    async def body():
        seen = []
        hp = Honeypot(on_event=seen.append)
        port = free_port()
        task = asyncio.create_task(hp.serve("127.0.0.1", [port]))
        try:
            await asyncio.sleep(0.2)
            _, w = await asyncio.open_connection("127.0.0.1", port)
            w.write(b"\x00" * 200 + b"; rm -rf / #")                    # 쓰레기 · 인젝션 흉내 데이터
            await w.drain()
            await asyncio.sleep(0.1)
            w.close()
            assert seen == [{"type": "HP_HIT", "detail": f"port={port} ip=127.0.0.1"}]  # 보낸 내용과 무관하게 같다
        finally:
            await hp.shutdown()
            task.cancel()
    run(body())
