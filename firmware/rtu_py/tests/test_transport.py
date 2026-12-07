"""transport.py 의 부팅 연결(warmup)과 신뢰 인증서 하나만 올리기 시험 (2026-12-08).

Wokwi MicroPython 에서 Cloudflare 터널은 RSA 체인(WR1)을 준다. WE1 하나만 믿으면 'not correctly signed',
WE1 + WR1 을 함께 올리면 MBEDTLS_ERR_X509_ALLOC_FAILED 였다. 그래서 인증서는 하나만 올리고,
체인이 안 맞으면 다음 연결에서 다른 인증서로 바꾼다. 실제 TLS 는 장치에서만 되므로 여기서는 연결 함수를 가짜로 바꾼다.
"""
import asyncio

import pytest

import main
import netclient
import transport
from test_main_smoke import Cfg as SmokeCfg, FakeHal

SIGNED = ValueError("The certificate is not correctly signed by the trusted CA")


@pytest.fixture(autouse=True)
def micropython_gc(monkeypatch):
    monkeypatch.setattr(transport.gc, "mem_free", lambda: 0, raising=False)   # MicroPython 에만 있는 함수


class Secrets:
    SERVER_URL = "https://example.trycloudflare.com"
    WIFI_SSID, WIFI_PASS = "x", ""
    DEVICE_TOKEN, DEVICE_SECRET, SITE_ID = "t", "s", "site-a"


class Cfg:
    TLS_ROOT_FIRST = 1


def make(cfg=Cfg):
    out = []
    tr = transport.HttpsTransport(Secrets, netclient.NetStats(), lambda: 0, out.append, cfg)

    async def ok():
        return True
    tr.ensure = ok                                  # Wi-Fi · NTP 는 장치 전용이라 통과로 바꾼다
    return tr, out


def ca_names(ctx):
    return [dict(x[0] for x in c["subject"])["commonName"] for c in ctx.get_ca_certs()]


def fake_open(script, calls):
    """script 의 결과를 차례로 낸다 (예외면 던짐). 그때 올라간 신뢰 인증서 이름을 calls 에 남긴다."""
    async def open_connection(host, port, ssl=None, server_hostname=None):
        calls.append(ca_names(ssl))
        r = script.pop(0)
        if isinstance(r, Exception):
            raise r
        return "reader", "writer"
    return open_connection


def test_only_one_trusted_certificate_is_loaded_starting_with_wr1():
    tr, _ = make()
    assert ca_names(tr._tls_context()) == ["WR1"]


def test_without_root_first_the_old_rule_loads_all():
    class Old:
        TLS_ROOTS_MAX = 0
    tr, _ = make(Old)
    assert ca_names(tr._tls_context()) == ["WE1", "WR1"]


def test_chain_mismatch_switches_to_the_other_certificate(monkeypatch):
    calls = []
    monkeypatch.setattr(transport.asyncio, "open_connection", fake_open([SIGNED, SIGNED], calls))
    tr, out = make()
    for _ in range(2):
        with pytest.raises(ValueError):
            asyncio.run(tr._connect())
    assert calls == [["WR1"], ["WE1"]]
    assert ca_names(tr._tls_context()) == ["WR1"]           # 한 바퀴 돌면 처음으로
    assert sum("다른 인증서로" in l for l in out) == 2


def test_other_errors_do_not_switch_the_certificate(monkeypatch):
    calls = []
    alloc = OSError(-10368, "MBEDTLS_ERR_X509_ALLOC_FAILED")
    monkeypatch.setattr(transport.asyncio, "open_connection", fake_open([alloc], calls))
    tr, _ = make()
    with pytest.raises(OSError):
        asyncio.run(tr._connect())
    assert ca_names(tr._tls_context()) == ["WR1"]           # 메모리 부족은 인증서 탓이 아니다


def test_warmup_retries_with_the_other_certificate_and_keeps_the_connection(monkeypatch):
    calls = []
    monkeypatch.setattr(transport.asyncio, "open_connection", fake_open([SIGNED, ("r", "w")], calls))
    tr, out = make()
    assert asyncio.run(tr.warmup(5000)) is True
    assert calls == [["WR1"], ["WE1"]]
    assert tr.writer == "writer" and tr.stats.conn_new == 1   # 맺은 연결을 남겨 둔다 (다음 전송이 재사용)
    assert any(l.startswith("NET 부팅 연결 성공") for l in out)


def test_warmup_gives_up_after_the_timeout(monkeypatch):
    async def never(*a, **k):
        raise OSError(-202)
    monkeypatch.setattr(transport.asyncio, "open_connection", never)
    tr, out = make()
    assert asyncio.run(tr.warmup(300)) is False
    assert tr.writer is None
    assert any(l.startswith("NET 부팅 연결 실패") for l in out)


class WarmTransport:
    """실제 전송처럼 보이는 가짜. warmup 이 불린 순간의 장치 상태를 남긴다."""
    real = True

    def __init__(self, hal):
        self.hal, self.seen = hal, None

    async def warmup(self, ms):
        await asyncio.sleep(0.2)                     # 연결하는 동안 다른 작업이 돌면 여기서 돈다
        self.seen = (ms, self.hal.pump_state, self.hal.door_state)
        return True

    async def ensure(self): return True
    async def post_events(self, batch): return 200
    async def keepalive(self): pass
    async def resync_time(self): pass


def test_rtu_connects_before_control_tasks_start():
    class C(SmokeCfg):
        NET_WARMUP_MS = 1234
    hal = FakeHal()
    tr = WarmTransport(hal)
    rtu = main.Rtu(hal, transport=tr, cfg=C, out=lambda s: None)

    async def go():
        task = asyncio.ensure_future(rtu.run_forever())
        await asyncio.sleep(0.6)
        task.cancel()
    asyncio.run(go())
    assert tr.seen == (1234, None, None)             # 연결하는 동안 제어가 출력에 손대지 않았다 (펌프 핀은 꺼짐 그대로)
    assert hal.pump_state is not None                # 연결 뒤에는 제어가 돌았다


def test_fake_transport_skips_warmup():
    hal = FakeHal()
    rtu = main.Rtu(hal, cfg=SmokeCfg, out=lambda s: None)    # 비밀값 없음 = 가짜 전송 -> 부팅 연결 없음
    assert not getattr(rtu.transport, "real", True)
