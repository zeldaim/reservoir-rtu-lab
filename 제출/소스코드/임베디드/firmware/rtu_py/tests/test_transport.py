"""transport.py 의 부팅 연결(warmup)과 신뢰 인증서 하나만 올리기 시험 (2026-12-08).

Wokwi MicroPython 에서 WE1 + WR1 을 함께 올리면 MBEDTLS_ERR_X509_ALLOC_FAILED 였다. 같은 mbedTLS(MicroPython 1.26 unix)로
터널에 붙으면 WE1 체인이 오고 WE1 하나로 통과했다 (12-08). 그래서 인증서는 하나만 올리고,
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
    TLS_ROOT_FIRST = 0


def make(cfg=Cfg):
    out = []
    tr = transport.HttpsTransport(Secrets, netclient.NetStats(), lambda: 0, out.append, cfg)

    async def ok():
        return True
    tr.ensure = ok                                  # Wi-Fi · NTP 는 장치 전용이라 통과로 바꾼다
    return tr, out


def ca_names(ctx):
    return [dict(x[0] for x in c["subject"])["commonName"] for c in ctx.get_ca_certs()]


class Reader:
    async def readline(self):
        self.lines = getattr(self, "lines", [b"HTTP/1.1 200 OK\r\n", b"Content-Length: 0\r\n", b"\r\n"])
        return self.lines.pop(0)


class Writer:
    """MicroPython 처럼 TLS 확인을 첫 쓰기 때 한다: fail 이 있으면 drain 에서 던진다."""
    def __init__(self, fail=None): self.fail = fail
    def write(self, data): pass
    def close(self): pass

    async def drain(self):
        if self.fail:
            raise self.fail


def fake_open(trusted_ok, calls):
    """서버가 WE1 체인을 준다고 치고, 올린 인증서가 trusted_ok 이면 통과, 아니면 첫 쓰기에서 'signed' 오류."""
    async def open_connection(host, port, ssl=None, server_hostname=None):
        names = ca_names(ssl)
        calls.append(names)
        return Reader(), Writer(None if trusted_ok in names else SIGNED)
    return open_connection


def test_only_one_trusted_certificate_is_loaded_starting_with_we1():
    tr, out = make()
    assert ca_names(tr._tls_context()) == ["WE1"]
    assert "신뢰 인증서=1 (#0)" in out[-1]


def test_without_root_first_the_old_rule_loads_all():
    class Old:
        TLS_ROOTS_MAX = 0
    tr, _ = make(Old)
    assert ca_names(tr._tls_context()) == ["WE1", "WR1"]


def test_handshake_error_on_first_request_switches_the_certificate(monkeypatch):
    calls = []
    monkeypatch.setattr(transport.asyncio, "open_connection", fake_open("WR1", calls))
    tr, out = make()
    assert asyncio.run(tr._request("GET", "/healthz")) == -1     # 연결은 됐지만 첫 쓰기에서 인증서 오류
    assert asyncio.run(tr._request("GET", "/healthz")) == 200
    assert calls == [["WE1"], ["WR1"]]
    assert sum("다른 인증서로" in l for l in out) == 1


def test_other_errors_do_not_switch_the_certificate(monkeypatch):
    async def alloc(*a, **k):
        raise OSError(-10368, "MBEDTLS_ERR_X509_ALLOC_FAILED")
    monkeypatch.setattr(transport.asyncio, "open_connection", alloc)
    tr, _ = make()
    assert asyncio.run(tr._request("GET", "/healthz")) == -1
    assert ca_names(tr._tls_context()) == ["WE1"]            # 메모리 부족은 인증서 탓이 아니다


def test_warmup_counts_only_a_verified_request_as_success(monkeypatch):
    calls = []
    monkeypatch.setattr(transport.asyncio, "open_connection", fake_open("WR1", calls))
    tr, out = make()
    assert asyncio.run(tr.warmup(5000)) is True
    assert calls == [["WE1"], ["WR1"]]                       # 첫 연결은 '맺어졌지만' 확인 실패 -> 성공으로 치지 않았다
    assert tr.writer is not None and tr.stats.conn_new == 2  # 확인된 연결을 남겨 둔다 (다음 전송이 재사용)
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
