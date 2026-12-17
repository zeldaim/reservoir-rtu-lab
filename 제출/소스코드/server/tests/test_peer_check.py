"""mTLS 호출자 신원 검사: 같은 CA 가 발급했어도 허용 목록에 없는 서비스 인증서는 연결 단계에서 끊긴다."""
import shutil
import socket
import ssl
import threading
import time
import urllib.request

import pytest
import uvicorn

from app import mtls
from app.peer_check import PeerCheckH11Protocol, allowed_peers, peer_cn

from test_mtls import _ca, _dir, _leaf      # 같은 openssl 도우미


def test_peer_cn_reads_subject():
    cert = {"subject": ((("countryName", "KR"),), (("commonName", "operator"),))}
    assert peer_cn(cert) == "operator"
    assert peer_cn(None) is None
    assert peer_cn({"subject": ((("organizationName", "x"),),)}) is None


def test_allowed_peers_parsing():
    assert allowed_peers(" operator, gateway ,,") == frozenset({"operator", "gateway"})
    assert allowed_peers("") == frozenset()


async def _app(scope, receive, send):
    if scope["type"] != "http":
        return
    await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"text/plain")]})
    await send({"type": "http.response.body", "body": b"ok"})


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture()
def server(tmp_path, monkeypatch):
    if not shutil.which("openssl"):
        pytest.skip("openssl 없음")
    _ca(tmp_path, "ca")
    _leaf(tmp_path, "ca", "srv", "localhost")
    for name in ("operator", "ingest"):
        _leaf(tmp_path, "ca", name, name)                         # 둘 다 같은 CA, 이름만 다름
    dirs = {n: _dir(tmp_path, "ca", n, n) for n in ("operator", "ingest")}
    monkeypatch.setenv("ALLOWED_PEERS", "operator")              # report 처럼: operator 만 받는다
    port = _free_port()
    cfg = uvicorn.Config(_app, host="127.0.0.1", port=port, http=PeerCheckH11Protocol, log_level="warning",
                         ssl_keyfile=str(tmp_path / "srv.key"), ssl_certfile=str(tmp_path / "srv.crt"),
                         ssl_ca_certs=str(tmp_path / "ca.crt"), ssl_cert_reqs=ssl.CERT_REQUIRED)
    srv = uvicorn.Server(cfg)
    t = threading.Thread(target=srv.run, daemon=True)
    t.start()
    for _ in range(100):
        if srv.started:
            break
        time.sleep(0.05)
    yield {"url": f"https://localhost:{port}/", "dirs": dirs}
    srv.should_exit = True
    t.join(5)


def test_allowed_service_certificate_gets_response(server):
    ctx = mtls.client_context(server["dirs"]["operator"])
    assert urllib.request.urlopen(server["url"], context=ctx, timeout=5).read() == b"ok"


def test_same_ca_other_service_is_cut(server):
    ctx = mtls.client_context(server["dirs"]["ingest"])          # CA 검증은 통과하는 진짜 인증서
    with pytest.raises((ConnectionError, ssl.SSLError, OSError)):
        urllib.request.urlopen(server["url"], context=ctx, timeout=5).read()


def test_empty_allow_list_keeps_old_behaviour(server, monkeypatch):
    monkeypatch.setenv("ALLOWED_PEERS", "")                      # 검사 끔: CA 만 맞으면 받는다 (단일 프로세스 실행)
    ctx = mtls.client_context(server["dirs"]["ingest"])
    assert urllib.request.urlopen(server["url"], context=ctx, timeout=5).read() == b"ok"
