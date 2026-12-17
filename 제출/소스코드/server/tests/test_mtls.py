"""mTLS 클라이언트: 올바른 인증서면 통하고, 인증서가 없거나 다른 CA 것이면 서버가 거부한다."""
import http.server
import shutil
import ssl
import subprocess
import threading
import urllib.error
import urllib.request

import pytest

from app import mtls

pytestmark = pytest.mark.skipif(not shutil.which("openssl"), reason="openssl 없음")


def _run(*a, cwd):
    subprocess.run(a, cwd=cwd, check=True, capture_output=True)


def _ca(d, name):
    _run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{name}.key", "-out", f"{name}.crt",
         "-days", "1", "-subj", f"/CN={name}", cwd=d)


def _leaf(d, ca, name, cn):
    _run("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{name}.key", "-out", f"{name}.csr", "-subj", f"/CN={cn}", cwd=d)
    (d / f"{name}.ext").write_text(f"subjectAltName=DNS:{cn},DNS:localhost\nextendedKeyUsage=serverAuth,clientAuth\n")
    _run("openssl", "x509", "-req", "-in", f"{name}.csr", "-CA", f"{ca}.crt", "-CAkey", f"{ca}.key", "-CAcreateserial",
         "-out", f"{name}.crt", "-days", "1", "-extfile", f"{name}.ext", cwd=d)


def _dir(d, ca, leaf, sub):
    p = d / sub
    p.mkdir()
    shutil.copy(d / f"{ca}.crt", p / "ca.crt")
    shutil.copy(d / f"{leaf}.crt", p / "tls.crt")
    shutil.copy(d / f"{leaf}.key", p / "tls.key")
    return str(p)


@pytest.fixture()
def pki(tmp_path):
    _ca(tmp_path, "ca")
    _ca(tmp_path, "evil")
    _leaf(tmp_path, "ca", "server", "localhost")
    _leaf(tmp_path, "ca", "client", "operator")
    _leaf(tmp_path, "evil", "rogue", "operator")                   # 다른 CA 가 발급한 같은 이름의 인증서
    good, rogue = _dir(tmp_path, "ca", "client", "good"), _dir(tmp_path, "evil", "rogue", "rogue")
    sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    sctx.minimum_version = ssl.TLSVersion.TLSv1_3        # TLS 1.2 미만은 열지 않는다
    sctx.load_cert_chain(tmp_path / "server.crt", tmp_path / "server.key")
    sctx.load_verify_locations(tmp_path / "ca.crt")
    sctx.verify_mode = ssl.CERT_REQUIRED                              # 클라이언트 인증서 필수

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *a):
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    srv.socket = sctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield {"url": f"https://localhost:{srv.server_port}/", "good": good, "rogue": rogue, "ca_only": str(tmp_path)}
    srv.shutdown()


def test_valid_client_certificate_connects(pki):
    ctx = mtls.client_context(pki["good"])
    assert urllib.request.urlopen(pki["url"], context=ctx, timeout=5).read() == b"ok"


def test_no_client_certificate_is_rejected(pki):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3        # TLS 1.2 미만은 열지 않는다
    ctx.load_verify_locations(pki["good"] + "/ca.crt")             # 서버는 믿지만 내 인증서는 안 낸다
    with pytest.raises((ssl.SSLError, urllib.error.URLError, ConnectionError)):
        urllib.request.urlopen(pki["url"], context=ctx, timeout=5).read()


def test_certificate_from_other_ca_is_rejected(pki):
    # 서버는 진짜 CA 로 검증하되(서버 검증은 통과), 내 인증서는 다른 CA 가 발급한 것 → 거부 이유가 '클라이언트 인증서'임을 분명히 한다
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3        # TLS 1.2 미만은 열지 않는다
    ctx.load_verify_locations(pki["good"] + "/ca.crt")
    ctx.load_cert_chain(pki["rogue"] + "/tls.crt", pki["rogue"] + "/tls.key")
    with pytest.raises((ssl.SSLError, urllib.error.URLError, ConnectionError)):
        urllib.request.urlopen(pki["url"], context=ctx, timeout=5).read()


def test_no_tls_dir_means_no_context(monkeypatch):
    monkeypatch.delenv("TLS_DIR", raising=False)
    assert mtls.client_context() is None
