"""서비스 사이 mTLS - 클라이언트 쪽.

TLS_DIR 에 ca.crt · tls.crt · tls.key 가 있으면 그것으로 '서버 인증서 검증 + 내 인증서 제시' 연결 설정을 만든다.
서버 쪽은 uvicorn 의 --ssl-* 옵션(--ssl-cert-reqs 2 = 클라이언트 인증서 필수)이 맡는다.
"""
from __future__ import annotations

import os
import ssl


def client_context(tls_dir: str | None = None) -> ssl.SSLContext | None:
    d = tls_dir or os.environ.get("TLS_DIR")
    if not d:
        return None
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)           # 호스트 이름 · 인증서 검증이 기본으로 켜진다
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_verify_locations(os.path.join(d, "ca.crt"))
    ctx.load_cert_chain(os.path.join(d, "tls.crt"), os.path.join(d, "tls.key"))
    return ctx
