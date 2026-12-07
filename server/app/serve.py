"""mTLS 로 듣는 내부 API(ingest · operator · report) 실행기.

  python -m app.serve --tls-dir /tls --allow gateway

uvicorn 명령줄의 --http 는 이름(h11 · httptools)만 받아서, 호출자 신원 검사 프로토콜(peer_check)을 넣으려면 코드로 띄워야 한다.
옵션은 예전 명령(uvicorn app.main:app --host 0.0.0.0 --port 8000 --proxy-headers --ssl-* --ssl-cert-reqs 2)과 같다.
"""
from __future__ import annotations

import argparse
import os
import ssl

import uvicorn

from .peer_check import PeerCheckH11Protocol


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--tls-dir", required=True, help="ca.crt · tls.crt · tls.key 가 있는 곳")
    ap.add_argument("--allow", required=True, help="받을 호출자 인증서 CN, 쉼표로 구분")
    a = ap.parse_args(argv)
    os.environ["ALLOWED_PEERS"] = a.allow                  # 프로토콜 클래스가 연결마다 읽는다
    d = a.tls_dir
    uvicorn.run("app.main:app", host=a.host, port=a.port, proxy_headers=True, http=PeerCheckH11Protocol,
                ssl_keyfile=os.path.join(d, "tls.key"), ssl_certfile=os.path.join(d, "tls.crt"),
                ssl_ca_certs=os.path.join(d, "ca.crt"), ssl_cert_reqs=ssl.CERT_REQUIRED)


if __name__ == "__main__":
    main()
