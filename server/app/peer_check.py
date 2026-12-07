"""서비스 사이 mTLS - 서버 쪽 호출자 신원 검사.

CA 검증(--ssl-cert-reqs 2)만으로는 '우리 CA 가 발급한 아무 인증서'나 통과한다. 그래서 ingest 의 인증서로도 report 를
부를 수 있었고, 서비스 사이 구분은 NetworkPolicy 하나에 기대고 있었다(문서 3.56 한계 ①).
여기서는 TLS 핸드셰이크가 끝난 직후, HTTP 요청을 읽기 전에 상대 인증서의 CN 을 허용 목록과 비교해 아니면 연결을 끊는다.
허용 목록은 gen.py 가 허용 호출 표(FLOWS)에서 만들어 ALLOWED_PEERS 로 넘긴다 - 네트워크 정책과 같은 원본이다.

uvicorn 0.32 는 상대 인증서를 앱(ASGI scope)에 넘기지 않으므로 HTTP 프로토콜 클래스(h11)를 이어받아 연결 단계에서 본다.
"""
from __future__ import annotations

import logging
import os

from uvicorn.protocols.http.h11_impl import H11Protocol

log = logging.getLogger("rtu.mtls")


def peer_cn(cert: dict | None) -> str | None:
    """ssl 모듈의 getpeercert() 결과에서 subject 의 commonName 을 꺼낸다. 없으면 None."""
    for rdn in (cert or {}).get("subject", ()):
        for key, value in rdn:
            if key == "commonName":
                return value
    return None


def allowed_peers(raw: str | None = None) -> frozenset[str]:
    raw = os.environ.get("ALLOWED_PEERS", "") if raw is None else raw
    return frozenset(p.strip() for p in raw.split(",") if p.strip())


def _safe(s: str | None) -> str:
    return "-" if s is None else "".join(ch if ch.isprintable() else "?" for ch in s)[:64]     # 로그 줄 위조 방지


class PeerCheckH11Protocol(H11Protocol):
    """ALLOWED_PEERS 가 비어 있으면 아무것도 하지 않는다(단일 프로세스 · 로컬 실행). 있으면 목록에 없는 CN 은 끊는다."""

    def connection_made(self, transport) -> None:          # type: ignore[override]
        super().connection_made(transport)
        allowed = allowed_peers()
        if not allowed:
            return
        cn = peer_cn(transport.get_extra_info("peercert"))
        if cn not in allowed:
            log.warning("mtls peer rejected cn=%s allowed=%s", _safe(cn), ",".join(sorted(allowed)))
            transport.close()
