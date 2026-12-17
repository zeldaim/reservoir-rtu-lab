"""관제 화면 — 로그인 세션 도우미 · 정적 파일(HTML · JS · CSS) 서빙.

화면은 빌드 도구 없는 정적 파일 세 개다 (console_static/). 탐지 내용에는 공격자가 보낸 문자열(경로 · 헤더)이
그대로 들어 있으므로 화면 코드는 innerHTML 을 쓰지 않고 textContent 로만 그린다. 여기서 주는 CSP 는 인라인 스크립트를
막아 그 약속이 깨져도 스크립트가 돌지 않게 한 겹 더 막는다.
"""
from __future__ import annotations

import hashlib
import secrets
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse, RedirectResponse

COOKIE = "__Host-rtu_console"            # __Host- : Secure · Path=/ · Domain 없음 이어야만 브라우저가 받는다 (하위 도메인이 덮어쓰기 불가)
CSRF_HEADER = "x-rtu-console"
SESSION_S = 8 * 3600                     # 근무 한 번 길이. 넘으면 다시 로그인
STATIC = Path(__file__).with_name("console_static")
CSP_BASE = ("default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; "
            "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")


def csp(frame_origins: list[str]) -> str:
    """frame-src 는 대시보드 플러그인 목록의 출처만 (hub.plugins). 목록이 비면 'none' - 앱 안에 아무 페이지도 못 띄운다.
    frame-ancestors 'none' 은 그대로: 남이 이 관제 앱을 자기 페이지에 넣는 것(클릭재킹)은 계속 막는다."""
    return CSP_BASE + "; frame-src " + (" ".join(frame_origins) if frame_origins else "'none'")


def headers(frame_origins: list[str]) -> dict:
    return {"Content-Security-Policy": csp(frame_origins), "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY",
            "Referrer-Policy": "no-referrer", "Cache-Control": "no-store"}
FILES = {"index.html": "text/html; charset=utf-8", "app.js": "text/javascript; charset=utf-8", "app.css": "text/css; charset=utf-8"}


def new_sid() -> str:
    return secrets.token_urlsafe(32)


def sid_key(sid: str) -> str:
    """저장소에는 세션 ID 원문 대신 해시를 둔다 — 공유 상태(Redis)를 읽어도 그 값으로 로그인할 수 없다."""
    return hashlib.sha256(sid.encode()).hexdigest()


def token_fp(token: str) -> str:
    return hashlib.sha256(b"rtu-console\x00" + token.encode()).hexdigest()[:32]


def mount_static(app: FastAPI, frame_origins: list[str]) -> None:
    HEADERS = headers(frame_origins)

    @app.get("/console", include_in_schema=False)
    def console_root():
        return RedirectResponse("/console/", status_code=308)

    @app.get("/console/", include_in_schema=False)
    def console_index():
        return FileResponse(STATIC / "index.html", media_type=FILES["index.html"], headers=HEADERS)

    @app.get("/console/{name}", include_in_schema=False)
    def console_file(name: str):
        if name not in FILES:                     # 허용 목록 세 개만 - 경로 조작으로 다른 파일을 읽을 길이 없다
            return FileResponse(STATIC / "index.html", status_code=404, media_type=FILES["index.html"], headers=HEADERS)
        return FileResponse(STATIC / name, media_type=FILES[name], headers=HEADERS)
