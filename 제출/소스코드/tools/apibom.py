#!/usr/bin/env python3
"""서버 코드(FastAPI 라우트) → CycloneDX 1.6 API-BOM (서비스 BOM) (문서 3.50).

  python tools/apibom.py [--out spec/rtu_api_bom.cdx.json] [--check]

- 명세의 원천은 코드다 (gen_openapi.py 와 같은 생각). 라우트를 그 자리에서 읽어 서비스 목록을 만든다.
- **모든 API 에 인증 분류(AUTH)가 있어야 한다.** 분류표에 없는 라우트가 생기면 실패한다 - 새 API 가 사람 검토 없이
  들어오는 것(숨은 API 의 출발점)을 CI 에서 막는다. 분류표에 있는데 코드에서 사라진 API 도 실패(좀비 항목).
- --check: 만든 BOM 이 커밋된 파일과 다르면 실패 (명세 드리프트 - 2026-12-01 실제로 spec/rtu_openapi.json 이 대응 API 4개를 빠뜨린 채였다).
  serialNumber · timestamp 는 비교에서 뺀다.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "server"))
os.environ.setdefault("RTU_AUTOSTART", "0")

# (메서드, 경로) -> (인증 방식, 누가, 데이터 분류, 설명). 인증 방식은 server/app/main.py · security.py 와 맞춘다.
AUTH = {
    ("GET", "/healthz"): ("none", "anyone", "public", "살아 있는지"),
    ("POST", "/api/v1/sites/{site_id}/events"): ("device-hmac", "device", "operational", "장치 → 서버 사건 (토큰 + HMAC 서명 + 시각 + 일련번호)"),
    ("GET", "/api/v1/sites/{site_id}/summary"): ("device-token", "device", "operational", "장치 LCD 한 줄 · 안전 모드"),
    ("GET", "/api/v1/sites/{site_id}/events"): ("operator", "operator", "operational", "운전원 사건 조회 (자기 사이트만)"),
    ("GET", "/api/v1/sites/{site_id}/blocklist"): ("operator", "operator", "security", "차단 목록 · 안전 모드 (게이트웨이 · 방화벽이 읽음)"),
    ("DELETE", "/api/v1/sites/{site_id}/blocklist/{ip}"): ("operator", "operator", "security", "차단 해제 (안전을 낮추는 동작)"),
    ("DELETE", "/api/v1/sites/{site_id}/safe_mode"): ("operator", "operator", "security", "안전 모드 해제 (안전을 낮추는 동작)"),
    ("GET", "/api/v1/sites/{site_id}/responses"): ("operator", "operator", "security", "자동 대응 기록"),
    ("GET", "/api/v1/sites/{site_id}/detections"): ("operator", "operator", "security", "탐지 기록"),
    ("POST", "/api/v1/sites/{site_id}/report"): ("operator", "operator", "operational", "AI · 규칙 사고 보고서 만들기"),
    # 관제 화면 (2026-12-16). operator = Bearer 운전원 토큰 또는 관제 화면 세션 쿠키(쓰기는 X-RTU-Console 헤더 필수 - CSRF)
    ("POST", "/api/v1/console/login"): ("operator-token-body", "operator", "security", "운전원 토큰 → 세션 쿠키 (출발지 속도 제한)"),
    ("POST", "/api/v1/console/logout"): ("session-cookie", "operator", "security", "세션 서버에서 지우기"),
    ("GET", "/api/v1/console/me"): ("operator", "operator", "operational", "로그인한 운전원 · 담당 사이트 · 바로가기"),
    ("GET", "/api/v1/console/overview"): ("operator", "operator", "operational", "담당 사이트 전부의 장치 · 안전 모드 · 차단 · 사건 수"),
    ("GET", "/api/v1/console/cases"): ("operator", "operator", "security", "담당 사이트 전부의 사건 목록 (상태 · 규칙으로 거르기)"),
    ("GET", "/api/v1/console/rule_quality"): ("operator", "operator", "security", "판정 기반 규칙별 오탐률 (담당 사이트, site 를 주면 그 사이트만)"),
    ("GET", "/api/v1/console/reports"): ("operator", "operator", "operational", "일일 · 종합 보고서 목록 (보고서 폴더 읽기 전용)"),
    ("GET", "/api/v1/console/reports/daily/{day}"): ("operator", "operator", "operational", "일일 보고서 하나 + 그날 점검 근거 (날짜 모양만 받음)"),
    ("GET", "/api/v1/console/reports/comprehensive/{name}"): ("operator", "operator", "operational", "종합 보고서 하나 (이름 모양만 받음)"),
    ("GET", "/api/v1/console/checks"): ("operator", "operator", "security", "점검 항목 최신 값 · 전날 · 지난 기록"),
    ("GET", "/api/v1/sites/{site_id}/cases/{det_id}"): ("operator", "operator", "security", "사건 하나 + 처리 기록"),
    ("POST", "/api/v1/sites/{site_id}/cases/{det_id}"): ("operator", "operator", "security", "사건 확인 · 담당 · 종결(판정 필수) · 다시 열기 · 메모"),
    ("GET", "/console"): ("none", "anyone", "public", "관제 화면으로 넘기기"),
    ("GET", "/console/"): ("none", "anyone", "public", "관제 화면 HTML (데이터 없음, 정적)"),
    ("GET", "/console/{name}"): ("none", "anyone", "public", "관제 화면 JS · CSS (허용 목록 3개, 정적)"),
}
# 시연용 취약 경로 (LAB_VULN_BOLA=1 일 때만 생김) - 기본 BOM 에는 없어야 한다
LAB_ONLY = {("GET", "/api/v0/sites/{site_id}/events")}


def routes(vuln_bola: bool = False) -> list[tuple[str, str]]:
    from app.main import create_app
    from app.store import Store
    app = create_app(store=Store(":memory:"), devices={}, operators={}, vuln_bola=vuln_bola)
    out = set()
    for r in app.routes:
        for m in getattr(r, "methods", None) or []:
            if m in ("HEAD", "OPTIONS"):
                continue
            if r.path.startswith(("/openapi", "/docs", "/redoc")):
                continue
            out.add((m, r.path))
    return sorted(out, key=lambda x: (x[1], x[0]))


def classify(found: list[tuple[str, str]]) -> list[str]:
    """문제 목록 (비어 있어야 통과)."""
    probs = [f"분류 안 된 API: {m} {p} (tools/apibom.py 의 AUTH 에 인증 방식을 적고 검토할 것)"
             for m, p in found if (m, p) not in AUTH and (m, p) not in LAB_ONLY]
    probs += [f"코드에 없는 API 가 분류표에 남음(좀비): {m} {p}" for (m, p) in AUTH if (m, p) not in found]
    probs += [f"시연용 취약 경로가 기본 설정에 있음: {m} {p}" for m, p in found if (m, p) in LAB_ONLY]
    return probs


def build(found: list[tuple[str, str]], version: str) -> dict:
    services = []
    for m, p in found:
        auth, who, cls, desc = AUTH[(m, p)]
        services.append({
            "bom-ref": f"api:{m} {p}",
            "name": f"{m} {p}",
            "description": desc,
            "endpoints": [quote(p, safe="/")],          # IRI 참조 형식: { } 는 퍼센트 인코딩 (스키마 검증에서 발견)
            "authenticated": auth != "none",
            "x-trust-boundary": True,
            "data": [{"flow": "bi-directional", "classification": cls}],
            "properties": [{"name": "rtu:method", "value": m}, {"name": "rtu:path", "value": p}, {"name": "rtu:auth", "value": auth},
                           {"name": "rtu:caller", "value": who},
                           {"name": "rtu:site-scoped", "value": str("{site_id}" in p).lower()}],
        })
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "metadata": {"timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                     "component": {"type": "application", "bom-ref": "rtu-control-server", "name": "reservoir-rtu control server", "version": version},
                     "tools": {"components": [{"type": "application", "name": "tools/apibom.py"}]}},
        "services": [{"bom-ref": "rtu-control-api", "name": "rtu-control-api", "description": "무인 배수지 RTU 관제 서버 API (nginx 뒤)",
                      "endpoints": ["/api/v1/", "/healthz", "/console/"], "authenticated": True, "x-trust-boundary": True, "services": services}],
    }


def comparable(bom: dict) -> dict:
    b = json.loads(json.dumps(bom))
    b.pop("serialNumber", None)
    b["metadata"].pop("timestamp", None)
    return b


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(ROOT / "spec" / "rtu_api_bom.cdx.json"))
    ap.add_argument("--check", action="store_true")
    a = ap.parse_args()
    found = routes()
    probs = classify(found)
    if probs:
        print("\n".join(probs))
        return 1
    from app.main import create_app  # noqa: F401 - 버전만
    bom = build(found, "0.1.0")
    out = Path(a.out)
    if a.check:
        if not out.exists() or comparable(json.loads(out.read_text(encoding="utf-8"))) != comparable(bom):
            print(f"API-BOM 이 코드와 다르다: python tools/apibom.py 로 다시 만들어 커밋할 것 ({out})")
            return 1
        print(f"API-BOM 일치: 서비스 {len(found)}개 · 인증 없음 {sum(1 for m, p in found if AUTH[(m, p)][0] == 'none')}개")
        return 0
    out.write_text(json.dumps(bom, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"{out}: 서비스 {len(found)}개")
    for m, p in found:
        print(f"  {AUTH[(m, p)][0]:15} {m:6} {p}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
