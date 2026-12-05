"""관제 서버 — 장치 사건 받기 · 조회 · AI 사고 리포트.

  POST /api/v1/sites/{site}/events    장치 → 서버 (토큰 + HMAC 서명 + 시각 + 일련번호)
  GET  /api/v1/sites/{site}/summary   장치 ← 서버 (LCD 한 줄, 장치 토큰)
  GET  /api/v1/sites/{site}/events    운전원 조회 (운전원 토큰 — 자기 사이트만)
  POST /api/v1/sites/{site}/report    운전원이 보고서 만들기 (최근 N분 사건 → AI)
  GET  /api/v1/sites/{site}/blocklist · DELETE …/blocklist/{ip} · DELETE …/safe_mode · GET …/responses   7단계 자동 대응
  GET  /healthz

설정 (.env — git 에 안 올림):
  DEVICES   장치 목록 JSON: [{"device_id","site_id","token","secret"}]
  OPERATORS 운전원 목록 JSON: [{"name","token","sites":[...]}]
  ANTHROPIC_API_KEY (선택) · AI_MODEL (선택, 기본 claude-haiku-5-5) · DB_PATH
"""
from __future__ import annotations

import json
import logging
import os
import re
import time

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from . import detect, grid, modbus_detect, plant_detect, respond
from . import report as reportmod
from .security import AuthError, Device, verify
from .shared_state import MemoryState, RedisState, SeqView, SharedState
from .store import Store
from .store_api import StoreAPI
from .store_pg import PgStore

log = logging.getLogger("rtu")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

MAX_BODY = 8 * 1024          # 장치 한 번 전송 최대 (사건 수십 건) — 큰 본문으로 서버 괴롭히기 차단
MAX_EVENTS = 50


def load_devices() -> dict[str, Device]:
    out = {}
    for d in json.loads(os.environ.get("DEVICES", "[]")):
        out[d["token"]] = Device(d["device_id"], d["site_id"], d["token"], d["secret"].encode())
    return out


def load_operators() -> dict[str, dict]:
    return {o["token"]: o for o in json.loads(os.environ.get("OPERATORS", "[]"))}


def create_app(store: StoreAPI | None = None, devices: dict | None = None, operators: dict | None = None,
               ai_client=None, vuln_bola: bool | None = None, state: SharedState | None = None) -> FastAPI:
    app = FastAPI(title="reservoir-rtu control server", docs_url=None, redoc_url=None, openapi_url=None)
    if store is None:
        db_url = os.environ.get("DB_URL")                # postgresql://… 이면 PostgreSQL(여러 워커 · 서비스가 공유), 없으면 SQLite 파일
        store = PgStore(db_url) if db_url else Store(os.environ.get("DB_PATH", "/data/rtu.db"))
    app.state.store = store
    app.state.devices = devices if devices is not None else load_devices()
    app.state.operators = operators if operators is not None else load_operators()
    # 워커 사이 공유 상태(장치별 마지막 일련번호 · 레이트 리밋). STATE_URL(redis://…)이 있으면 Redis, 없으면 프로세스 메모리.
    # DB(device_seq)가 기준이라 시작할 때 거기서 채운다 — Redis 가 비워졌어도 재전송 방어가 되살아난다.
    if state is None:
        url = os.environ.get("STATE_URL")
        state = RedisState(url) if url else MemoryState()
    if isinstance(state, RedisState):
        state.seed(app.state.store.last_seq())
    elif isinstance(state, MemoryState):
        for dev_id, sq in app.state.store.last_seq().items():
            state.claim_seq(dev_id, sq)
    app.state.shared = state
    app.state.last_seq = SeqView(state)                  # security.verify 가 읽는 모양
    app.state.ai_client = ai_client
    # 5단계 시연용 취약 경로 — 기본 꺼짐. 터널(인터넷)을 연 채로 켜지 말 것
    app.state.vuln_bola = vuln_bola if vuln_bola is not None else os.environ.get("LAB_VULN_BOLA") == "1"

    def record_cross_site(op: dict, site_id: str, allowed: bool, path: str) -> None:
        """다른 사이트 접근을 '당한 사이트' 쪽 탐지 기록에 남김 — 그 사이트 운전원이 누가 엿봤는지 볼 수 있게.
        allowed=True 는 취약 경로에서 실제로 새어 나간 것(BOLA 성공), False 는 권한 검사가 막은 시도."""
        det = {"kind": "BOLA_LEAK" if allowed else "CROSS_SITE_DENIED", "window": "즉시",
               "operator": op.get("name"), "path": path,
               "detail": f"다른 사이트 운전원 {op.get('name')} 가 {path} 접근 — " + ("응답이 나감(권한 검사 없음)" if allowed else "403 으로 막음")}
        app.state.store.add_detection(site_id, det, dedupe_s=0)
        log.warning("cross-site op=%s site=%s allowed=%s path=%s", op.get("name"), site_id, allowed, path)

    def record_auth_reject(site_id: str, err: AuthError, ip: str) -> None:
        """장치 구간 거부(서명 위조 · 재전송 · 오래된 시각 · 알 수 없는 토큰 ...)를 탐지로 남긴다.
        예전에는 401/409 로 거부만 하고 서버 로그에만 남아서, 공격자가 계속 시도해도 운전원 화면에는 아무것도 안 떴다
        (Validation Report §3: 거부 10/10 · 탐지 기록 0/10). 막는 것과 알아채는 것은 다르다.

        저장소가 공격으로 부풀지 않게: ① 알려진 사이트만 기록한다(아무 사이트 이름으로 지어내 보내도 기록이 늘지 않음)
        ② 창(window)을 '이유'로만 정해 사이트 · 이유 조합마다 60초에 한 번 남긴다(출발지 IP 는 detail 에만 넣음)."""
        if site_id not in {d.site_id for d in app.state.devices.values()}:
            return
        det = {"kind": "DEVICE_AUTH_REJECT", "window": err.reason, "reason": err.reason, "status": err.status,
               "src_ip": ip,
               "detail": f"장치 구간 인증 거부: {err.reason} (HTTP {err.status}) 출발지 {ip}"}
        if app.state.store.add_detection(site_id, det, dedupe_s=60):
            for act in respond.apply(app.state.store, site_id, det, time.time()):
                log.warning("response site=%s %s %s", site_id, act["action"], act["detail"])

    def operator_for(request: Request, site_id: str) -> dict:
        auth = request.headers.get("authorization", "")
        op = app.state.operators.get(auth[7:].strip()) if auth.startswith("Bearer ") else None
        if op is None:
            raise HTTPException(401, "unauthorized")
        if site_id not in op.get("sites", []):            # 객체 단위 권한 — 다른 사이트 조회 막기 (5단계 BOLA 시연의 '고친 쪽')
            record_cross_site(op, site_id, allowed=False, path=request.url.path)
            raise HTTPException(403, "forbidden")
        return op

    @app.get("/healthz")
    def healthz():
        return {"ok": True}

    @app.post("/api/v1/sites/{site_id}/events")
    async def post_events(site_id: str, request: Request):
        headers = {k.lower(): v for k, v in request.headers.items()}
        ip = headers.get("x-client-ip") or (request.client.host if request.client else "unknown")
        if app.state.shared.rate_hit(ip, time.time()):          # 서명 검사(비용) 전에 먼저 거른다
            log.warning("rate-limited events site=%s ip=%s", site_id, ip)
            return JSONResponse({"error": "rate_limited"}, status_code=429)
        body = await request.body()
        if len(body) > MAX_BODY:
            raise HTTPException(413, "too large")
        try:
            dev = verify(app.state.devices, app.state.last_seq, site_id, headers, body)
        except AuthError as e:
            log.warning("reject device request site=%s reason=%s ip=%s", site_id, e.reason, headers.get("x-client-ip", "-"))
            record_auth_reject(site_id, e, ip)
            return JSONResponse({"error": "rejected"}, status_code=e.status)   # 이유는 응답에 주지 않고 탐지 기록에만
        try:
            data = json.loads(body)
            events = data["events"]
            assert isinstance(events, list) and 0 < len(events) <= MAX_EVENTS
            assert all(isinstance(e, dict) and "type" in e for e in events)
        except Exception:
            raise HTTPException(400, "bad body")
        seq = int(headers["x-seq"])
        prev = app.state.shared.last_seq(dev.device_id)
        if not app.state.shared.claim_seq(dev.device_id, seq):       # 검사와 갱신을 한 번에(원자적) - 워커 둘이 같은 번호를 동시에 통과시키지 못한다
            err = AuthError(409, "replayed_seq")
            log.warning("reject device request site=%s reason=%s ip=%s", site_id, err.reason, ip)
            record_auth_reject(site_id, err, ip)
            return JSONResponse({"error": "rejected"}, status_code=err.status)
        try:
            n = app.state.store.add_events(site_id, dev.device_id, seq, events)
        except Exception:
            app.state.shared.rollback_seq(dev.device_id, seq, prev)  # 저장에 실패하면 번호를 되돌린다 (장치가 같은 번호로 재시도할 수 있게)
            raise
        now = time.time()                                # 4단계 a: 긴 창으로 느린 무차별 대입 탐지
        recent = app.state.store.events(site_id, now - 24 * 3600, limit=5000)
        found = [(d, detect.DEDUPE_S) for d in detect.slow_bruteforce(recent, now)]                  # 4단계 a: 느린 무차별 대입
        found += [(d, grid.DEDUPE_S) for d in grid.power_mismatch(recent, now)]                    # 발전 · 양수: 계산 전력 ↔ 계량 보고
        found += [(d, modbus_detect.DEDUPE_S) for d in modbus_detect.unauthorized_writes(recent, now)]   # Modbus 비인가 쓰기
        found += [(d, modbus_detect.DEDUPE_S) for d in modbus_detect.recon_reads(recent, now)]            # 읽기 정찰 (지도 밖 주소)
        found += [(d, modbus_detect.DEDUPE_S) for d in modbus_detect.flood(recent, now)]                  # 요청 폭주
        found += [(d, modbus_detect.DEDUPE_S) for d in modbus_detect.honeypot_hits(recent, now)]          # 허니팟 접속 (3.20)
        found += [(d, modbus_detect.DEDUPE_S) for d in modbus_detect.port_scans(recent, now)]            # 네트워크 센서의 포트 스캔 (3.26)
        found += [(d, modbus_detect.DEDUPE_S) for d in modbus_detect.offhours_writes(recent, now)]        # 운전 시간 밖 제어 명령 (3.26)
        found += [(d, modbus_detect.DEDUPE_S) for d in modbus_detect.lateral_moves(recent, now)]          # IT -> OT 이동 시도 (3.26)
        found += [(d, plant_detect.DEDUPE_S) for d in plant_detect.sensor_tamper(recent, now)]            # 정수장 센서 단선 · 급변 반복 (3.39)
        found += [(d, plant_detect.DEDUPE_S) for d in plant_detect.relation_break(recent, now)]           # 정수장 센서 관계 깨짐 (3.39)
        found += [(d, plant_detect.DEDUPE_S) for d in plant_detect.baseline_deviation(recent, now)]       # 실제 데이터 기준선에서 벗어남 (3.44)
        for det, dedupe in found:
            if app.state.store.add_detection(site_id, det, dedupe):          # 새 탐지일 때만 기록 + 자동 대응 (7단계)
                log.warning("detection site=%s %s", site_id, det["detail"])
                for act in respond.apply(app.state.store, site_id, det, now):
                    log.warning("response site=%s %s %s", site_id, act["action"], act["detail"])
        return {"stored": n, "seq": seq}

    @app.get("/api/v1/sites/{site_id}/summary")
    def get_summary(site_id: str, request: Request):
        auth = request.headers.get("authorization", "")
        dev = app.state.devices.get(auth[7:].strip()) if auth.startswith("Bearer ") else None
        if dev is None or dev.site_id != site_id:
            raise HTTPException(401, "unauthorized")
        r = app.state.store.latest_report(site_id)
        return {"lcd_line": r["lcd_line"] if r else "NO REPORT YET", "risk_level": r["risk_level"] if r else None,
                "safe_mode": app.state.store.safe_mode(site_id) is not None}

    @app.get("/api/v1/sites/{site_id}/events")
    def get_events(site_id: str, request: Request, minutes: int = 60):
        operator_for(request, site_id)
        return {"events": app.state.store.events(site_id, time.time() - max(1, min(minutes, 1440)) * 60)}

    if app.state.vuln_bola:
        # ── 취약한 경로 (시연용) ── 토큰이 '어떤 운전원'인지만 보고, 그 운전원이 이 사이트 담당인지는 안 본다.
        # 주소의 site_id 만 바꾸면 남의 사이트 사건이 보인다 = BOLA (OWASP API Security Top 10 API1:2023).
        @app.get("/api/v0/sites/{site_id}/events")
        def get_events_vuln(site_id: str, request: Request, minutes: int = 60):
            auth = request.headers.get("authorization", "")
            op = app.state.operators.get(auth[7:].strip()) if auth.startswith("Bearer ") else None
            if op is None:
                raise HTTPException(401, "unauthorized")
            if site_id not in op.get("sites", []):        # 막지는 않고(취약) 기록만 — 탐지는 되는데 피해는 이미 난 상태
                record_cross_site(op, site_id, allowed=True, path=request.url.path)
            return {"events": app.state.store.events(site_id, time.time() - max(1, min(minutes, 1440)) * 60)}

    @app.get("/api/v1/sites/{site_id}/blocklist")
    def get_blocklist(site_id: str, request: Request):
        """7단계: 지금 유효한 차단 목록 · 안전 모드 (게이트웨이가 이걸 보고 쓰기를 거부한다)."""
        operator_for(request, site_id)
        return {"blocked": app.state.store.active_blocks(site_id), "safe_mode": app.state.store.safe_mode(site_id)}

    @app.delete("/api/v1/sites/{site_id}/blocklist/{ip}")
    def delete_block(site_id: str, ip: str, request: Request):
        """운전원이 차단을 즉시 푼다 (오탐으로 갇혔을 때)."""
        op = operator_for(request, site_id)
        removed = app.state.store.remove_block(site_id, ip)
        app.state.store.add_response(site_id, "UNBLOCK", ip, f"운전원 {op.get('name')} 이 차단 해제 ({'있었음' if removed else '없었음'})")
        return {"removed": removed}

    @app.delete("/api/v1/sites/{site_id}/safe_mode")
    def delete_safe_mode(site_id: str, request: Request):
        op = operator_for(request, site_id)
        cleared = app.state.store.clear_safe_mode(site_id)
        app.state.store.add_response(site_id, "SAFE_MODE_OFF", "site", f"운전원 {op.get('name')} 이 안전 모드 해제 ({'있었음' if cleared else '없었음'})")
        return {"cleared": cleared}

    @app.get("/api/v1/sites/{site_id}/responses")
    def get_responses(site_id: str, request: Request, minutes: int = 1440):
        operator_for(request, site_id)
        return {"responses": app.state.store.responses(site_id, time.time() - max(1, min(minutes, 10080)) * 60)}

    @app.get("/api/v1/sites/{site_id}/detections")
    def get_detections(site_id: str, request: Request, minutes: int = 1440):
        operator_for(request, site_id)
        return {"detections": app.state.store.detections(site_id, time.time() - max(1, min(minutes, 10080)) * 60)}

    @app.post("/api/v1/sites/{site_id}/report")
    def post_report(site_id: str, request: Request, minutes: int = 60):
        operator_for(request, site_id)
        since = time.time() - max(1, min(minutes, 1440)) * 60
        events = app.state.store.events(site_id, since)
        # 서버 탐지도 사건처럼 넘긴다 — 규칙 · AI 보고서가 함께 판단 (장치 사건과 구분되게 SRV_ 접두어)
        srv_type = {"POWER_MISMATCH": "SRV_POWER", "MODBUS_UNAUTH_WRITE": "SRV_MODBUS", "MODBUS_RECON": "SRV_MODBUS",
                    "MODBUS_FLOOD": "SRV_MODBUS", "HONEYPOT_HIT": "SRV_HONEY", "SLOW_BRUTEFORCE": "SRV_BRUTE",
                    "PORT_SCAN": "SRV_NET", "LATERAL_MOVE": "SRV_NET", "MODBUS_OFFHOURS": "SRV_OFFHOURS"}
        # 모르는 탐지 종류를 예전처럼 '느린 무차별 대입'으로 부르면 보고서가 틀린 말을 한다 (3.26 에서 발견) - 일반 서버 탐지(SRV_OTHER)로 둔다
        events += [{"device_t": int(d["created_at"]), "detail": d["detail"], "type": srv_type.get(d["kind"], "SRV_OTHER")}
                   for d in app.state.store.detections(site_id, since)]
        events += [{"device_t": int(r["created_at"]), "type": "SRV_RESP", "detail": f"{r['action']} {r['detail']}"}
                   for r in app.state.store.responses(site_id, since)]
        engine, rep = reportmod.make_report(events, client=app.state.ai_client)
        app.state.store.save_report(site_id, engine, rep)
        return {"engine": engine, "events": len(events), "report": rep}

    # 6단계 — 숨은 API 탐지: 명세(= 이 라우트 목록 자체, spec/rtu_openapi.json 은 사람이 읽는 문서용)에
    # 없는 (메서드, 경로) 호출은 FastAPI 가 404 · 405 로 답한다. 그걸 그 자리에서 사건처럼 기록한다.
    # 명세 파일을 따로 두지 않아 "손으로 고치면 명세와 어긋난다"는 위험 자체가 없다 (tools/gen_openapi.py 참고).
    SITE_RE = re.compile(r"^/api/v\d+/sites/([^/]+)/")

    @app.exception_handler(StarletteHTTPException)
    async def shadow_api_handler(request: Request, exc: StarletteHTTPException):
        if exc.status_code in (404, 405) and request.url.path.startswith("/api/"):
            m = SITE_RE.match(request.url.path)
            site_id = m.group(1) if m else "_system"
            # window 를 "메서드 경로"로 써서 중복 제거(site_id·kind·window 조합, store.add_detection)가
            # 경로가 다른 또 다른 탐색까지 묻어 버리지 않게 한다 (같은 경로 재요청만 60초 동안 한 번).
            det = {"kind": "SHADOW_API_PROBE", "window": f"{request.method} {request.url.path}",
                  "method": request.method, "path": request.url.path,
                  "detail": f"명세에 없는 호출: {request.method} {request.url.path} ({exc.status_code})"}
            if app.state.store.add_detection(site_id, det, dedupe_s=60):
                log.warning("shadow-api site=%s %s %s -> %s", site_id, request.method, request.url.path, exc.status_code)
        return JSONResponse({"detail": exc.detail}, status_code=exc.status_code)

    return app


app = create_app() if os.environ.get("RTU_AUTOSTART", "1") == "1" else None
