"""서비스 분리 시험 — ingest · detection · response · alert · operator-api · report.

같은 코드가 role 만 바꿔 여러 서비스가 된다. 확인하는 것:
  ① 역할마다 자기 경로만 있다 (다른 역할의 경로는 아예 없다)
  ② 분리 모드(비동기)가 모놀리스(role=all)와 같은 탐지 · 대응 결과를 낸다
  ③ 메시지 처리: 실패하면 ack 안 함(재처리) · 계속 실패하면 격리 · 소비자 그룹은 중복 없이 나눠 가짐 (Redis)
  ④ 내부 API(report)는 토큰이 없으면 열리지 않는다
"""
import json
import os
import sys
import time
import uuid
from pathlib import Path

import pytest

os.environ["RTU_AUTOSTART"] = "0"
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from fastapi.testclient import TestClient  # noqa: E402

from app import bus as busmod  # noqa: E402
from app import workers  # noqa: E402
from app.bus import MemoryBus, RedisBus  # noqa: E402
from app.main import create_app  # noqa: E402
from app.security import Device, sign  # noqa: E402
from app.shared_state import MemoryState  # noqa: E402
from app.store import Store  # noqa: E402

DEV = Device("rtu-a1", "site-a", "tok-a1", b"secret-a1")
OPS = {"op-a": {"name": "운전원A", "token": "op-a", "sites": ["site-a"]}}
HDR_OP = {"Authorization": "Bearer op-a"}
MBW = [{"t": 1, "type": "MB_WRITE", "detail": "fc5 a1 v0 ip=10.0.0.9"}]      # 비인가 Modbus 쓰기 → 차단 + 안전 모드

REDIS_URL = os.environ.get("TEST_REDIS_URL", "redis://127.0.0.1:6379/15")


def _redis_ok():
    if os.environ.get("REQUIRE_SERVICES"):      # CI: 서비스가 없으면 건너뛰지 말고 실패 (조용히 빠지는 것 방지)
        return True
    try:
        import redis
        redis.Redis.from_url(REDIS_URL, socket_timeout=1).ping()
        return True
    except Exception:
        return False


NEED_REDIS = pytest.mark.skipif(not _redis_ok(), reason="Redis 없음")


def post(client, events, seq, ts=None, secret=None):
    body = json.dumps({"events": events}).encode()
    ts = int(time.time()) if ts is None else ts
    return client.post("/api/v1/sites/site-a/events", content=body, headers={
        "Authorization": f"Bearer {DEV.token}", "X-Timestamp": str(ts), "X-Seq": str(seq),
        "X-Signature": sign(secret or DEV.secret, ts, seq, body), "Content-Type": "application/json"})


def mk(tmp_path, role, bus=None, name="t.db"):
    return TestClient(create_app(store=Store(tmp_path / name), devices={DEV.token: DEV}, operators=OPS,
                                 role=role, bus=bus, state=MemoryState()))


def paths(client):
    return {(m, r.path) for r in client.app.router.routes for m in getattr(r, "methods", ())}


# ── ① 역할마다 자기 경로만 ──
def test_each_role_has_only_its_own_routes(tmp_path):
    ing, op, rep, al = (mk(tmp_path, r) for r in ("ingest", "operator", "report", "all"))
    ev, summ = ("POST", "/api/v1/sites/{site_id}/events"), ("GET", "/api/v1/sites/{site_id}/summary")
    block, report = ("GET", "/api/v1/sites/{site_id}/blocklist"), ("POST", "/api/v1/sites/{site_id}/report")
    internal = ("POST", "/internal/sites/{site_id}/report")
    assert {ev, summ} <= paths(ing) and not ({block, report, internal} & paths(ing))
    assert {block, report} <= paths(op) and not ({ev, summ, internal} & paths(op))
    assert internal in paths(rep) and not ({ev, summ, block, report} & paths(rep))
    assert {ev, summ, block, report} <= paths(al) and internal not in paths(al)            # all 은 report 내부 API 만 빼고 전부
    for c in (ing, op, rep, al):
        assert ("GET", "/healthz") in paths(c)


def test_wrong_role_endpoint_is_404(tmp_path):
    ing = mk(tmp_path, "ingest")
    assert ing.get("/api/v1/sites/site-a/blocklist", headers=HDR_OP).status_code == 404       # 운전원 API 는 수신 서비스에 없다
    op = mk(tmp_path, "operator")
    assert post(op, MBW, 1).status_code in (404, 405)                                           # 장치 API 는 운전원 서비스에 없다


# ── ② 분리 모드가 모놀리스와 같은 결과 ──
def drain(bus, store):
    """detection → response → alert 를 비어 있을 때까지 돌린다. 알림 메시지를 모아 돌려준다."""
    sent = []
    sender = lambda site, kind, detail: sent.append((site, kind, detail))      # noqa: E731
    for _ in range(5):
        n = workers.step(bus, "detection", lambda m: workers.handle_event(store, bus, m))
        n += workers.step(bus, "response", lambda m: workers.handle_detection(store, bus, m))
        n += workers.step(bus, "alert", lambda m: workers.handle_alert(sender, m))
        if n == 0:
            break
    return sent


def snapshot(store):
    return ({d["kind"] for d in store.detections("site-a", 0)},
            sorted(r["action"] for r in store.responses("site-a", 0)),
            [b["ip"] for b in store.active_blocks("site-a")], store.safe_mode("site-a") is not None)


def test_split_mode_gives_same_result_as_monolith(tmp_path):
    mono = mk(tmp_path, "all", name="mono.db")
    assert post(mono, MBW, 1).status_code == 200
    want = snapshot(mono.app.state.store)

    bus = MemoryBus()
    ing = mk(tmp_path, "ingest", bus=bus, name="split.db")
    assert post(ing, MBW, 1).status_code == 200
    store = ing.app.state.store
    assert store.detections("site-a", 0) == [] and bus.length("events") == 1       # 수신은 저장 + 발행만 - 아직 탐지 전 (비동기)
    drain(bus, store)
    got = snapshot(store)
    assert got == want and got[0] == {"MODBUS_UNAUTH_WRITE"} and got[2] == ["10.0.0.9"] and got[3] is True

    op = mk(tmp_path, "operator", name="split.db")                                  # 운전원 서비스는 같은 저장소를 읽는다
    assert op.get("/api/v1/sites/site-a/blocklist", headers=HDR_OP).json()["blocked"][0]["ip"] == "10.0.0.9"


def test_auth_reject_reaches_operator_through_the_bus(tmp_path):
    """장치 구간 거부 → (수신이 탐지를 만들고) 버스로 response → NOTIFY → alert 까지 흐른다."""
    bus = MemoryBus()
    ing = mk(tmp_path, "ingest", bus=bus)
    assert post(ing, MBW, 1, secret=b"wrong").status_code == 401
    assert bus.length("events") == 0 and bus.length("detections") == 1
    sent = drain(bus, ing.app.state.store)
    assert len(sent) == 1 and sent[0][0] == "site-a" and sent[0][1] == "DEVICE_AUTH_REJECT"


def test_bus_publish_failure_does_not_fail_the_request(tmp_path):
    class Broken(MemoryBus):
        def publish(self, *a, **k):
            raise ConnectionError("redis down")
    ing = mk(tmp_path, "ingest", bus=Broken())
    assert post(ing, MBW, 1).status_code == 200                                         # 사건은 이미 저장됨 - 응답은 성공
    assert len(ing.app.state.store.events("site-a", 0)) == 1


# ── ③ 메시지 처리 (Redis) ──
@pytest.fixture
def rbus():
    b = RedisBus(REDIS_URL, prefix="t" + uuid.uuid4().hex[:8])
    yield b


@NEED_REDIS
def test_consumers_in_a_group_split_messages_without_duplicates(rbus):
    for i in range(20):
        rbus.publish("events", {"i": i})
    a = rbus.read("events", "g", "c1", count=10)
    b = rbus.read("events", "g", "c2", count=10)
    ids = [m["i"] for _, m in a + b]
    assert sorted(ids) == list(range(20)) and len(set(ids)) == 20                       # 겹치지 않고 빠지지 않는다


@NEED_REDIS
def test_failed_message_is_redelivered_and_success_is_acked(rbus, monkeypatch):
    monkeypatch.setattr(busmod, "CLAIM_IDLE_MS", 0)
    rbus.publish("events", {"x": 1})
    calls = []

    def flaky(m):
        calls.append(m)
        if len(calls) == 1:
            raise RuntimeError("처리 중 죽음")
    assert workers.step(rbus, "detection", flaky, "w1") == 0                            # 첫 시도 실패 - ack 안 함
    assert workers.step(rbus, "detection", flaky, "w2") == 1                            # 다른 소비자가 가져가서 성공
    assert workers.step(rbus, "detection", flaky, "w2") == 0                            # ack 됐으니 더 없다
    assert len(calls) == 2


@NEED_REDIS
def test_poison_message_is_quarantined(rbus, monkeypatch):
    monkeypatch.setattr(busmod, "CLAIM_IDLE_MS", 0)
    rbus.publish("events", {"bad": True})

    def always_fail(m):
        raise RuntimeError("독약")
    for _ in range(busmod.MAX_DELIVERIES + 3):
        workers.step(rbus, "detection", always_fail, "w1")
    assert rbus.length("events:dead") == 1                                              # 무한 반복하지 않고 격리
    assert workers.step(rbus, "detection", always_fail, "w1") == 0


@NEED_REDIS
def test_split_pipeline_over_real_redis(tmp_path, rbus):
    ing = mk(tmp_path, "ingest", bus=rbus)
    assert post(ing, MBW, 1).status_code == 200
    drain(rbus, ing.app.state.store)
    assert snapshot(ing.app.state.store)[0] == {"MODBUS_UNAUTH_WRITE"}


# ── ④ report 서비스와 내부 인증 ──
def test_internal_report_is_closed_without_token(tmp_path, monkeypatch):
    rep = mk(tmp_path, "report")
    monkeypatch.delenv("INTERNAL_TOKEN", raising=False)
    assert rep.post("/internal/sites/site-a/report").status_code == 503                  # 토큰이 설정 안 됐으면 열지 않는다
    monkeypatch.setenv("INTERNAL_TOKEN", "s3cret")
    assert rep.post("/internal/sites/site-a/report").status_code == 401
    assert rep.post("/internal/sites/site-a/report", headers={"X-Internal-Token": "nope"}).status_code == 401
    r = rep.post("/internal/sites/site-a/report", headers={"X-Internal-Token": "s3cret"})
    assert r.status_code == 200 and "report" in r.json()


def test_operator_forwards_report_to_report_service(tmp_path, monkeypatch):
    op = mk(tmp_path, "operator")
    monkeypatch.setenv("REPORT_URL", "http://report:8000")
    monkeypatch.setenv("INTERNAL_TOKEN", "s3cret")
    seen = {}

    class Resp:
        def read(self):
            return b'{"engine": "rules", "events": 0, "report": {"risk_level": "LOW"}}'

    def fake_urlopen(req, timeout=None, context=None):
        seen["url"], seen["token"] = req.full_url, req.get_header("X-internal-token")
        return Resp()
    monkeypatch.setattr("app.main.urllib.request.urlopen", fake_urlopen)
    r = op.post("/api/v1/sites/site-a/report?minutes=30", headers=HDR_OP)
    assert r.status_code == 200 and r.json()["engine"] == "rules"
    assert seen == {"url": "http://report:8000/internal/sites/site-a/report?minutes=30", "token": "s3cret"}
    assert op.post("/api/v1/sites/site-a/report").status_code == 401                    # 운전원 인증은 그대로 먼저 본다


def test_alert_sender_posts_to_webhook(monkeypatch):
    got = {}

    class R:
        def read(self):
            return b""

    def fake(req, timeout=None):
        got["url"], got["body"] = req.full_url, json.loads(req.data)
        return R()
    monkeypatch.setattr(workers.urllib.request, "urlopen", fake)
    workers.make_sender("http://hook/x")("site-a", "K", "d")
    assert got["url"] == "http://hook/x" and "site-a" in got["body"]["text"] and "K" in got["body"]["text"]
    workers.make_sender(None)("site-a", "K", "d")                                         # URL 이 없으면 로그만 (예외 없음)


# ── CodeQL 이 PR #7 에서 찾은 것 (SSRF · 로그 주입 · 예외 노출) ──
def test_clean_strips_newlines_for_logs():
    from app.pipeline import clean
    assert "\n" not in clean("a\nforged line site=evil") and "\r" not in clean("a\r\nb") and len(clean("x" * 999)) == 200


def test_report_forward_url_encodes_site_id(tmp_path, monkeypatch):
    """사이트 이름이 내부 호출 주소의 구조(질의 · 경로)를 바꾸지 못한다 - 인코딩되어 나간다."""
    ops = {"op-x": {"name": "x", "token": "op-x", "sites": ["a?x=1#frag"]}}
    op = TestClient(create_app(store=Store(tmp_path / "t.db"), devices={}, operators=ops, role="operator", state=MemoryState()))
    monkeypatch.setenv("REPORT_URL", "http://report:8000")
    seen = {}

    class Resp:
        def read(self):
            return b'{"engine": "rules", "events": 0, "report": {}}'

    def fake(req, timeout=None, context=None):
        seen["u"] = req.full_url
        return Resp()
    monkeypatch.setattr("app.main.urllib.request.urlopen", fake)
    r = op.post("/api/v1/sites/a%3Fx%3D1%23frag/report?minutes=5", headers={"Authorization": "Bearer op-x"})
    assert r.status_code == 200 and "u" in seen                                           # 반드시 호출 지점까지 갔다
    assert seen["u"] == "http://report:8000/internal/sites/a%3Fx%3D1%23frag/report?minutes=5"


def test_ai_error_does_not_leak_exception_message(monkeypatch):
    from app import report as reportmod

    class Boom:
        def __getattr__(self, n):
            raise RuntimeError("secret-internal-host:8443 refused")
    engine, rep = reportmod.make_report([{"device_t": 1, "type": "FAIL", "detail": "x"}], client=Boom())
    assert engine == "rules" and rep["ai_error"] == "RuntimeError"                    # 종류만, 메시지는 응답에 없다
    assert "secret-internal-host" not in json.dumps(rep)
