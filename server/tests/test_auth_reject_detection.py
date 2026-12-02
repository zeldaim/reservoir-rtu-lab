"""장치 구간 인증 거부가 '탐지'로 남는다 + 탐지 JSON 로그(SIEM 입력).

Validation Report §3 에서 드러난 구멍: 서명 위조 · 재전송 · 오래된 시각 · 알 수 없는 토큰은 전부 거부됐지만(성공 0/10)
탐지 기록은 0/10 이었다. 막는 것과 알아채는 것은 다르다 - 이 시험이 그 둘을 함께 확인한다.
"""
import json
import os
import sys
import time
from pathlib import Path

import pytest

os.environ["RTU_AUTOSTART"] = "0"
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from fastapi.testclient import TestClient  # noqa: E402

from app.main import create_app  # noqa: E402
from app.security import Device, sign  # noqa: E402
from app.store import Store  # noqa: E402

DEV_A = Device("rtu-a1", "site-a", "tok-a1", b"secret-a1")
DEV_B = Device("rtu-b1", "site-b", "tok-b1", b"secret-b1")
OPS = {"op-a": {"name": "운전원A", "token": "op-a", "sites": ["site-a"]}}
EV = [{"t": 12, "type": "FAIL", "detail": "1/5 in 60s"}]


@pytest.fixture
def client(tmp_path):
    app = create_app(store=Store(tmp_path / "t.db"), devices={d.token: d for d in (DEV_A, DEV_B)}, operators=OPS)
    return TestClient(app)


def post(client, dev, site, seq, ts=None, secret=None, token=None, ip="10.0.0.9"):
    body = json.dumps({"events": EV}).encode()
    ts = int(time.time()) if ts is None else ts
    return client.post(f"/api/v1/sites/{site}/events", content=body, headers={
        "Authorization": f"Bearer {token or dev.token}", "X-Timestamp": str(ts), "X-Seq": str(seq),
        "X-Signature": sign(secret or dev.secret, ts, seq, body), "X-Client-IP": ip,
        "Content-Type": "application/json"})


def detections(client, site="site-a"):
    r = client.get(f"/api/v1/sites/{site}/detections", headers={"Authorization": "Bearer op-a"})
    assert r.status_code == 200
    return [d for d in r.json()["detections"] if d["kind"] == "DEVICE_AUTH_REJECT"]


def test_forged_signature_is_rejected_and_detected(client):
    assert post(client, DEV_A, "site-a", 1, secret=b"guess").status_code == 401
    d = detections(client)
    assert len(d) == 1 and d[0]["reason"] == "bad_signature" and d[0]["status"] == 401
    assert d[0]["src_ip"] == "10.0.0.9"


def test_each_rejection_reason_is_detected(client):
    assert post(client, DEV_A, "site-a", 1).status_code == 200
    assert post(client, DEV_A, "site-a", 1).status_code == 409                          # 재전송
    assert post(client, DEV_A, "site-a", 2, ts=int(time.time()) - 3600).status_code == 401   # 오래된 시각
    assert post(client, DEV_A, "site-a", 3, token="nope").status_code == 401                 # 알 수 없는 토큰
    assert {d["reason"] for d in detections(client)} == {"replayed_seq", "stale_timestamp", "unknown_token"}


def test_repeated_attempts_are_deduplicated_per_reason(client):
    for seq in range(1, 6):
        assert post(client, DEV_A, "site-a", seq, secret=b"guess").status_code == 401
    assert len(detections(client)) == 1                          # 이유가 같으면 60초에 한 번만 (저장소 보호)


def test_unknown_site_names_do_not_grow_the_store(client):
    """공격자가 아무 사이트 이름으로 지어내 보내도 탐지 기록이 늘지 않는다 (저장소 부풀리기 방지)."""
    for i in range(5):
        assert post(client, DEV_A, f"invented-{i}", 1).status_code == 403
        assert client.app.state.store.detections(f"invented-{i}", 0) == []


def test_wrong_site_for_a_real_token_is_detected_on_the_target_site(client):
    assert post(client, DEV_A, "site-b", 1).status_code == 403   # site-a 토큰으로 site-b 에 보냄
    row = client.app.state.store.detections("site-b", 0)
    assert [d["reason"] for d in row if d["kind"] == "DEVICE_AUTH_REJECT"] == ["wrong_site"]


def test_rejection_triggers_notify_only_never_blocks(client):
    post(client, DEV_A, "site-a", 1, secret=b"guess")
    r = client.get("/api/v1/sites/site-a/responses", headers={"Authorization": "Bearer op-a"}).json()["responses"]
    assert [x["action"] for x in r] == ["NOTIFY"]                # 이미 거부된 요청이라 차단 · 안전 모드는 걸지 않는다
    assert client.get("/api/v1/sites/site-a/blocklist", headers={"Authorization": "Bearer op-a"}).json() == {
        "blocked": [], "safe_mode": None}


def test_valid_request_creates_no_detection(client):
    assert post(client, DEV_A, "site-a", 1).status_code == 200
    assert detections(client) == []


def test_detection_log_is_a_json_line_when_enabled(tmp_path, monkeypatch):
    log = tmp_path / "det.json"
    monkeypatch.setenv("DETECTION_LOG", str(log))
    app = create_app(store=Store(tmp_path / "t.db"), devices={DEV_A.token: DEV_A}, operators=OPS)
    c = TestClient(app)
    post(c, DEV_A, "site-a", 1, secret=b"guess")
    rows = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
    assert len(rows) == 1
    assert rows[0]["source"] == "rtu-server" and rows[0]["kind"] == "DEVICE_AUTH_REJECT"
    assert rows[0]["site_id"] == "site-a" and rows[0]["reason"] == "bad_signature" and rows[0]["ts"] > 0


def test_detection_log_off_by_default_and_unwritable_path_does_not_break_detection(tmp_path, monkeypatch):
    monkeypatch.delenv("DETECTION_LOG", raising=False)
    s = Store(tmp_path / "a.db")
    assert s.add_detection("site-a", {"kind": "X", "window": "w", "detail": "d"}, 0) is True
    monkeypatch.setenv("DETECTION_LOG", str(tmp_path / "no_such_dir" / "x.json"))    # 쓸 수 없는 경로
    s2 = Store(tmp_path / "b.db")
    assert s2.add_detection("site-a", {"kind": "X", "window": "w", "detail": "d"}, 0) is True   # 로그 실패가 탐지를 죽이지 않는다
    assert len(s2.detections("site-a", 0)) == 1
