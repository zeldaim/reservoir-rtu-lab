"""실제 연결 1 · 2단계 시험 - 읽기 전용 어댑터가 만든 서명 사건을 진짜 서버 앱이 받는가 · 이어 보내기 · 섀도 측정."""
import json
import os
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "server"))
os.environ["RTU_AUTOSTART"] = "0"

from adapter import historian_csv as hc  # noqa: E402
from adapter import shadow_eval  # noqa: E402

DATA = ROOT / "demo" / "data" / "kwater_seongnam.csv"
MAP = ROOT / "adapter" / "site_map.example.json"


def test_rows_filter_and_missing(tmp_path):
    src = tmp_path / "x.csv"
    src.write_text("ts,plant_name,use_kind,ph,turbidity_ntu,chlorine_mgl\n"
                   "2026-12-01T01:00:00,A,생활정수,7.1,0.05,\n"          # 염소 결측
                   "bad-time,A,생활정수,7.1,0.05,0.8\n"                   # 시각 깨짐 → 버림
                   "2026-12-01T00:00:00,A,생활정수,7.0,0.04,0.7\n"
                   "2026-12-01T02:00:00,B,생활정수,9.9,0.04,0.7\n", encoding="utf-8")   # 다른 시설
    m = {"site": "s", "ts_column": "ts", "filter": {"plant_name": "A"}, "tags": {"ph": "ph", "ntu": "turbidity_ntu", "cl": "chlorine_mgl"}}
    r = hc.rows(src, m)
    assert [ts for ts, _ in r] == ["2026-12-01T00:00:00", "2026-12-01T01:00:00"]        # 시간 순
    assert hc.to_event(*r[1])["detail"] == "ph=7.10 ntu=0.050 cl=-"                       # 결측은 '-' (0 으로 안 채움)
    assert hc.rows(src, m, after="2026-12-01T00:00:00") == r[1:]


def test_map_rejects_unknown_tag(tmp_path):
    p = tmp_path / "m.json"
    p.write_text(json.dumps({"site": "s", "ts_column": "ts", "tags": {"flow": "f"}}), encoding="utf-8")
    with pytest.raises(SystemExit):
        hc.load_map(p)


def test_source_is_never_modified(tmp_path):
    src = tmp_path / "copy.csv"
    src.write_bytes(DATA.read_bytes())
    before = (src.read_bytes(), src.stat().st_mtime_ns)
    st = hc.State(tmp_path / "st.json")
    hc.run_once(src, hc.load_map(MAP), st, lambda evs, seq: 200, limit=10)
    assert (src.read_bytes(), src.stat().st_mtime_ns) == before


def _server(tmp_path):
    from fastapi.testclient import TestClient
    from app.main import create_app
    from app.security import Device
    from app.store import Store
    dev = Device("adapter-1", "reservoir-1", "tok-adapter", b"adapter-secret")
    c = TestClient(create_app(store=Store(tmp_path / "srv.db"), devices={dev.token: dev},
                              operators={"op": {"name": "op", "token": "op", "sites": ["reservoir-1"]}}))

    def post(events, seq):
        body = json.dumps({"events": events}, ensure_ascii=False).encode()
        ts = int(time.time())
        r = c.post("/api/v1/sites/reservoir-1/events", content=body, headers={
            "Content-Type": "application/json", "Authorization": "Bearer tok-adapter", "X-Timestamp": str(ts),
            "X-Seq": str(seq), "X-Signature": hc.sign(b"adapter-secret", ts, seq, body)})
        assert r.status_code == 200, r.text
        return r.status_code
    return c, post


def test_adapter_to_real_server_resumes_without_duplicates(tmp_path):
    c, post = _server(tmp_path)
    m, st = hc.load_map(MAP), hc.State(tmp_path / "st.json")
    assert hc.run_once(DATA, m, st, post, limit=60) == 60
    st2 = hc.State(tmp_path / "st.json")                                   # 재시작
    assert hc.run_once(DATA, m, st2, post) == 194 - 60                       # 남은 행만, 서버의 재전송 거부(409)에 안 걸림
    assert hc.run_once(DATA, m, hc.State(tmp_path / "st.json"), post) == 0
    ev = c.get("/api/v1/sites/reservoir-1/events?minutes=60", headers={"Authorization": "Bearer op"}).json()["events"]
    assert sum(e["type"] == "PLANT_TEL" for e in ev) == 194


def test_baseline_spoof_reaches_server_detection(tmp_path):
    """평소 값으로 배운 뒤 pH 를 7.30 으로 위조한 행 → PLANT_BASE → 서버 PLANT_BASELINE_DEVIATION 사건.
    탐지는 데이터 시각을 따른다 - 몇 주 전 행을 뒤늦게 보내면 지금 경보가 되지 않는다(맞는 동작). 그래서 위조 행은 지금 시각으로 만든다."""
    import datetime as dt
    c, post = _server(tmp_path)
    m = hc.load_map(MAP)
    lines = DATA.read_text(encoding="utf-8").splitlines()
    head, body = lines[0], lines[1:]
    last = body[-1].split(",")
    last[0] = dt.datetime.now().replace(microsecond=0).isoformat()
    last[4] = "7.30"                                                       # ph 열
    src = tmp_path / "spoof.csv"
    src.write_text("\n".join([head, *body[:-1], ",".join(last)]) + "\n", encoding="utf-8")
    base = hc.Baseline(hc.rows(src, m), train=136)
    st = hc.State(tmp_path / "st.json")
    st.after = hc.rows(src, m)[-2][0]                                       # 마지막(위조) 행만 보낸다
    hc.run_once(src, m, st, post, baseline=base)
    dets = c.get("/api/v1/sites/reservoir-1/detections", headers={"Authorization": "Bearer op"}).json()
    assert any(d["kind"] == "PLANT_BASELINE_DEVIATION" for d in dets["detections"])


def test_shadow_eval_seongnam():
    m = hc.load_map(MAP)
    series = [{hc.FIELDS[k]: v[k] for k in hc.FIELDS} for _, v in hc.rows(DATA, m)]
    r = shadow_eval.evaluate(series)
    assert r["eval_hours"] == 59 and r["all_hours"] == 194
    assert r["rules"]["HMI_WARN"]["all"]["alert_hours"] == 14                # 고정 경고선 8.0 이 평소 값에서 울린 시간 (7.2%)
    assert r["rules"]["REGULATORY"]["all"]["alert_hours"] == 0
    lo, hi = r["site_warn_limits"]["AIT-802"]
    assert lo < 7.9 < hi                                                    # 이 시설 pH 평소 값(약 7.9)이 시설 경고선 안


def test_old_rows_do_not_raise_live_detection(tmp_path):
    """몇 주 전 반출본을 처음 밀어 넣어도(백필) 지금 경보는 나지 않는다 - 데이터 시각이 탐지 창 밖."""
    c, post = _server(tmp_path)
    m = hc.load_map(MAP)
    rows = hc.rows(DATA, m)
    fake = [(ts, {**v, "ph": 7.30}) for ts, v in rows[-1:]]
    base = hc.Baseline(rows, train=136)
    evs = [hc.to_event(*fake[0]), {"t": hc.to_event(*fake[0])["t"], **base.check(fake[0][1])}]
    post(evs, 1)
    dets = c.get("/api/v1/sites/reservoir-1/detections", headers={"Authorization": "Bearer op"}).json()
    assert not any(d["kind"] == "PLANT_BASELINE_DEVIATION" for d in dets["detections"])


def test_mixed_time_formats_and_same_time_rows_at_batch_edge(tmp_path, monkeypatch):
    """보안 검토 12-17: 시각을 글자로 비교하면 'T' / 공백 표기가 섞일 때 순서가 틀리고, 같은 시각 행이 묶음 경계에서 갈리면 이어 보낼 때 잃는다."""
    monkeypatch.setattr(hc, "MAX_EVENTS", 4)
    src = tmp_path / "x.csv"
    lines = ["ts,ph,turbidity_ntu,chlorine_mgl"]
    lines += [f"2026-12-01 0{h}:00,7.0,0.05,0.8" for h in range(3)]          # 공백 표기
    lines += ["2026-12-01T03:00:00,7.1,0.05,0.8", "2026-12-01T03:00:00,7.2,0.05,0.8"]   # 같은 시각 두 행 (경계 3~4번째)
    lines += ["2026-12-01T04:00,7.3,0.05,0.8"]                                 # 초 생략
    src.write_text("\n".join(lines) + "\n", encoding="utf-8")
    m = {"site": "s", "ts_column": "ts", "tags": {"ph": "ph", "ntu": "turbidity_ntu", "cl": "chlorine_mgl"}}
    got = []
    n = hc.run_once(src, m, hc.State(tmp_path / "st.json"), lambda evs, seq: got.append([e["detail"][:7] for e in evs]) or 200)
    assert n == 6 and [len(b) for b in got] == [3, 3]                          # 같은 시각 두 행은 같은 묶음
    assert hc.run_once(src, m, hc.State(tmp_path / "st.json"), lambda *a: 200) == 0


def test_runs_as_script_from_any_folder(tmp_path):
    """배포판에서 스크립트로 실행할 때 plant 를 못 찾던 문제 (12-17 패키지 확인에서 발견)."""
    import subprocess
    r = subprocess.run([sys.executable, str(ROOT / "adapter" / "historian_csv.py"), "--source", str(DATA), "--map", str(MAP),
                        "--state", str(tmp_path / "st.json"), "--dry-run", "--limit", "1", "--baseline-train", "136"],
                       cwd=tmp_path, capture_output=True, text=True, env={k: v for k, v in os.environ.items() if k != "PYTHONPATH"})
    assert r.returncode == 0, r.stderr
    assert '"PLANT_TEL"' in r.stdout
