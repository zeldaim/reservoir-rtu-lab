"""실제 연결 1단계 - 읽기 전용 어댑터 (docs/실제연결_단계.md).

현장 데이터(SCADA 히스토리언 · 운영 DB)를 **직접 읽지 않고**, 현장이 내보낸 파일(CSV)을 읽어 이 앱의 사건(PLANT_TEL)으로 바꿔
어댑터 자신의 장치 신원으로 서명해 보낸다. 제어 시스템 쪽으로는 쓸 길이 없다:
  - 원본은 읽기 모드로만 연다 (open(..., "r")). DB · OPC UA 드라이버를 import 하지 않는다.
  - 서버로 나가는 요청은 POST /api/v1/sites/{site}/events 하나뿐이다 (장치와 같은 서명 · 시각 · 일련번호 규칙, server/app/security.py).
  - 원본 위치는 일방향 반출본(DMZ 의 복사본 폴더)을 가리키게 한다. 운영망 경로를 주지 않는다.

현장마다 열 이름 · 태그 이름이 다르므로 매핑 파일(site_map.example.json)로만 맞춘다 - 코드를 고치지 않는다.
이어 보내기: 마지막으로 보낸 시각과 일련번호를 상태 파일에 남긴다. 다시 켜도 같은 행을 두 번 보내지 않고, 서버의 재전송 거부(409)에 걸리지 않는다.

한계: CSV 반출본 하나만 지원한다. 히스토리언 API · OPC UA 읽기는 같은 모양(rows() → 사건)으로 붙일 자리만 있다.
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import hashlib
import hmac
import json
import os
import sys
import time
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))     # 스크립트로 실행해도 plant 패키지(기준선 탐지)를 찾게

MAX_EVENTS = 50                                    # 서버 한 번 전송 최대 (server/app/main.py MAX_EVENTS)
FIELDS = {"ph": "AIT-802", "ntu": "AIT-801", "cl": "AIT-803"}   # PLANT_TEL 글자 키 → 태그 (plant/rtu_feed.py 와 같은 모양)


def load_map(path: str | Path) -> dict:
    m = json.loads(Path(path).read_text(encoding="utf-8"))
    for k in ("site", "ts_column", "tags"):
        if k not in m:
            raise SystemExit(f"매핑 파일에 '{k}' 가 없다")
    unknown = set(m["tags"]) - set(FIELDS)
    if unknown:
        raise SystemExit(f"모르는 태그 키 {sorted(unknown)} - 쓸 수 있는 키: {sorted(FIELDS)}")
    return m


def rows(source: str | Path, m: dict, after: str = ""):
    """반출 CSV 를 읽기 전용으로 열어 (시각, {키: 값}) 을 시간 순으로 낸다. after 보다 늦은 행만. 값이 빈 칸이면 그 키를 뺀다."""
    flt = m.get("filter", {})
    after_t = dt.datetime.fromisoformat(after) if after else None
    out = []
    with open(source, "r", encoding=m.get("encoding", "utf-8"), newline="") as f:
        for r in csv.DictReader(f):
            if any(r.get(k) != v for k, v in flt.items()):
                continue
            try:
                t = dt.datetime.fromisoformat((r.get(m["ts_column"]) or "").strip())
            except ValueError:
                continue                           # 시각이 깨진 행은 버린다 (추측해서 채우지 않는다)
            if t.tzinfo is not None:
                t = t.astimezone().replace(tzinfo=None)      # 시간대가 붙은 값은 현지 시각으로 맞춘다
            ts = t.isoformat()                     # 'T' / 공백 · 초 생략 같은 표기 차이를 한 모양으로 (글자 비교로 순서가 틀리지 않게)
            if after_t is not None and t <= after_t:
                continue
            vals = {}
            for key, col in m["tags"].items():
                try:
                    vals[key] = float(r[col])
                except (KeyError, TypeError, ValueError):
                    pass                           # 결측 = 그 센서만 '-' 로 보낸다 (0 으로 채우지 않는다)
            out.append((ts, vals))
    out.sort(key=lambda x: x[0])
    return out


def to_event(ts: str, vals: dict) -> dict:
    """한 행 → PLANT_TEL 사건. 서버 탐지 · 정수장 화면이 이미 읽는 모양 ('ph=7.96 ntu=0.051 cl=0.837', 없는 값은 '-')."""
    fmt = {"ph": "{:.2f}", "ntu": "{:.3f}", "cl": "{:.3f}"}
    detail = " ".join(f"{k}={fmt[k].format(vals[k]) if k in vals else '-'}" for k in ("ph", "ntu", "cl"))
    epoch = int(dt.datetime.fromisoformat(ts).timestamp())
    return {"t": epoch, "type": "PLANT_TEL", "detail": detail}


def sign(secret: bytes, ts: int, seq: int, body: bytes) -> str:
    return hmac.new(secret, f"{ts}\n{seq}\n".encode() + body, hashlib.sha256).hexdigest()


class State:
    """마지막으로 보낸 원본 시각 · 일련번호. 서버가 받은 뒤에만 갱신한다 (실패하면 다음에 같은 행을 다시 보낸다)."""

    def __init__(self, path: str | Path):
        self.path = Path(path)
        d = json.loads(self.path.read_text(encoding="utf-8")) if self.path.exists() else {}
        self.after, self.seq = d.get("after", ""), int(d.get("seq", 0))

    def save(self) -> None:
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps({"after": self.after, "seq": self.seq}), encoding="utf-8")
        os.replace(tmp, self.path)


def make_poster(server: str, site: str, token: str, secret: bytes, timeout: float = 10.0):
    url = f"{server.rstrip('/')}/api/v1/sites/{site}/events"

    def post(events: list[dict], seq: int) -> int:
        body = json.dumps({"events": events}, ensure_ascii=False).encode()
        ts = int(time.time())
        req = urllib.request.Request(url, data=body, method="POST", headers={
            "Content-Type": "application/json", "Authorization": f"Bearer {token}",
            "X-Timestamp": str(ts), "X-Seq": str(seq), "X-Signature": sign(secret, ts, seq, body)})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status
    return post


class Baseline:
    """이 시설의 평소 값(plant/real_detect.BaselineDetector, 6σ)에서 벗어난 행에 PLANT_BASE 사건을 하나 더 붙인다.
    서버의 PLANT_BASELINE_DEVIATION 규칙이 이 사건을 본다. 기준선은 처음 train 행으로만 배운다 (그 뒤 행으로 평가)."""

    def __init__(self, history: list[tuple[str, dict]], train: int, thr: float = 6.0):
        from plant.real_detect import BaselineDetector
        full = [{FIELDS[k]: v[k] for k in FIELDS} for _, v in history[:train] if all(k in v for k in FIELDS)]
        if len(full) < 24:
            raise SystemExit(f"기준선을 배울 행이 부족하다 ({len(full)}행, 최소 24)")
        self.det, self.thr = BaselineDetector().fit(full), thr

    def check(self, vals: dict) -> dict | None:
        if not all(k in vals for k in FIELDS):
            return None
        d = {FIELDS[k]: vals[k] for k in FIELDS}
        if float(self.det.scores([d])[0]) <= self.thr:
            return None
        return {"type": "PLANT_BASE", "detail": self.det.explain(d)[:31]}


def run_once(source, m: dict, state: State, post, limit: int = 0, baseline: Baseline | None = None) -> int:
    """아직 안 보낸 행을 보낸다 (한 번에 사건 MAX_EVENTS 건 이하). 보낸 행 수를 돌려준다. post 가 예외를 내면 거기서 멈춘다 (상태는 성공한 데까지)."""
    todo = rows(source, m, state.after)
    if limit:
        todo = todo[:limit]
    step = MAX_EVENTS // 2 if baseline else MAX_EVENTS          # 행 하나가 사건 두 건(PLANT_TEL + PLANT_BASE)이 될 수 있다
    sent, i = 0, 0
    while i < len(todo):
        end = min(i + step, len(todo))
        # 같은 시각 행이 묶음 경계에서 갈리면, 이어 보낼 때 '그 시각 이후'만 읽어 나머지를 잃는다 → 그 시각 행은 통째로 다음 묶음으로
        if end < len(todo) and todo[end][0] == todo[end - 1][0]:
            j = end
            while j > i and todo[j - 1][0] == todo[end][0]:
                j -= 1
            if j > i:                              # (묶음 전체가 한 시각이면 자를 수 없다 - 그대로 보낸다. 한 시각에 25행 넘는 원본은 지원 밖)
                end = j
        chunk = todo[i:end]
        i = end
        evs = []
        for ts, v in chunk:
            evs.append(to_event(ts, v))
            hit = baseline.check(v) if baseline else None
            if hit:
                evs.append({"t": evs[-1]["t"], **hit})
        seq = max(state.seq + 1, int(time.time() * 1000))     # 서버는 장치별로 이전보다 큰 번호만 받는다
        post(evs, seq)
        state.after, state.seq = chunk[-1][0], seq
        state.save()
        sent += len(chunk)
    return sent


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="읽기 전용 어댑터: 현장 반출 CSV → 서명된 PLANT_TEL 사건")
    ap.add_argument("--source", required=True, help="현장이 내보낸 CSV (DMZ 복사본 - 운영망 경로를 주지 말 것)")
    ap.add_argument("--map", required=True, help="현장 매핑 파일 (adapter/site_map.example.json 참고)")
    ap.add_argument("--state", default="adapter_state.json")
    ap.add_argument("--server", default=os.environ.get("RTU_SERVER", ""))
    ap.add_argument("--limit", type=int, default=0, help="이번에 보낼 최대 행 수 (0 = 전부)")
    ap.add_argument("--baseline-train", type=int, default=0, help="원본 앞 N 행으로 평소 값을 배워, 벗어난 행에 PLANT_BASE 를 붙인다 (0 = 안 함)")
    ap.add_argument("--dry-run", action="store_true", help="보내지 않고 만들 사건만 출력 (상태 파일도 안 바꾼다)")
    a = ap.parse_args(argv)
    m = load_map(a.map)
    base = Baseline(rows(a.source, m), a.baseline_train) if a.baseline_train else None
    if a.dry_run:
        todo = rows(a.source, m, State(a.state).after)
        for ts, v in (todo[:a.limit] if a.limit else todo):
            print(json.dumps(to_event(ts, v), ensure_ascii=False))
            hit = base.check(v) if base else None
            if hit:
                print(json.dumps(hit, ensure_ascii=False))
        print(f"# {len(todo)}행 대기 (보내지 않음)", file=sys.stderr)
        return 0
    token, secret = os.environ.get("ADAPTER_TOKEN", ""), os.environ.get("ADAPTER_SECRET", "")
    if not (a.server and token and secret):
        raise SystemExit("--server(또는 RTU_SERVER) · ADAPTER_TOKEN · ADAPTER_SECRET 가 필요하다 (서버 DEVICES 에 어댑터 신원 등록)")
    n = run_once(a.source, m, State(a.state), make_poster(a.server, m["site"], token, secret.encode()), a.limit, base)
    print(f"보냄 {n}행 → {m['site']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
