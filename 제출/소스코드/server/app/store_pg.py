"""저장 — PostgreSQL. store.Store(SQLite)와 같은 StoreAPI 계약을 지킨다 (tests/test_store_contract.py 가 같은 시험으로 확인).

SQLite 와 달리 여러 워커 · 여러 서비스가 한 DB 를 같이 쓴다. 그래서 두 가지가 다르다.
  ① "검사 후 삽입"이 워커 사이에서 겹치지 않게 탐지 중복 제거는 advisory lock 으로 직렬화한다.
  ② 사건 + 일련번호는 한 트랜잭션 (반만 저장되지 않게) - SQLite 판과 같은 약속.
연결은 스레드마다 하나씩 (SQLite 판과 같은 이유 - 이벤트 루프와 스레드풀이 연결을 같이 쓰지 않게).
"""
from __future__ import annotations

import json
import re
import threading
import time

from .cases import next_state
from .store import MAX_DETAIL, MAX_TYPE, Store, _case_row

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
  id BIGSERIAL PRIMARY KEY,
  site_id TEXT NOT NULL, device_id TEXT NOT NULL, seq BIGINT NOT NULL,
  received_at DOUBLE PRECISION NOT NULL, device_t BIGINT, type TEXT NOT NULL, detail TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_events_site_time ON events(site_id, received_at);
CREATE TABLE IF NOT EXISTS device_seq (device_id TEXT PRIMARY KEY, last_seq BIGINT NOT NULL);
CREATE TABLE IF NOT EXISTS detections (
  id BIGSERIAL PRIMARY KEY, site_id TEXT NOT NULL, created_at DOUBLE PRECISION NOT NULL,
  kind TEXT NOT NULL, win TEXT NOT NULL, detail_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_det_site_time ON detections(site_id, created_at);
CREATE TABLE IF NOT EXISTS reports (
  id BIGSERIAL PRIMARY KEY, site_id TEXT NOT NULL, created_at DOUBLE PRECISION NOT NULL,
  engine TEXT NOT NULL, report_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS blocks (
  site_id TEXT NOT NULL, ip TEXT NOT NULL, until DOUBLE PRECISION NOT NULL, reason TEXT NOT NULL,
  created_at DOUBLE PRECISION NOT NULL, PRIMARY KEY (site_id, ip)
);
CREATE TABLE IF NOT EXISTS safe_mode (
  site_id TEXT PRIMARY KEY, until DOUBLE PRECISION NOT NULL, reason TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS responses (
  id BIGSERIAL PRIMARY KEY, site_id TEXT NOT NULL, created_at DOUBLE PRECISION NOT NULL,
  action TEXT NOT NULL, target TEXT NOT NULL, detail TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_resp_site_time ON responses(site_id, created_at);
CREATE TABLE IF NOT EXISTS cases (
  det_id BIGINT PRIMARY KEY, site_id TEXT NOT NULL, status TEXT NOT NULL, assignee TEXT, resolution TEXT,
  updated_at DOUBLE PRECISION NOT NULL
);
CREATE TABLE IF NOT EXISTS case_log (
  id BIGSERIAL PRIMARY KEY, det_id BIGINT NOT NULL, site_id TEXT NOT NULL, created_at DOUBLE PRECISION NOT NULL,
  operator TEXT NOT NULL, action TEXT NOT NULL, note TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_caselog_det ON case_log(det_id);
CREATE INDEX IF NOT EXISTS ix_events_site_dev ON events(site_id, device_id, received_at);
"""


class PgStore:
    def __init__(self, url: str, schema: str | None = None):
        import psycopg                                  # PostgreSQL 을 안 쓰는 환경에서는 import 도 안 한다
        from psycopg import sql
        if schema is not None and not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,62}", schema):
            raise ValueError("스키마 이름은 영문 · 숫자 · _ 만 (식별자는 자리표시자로 못 넘기니 모양을 먼저 검사한다)")
        self._pg, self._sql = psycopg, sql
        self.url, self.schema = url, schema
        self._tl = threading.local()
        self.conn                                         # 시작할 때 한 번 연결해서 스키마까지 만든다

    def _connect(self):
        """새 연결 + 스키마 보장. DB 파드가 다시 떠서 비어 있어도 테이블이 다시 만들어진다 (IF NOT EXISTS 라 되풀이해도 안전)."""
        opts = f"-c search_path={self.schema}" if self.schema else None
        c = self._pg.connect(self.url, autocommit=True, options=opts)
        with c.transaction():
            if self.schema:
                c.execute(self._sql.SQL("CREATE SCHEMA IF NOT EXISTS {}").format(self._sql.Identifier(self.schema)))  # calling-ok: 식별자는 sql.Identifier 로 인용 + 이름 모양 검사(생성자)
            c.execute("SELECT pg_advisory_xact_lock(42)")     # 여러 워커가 동시에 시작해도 스키마 생성이 겹치지 않게
            c.execute(SCHEMA)
        return c

    @property
    def conn(self):
        c = getattr(self._tl, "c", None)
        if c is None or c.closed or c.broken:
            self._tl.c = c = self._connect()
        return c

    def _drop_conn(self) -> None:
        c = getattr(self._tl, "c", None)
        self._tl.c = None
        if c is not None:
            try:
                c.close()
            except Exception:
                pass

    def drop_schema(self) -> None:                      # 시험 정리용
        self.conn.execute(self._sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(self._sql.Identifier(self.schema)))  # calling-ok: 식별자는 sql.Identifier 로 인용 + 이름 모양 검사(생성자)

    def last_seq(self) -> dict[str, int]:
        return dict(self.conn.execute("SELECT device_id, last_seq FROM device_seq").fetchall())

    def add_events(self, site_id, device_id, seq, events) -> int:
        now = time.time()
        rows = [(site_id, device_id, seq, now, e.get("t"), str(e.get("type", ""))[:MAX_TYPE],
                 str(e.get("detail", ""))[:MAX_DETAIL]) for e in events]
        with self.conn.transaction():                   # 사건과 일련번호를 한 번에
            with self.conn.cursor() as cur:
                cur.executemany("INSERT INTO events(site_id, device_id, seq, received_at, device_t, type, detail)"
                                " VALUES (%s,%s,%s,%s,%s,%s,%s)", rows)
            self.conn.execute("INSERT INTO device_seq(device_id, last_seq) VALUES (%s,%s) "
                              "ON CONFLICT(device_id) DO UPDATE SET last_seq=EXCLUDED.last_seq", (device_id, seq))
        return len(rows)

    def events(self, site_id, since, limit=500) -> list[dict]:
        cur = self.conn.execute("SELECT received_at, device_id, device_t, type, detail FROM ("
                                " SELECT id, received_at, device_id, device_t, type, detail FROM events"
                                " WHERE site_id=%s AND received_at>=%s ORDER BY received_at DESC, id DESC LIMIT %s"
                                ") t ORDER BY received_at, id", (site_id, since, limit))
        return [{"received_at": r[0], "device_id": r[1], "device_t": r[2], "type": r[3], "detail": r[4]}
                for r in cur.fetchall()]

    def add_detection(self, site_id, det, dedupe_s) -> bool:
        now = time.time()
        with self.conn.transaction():
            # 같은 (사이트 · 종류 · 창)을 다루는 워커끼리 순서대로: 둘이 동시에 "없음"을 보고 둘 다 넣는 일을 막는다
            self.conn.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))", (f"{site_id}\x1f{det['kind']}\x1f{det['window']}",))
            if dedupe_s > 0 and self.conn.execute("SELECT 1 FROM detections WHERE site_id=%s AND kind=%s AND win=%s AND created_at>=%s",   # 0 = 늘 남김
                                 (site_id, det["kind"], det["window"], now - dedupe_s)).fetchone():
                return False
            self.conn.execute("INSERT INTO detections(site_id, created_at, kind, win, detail_json) VALUES (%s,%s,%s,%s,%s)",
                              (site_id, now, det["kind"], det["window"], json.dumps(det, ensure_ascii=False)))
        Store._log_detection(site_id, now, det)
        return True

    def detections(self, site_id, since) -> list[dict]:
        cur = self.conn.execute("SELECT created_at, detail_json FROM detections WHERE site_id=%s AND created_at>=%s "
                                "ORDER BY id", (site_id, since))
        return [{"created_at": r[0], **json.loads(r[1])} for r in cur.fetchall()]

    def save_report(self, site_id, engine, report) -> int:
        return self.conn.execute("INSERT INTO reports(site_id, created_at, engine, report_json) VALUES (%s,%s,%s,%s) RETURNING id",
                                 (site_id, time.time(), engine, json.dumps(report, ensure_ascii=False))).fetchone()[0]

    def latest_report(self, site_id) -> dict | None:
        r = self.conn.execute("SELECT created_at, engine, report_json FROM reports WHERE site_id=%s ORDER BY id DESC LIMIT 1",
                              (site_id,)).fetchone()
        return None if r is None else {"created_at": r[0], "engine": r[1], **json.loads(r[2])}

    def add_block(self, site_id, ip, until, reason) -> None:
        self.conn.execute("INSERT INTO blocks(site_id, ip, until, reason, created_at) VALUES (%s,%s,%s,%s,%s) "
                          "ON CONFLICT(site_id, ip) DO UPDATE SET until=GREATEST(blocks.until, EXCLUDED.until), reason=EXCLUDED.reason",
                          (site_id, ip, until, reason, time.time()))

    def active_blocks(self, site_id, now=None) -> list[dict]:
        now = time.time() if now is None else now
        cur = self.conn.execute("SELECT ip, until, reason FROM blocks WHERE site_id=%s AND until>%s ORDER BY ip", (site_id, now))
        return [{"ip": r[0], "until": r[1], "reason": r[2]} for r in cur.fetchall()]

    def remove_block(self, site_id, ip) -> bool:
        return self.conn.execute("DELETE FROM blocks WHERE site_id=%s AND ip=%s", (site_id, ip)).rowcount > 0

    def set_safe_mode(self, site_id, until, reason) -> None:
        self.conn.execute("INSERT INTO safe_mode(site_id, until, reason) VALUES (%s,%s,%s) "
                          "ON CONFLICT(site_id) DO UPDATE SET until=GREATEST(safe_mode.until, EXCLUDED.until), reason=EXCLUDED.reason",
                          (site_id, until, reason))

    def safe_mode(self, site_id, now=None) -> dict | None:
        now = time.time() if now is None else now
        r = self.conn.execute("SELECT until, reason FROM safe_mode WHERE site_id=%s AND until>%s", (site_id, now)).fetchone()
        return None if r is None else {"until": r[0], "reason": r[1]}

    def clear_safe_mode(self, site_id) -> bool:
        return self.conn.execute("DELETE FROM safe_mode WHERE site_id=%s", (site_id,)).rowcount > 0

    def add_response(self, site_id, action, target, detail) -> None:
        self.conn.execute("INSERT INTO responses(site_id, created_at, action, target, detail) VALUES (%s,%s,%s,%s,%s)",
                          (site_id, time.time(), action, target, detail))

    def responses(self, site_id, since) -> list[dict]:
        cur = self.conn.execute("SELECT created_at, action, target, detail FROM responses WHERE site_id=%s AND created_at>=%s "
                                "ORDER BY id", (site_id, since))
        return [{"created_at": r[0], "action": r[1], "target": r[2], "detail": r[3]} for r in cur.fetchall()]

    # ── 관제 사건 처리 (cases.py 규칙, store.Store 와 같은 계약) ──
    _CASE_SELECT = ("SELECT d.id, d.created_at, d.detail_json, COALESCE(c.status, 'new'), c.assignee, c.resolution, c.updated_at"
                    " FROM detections d LEFT JOIN cases c ON c.det_id = d.id")

    def case_queue(self, site_id, since, limit=200, kind=None) -> list[dict]:
        cur = self.conn.execute(self._CASE_SELECT + " WHERE d.site_id=%s AND d.created_at>=%s AND d.kind = COALESCE(%s, d.kind)"  # calling-ok: 고정 문자열 두 개를 이어 붙임(값은 자리표시자)
                                " ORDER BY d.id DESC LIMIT %s", (site_id, since, kind, limit))
        return [_case_row(site_id, r) for r in cur.fetchall()]

    def open_cases(self, site_id, limit=500, kind=None) -> list[dict]:
        cur = self.conn.execute("SELECT d.id, d.created_at, d.detail_json, COALESCE(c.status, 'new'), c.assignee, c.resolution, c.updated_at"
                                " FROM detections d LEFT JOIN cases c ON c.det_id = d.id"
                                " WHERE d.site_id=%s AND COALESCE(c.status, 'new') <> 'closed' AND d.kind = COALESCE(%s, d.kind)"
                                " ORDER BY d.id DESC LIMIT %s", (site_id, kind, limit))
        return [_case_row(site_id, r) for r in cur.fetchall()]

    def case_counts(self, site_id) -> dict[str, int]:
        cur = self.conn.execute("SELECT COALESCE(c.status, 'new'), COUNT(*) FROM detections d LEFT JOIN cases c ON c.det_id = d.id"
                                " WHERE d.site_id=%s GROUP BY COALESCE(c.status, 'new')", (site_id,))
        return {"new": 0, "ack": 0, "closed": 0, **{k: int(v) for k, v in cur.fetchall()}}

    def verdict_stats(self, site_id, since) -> list[tuple]:
        return [(k, s, r, int(n)) for k, s, r, n in self.conn.execute(
            "SELECT d.kind, COALESCE(c.status, 'new'), c.resolution, COUNT(*) FROM detections d LEFT JOIN cases c ON c.det_id = d.id"
            " WHERE d.site_id=%s AND d.created_at>=%s GROUP BY d.kind, COALESCE(c.status, 'new'), c.resolution", (site_id, since)).fetchall()]

    def case(self, site_id, det_id) -> dict | None:
        r = self.conn.execute(self._CASE_SELECT + " WHERE d.site_id=%s AND d.id=%s", (site_id, det_id)).fetchone()  # calling-ok: 고정 문자열 두 개를 이어 붙임(값은 자리표시자)
        if r is None:
            return None
        log = self.conn.execute("SELECT created_at, operator, action, note FROM case_log WHERE det_id=%s ORDER BY id", (det_id,)).fetchall()
        return {**_case_row(site_id, r), "log": [{"created_at": x[0], "operator": x[1], "action": x[2], "note": x[3]} for x in log]}

    def update_case(self, site_id, det_id, operator, action, assignee=None, resolution=None, note="") -> dict | None:
        with self.conn.transaction():
            # 같은 사건을 두 운전원이 동시에 바꿀 때 순서대로 (둘 다 new 를 보고 둘 다 ack 하는 일 방지)
            self.conn.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))", (f"case\x1f{int(det_id)}",))
            if self.conn.execute("SELECT 1 FROM detections WHERE site_id=%s AND id=%s", (site_id, det_id)).fetchone() is None:
                return None
            r = self.conn.execute("SELECT status, assignee, resolution FROM cases WHERE det_id=%s", (det_id,)).fetchone()
            new, log_note = next_state(None if r is None else {"status": r[0], "assignee": r[1], "resolution": r[2]},
                                       action, operator, assignee, resolution, note)
            now = time.time()
            self.conn.execute("INSERT INTO cases(det_id, site_id, status, assignee, resolution, updated_at) VALUES (%s,%s,%s,%s,%s,%s)"
                              " ON CONFLICT(det_id) DO UPDATE SET status=EXCLUDED.status, assignee=EXCLUDED.assignee,"
                              " resolution=EXCLUDED.resolution, updated_at=EXCLUDED.updated_at",
                              (det_id, site_id, new["status"], new["assignee"], new["resolution"], now))
            self.conn.execute("INSERT INTO case_log(det_id, site_id, created_at, operator, action, note) VALUES (%s,%s,%s,%s,%s,%s)",
                              (det_id, site_id, now, operator, action, log_note))
        return {**new, "updated_at": now}

    def device_last_seen(self, site_id) -> dict[str, float]:
        return dict(self.conn.execute("SELECT device_id, MAX(received_at) FROM events WHERE site_id=%s GROUP BY device_id",
                                      (site_id,)).fetchall())


def _retry_once(fn):
    """연결이 끊긴 것(DB 파드 재시작 · 네트워크 순간 단절)이면 연결을 버리고 한 번만 다시 해 본다.
    각 메서드는 트랜잭션 하나(또는 단일 문장)라서 되풀이해도 반쪽 저장이 남지 않는다."""
    def wrapper(self, *a, **k):
        try:
            return fn(self, *a, **k)
        except self._pg.OperationalError:
            self._drop_conn()
            return fn(self, *a, **k)
    wrapper.__name__ = fn.__name__
    wrapper.__doc__ = fn.__doc__
    return wrapper


for _name in ("last_seq", "add_events", "events", "add_detection", "detections", "save_report", "latest_report", "add_block",
              "active_blocks", "remove_block", "set_safe_mode", "safe_mode", "clear_safe_mode", "add_response", "responses",
              "case_queue", "open_cases", "case_counts", "verdict_stats", "case", "update_case", "device_last_seen"):
    setattr(PgStore, _name, _retry_once(getattr(PgStore, _name)))
