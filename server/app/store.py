"""저장 — SQLite. 사건 · 장치별 마지막 일련번호 · 보고서."""
from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from pathlib import Path

from .cases import next_state

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  site_id TEXT NOT NULL, device_id TEXT NOT NULL, seq INTEGER NOT NULL,
  received_at REAL NOT NULL, device_t INTEGER, type TEXT NOT NULL, detail TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_events_site_time ON events(site_id, received_at);
CREATE TABLE IF NOT EXISTS device_seq (device_id TEXT PRIMARY KEY, last_seq INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS detections (
  id INTEGER PRIMARY KEY AUTOINCREMENT, site_id TEXT NOT NULL, created_at REAL NOT NULL,
  kind TEXT NOT NULL, win TEXT NOT NULL, detail_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_det_site_time ON detections(site_id, created_at);
CREATE TABLE IF NOT EXISTS reports (
  id INTEGER PRIMARY KEY AUTOINCREMENT, site_id TEXT NOT NULL, created_at REAL NOT NULL,
  engine TEXT NOT NULL, report_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS blocks (
  site_id TEXT NOT NULL, ip TEXT NOT NULL, until REAL NOT NULL, reason TEXT NOT NULL, created_at REAL NOT NULL,
  PRIMARY KEY (site_id, ip)
);
CREATE TABLE IF NOT EXISTS safe_mode (
  site_id TEXT PRIMARY KEY, until REAL NOT NULL, reason TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS responses (
  id INTEGER PRIMARY KEY AUTOINCREMENT, site_id TEXT NOT NULL, created_at REAL NOT NULL,
  action TEXT NOT NULL, target TEXT NOT NULL, detail TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_resp_site_time ON responses(site_id, created_at);
CREATE TABLE IF NOT EXISTS cases (
  det_id INTEGER PRIMARY KEY, site_id TEXT NOT NULL, status TEXT NOT NULL, assignee TEXT, resolution TEXT,
  updated_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS case_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT, det_id INTEGER NOT NULL, site_id TEXT NOT NULL, created_at REAL NOT NULL,
  operator TEXT NOT NULL, action TEXT NOT NULL, note TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_caselog_det ON case_log(det_id);
CREATE INDEX IF NOT EXISTS ix_events_site_dev ON events(site_id, device_id, received_at);
"""

MAX_TYPE, MAX_DETAIL = 16, 64        # 장치 펌웨어의 Event 구조와 같은 크기 (넘치면 잘라서 저장)


class Store:
    def __init__(self, path: str | Path):
        # 스레드마다 자기 연결을 쓴다. 예전에는 연결 하나를 이벤트 루프(async 수신)와 스레드풀(sync 조회)이 같이 써서
        # 동시에 오면 "cannot commit - no transaction is active" · "error return without exception set" 이 났다 (3.25 측정 중 발견).
        self.path = str(path)
        self._tl = threading.local()
        self.db.executescript(SCHEMA)

    @property
    def db(self) -> sqlite3.Connection:
        c = getattr(self._tl, "c", None)
        if c is None:
            c = sqlite3.connect(self.path, timeout=15)
            c.execute("PRAGMA journal_mode=WAL")            # 읽기와 쓰기가 서로 막지 않게
            self._tl.c = c
        return c

    def last_seq(self) -> dict[str, int]:
        return dict(self.db.execute("SELECT device_id, last_seq FROM device_seq"))

    def add_events(self, site_id: str, device_id: str, seq: int, events: list[dict]) -> int:
        now = time.time()
        rows = [(site_id, device_id, seq, now, e.get("t"), str(e.get("type", ""))[:MAX_TYPE],
                 str(e.get("detail", ""))[:MAX_DETAIL]) for e in events]
        with self.db:                                   # 사건과 일련번호를 한 번에 (반만 저장되지 않게)
            self.db.executemany("INSERT INTO events(site_id, device_id, seq, received_at, device_t, type, detail)"
                                " VALUES (?,?,?,?,?,?,?)", rows)
            self.db.execute("INSERT INTO device_seq(device_id, last_seq) VALUES (?,?) "
                            "ON CONFLICT(device_id) DO UPDATE SET last_seq=excluded.last_seq", (device_id, seq))
        return len(rows)

    def events(self, site_id: str, since: float, limit: int = 500) -> list[dict]:
        """창 안의 사건 중 **최근** limit 건을 시간 순서로. 예전에는 오래된 순으로 잘라서, 사건이 limit 을 넘으면
        방금 들어온 사건이 탐지 · 화면에서 빠졌다 (2026-12-01 발견, 시험 test_new_attack_is_detected_even_after_...)."""
        cur = self.db.execute("SELECT received_at, device_id, device_t, type, detail FROM ("
                              " SELECT id, received_at, device_id, device_t, type, detail FROM events"
                              " WHERE site_id=? AND received_at>=? ORDER BY received_at DESC, id DESC LIMIT ?"
                              ") ORDER BY received_at, id", (site_id, since, limit))
        return [{"received_at": r[0], "device_id": r[1], "device_t": r[2], "type": r[3], "detail": r[4]}
                for r in cur]

    def add_detection(self, site_id: str, det: dict, dedupe_s: float) -> bool:
        """같은 사이트 · 종류 · 창의 탐지가 dedupe_s 안에 있으면 남기지 않음. 새로 남겼으면 True."""
        now = time.time()
        if dedupe_s > 0 and self.db.execute("SELECT 1 FROM detections WHERE site_id=? AND kind=? AND win=? AND created_at>=?",   # 0 = 늘 남김 (같은 시계 틱의 두 탐지를 중복으로 버리지 않게)
                           (site_id, det["kind"], det["window"], now - dedupe_s)).fetchone():
            return False
        with self.db:
            self.db.execute("INSERT INTO detections(site_id, created_at, kind, win, detail_json) VALUES (?,?,?,?,?)",
                            (site_id, now, det["kind"], det["window"], json.dumps(det, ensure_ascii=False)))
        self._log_detection(site_id, now, det)
        return True

    @staticmethod
    def _log_detection(site_id: str, now: float, det: dict) -> None:
        """DETECTION_LOG 가 정해져 있으면 탐지를 JSON 한 줄로 덧붙인다 - Wazuh 같은 SIEM 이 읽는 원본 (wazuh/ 참고).
        꺼져 있으면 아무것도 안 한다. 로그를 못 써도 탐지 저장은 이미 끝났으니 예외는 삼킨다(탐지가 로그 때문에 죽지 않게)."""
        path = os.environ.get("DETECTION_LOG")
        if not path:
            return
        try:
            with open(path, "a", encoding="utf-8") as f:
                f.write(json.dumps({"ts": now, "source": "rtu-server", "site_id": site_id, **det}, ensure_ascii=False) + "\n")
        except OSError:
            pass

    def detections(self, site_id: str, since: float) -> list[dict]:
        cur = self.db.execute("SELECT created_at, detail_json FROM detections WHERE site_id=? AND created_at>=? "
                              "ORDER BY id", (site_id, since))
        return [{"created_at": r[0], **json.loads(r[1])} for r in cur]

    def save_report(self, site_id: str, engine: str, report: dict) -> int:
        with self.db:
            cur = self.db.execute("INSERT INTO reports(site_id, created_at, engine, report_json) VALUES (?,?,?,?)",
                                  (site_id, time.time(), engine, json.dumps(report, ensure_ascii=False)))
        return cur.lastrowid

    def latest_report(self, site_id: str) -> dict | None:
        r = self.db.execute("SELECT created_at, engine, report_json FROM reports WHERE site_id=? "
                            "ORDER BY id DESC LIMIT 1", (site_id,)).fetchone()
        return None if r is None else {"created_at": r[0], "engine": r[1], **json.loads(r[2])}

    # ── 7단계 자동 대응: 차단 목록 · 안전 모드 · 대응 기록 ──
    def add_block(self, site_id: str, ip: str, until: float, reason: str) -> None:
        with self.db:
            self.db.execute("INSERT INTO blocks(site_id, ip, until, reason, created_at) VALUES (?,?,?,?,?) "
                            "ON CONFLICT(site_id, ip) DO UPDATE SET until=MAX(until, excluded.until), reason=excluded.reason",
                            (site_id, ip, until, reason, time.time()))

    def active_blocks(self, site_id: str, now: float | None = None) -> list[dict]:
        now = time.time() if now is None else now
        cur = self.db.execute("SELECT ip, until, reason FROM blocks WHERE site_id=? AND until>? ORDER BY ip", (site_id, now))
        return [{"ip": r[0], "until": r[1], "reason": r[2]} for r in cur]

    def remove_block(self, site_id: str, ip: str) -> bool:
        with self.db:
            return self.db.execute("DELETE FROM blocks WHERE site_id=? AND ip=?", (site_id, ip)).rowcount > 0

    def set_safe_mode(self, site_id: str, until: float, reason: str) -> None:
        with self.db:
            self.db.execute("INSERT INTO safe_mode(site_id, until, reason) VALUES (?,?,?) "
                            "ON CONFLICT(site_id) DO UPDATE SET until=MAX(until, excluded.until), reason=excluded.reason",
                            (site_id, until, reason))

    def safe_mode(self, site_id: str, now: float | None = None) -> dict | None:
        now = time.time() if now is None else now
        r = self.db.execute("SELECT until, reason FROM safe_mode WHERE site_id=? AND until>?", (site_id, now)).fetchone()
        return None if r is None else {"until": r[0], "reason": r[1]}

    def clear_safe_mode(self, site_id: str) -> bool:
        with self.db:
            return self.db.execute("DELETE FROM safe_mode WHERE site_id=?", (site_id,)).rowcount > 0

    def add_response(self, site_id: str, action: str, target: str, detail: str) -> None:
        with self.db:
            self.db.execute("INSERT INTO responses(site_id, created_at, action, target, detail) VALUES (?,?,?,?,?)",
                            (site_id, time.time(), action, target, detail))

    def responses(self, site_id: str, since: float) -> list[dict]:
        cur = self.db.execute("SELECT created_at, action, target, detail FROM responses WHERE site_id=? AND created_at>=? "
                              "ORDER BY id", (site_id, since))
        return [{"created_at": r[0], "action": r[1], "target": r[2], "detail": r[3]} for r in cur]

    # ── 관제 사건 처리 (cases.py 규칙) ──
    def case_queue(self, site_id: str, since: float, limit: int = 200, kind: str | None = None) -> list[dict]:
        """창 안의 탐지를 최신순으로, 처리 상태(없으면 new)를 붙여서. kind 를 주면 그 규칙만 (SQL 안에서 - 자른 뒤 거르지 않게)."""
        cur = self.db.execute("SELECT d.id, d.created_at, d.detail_json, COALESCE(c.status, 'new'), c.assignee, c.resolution, c.updated_at"
                              " FROM detections d LEFT JOIN cases c ON c.det_id = d.id"
                              " WHERE d.site_id=? AND d.created_at>=? AND d.kind = COALESCE(?, d.kind) ORDER BY d.id DESC LIMIT ?",
                              (site_id, since, kind, limit))
        return [_case_row(site_id, r) for r in cur]

    def open_cases(self, site_id: str, limit: int = 500, kind: str | None = None) -> list[dict]:
        """종결 안 된 사건 전부(시간 창 없음) 최신순. 창 안 최근 N건을 먼저 자르고 거르면, 탐지를 대량으로 쏟아내
        진짜 경보를 목록 밖으로 밀어낼 수 있다 (12-16 보안 검토) - 그래서 거르기를 SQL 안에서 먼저 한다."""
        cur = self.db.execute("SELECT d.id, d.created_at, d.detail_json, COALESCE(c.status, 'new'), c.assignee, c.resolution, c.updated_at"
                              " FROM detections d LEFT JOIN cases c ON c.det_id = d.id"
                              " WHERE d.site_id=? AND COALESCE(c.status, 'new') <> 'closed' AND d.kind = COALESCE(?, d.kind)"
                              " ORDER BY d.id DESC LIMIT ?", (site_id, kind, limit))
        return [_case_row(site_id, r) for r in cur]

    def case_counts(self, site_id: str) -> dict[str, int]:
        """상태별 사건 수 (잘라내지 않은 진짜 개수)."""
        cur = self.db.execute("SELECT COALESCE(c.status, 'new'), COUNT(*) FROM detections d LEFT JOIN cases c ON c.det_id = d.id"
                              " WHERE d.site_id=? GROUP BY COALESCE(c.status, 'new')", (site_id,))
        return {"new": 0, "ack": 0, "closed": 0, **dict(cur)}

    def verdict_stats(self, site_id: str, since: float) -> list[tuple]:
        """규칙(kind) · 상태 · 판정별 탐지 수 - cases.rule_quality 의 입력."""
        return [tuple(r) for r in self.db.execute(
            "SELECT d.kind, COALESCE(c.status, 'new'), c.resolution, COUNT(*) FROM detections d LEFT JOIN cases c ON c.det_id = d.id"
            " WHERE d.site_id=? AND d.created_at>=? GROUP BY d.kind, COALESCE(c.status, 'new'), c.resolution", (site_id, since))]

    def case(self, site_id: str, det_id: int) -> dict | None:
        r = self.db.execute("SELECT d.id, d.created_at, d.detail_json, COALESCE(c.status, 'new'), c.assignee, c.resolution, c.updated_at"
                            " FROM detections d LEFT JOIN cases c ON c.det_id = d.id WHERE d.site_id=? AND d.id=?",
                            (site_id, det_id)).fetchone()
        if r is None:
            return None
        log = self.db.execute("SELECT created_at, operator, action, note FROM case_log WHERE det_id=? ORDER BY id", (det_id,))
        return {**_case_row(site_id, r), "log": [{"created_at": x[0], "operator": x[1], "action": x[2], "note": x[3]} for x in log]}

    _case_lock = threading.Lock()

    def update_case(self, site_id: str, det_id: int, operator: str, action: str, assignee: str | None = None,
                    resolution: str | None = None, note: str = "") -> dict | None:
        """탐지가 이 사이트 것이 아니면 None. 규칙 위반은 cases.CaseError. 상태와 기록은 한 트랜잭션."""
        with self._case_lock:                            # 읽고-판단하고-쓰기가 같은 프로세스 스레드끼리 겹치지 않게
            if self.db.execute("SELECT 1 FROM detections WHERE site_id=? AND id=?", (site_id, det_id)).fetchone() is None:
                return None
            r = self.db.execute("SELECT status, assignee, resolution FROM cases WHERE det_id=?", (det_id,)).fetchone()
            new, log_note = next_state(None if r is None else {"status": r[0], "assignee": r[1], "resolution": r[2]},
                                       action, operator, assignee, resolution, note)
            now = time.time()
            with self.db:
                self.db.execute("INSERT INTO cases(det_id, site_id, status, assignee, resolution, updated_at) VALUES (?,?,?,?,?,?)"
                                " ON CONFLICT(det_id) DO UPDATE SET status=excluded.status, assignee=excluded.assignee,"
                                " resolution=excluded.resolution, updated_at=excluded.updated_at",
                                (det_id, site_id, new["status"], new["assignee"], new["resolution"], now))
                self.db.execute("INSERT INTO case_log(det_id, site_id, created_at, operator, action, note) VALUES (?,?,?,?,?,?)",
                                (det_id, site_id, now, operator, action, log_note))
        return {**new, "updated_at": now}

    def device_last_seen(self, site_id: str) -> dict[str, float]:
        """장치별 마지막 수신 시각 — 관제 화면의 '장치가 살아 있나'."""
        return dict(self.db.execute("SELECT device_id, MAX(received_at) FROM events WHERE site_id=? GROUP BY device_id", (site_id,)))


def _case_row(site_id: str, r) -> dict:
    """탐지 본문(det)과 처리 상태(case)를 따로 둔다 — 탐지에 'status' 같은 같은 이름 키가 있어서(인증 거부의 HTTP 코드) 섞으면 덮어쓴다."""
    return {"id": r[0], "site_id": site_id, "created_at": r[1], "det": json.loads(r[2]),
            "case": {"status": r[3], "assignee": r[4], "resolution": r[5], "updated_at": r[6]}}
