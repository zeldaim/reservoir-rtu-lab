"""관제 사건 처리 — 탐지 하나를 '사건'으로 보고 확인 · 담당 · 종결을 기록한다.

탐지(detections)는 쌓이기만 했다. 그래서 운전원이 무엇을 이미 봤고 무엇이 아직 아무도 안 본 것인지 알 수 없었다.
여기서는 상태 전이 규칙만 둔다 (저장은 store.Store · store_pg.PgStore 가 같은 규칙을 부른다).

  new ──ack──▶ ack ──close(판정)──▶ closed ──reopen──▶ ack
   └────────────close(판정)──────────▲
  assign: 종결 전이면 언제든 담당자 바꾸기 · note: 상태와 상관없이 메모만 남기기

종결에는 판정(resolution)이 반드시 있어야 한다. 판정은 나중에 탐지 규칙별 실제 오탐률을 재는 정답 표가 된다
(지금까지 오탐률은 시험 데이터로만 쟀다 — 운전원 판정이 쌓이면 운영 데이터로 잰다).
"""
from __future__ import annotations

STATUSES = ("new", "ack", "closed")
ACTIONS = ("ack", "assign", "close", "reopen", "note")
RESOLUTIONS = ("true_positive", "false_positive", "benign", "test")   # 진짜 공격 · 오탐 · 정상 작업 · 시험
MAX_NOTE, MAX_NAME = 500, 64


class CaseError(ValueError):
    """허용되지 않는 전이 · 잘못된 값 (API 는 400 또는 409 로 답한다)."""

    def __init__(self, status: int, reason: str):
        super().__init__(reason)
        self.status, self.reason = status, reason


def next_state(cur: dict | None, action: str, operator: str, assignee: str | None = None,
               resolution: str | None = None, note: str = "") -> tuple[dict, str]:
    """현재 상태(cur, 없으면 new)에 action 을 적용한 새 상태와 기록할 메모를 돌려준다. 안 되면 CaseError."""
    cur = cur or {"status": "new", "assignee": None, "resolution": None}
    status, who, res = cur["status"], cur.get("assignee"), cur.get("resolution")
    note = (note or "").strip()
    if len(note) > MAX_NOTE:
        raise CaseError(400, "note_too_long")
    if assignee is not None and not (0 < len(assignee.strip()) <= MAX_NAME):
        raise CaseError(400, "bad_assignee")
    if action not in ACTIONS:
        raise CaseError(400, "bad_action")

    if action == "ack":
        if status != "new":
            raise CaseError(409, "not_new")
        status, who = "ack", who or operator          # 확인한 사람이 담당자가 된다 (따로 정해져 있지 않으면)
    elif action == "assign":
        if status == "closed":
            raise CaseError(409, "closed")
        if assignee is None:
            raise CaseError(400, "assignee_required")
        who = assignee.strip()
    elif action == "close":
        if status == "closed":
            raise CaseError(409, "closed")
        if resolution not in RESOLUTIONS:
            raise CaseError(400, "resolution_required")
        status, res, who = "closed", resolution, who or operator
    elif action == "reopen":
        if status != "closed":
            raise CaseError(409, "not_closed")
        status, res = "ack", None
    elif action == "note":
        if not note:
            raise CaseError(400, "note_required")

    log_note = note
    if action == "assign":
        log_note = f"담당 → {who}" + (f" · {note}" if note else "")
    elif action == "close":
        log_note = f"판정 {res}" + (f" · {note}" if note else "")
    return {"status": status, "assignee": who, "resolution": res}, log_note


# ── 판정 기반 규칙별 품질 (관제 화면 '규칙별 오탐률') ──
# 규칙 = 탐지 종류(kind). 운전원이 종결하며 남긴 판정을 모아 운영 데이터로 오탐률을 잰다.
#   오탐률   = false_positive / 판정        (탐지 논리가 틀림)
#   경보 소음 = (false_positive + benign) / 판정  (맞게 잡았어도 정상 작업이면 운전원에게는 소음)
#   판정     = 종결 + 판정이 true_positive · false_positive · benign 인 것. test(시험)는 운영이 아니므로 분모에서 뺀다.
SMALL_SAMPLE = 10                     # 판정이 이보다 적으면 '표본 적음' - 0% · 100% 가 큰 의미가 없다


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float] | None:
    """이항 비율의 95% 윌슨 구간. 표본이 적을 때도 0 · 1 에 붙지 않는다. n=0 이면 None."""
    if n <= 0:
        return None
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * ((p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5) / d
    return max(0.0, c - h), min(1.0, c + h)


def rule_quality(rows) -> list[dict]:
    """rows: (kind, status, resolution, count) 묶음 → 규칙별 표. 오탐률 95% 구간 아래 끝이 높은 순, 판정 없는 규칙은 뒤에."""
    acc: dict[str, dict] = {}
    for kind, status, resolution, n in rows:
        a = acc.setdefault(kind, {"kind": kind, "total": 0, "open": 0, "true_positive": 0, "false_positive": 0, "benign": 0, "test": 0})
        a["total"] += int(n)
        if status != "closed":
            a["open"] += int(n)
        elif resolution in RESOLUTIONS:
            a[resolution] += int(n)
    out = []
    for a in acc.values():
        judged = a["true_positive"] + a["false_positive"] + a["benign"]
        operational = a["total"] - a["test"]
        ci = wilson(a["false_positive"], judged)
        out.append({**a, "judged": judged,
                    "judged_ratio": judged / operational if operational else None,
                    "fp_rate": a["false_positive"] / judged if judged else None,
                    "fp_ci": list(ci) if ci else None,
                    "noise_rate": (a["false_positive"] + a["benign"]) / judged if judged else None,
                    "small_sample": judged < SMALL_SAMPLE})
    # 정렬은 오탐률 점추정이 아니라 95% 구간의 아래 끝 - 판정 4건 중 2건(50%)이 판정 15건 중 6건(40%)보다 위로 오지 않게.
    # '확실히 나쁜 규칙'부터 보인다. 판정이 없는 규칙은 맨 뒤(탐지 많은 순).
    out.sort(key=lambda r: (r["fp_ci"] is None, -(r["fp_ci"][0] if r["fp_ci"] else 0), -(r["fp_rate"] or 0), -r["total"], r["kind"]))
    return out
