"""관제 앱의 '점검 · 보고서 · 대시보드' 부분 — 흩어져 있던 화면을 관제 앱 한 곳에서 보게 한다.

1. 점검 항목 · 일일 보고서 · 종합 보고서: reports/ (매일 도는 일일 보고서, 문서 3.52)가 남긴 JSON 을 읽기만 한다.
   폴더 구조: <CONSOLE_REPORT_DIR>/daily/<날짜>/{evidence.json, report.json} · comprehensive/<시작>_<끝>.json
   서버는 이 폴더를 읽기 전용으로만 본다(compose 에서 :ro 로 붙임). 없으면 화면에 '보고서 폴더 없음'.
2. 대시보드 플러그인: 이미 있는 화면(Grafana · Prometheus · SCADA HMI · 정수장 HMI · 필드버스)을 앱 안 iframe 으로 연다.
   목록은 CONSOLE_PLUGINS(JSON)로 바꿀 수 있고, 없으면 이 PC 실습 기본 주소. 관제 화면의 CSP frame-src 는
   **이 목록의 출처만** 허용한다 - 목록 밖 페이지는 앱 안에 띄울 수 없다.

경로 안전: 날짜 · 이름은 정해진 모양(정규식)만 받고, 합친 경로가 보고서 폴더 안인지 실제 경로로 다시 확인한다(심볼릭 링크 포함).
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path
from urllib.parse import urlsplit

DATE_RE = re.compile(r"\d{4}-\d{2}-\d{2}")
COMP_RE = re.compile(r"\d{4}-\d{2}-\d{2}_\d{4}-\d{2}-\d{2}")
MAX_JSON = 2 * 1024 * 1024            # 보고서 파일 하나 최대 (이보다 크면 읽지 않는다)
MAX_DAYS, MAX_COMP = 180, 60          # 목록에서 읽는 일일 · 종합 보고서 수 상한 (한 해가 지나도 요청 하나가 파일 수백 개를 열지 않게)
STATUS_ORDER = ("red", "amber", "green")


# ── 보고서 폴더 ──
def report_root() -> Path | None:
    raw = os.environ.get("CONSOLE_REPORT_DIR")
    if not raw:
        return None
    p = Path(raw)
    return p if p.is_dir() else None


def _inside(root: Path, p: Path) -> bool:
    try:
        return p.resolve().is_relative_to(root.resolve())
    except OSError:
        return False


def _read_json(root: Path, p: Path) -> dict | None:
    """보고서 폴더 안의 JSON 하나. 폴더 밖 · 너무 큼 · 깨짐 · 없음이면 None (화면은 '읽을 수 없음')."""
    if not _inside(root, p) or not p.is_file():
        return None
    try:
        if p.stat().st_size > MAX_JSON:
            return None
        data = json.loads(p.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def _days(root: Path) -> list[str]:
    d = root / "daily"
    if not d.is_dir():
        return []
    return sorted((x.name for x in d.iterdir() if x.is_dir() and DATE_RE.fullmatch(x.name)), reverse=True)


def list_reports(root: Path) -> dict:
    daily = []
    for day in _days(root)[:MAX_DAYS]:
        r = _read_json(root, root / "daily" / day / "report.json") or {}
        daily.append({"date": day, "status": r.get("status"), "headline": r.get("headline"), "engine": r.get("engine"),
                      "collected_at": r.get("collected_at")})
    comp = []
    cdir = root / "comprehensive"
    if cdir.is_dir():
        for x in sorted(cdir.glob("*.json"), reverse=True)[:MAX_COMP]:
            if COMP_RE.fullmatch(x.stem):
                r = _read_json(root, x) or {}
                comp.append({"name": x.stem, "from": r.get("from"), "to": r.get("to"), "engine": r.get("engine")})
    return {"daily": daily, "comprehensive": comp}


def daily(root: Path, day: str) -> dict | None:
    if not DATE_RE.fullmatch(day):
        return None
    base = root / "daily" / day
    rep = _read_json(root, base / "report.json")
    ev = _read_json(root, base / "evidence.json")
    if rep is None and ev is None:
        return None
    return {"date": day, "report": rep, "evidence": _items(ev)}


def comprehensive(root: Path, name: str) -> dict | None:
    if not COMP_RE.fullmatch(name):
        return None
    return _read_json(root, root / "comprehensive" / f"{name}.json")


def _items(ev: dict | None) -> list[dict]:
    """evidence.json 의 items 중 모양이 맞는 것만 (id 는 글자). 파일 하나가 틀려도 화면 전체가 500 이 되지 않게."""
    items = (ev or {}).get("items")
    return [i for i in items if isinstance(i, dict) and isinstance(i.get("id"), str)] if isinstance(items, list) else []


def checks(root: Path, days: int = 14) -> dict:
    """점검 항목(evidence) - 가장 최근 날의 값 + 항목별 지난 기록(최근 days 일, 오래된 것부터)."""
    dates = _days(root)[:max(1, days)]
    per_day = {}
    for d in dates:
        ev = _read_json(root, root / "daily" / d / "evidence.json")
        if ev is not None:
            per_day[d] = {i["id"]: i for i in _items(ev)}
    if not per_day:
        return {"latest": None, "dates": [], "items": []}
    latest = max(per_day)
    order = sorted(per_day)
    items = []
    for iid, it in per_day[latest].items():
        hist = [{"date": d, "value": per_day[d][iid].get("value")} for d in order if iid in per_day[d]]
        prev = next((h["value"] for h in reversed(hist[:-1])), None) if len(hist) > 1 else None
        items.append({"id": iid, "source": str(it["source"]) if it.get("source") is not None else None,
                      "label": str(it.get("label") or iid), "value": it.get("value"),
                      "missing": bool(it.get("missing")), "why": it.get("why"), "prev": prev, "history": hist})
    rep = _read_json(root, root / "daily" / latest / "report.json") or {}
    reasons = rep.get("reasons") if isinstance(rep.get("reasons"), list) else []
    flagged = {e for r in reasons if isinstance(r, dict) and isinstance(r.get("evidence"), list)
               for e in r["evidence"] if isinstance(e, str)}                       # 오늘 상태를 정한 근거 항목
    for it in items:
        it["flagged"] = it["id"] in flagged
    items.sort(key=lambda i: (not i["flagged"], not i["missing"], i["source"] or "", i["id"]))
    return {"latest": latest, "dates": order, "status": rep.get("status"), "items": items}


# ── 대시보드 플러그인 ──
ID_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,40}")
DEFAULT_PLUGINS = [
    {"id": "grafana-plant", "group": "Grafana", "name": "정수장 보안 관제", "url": "http://127.0.0.1:3000/d/rtu-plant?kiosk&refresh=5s",
     "start": "docker compose -f monitoring/docker-compose.yml up -d"},
    {"id": "grafana-reservoir", "group": "Grafana", "name": "배수지 RTU 상태", "url": "http://127.0.0.1:3000/d/rtu-reservoir?kiosk&refresh=5s",
     "start": "docker compose -f monitoring/docker-compose.yml up -d"},
    {"id": "grafana-fieldbus", "group": "Grafana", "name": "필드버스 실시간", "url": "http://127.0.0.1:3000/d/fieldbus-live?kiosk&refresh=5s",
     "start": "docker compose -f monitoring/docker-compose.yml up -d"},
    {"id": "prometheus-alerts", "group": "모니터링", "name": "Prometheus 경보", "url": "http://127.0.0.1:9090/alerts",
     "start": "docker compose -f monitoring/docker-compose.yml up -d"},
    {"id": "scada-hmi", "group": "현장 화면", "name": "SCADA HMI (배수지)", "url": "http://127.0.0.1:8095/",
     "start": "docker compose -f testbed/docker-compose.yml up -d"},
    {"id": "plant-hmi", "group": "현장 화면", "name": "정수장 공정 HMI", "url": "http://127.0.0.1:8110/",
     "start": "python plant/plant_hmi.py --demo --port 8110"},
    {"id": "fieldbus-live", "group": "현장 화면", "name": "필드버스 실시간 (공격 · 방어)", "url": "http://127.0.0.1:8097/",
     "start": "python fieldbus/live/server.py", "note": "실습용: 이 화면의 공격 · 방어 버튼은 인증 없이 동작한다"},
]


def _clean_plugin(p: dict) -> dict | None:
    try:
        pid, url = str(p["id"]), str(p["url"])
    except (KeyError, TypeError):
        return None
    u = urlsplit(url)
    if not ID_RE.fullmatch(pid) or u.scheme not in ("http", "https") or not u.netloc or "'" in url or " " in url:
        return None
    out = {"id": pid, "url": url, "origin": f"{u.scheme}://{u.netloc}", "name": str(p.get("name") or pid)[:60],
           "group": str(p.get("group") or "대시보드")[:30]}
    for k in ("start", "note"):
        if p.get(k):
            out[k] = str(p[k])[:200]
    return out


def plugins() -> list[dict]:
    """CONSOLE_PLUGINS(JSON 목록)이 있으면 그것, 없으면 기본 목록. 모양이 틀린 항목은 버린다. '[]' 이면 플러그인 없음."""
    raw = os.environ.get("CONSOLE_PLUGINS")
    try:
        src = json.loads(raw) if raw is not None else DEFAULT_PLUGINS
    except ValueError:
        src = []
    seen, out = set(), []
    for p in src if isinstance(src, list) else []:
        c = _clean_plugin(p) if isinstance(p, dict) else None
        if c and c["id"] not in seen:
            seen.add(c["id"])
            out.append(c)
    return out[:30]


def frame_origins(ps: list[dict]) -> list[str]:
    return sorted({p["origin"] for p in ps})
