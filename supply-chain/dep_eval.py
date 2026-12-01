#!/usr/bin/env python3
"""직접 의존성 평가표 (OpenSSF LFD121 'Reusing External Software' · Concise Guide for Evaluating OSS, 문서 3.51).

  python supply-chain/dep_eval.py [--out docs/data/dep_eval.md] [--cache DIR]

이 레포가 직접 쓰는 외부 소프트웨어마다 '고를 때 볼 것'을 공개 데이터로 채운다:
  출처 저장소(진짜 그 프로젝트인가 - 이름 흉내 대비) · 라이선스 · 쓰는 버전의 공개일과 최신 버전(얼마나 뒤처졌나) ·
  쓰는 버전의 알려진 취약점 수 · OpenSSF Scorecard(전체 · Maintained · Code-Review · Vulnerabilities).
데이터: deps.dev API (패키지 · 버전 · 라이선스 · 취약점), api.scorecard.dev (Scorecard). 둘 다 키 없이 읽기만 한다.
판정하지 않는 것: 코드 품질 · 악성 여부 (사람이 본다). 경고 기준은 아래 FLAGS - 경고는 '다시 볼 것'이지 금지가 아니다.
"""
from __future__ import annotations

import argparse
import json
import re
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# (생태계, 이름, 버전을 읽을 파일, 쓰임)
PYPI = [("fastapi", "server/requirements.txt", "관제 서버 웹 프레임워크"), ("uvicorn", "server/requirements.txt", "ASGI 서버"),
        ("pydantic", "server/requirements.txt", "입력 검증"), ("anthropic", "server/requirements.txt", "AI 보고서(선택)"),
        ("httpx", "server/requirements-test.txt", "HTTP 클라이언트(시험 전용)"), ("pytest", "server/requirements-test.txt", "시험 전용 (3.51 부터 운영 이미지에서 뺌)"),
        ("pymodbus", "modbus/requirements.txt", "Modbus 게이트웨이 · 사이드카"), ("paho-mqtt", "requirements-dev.lock", "MQTT 브리지"),
        ("cryptography", "requirements-dev.lock", "펌웨어 서명 빌드 · MQTT 인증서"), ("numpy", "requirements-dev.lock", "탐지 · ML"),
        ("scikit-learn", "requirements-dev.lock", "ML 평가")]
# Arduino 라이브러리 관리자에 등록된 저장소 (firmware/rtu/libraries.txt - 버전 고정 없음)
ARDUINO = [("LiquidCrystal I2C", "github.com/johnrickman/LiquidCrystal_I2C", "LCD"),
           ("ESP32Servo", "github.com/madhephaestus/ESP32Servo", "밸브 서보"),
           ("DHT sensor library", "github.com/adafruit/DHT-sensor-library", "온습도"),
           ("Adafruit Unified Sensor", "github.com/adafruit/Adafruit_Sensor", "센서 공통")]


def get(url: str, cache: Path):
    key = cache / (re.sub(r"[^A-Za-z0-9._-]", "_", url)[-180:] + ".json")
    if key.exists():
        return json.loads(key.read_text(encoding="utf-8"))
    try:
        d = json.load(urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "dep-eval (lab script)"}), timeout=30))
    except Exception as e:  # noqa: BLE001 - 없는 항목은 '없음'으로 적는다
        d = {"_error": str(e)}
    key.write_text(json.dumps(d), encoding="utf-8")
    return d


def pinned(name: str, path: str) -> str | None:
    for line in (ROOT / path).read_text(encoding="utf-8").splitlines():
        m = re.match(rf"^{re.escape(name)}==([^\s;\\]+)", line.strip(), re.I)
        if m:
            return m.group(1)
    return None


def scorecard(repo: str, cache: Path) -> dict:
    d = get(f"https://api.scorecard.dev/projects/{repo}", cache)
    if "_error" in d or "score" not in d:
        return {}
    c = {x["name"]: x["score"] for x in d.get("checks", [])}
    show = lambda x: "-" if x is None or x < 0 else x          # noqa: E731 - 점수가 없거나 -1(판정 불가)이면 '-'
    return {"score": d["score"], "date": d.get("date", "")[:10], "Maintained": show(c.get("Maintained")),
            "Code-Review": show(c.get("Code-Review")), "Vulnerabilities": show(c.get("Vulnerabilities"))}


def age_days(iso: str) -> int | None:
    if not iso:
        return None
    return (datetime.now(timezone.utc) - datetime.fromisoformat(iso.replace("Z", "+00:00"))).days


def pypi_row(name: str, path: str, use: str, cache: Path) -> dict:
    v = pinned(name, path)
    base = f"https://api.deps.dev/v3/systems/pypi/packages/{urllib.parse.quote(name)}"
    pkg = get(base, cache)
    latest = next((x["versionKey"]["version"] for x in pkg.get("versions", []) if x.get("isDefault")), None)
    ver = get(f"{base}/versions/{urllib.parse.quote(v)}", cache) if v else {}
    repo = next((p["projectKey"]["id"] for p in ver.get("relatedProjects", []) if p.get("relationType") == "SOURCE_REPO"), None)
    return {"name": name, "use": use, "version": v, "latest": latest, "license": ", ".join(ver.get("licenses", [])) or None,
            "published": (ver.get("publishedAt") or "")[:10], "age": age_days(ver.get("publishedAt", "")),
            "advisories": osv_count(name, v, cache) if v else 0, "repo": repo, "sc": scorecard(repo, cache) if repo else {}}


def osv_count(name: str, version: str, cache: Path) -> int:
    """알려진 취약점 수 - 같은 취약점이 GHSA · PYSEC 두 ID 로 나오므로 별칭으로 묶어서 센다
    (처음 버전은 deps.dev advisoryKeys 를 그대로 세어 pytest 8.3.4 를 2건으로 냈다 - 실제로는 CVE-2025-71176 하나)."""
    key = cache / f"osv_{name}_{version}.json"
    if key.exists():
        d = json.loads(key.read_text(encoding="utf-8"))
    else:
        req = urllib.request.Request("https://api.osv.dev/v1/query", data=json.dumps(
            {"package": {"name": name, "ecosystem": "PyPI"}, "version": version}).encode(), headers={"Content-Type": "application/json"})
        d = json.load(urllib.request.urlopen(req, timeout=30))
        key.write_text(json.dumps(d), encoding="utf-8")
    groups: list[set] = []
    for v in d.get("vulns", []):
        ids = {v["id"], *v.get("aliases", [])}
        for g in groups:
            if g & ids:
                g |= ids
                break
        else:
            groups.append(ids)
    return len(groups)


FLAGS = [
    (lambda r: not r["license"], "라이선스 정보 없음"),
    (lambda r: r["version"] and r["latest"] and r["version"] != r["latest"], "최신 버전 아님"),
    (lambda r: (r["age"] or 0) > 365, "쓰는 버전이 1년 넘음"),
    (lambda r: r["advisories"] > 0, "쓰는 버전에 알려진 취약점"),
    (lambda r: r["sc"] and r["sc"]["score"] < 5, "Scorecard 5 미만"),
    (lambda r: r["sc"] and isinstance(r["sc"]["Maintained"], (int, float)) and r["sc"]["Maintained"] < 5, "Maintained 5 미만 (최근 활동 적음)"),
    (lambda r: not r["sc"], "Scorecard 결과 없음"),
]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out")
    ap.add_argument("--cache", default=str(Path.home() / ".cache" / "dep_eval"))
    a = ap.parse_args()
    cache = Path(a.cache)
    cache.mkdir(parents=True, exist_ok=True)
    rows = [pypi_row(n, p, u, cache) for n, p, u in PYPI]
    lines = [f"# 직접 의존성 평가 ({datetime.now(timezone.utc):%Y-%m-%d}, deps.dev · api.scorecard.dev)", "",
             "| 패키지 | 쓰임 | 쓰는 버전 (공개일) | 최신 | 라이선스 | 알려진 취약점 | 출처 저장소 | Scorecard (Maintained · Code-Review · Vulns) | 다시 볼 것 |",
             "|---|---|---|---|---|---|---|---|---|"]
    for r in rows:
        sc = r["sc"]
        sct = f"{sc['score']} ({sc['Maintained']} · {sc['Code-Review']} · {sc['Vulnerabilities']})" if sc else "-"
        flags = [msg for f, msg in FLAGS if f(r)]
        lines.append(f"| {r['name']} | {r['use']} | {r['version']} ({r['published']}) | {r['latest']} | {r['license'] or '-'} | {r['advisories']} | "
                     f"{r['repo'] or '-'} | {sct} | {', '.join(flags) or '-'} |")
    lines += ["", "## Arduino 라이브러리 (firmware/rtu/libraries.txt - 버전 고정 없음, Wokwi 가 그때의 최신을 받는다)", "",
              "| 라이브러리 | 쓰임 | 저장소 | Scorecard (Maintained · Code-Review · Vulns) |", "|---|---|---|---|"]
    for n, repo, use in ARDUINO:
        sc = scorecard(repo, cache)
        sct = f"{sc['score']} ({sc['Maintained']} · {sc['Code-Review']} · {sc['Vulnerabilities']})" if sc else "-"
        lines.append(f"| {n} | {use} | {repo} | {sct} |")
    md = "\n".join(lines) + "\n"
    print(md)
    if a.out:
        Path(a.out).write_text(md, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
