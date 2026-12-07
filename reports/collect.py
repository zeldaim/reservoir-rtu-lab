"""일일 근거 수집 (문서 3.52) - 보고서의 모든 숫자는 여기서 코드가 만든다. LLM 은 이 숫자를 고칠 수 없다.

  python reports/collect.py [--out evidence.json]

근거 하나 = {"id": "E-...", "source": 어디서, "label": 사람이 읽는 이름, "value": 숫자나 짧은 문자열}.
못 가져온 출처는 {"id": "M-...", "missing": true, "why": 이유} 로 남긴다 - 조용히 빼지 않는다
(빠진 근거를 '문제 없음'으로 읽으면 안 되므로).

출처 (전부 읽기만 한다):
  ci      GitHub Actions 최신 tests · security 실행 (gh CLI) - 시험 수 · SBOM · 취약점 · 배포 게이트 · 커널 KEV
  repo    git (최근 24시간 커밋) · spec/rtu_api_bom.cdx.json · docs/data/kisa_evidence.json
  deps    열린 Dependabot PR (gh CLI)
  server  관제 서버 운전원 API (RTU_SERVER_URL · RTU_OPERATOR_TOKEN · RTU_SITE 가 있을 때만) - 최근 24시간 탐지 · 대응 · 사건 수
"""
from __future__ import annotations

import argparse
import collections
import json
import os
import re
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MAX_TEXT = 160           # 장치 · 공격자가 넣을 수 있는 문자열은 짧게 자르고 제어 문자를 뺀다 (LLM 에 들어가므로)


def clean(s) -> str:
    return re.sub(r"[\x00-\x1f\x7f<>]", " ", str(s))[:MAX_TEXT]


class Bag:
    def __init__(self):
        self.items: list[dict] = []

    def add(self, eid: str, source: str, label: str, value) -> None:
        self.items.append({"id": eid, "source": source, "label": label, "value": value if isinstance(value, (int, float)) else clean(value)})

    def missing(self, eid: str, source: str, why: str) -> None:
        self.items.append({"id": eid, "source": source, "missing": True, "why": clean(why)})


def sh(args: list[str], timeout: int = 120) -> str:
    r = subprocess.run(args, cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)
    if r.returncode != 0:
        raise RuntimeError((r.stderr or r.stdout).strip()[:200])
    return r.stdout


def latest_run(workflow: str) -> dict:
    out = sh(["gh", "run", "list", "--workflow", workflow, "-L", "5", "--json", "databaseId,conclusion,status,headSha,createdAt"])
    runs = [r for r in json.loads(out) if r["status"] == "completed"]
    if not runs:
        raise RuntimeError(f"{workflow}: 끝난 실행 없음")
    return runs[0]


def collect_ci(b: Bag) -> None:
    try:
        run = latest_run("tests")
        b.add("E-CI-TESTS-RESULT", "ci", "최신 시험 실행 결과", run["conclusion"])
        b.add("E-CI-TESTS-SHA", "ci", "시험한 커밋", run["headSha"][:7])
        log = sh(["gh", "run", "view", str(run["databaseId"]), "--log"], timeout=180)
        m = re.search(r"합계: 통과 (\d+)개", log)
        if m:
            b.add("E-CI-TESTS-PASSED", "ci", "통과한 시험 수", int(m.group(1)))
        skipped = re.search(r"건너뜀: ([^\n·]+)", log)
        b.add("E-CI-TESTS-SKIPPED", "ci", "건너뛴 시험 묶음", clean(skipped.group(1)) if skipped else "없음")
    except Exception as e:  # noqa: BLE001 - 출처 하나가 안 돼도 나머지는 모은다
        b.missing("M-CI-TESTS", "ci", str(e))
    try:
        run = latest_run("security")
        b.add("E-SEC-RESULT", "ci", "최신 보안 파이프라인 결과", run["conclusion"])
        with tempfile.TemporaryDirectory() as d:
            sh(["gh", "run", "download", str(run["databaseId"]), "-D", d], timeout=300)
            vul = Path(d, "supply-chain", "vulns.json")
            if vul.exists():
                m = json.loads(vul.read_text(encoding="utf-8")).get("matches", [])
                sev = collections.Counter(x["vulnerability"]["severity"] for x in m)
                fixable = [x for x in m if x["vulnerability"]["severity"] in ("Critical", "High") and x["vulnerability"].get("fix", {}).get("state") == "fixed"]
                b.add("E-SEC-VULN-TOTAL", "ci", "서버 이미지 알려진 취약점 전체", len(m))
                b.add("E-SEC-VULN-CRITICAL", "ci", "Critical", sev.get("Critical", 0))
                b.add("E-SEC-VULN-HIGH", "ci", "High", sev.get("High", 0))
                b.add("E-SEC-VULN-FIXABLE-HIGH", "ci", "수정 버전이 있는 Critical/High (배포 게이트 차단 대상)", len(fixable))
            else:
                b.missing("M-SEC-VULN", "ci", "vulns.json 아티팩트 없음")
            for g in sorted(Path(d).glob("third-party-*/gate.txt")):       # k8s 외부 이미지 게이트 (예외가 계속 살아 있는지 매일 보이게)
                img = clean(g.parent.name.removeprefix("third-party-")).upper()
                gm = re.search(r"차단 사유 (\d+)건 .* 예외 (\d+)건", g.read_text(encoding="utf-8"))
                if gm:
                    b.add(f"E-SEC-3P-{img}-BLOCKING", "ci", f"외부 이미지 {img.lower()} 차단 사유", int(gm.group(1)))
                    b.add(f"E-SEC-3P-{img}-WAIVED", "ci", f"외부 이미지 {img.lower()} 예외로 인정", int(gm.group(2)))
            sbom = Path(d, "supply-chain", "sbom.cdx.json")
            if sbom.exists():
                b.add("E-SEC-SBOM-COMPONENTS", "ci", "SBOM 구성요소 수", len(json.loads(sbom.read_text(encoding="utf-8")).get("components", [])))
            kev = Path(d, "kernel", "kev.md")
            if kev.exists():
                txt = kev.read_text(encoding="utf-8")
                m = re.search(r"커널 (\S+) · CISA KEV 커널 CVE (\d+)개", txt)
                a = re.search(r"영향 있음 (\d+)", txt)
                if m:
                    b.add("E-KERNEL-VERSION", "ci", "대조한 운영 커널", m.group(1))
                    b.add("E-KERNEL-KEV-TOTAL", "ci", "KEV 커널 CVE 수", int(m.group(2)))
                if a:
                    b.add("E-KERNEL-KEV-AFFECTED", "ci", "운영 커널에 해당하는 KEV 커널 CVE", int(a.group(1)))
            b.add("E-SEC-FALCO-RULES", "ci", "Falco 룰 검증", "ok" if Path(d, "kernel", "falco_rules.txt").exists() else "없음")
            nuc = Path(d, "nuclei", "nuclei_summary.json")
            if nuc.exists():
                s = json.loads(nuc.read_text(encoding="utf-8"))["by_severity"]
                b.add("E-NUCLEI-TOTAL", "ci", "Nuclei 스캔 발견 전체 (관제 서버)", sum(s.values()))
                b.add("E-NUCLEI-HIGH", "ci", "Nuclei High 이상 (인증 우회 등)", s.get("high", 0) + s.get("critical", 0))
            else:
                b.missing("M-NUCLEI", "ci", "nuclei_summary.json 아티팩트 없음")
    except Exception as e:  # noqa: BLE001
        b.missing("M-SEC", "ci", str(e))


def collect_repo(b: Bag) -> None:
    try:
        n = sh(["git", "log", "--since=24 hours ago", "--oneline"]).strip().splitlines()
        b.add("E-REPO-COMMITS-24H", "repo", "최근 24시간 커밋 수", len(n))
        b.add("E-REPO-HEAD", "repo", "현재 커밋", sh(["git", "rev-parse", "--short", "HEAD"]).strip())
    except Exception as e:  # noqa: BLE001
        b.missing("M-REPO-GIT", "repo", str(e))
    bom = ROOT / "spec" / "rtu_api_bom.cdx.json"
    if bom.exists():
        apis = json.loads(bom.read_text(encoding="utf-8"))["services"][0]["services"]
        b.add("E-API-COUNT", "repo", "API-BOM 의 API 수", len(apis))
        b.add("E-API-UNAUTH", "repo", "인증 없는 API 수", sum(1 for s in apis if not s["authenticated"]))
    ev = ROOT / "docs" / "data" / "kisa_evidence.json"
    if ev.exists():
        items = json.loads(ev.read_text(encoding="utf-8"))["items"]          # {"_source": ..., "items": [...]}
        codes = [i.get("code", "") for i in items]
        b.add("E-KISA-EVIDENCE", "repo", "증거가 있는 KISA 항목 수 (118개 중)", len(codes))
        b.add("E-KISA-UNIX", "repo", "그중 Unix(U-) 항목", sum(1 for c in codes if c.startswith("U-")))


def collect_deps(b: Bag) -> None:
    try:
        prs = json.loads(sh(["gh", "pr", "list", "--author", "app/dependabot", "--json", "number,title"]))
        b.add("E-DEPS-OPEN-PRS", "deps", "열린 Dependabot PR 수", len(prs))
    except Exception as e:  # noqa: BLE001
        b.missing("M-DEPS", "deps", str(e))


def collect_server(b: Bag) -> None:
    url, tok, site = os.environ.get("RTU_SERVER_URL"), os.environ.get("RTU_OPERATOR_TOKEN"), os.environ.get("RTU_SITE")
    if not (url and tok and site):
        b.missing("M-SERVER", "server", "RTU_SERVER_URL · RTU_OPERATOR_TOKEN · RTU_SITE 미설정 (서버 운영 근거 없음)")
        return

    def get(path):
        req = urllib.request.Request(f"{url.rstrip('/')}/api/v1/sites/{site}/{path}", headers={"Authorization": f"Bearer {tok}"})
        return json.loads(urllib.request.urlopen(req, timeout=15).read())

    try:
        dets = get("detections?minutes=1440")["detections"]
        resp = get("responses?minutes=1440")["responses"]
        evs = get("events?minutes=1440")["events"]
    except (urllib.error.URLError, OSError, KeyError, ValueError) as e:
        b.missing("M-SERVER", "server", f"서버를 못 읽음: {e}")
        return
    if os.environ.get("RTU_SERVER_KIND"):          # run_daily.sh 가 kind 실습 클러스터에 붙었을 때 - 운영 서버와 섞어 읽지 않게 출처를 남긴다
        b.add("E-SRV-SOURCE", "server", "서버 근거 출처", os.environ["RTU_SERVER_KIND"])
    b.add("E-SRV-EVENTS-24H", "server", "최근 24시간 장치 사건 수 (최근 500건까지)", len(evs))
    b.add("E-SRV-DETECTIONS-24H", "server", "최근 24시간 탐지 수", len(dets))
    for kind, n in sorted(collections.Counter(d.get("kind", "?") for d in dets).items()):
        b.add(f"E-SRV-DET-{clean(kind)}", "server", f"탐지 종류 {clean(kind)}", n)
    b.add("E-SRV-RESPONSES-24H", "server", "최근 24시간 자동 대응 수", len(resp))
    for act, n in sorted(collections.Counter(r.get("action", "?") for r in resp).items()):
        b.add(f"E-SRV-RESP-{clean(act)}", "server", f"대응 {clean(act)}", n)


def collect() -> dict:
    b = Bag()
    collect_ci(b)
    collect_repo(b)
    collect_deps(b)
    collect_server(b)
    return {"collected_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "date": datetime.now().astimezone().strftime("%Y-%m-%d"),          # 보고서 날짜는 현지(KST) 기준 - UTC 면 새벽 보고서가 전날로 간다
            "items": b.items}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out")
    a = ap.parse_args()
    t0 = time.time()
    doc = collect()
    js = json.dumps(doc, ensure_ascii=False, indent=1)
    if a.out:
        Path(a.out).write_text(js, encoding="utf-8")
    ok = sum(1 for i in doc["items"] if not i.get("missing"))
    print(f"근거 {ok}개 · 못 가져온 출처 {len(doc['items']) - ok}개 · {time.time() - t0:.0f}초")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
