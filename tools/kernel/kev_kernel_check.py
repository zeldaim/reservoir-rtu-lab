#!/usr/bin/env python3
"""컨테이너가 함께 쓰는 호스트 커널이 '실제로 악용된' 커널 취약점(CISA KEV)에 해당하는지 본다 (문서 3.49).

  python tools/kernel/kev_kernel_check.py --kernel 6.18.33 [--cache DIR] [--md out.md]

방법:
  1) CISA KEV 목록에서 vendorProject=Linux · product=Kernel 인 CVE 를 고른다.
  2) CVE 마다 CVE 레코드(cveawg.mitre.org)를 받아, Linux 커널 CNA 형식의 영향 버전(affected/unaffected, semver)이 있으면
     그 규칙대로 이 커널이 영향받는지 판정한다.
  3) CNA 형식이 없는 옛 레코드(커널 CNA 가 2024 에 생기기 전)는 NVD 의 CPE 버전 범위로 판정한다. 그것도 없으면 '판정 불가' - 추측하지 않는다.
한계: 버전 번호로만 본다. WSL2 커널은 Microsoft 빌드라 수정이 따로 들어갔을 수 있다(과대 · 과소 판정 둘 다 가능).
"""
from __future__ import annotations

import argparse
import json
import time
import urllib.request
from pathlib import Path

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
CVE_URL = "https://cveawg.mitre.org/api/cve/{}"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={}"


def get(url: str, cache: Path, name: str):
    p = cache / name
    if p.exists():
        return json.loads(p.read_text(encoding="utf-8"))
    if "nvd.nist.gov" in url:
        time.sleep(6.5)                                     # NVD 키 없는 요청 한도 (30초에 5번)
    req = urllib.request.Request(url, headers={"User-Agent": "kev-kernel-check (lab script)"})
    d = json.load(urllib.request.urlopen(req, timeout=60))
    p.write_text(json.dumps(d), encoding="utf-8")
    return d


def ver(s: str) -> tuple:
    out = []
    for part in s.split("-")[0].split("."):
        out.append(int(part) if part.isdigit() else 0)
    return tuple(out + [0] * (3 - len(out)))


def judge(record: dict, kernel: str) -> tuple[str, str]:
    """커널 CNA 레코드 -> ('affected'|'not_affected'|'unknown', 근거). git 커밋 범위 항목은 버전으로 비교할 수 없어 건너뛴다
    (처음 버전은 커밋 해시를 버전으로 읽어 '영향 있음'을 잘못 냈다 - 2026-12-01 원문 대조로 발견)."""
    k = ver(kernel)
    series = k[:2]
    for aff in record.get("containers", {}).get("cna", {}).get("affected", []):
        if aff.get("product") != "Linux":
            continue
        vs = [v for v in aff.get("versions", []) if v.get("versionType") in (None, "semver", "original_commit_for_fix")]
        if not any(v.get("versionType") == "semver" for v in vs):
            continue
        for v in vs:
            if v.get("status") == "affected" and "lessThan" in v and ver(v["version"]) <= k < ver(v["lessThan"]):
                return "affected", f"영향 범위 {v['version']} <= v < {v['lessThan']}"
        for v in vs:
            if v.get("status") != "unaffected":
                continue
            lo = ver(v["version"])
            if "lessThan" in v and lo <= k < ver(v["lessThan"]):
                return "not_affected", f"{v['version']} <= v < {v['lessThan']} 는 영향 없음"
            le = v.get("lessThanOrEqual")
            if le == "*" and k >= lo:
                return "not_affected", f"메인라인 {v['version']} 에서 수정"
            if le and le.endswith(".*") and ver(le[:-2])[:2] == series and k >= lo:
                return "not_affected", f"{le[:-2]} 계열 {v['version']} 에서 수정"
        intro = [ver(v["version"]) for v in vs if v.get("status") == "affected" and "lessThan" not in v and "lessThanOrEqual" not in v]
        if intro and k < min(intro):
            return "not_affected", "취약 코드가 들어오기 전 버전"
        if intro:
            fix = [v["version"] for v in vs if v.get("status") == "unaffected" and (v.get("lessThanOrEqual") or "").endswith(".*")
                   and ver(v["lessThanOrEqual"][:-2])[:2] == series]
            return "affected", (f"{'.'.join(map(str, series))} 계열 수정은 {fix[0]} (이 커널보다 뒤)" if fix
                                else f"{'.'.join(map(str, series))} 계열 수정 기록 없음 · 메인라인 수정이 이 커널보다 뒤")
    return "unknown", "커널 CNA 형식 영향 버전 없음 (옛 레코드)"


def judge_nvd(nvd: dict, kernel: str) -> tuple[str, str]:
    """옛 레코드: NVD 의 CPE 버전 범위(cpe:2.3:o:linux:linux_kernel)로 판정. 범위가 없으면 판정 불가."""
    k = ver(kernel)
    ranges = []
    for item in nvd.get("vulnerabilities", []):
        for conf in item["cve"].get("configurations", []):
            for node in conf.get("nodes", []):
                for m in node.get("cpeMatch", []):
                    if m.get("vulnerable") and m["criteria"].startswith("cpe:2.3:o:linux:linux_kernel:"):
                        lo = m.get("versionStartIncluding") or m.get("versionStartExcluding") or "0"
                        hi = m.get("versionEndExcluding") or m.get("versionEndIncluding")
                        if hi:
                            ranges.append((lo, hi, "versionEndIncluding" in m))
    if not ranges:
        return "unknown", "NVD 에도 버전 범위 없음"
    for lo, hi, incl in ranges:
        if ver(lo) <= k and (k <= ver(hi) if incl else k < ver(hi)):
            return "affected", f"NVD 범위 {lo} ~ {hi}"
    top = max(ranges, key=lambda r: ver(r[1]))
    return "not_affected", f"NVD 범위 밖 (가장 늦은 끝 {top[1]})"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--kernel", required=True)
    ap.add_argument("--cache", default="kev_cache")
    ap.add_argument("--md")
    a = ap.parse_args()
    cache = Path(a.cache)
    cache.mkdir(parents=True, exist_ok=True)
    kev = get(KEV_URL, cache, "kev.json")
    rows = [v for v in kev["vulnerabilities"] if v["vendorProject"].lower() == "linux" and v["product"].lower() == "kernel"]
    out = []
    for v in sorted(rows, key=lambda r: r["dateAdded"]):
        rec = get(CVE_URL.format(v["cveID"]), cache, v["cveID"] + ".json")
        status, why = judge(rec, a.kernel)
        if status == "unknown":
            nvd = get(NVD_URL.format(v["cveID"]), cache, v["cveID"] + ".nvd.json")
            status, why = judge_nvd(nvd, a.kernel)
            why = "[NVD] " + why
        out.append({"cve": v["cveID"], "added": v["dateAdded"], "name": v["vulnerabilityName"], "status": status, "why": why})
    cnt = {s: sum(1 for r in out if r["status"] == s) for s in ("affected", "not_affected", "unknown")}
    lines = [f"커널 {a.kernel} · CISA KEV 커널 CVE {len(out)}개 (KEV 카탈로그 {kev.get('catalogVersion')})", "",
             f"영향 있음 {cnt['affected']} · 영향 없음 {cnt['not_affected']} · 판정 불가 {cnt['unknown']}", "",
             "| CVE | KEV 추가 | 이름 | 판정 | 근거 |", "|---|---|---|---|---|"]
    lines += [f"| {r['cve']} | {r['added']} | {r['name']} | {r['status']} | {r['why']} |" for r in out]
    md = "\n".join(lines)
    print(md)
    if a.md:
        Path(a.md).write_text(md + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
