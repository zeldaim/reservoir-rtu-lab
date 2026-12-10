#!/usr/bin/env python3
"""사람이 검토한 예외(waivers.json)를 OpenVEX 문서로 내보낸다 - "스캐너가 찾았지만 이 제품에는 영향이 없다"를 기계가 읽을 수 있게.

  python supply-chain/vex.py out/vulns.json --waivers supply-chain/waivers.json --image rtu/postgres \
      --product "pkg:oci/postgres?repository_url=rtu/postgres" --out out/vex.openvex.json

원칙
  - **새로운 판단을 만들지 않는다.** 문서에 들어가는 것은 게이트가 이미 인정한 예외(패키지 + 이미지 안 위치 + 이유 + 만료일)뿐이다.
    예외 항목마다 OpenVEX 정당화(`vex_justification`)가 있어야 한다. 없으면 오류 - 사람이 고르지 않은 정당화를 대신 채우지 않는다.
  - 만료된 예외는 나가지 않는다(게이트와 같은 규칙). 만료되면 VEX 에서도 사라지고 취약점이 다시 보인다.
  - **범위가 게이트 예외보다 넓다**: 게이트 예외는 패키지 + 이미지 안 위치이지만 OpenVEX 는 위치를 표현하지 못해 제품 + 패키지(PURL)로 나간다.
    같은 PURL 이 이미지의 다른 위치에도 있으면 스캐너가 그것도 `not_affected` 로 볼 수 있다. 위치는 impact_statement 에만 적는다.
  - **패키지 PURL 형태는 범위가 더 넓다**: 이 문서를 받는 쪽이 같은 PURL 을 쓰는 다른 이미지에도 적용할 수 있다. 문서는 이 이미지의 것으로만 쓴다.
  - `affected` 문장은 만들지 않는다(조치 방법을 지어내게 된다). 막힌 것은 게이트 출력이 말한다.
검증: `grype <이미지> --vex out/vex.openvex.json` 으로 스캐너가 실제로 이 문서를 받아들이는지 확인한다(README).
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import sys

import gate

JUSTIFICATIONS = (  # OpenVEX v0.2.0 not_affected 정당화
    "component_not_present",
    "vulnerable_code_not_present",
    "vulnerable_code_not_in_execute_path",
    "vulnerable_code_cannot_be_controlled_by_adversary",
    "inline_mitigations_already_exist",
)
CONTEXT = "https://openvex.dev/ns/v0.2.0"


def build(vuln_json: dict, waivers: list[dict], product: str, author: str, timestamp: str) -> dict:
    statements = []
    for m in vuln_json.get("matches", []):
        if m["vulnerability"]["severity"] not in gate.BAD:   # 게이트가 예외로 다루는 심각도만
            continue
        w = gate.waived_by(m, waivers)
        if not w:
            continue
        j = w.get("vex_justification")
        if j not in JUSTIFICATIONS:
            raise ValueError(f"예외 항목에 vex_justification 이 없거나 OpenVEX 값이 아니다 ({w['package']} {w['path']}): {sorted(JUSTIFICATIONS)}")
        sub = m["artifact"].get("purl")
        if not sub:  # 하위 구성요소 없이 내보내면 "이미지 전체에 영향 없음"이 된다 - 예외는 패키지 + 위치로 좁은 것이다
            raise ValueError(f"{m['vulnerability']['id']}: 스캔 결과에 PURL 이 없어 예외를 패키지 단위로 좁힐 수 없다 ({w['package']} {w['path']})")
        stmt = {
            "vulnerability": {"name": m["vulnerability"]["id"]},
            # 두 형태를 함께 낸다. ① 패키지 PURL 자체를 제품으로: Trivy 0.77 은 syft SBOM(루트에 PURL 이 없다)을 읽을 때 이 형태만 적용한다
            # (2026-12-10 실측: 제품 + 하위 구성요소 형태는 억제 0건, 이 형태는 Critical 1 · High 25 억제). ② 이미지 제품 + 하위 구성요소: 이미지 식별자를 아는 스캐너용.
            "products": [{"@id": sub}, {"@id": product, "subcomponents": [{"@id": sub}]}],
            "status": "not_affected",
            "justification": j,
            "impact_statement": f"{w['reason']} [위치 {w['path']} · 검토 {w.get('reviewed', '?')} · 만료 {w['expires']}]",
        }
        if stmt not in statements:
            statements.append(stmt)
    statements.sort(key=lambda s: (s["vulnerability"]["name"], s["products"][0].get("subcomponents", [{}])[0].get("@id", "")))
    digest = hashlib.sha256(json.dumps(statements, sort_keys=True, ensure_ascii=False).encode()).hexdigest()[:32]
    return {
        "@context": CONTEXT,
        "@id": f"https://github.com/zeldaim/reservoir-rtu-lab/vex/{digest}",
        "author": author,
        "timestamp": timestamp,
        "version": 1,
        "statements": statements,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("vulns")
    ap.add_argument("--waivers", required=True)
    ap.add_argument("--image", required=True, help="예외 파일의 image 항목과 맞출 이름 (예: rtu/postgres)")
    ap.add_argument("--product", required=True, help="OpenVEX 제품 식별자 (예: pkg:oci/postgres?repository_url=rtu/postgres)")
    ap.add_argument("--author", default="reservoir-rtu-lab supply-chain/vex.py")
    ap.add_argument("--timestamp", default=None, help="재현 가능한 출력을 위해 고정할 때만 (기본: 지금, UTC)")
    ap.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    ws = gate.active_waivers(json.load(open(a.waivers, encoding="utf-8")), a.image)
    ts = a.timestamp or datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    doc = build(json.load(open(a.vulns, encoding="utf-8")), ws, a.product, a.author, ts)
    json.dump(doc, open(a.out, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    print(f"VEX: not_affected {len(doc['statements'])}건 → {a.out} (유효한 예외 {len(ws)}개 중 스캔에 걸린 것만)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
