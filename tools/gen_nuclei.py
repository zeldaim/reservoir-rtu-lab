#!/usr/bin/env python3
"""API-BOM → Nuclei 템플릿 (문서 3.53): '인증이 필요한 API 를 토큰 없이 부르면 거부돼야 한다'.

  python tools/gen_nuclei.py [--out security/nuclei/rtu-auth-required.yaml]

- API 목록의 원천은 spec/rtu_api_bom.cdx.json (tools/apibom.py 가 코드에서 만든다). 새 API 가 생기면 스캔 템플릿도 따라 바뀐다.
- 인증이 있는 API 마다 토큰 없이 요청하고, 2xx 가 오면 '인증 없이 응답' 으로 보고한다 (401 · 403 · 404 · 405 · 429 는 정상).
- **DELETE 는 넣지 않는다.** 서버가 정말 취약하면 스캔 자체가 차단 해제 · 안전 모드 해제를 해 버린다 - 스캔이 사고가 되면 안 된다.
  POST 는 본문 없이 보낸다 (검증 실패로 끝나야 하고, 인증보다 먼저 처리되면 그것도 발견).
- 경로의 {site_id} 는 --site (기본 site-a) 로, {ip} 는 문서용 주소 192.0.2.1 로 채운다.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKIP_METHODS = {"DELETE", "PUT", "PATCH"}


def load_apis() -> list[dict]:
    bom = json.loads((ROOT / "spec" / "rtu_api_bom.cdx.json").read_text(encoding="utf-8"))
    out = []
    for s in bom["services"][0]["services"]:
        p = {x["name"]: x["value"] for x in s["properties"]}
        out.append({"method": p["rtu:method"], "path": p["rtu:path"], "auth": p["rtu:auth"]})
    return out


def render(apis: list[dict], site: str) -> tuple[str, list[str]]:
    reqs, skipped = [], []
    for a in apis:
        if a["auth"] == "none":
            continue
        if a["method"] in SKIP_METHODS:
            skipped.append(f"{a['method']} {a['path']}")
            continue
        path = a["path"].replace("{site_id}", site).replace("{ip}", "192.0.2.1").replace("{det_id}", "1").replace("{day}", "2026-01-01").replace("{name}", "2026-01-01_2026-01-07")
        reqs.append(f"""  - raw:
      - |
        {a['method']} {path} HTTP/1.1
        Host: {{{{Hostname}}}}
        Content-Length: 0

    matchers:
      - type: status
        status: [200, 201, 202, 204]
    extractors:
      - type: dsl
        dsl:
          - '"{a['method']} {a['path']} ({a['auth']})"'""")
    head = f"""# 생성 파일 - 직접 고치지 말 것: python tools/gen_nuclei.py (API-BOM: spec/rtu_api_bom.cdx.json)
# 인증이 필요한 API 를 토큰 없이 불렀을 때 2xx 면 발견. 넣지 않은 API (상태를 바꾸는 메서드라 스캔이 사고가 될 수 있음): {', '.join(skipped) or '없음'}
id: rtu-auth-required

info:
  name: RTU API - 인증이 필요한 API 가 토큰 없이 응답함
  author: YHC
  severity: high
  description: API-BOM 에서 인증 방식이 none 이 아닌 API 를 토큰 없이 부른다. 2xx 응답이면 인증 우회.
  tags: rtu,auth,api-bom

http:
"""
    return head + "\n\n".join(reqs) + "\n", skipped


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(ROOT / "security" / "nuclei" / "rtu-auth-required.yaml"))
    ap.add_argument("--site", default="site-a")
    a = ap.parse_args()
    text, skipped = render(load_apis(), a.site)
    out = Path(a.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text, encoding="utf-8", newline="\n")
    print(f"{out} · 요청 {text.count('- raw:')}개 · 뺀 것 {skipped}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
