#!/usr/bin/env python3
"""방화벽 동기화 · 제어 - nftables 규칙 중 '동적' 부분을 서버의 차단 목록에 맞춘다 + 시연용 노출 스위치.

  python fw.py sync        서버 차단 목록을 1초마다 가져와 nftables 의 blocked 집합에 반영 (자동 대응의 집행 - 패킷 수준 차단)
  python fw.py expose IP   [시연] 그 출발지에게 OT 의 Modbus 를 열어 준다 (방화벽 오설정 · 침해된 경로를 흉내). 기본 정책은 전부 막음
  python fw.py unexpose IP
  python fw.py show        현재 규칙 · 집합 · 카운터

정적 규칙은 rules.nft (기본 거부). 이 파일은 그 위에 얹는 두 집합(blocked, exposed)만 바꾼다.
서버가 차단을 풀면(TTL 15분 또는 운전원 해제) 다음 동기화에서 집합에서도 빠진다 - 방화벽이 서버의 판단을 그대로 따른다.
"""
from __future__ import annotations

import ipaddress
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
import json

TABLE = "inet fw"


def valid_ips(items) -> list[str]:
    """nft 에 넘기기 전에 IP 형식만 통과시킨다 (서버 응답이 오염돼도 규칙 문법 주입이 안 되게)."""
    out = []
    for x in items:
        try:
            out.append(str(ipaddress.ip_address(str(x))))
        except ValueError:
            pass
    return sorted(set(out))


def sync_cmds(blocked) -> str:
    """blocked 집합을 주어진 목록으로 교체하는 nft 명령."""
    ips = valid_ips(blocked)
    cmds = [f"flush set {TABLE} blocked"]
    if ips:
        cmds.append(f"add element {TABLE} blocked {{ {', '.join(ips)} }}")
    return "\n".join(cmds) + "\n"


def nft(script: str) -> None:
    subprocess.run(["nft", "-f", "-"], input=script.encode(), check=True, capture_output=True)


def fetch_blocked(url: str, site: str, token: str) -> list[str]:
    req = urllib.request.Request(f"{url}/api/v1/sites/{site}/blocklist", headers={"Authorization": f"Bearer {token}"})
    return [b["ip"] for b in json.loads(urllib.request.urlopen(req, timeout=5).read())["blocked"]]


def run_sync() -> None:
    url, site, token = os.environ["SERVER_URL"], os.environ["SITE_ID"], os.environ["OPERATOR_TOKEN"]
    last = None
    print(f"방화벽 동기화 시작: 서버 {url}", flush=True)
    while True:
        try:
            blocked = valid_ips(fetch_blocked(url, site, token))
            if blocked != last:
                nft(sync_cmds(blocked))
                print(f"방화벽 차단 목록: {blocked or '없음'}", flush=True)
                last = blocked
        except (urllib.error.URLError, OSError, KeyError, ValueError, subprocess.CalledProcessError) as e:
            print("동기화 실패 (이전 규칙 유지):", e, flush=True)            # 서버가 안 보여도 기존 차단은 유지된다
        time.sleep(float(os.environ.get("FW_POLL_S", "1")))


def main() -> None:
    cmd = sys.argv[1] if len(sys.argv) > 1 else "show"
    if cmd == "sync":
        run_sync()
    elif cmd in ("expose", "unexpose"):
        ip = valid_ips([sys.argv[2]])
        if not ip:
            raise SystemExit("IP 형식이 아니다")
        nft(f"{'add' if cmd == 'expose' else 'delete'} element {TABLE} exposed {{ {ip[0]} }}\n")
        print(f"{cmd}: {ip[0]}")
    else:
        subprocess.run(["nft", "list", "ruleset"])


if __name__ == "__main__":
    main()
