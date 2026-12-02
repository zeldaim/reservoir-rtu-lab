#!/usr/bin/env python3
"""구역 정책(policy.json) -> (1) 판정 함수 (2) nftables 규칙 (3) 문서용 표.

  python network/render.py nft        nftables 규칙 출력 (적용은 안 한다 - 이 PC 의 방화벽을 건드리지 않는다)
  python network/render.py table      통로 표 (markdown)
  python network/render.py check      정책 자체 검사 (기본 거부 · IT-OT 직결 금지 · must_deny 가 실제로 거부되는지)

판정 규칙: 통로 목록에 (출발, 도착, 포트)가 있고 dir 가 none 이 아니면 허용. 없으면 거부 (default deny).
통로는 "연결을 새로 여는 쪽" 기준이다. 되돌아오는 응답은 상태 추적(established)이 처리한다.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

POLICY = Path(__file__).with_name("policy.json")


def load(path: Path = POLICY) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def zone_of(policy: dict, member: str) -> str:
    for z, v in policy["zones"].items():
        if member in v["members"]:
            return z
    raise KeyError(f"어느 구역에도 속하지 않은 구성원: {member}")


def allowed(policy: dict, src: str, dst: str, port: int | None = None) -> dict | None:
    """src -> dst 연결(새로 여는 쪽 기준)을 허용하는 통로. 없으면 None (= 거부)."""
    for c in policy["conduits"]:
        if c["dir"] == "none" or c["from"] != src or c["to"] != dst:
            continue
        if port is None or port == c["port"]:
            return c
    return None


def check(policy: dict) -> list[str]:
    errs = []
    if policy.get("default") != "deny":
        errs.append("default 가 deny 가 아니다")
    members = [m for z in policy["zones"].values() for m in z["members"]]
    if len(members) != len(set(members)):
        errs.append("한 구성원이 두 구역에 있다")
    ids = [c["id"] for c in policy["conduits"]]
    if len(ids) != len(set(ids)):
        errs.append("통로 id 중복")
    for c in policy["conduits"]:
        try:
            zf, zt = zone_of(policy, c["from"]), zone_of(policy, c["to"])
        except KeyError as e:
            errs.append(f"{c['id']}: {e}")
            continue
        for k in ("why", "auth", "impl", "dir", "proto"):
            if not c.get(k):
                errs.append(f"{c['id']}: {k} 가 비어 있다 (근거 없는 통로는 두지 않는다)")
        if c["dir"] == "none":
            continue
        lf, lt = policy["zones"][zf]["level"], policy["zones"][zt]["level"]
        if (lf >= 4 and lt <= 2) or (lf <= 2 and lt >= 4):
            errs.append(f"{c['id']}: IT <-> OT 직접 통로 ({zf} -> {zt}) - DMZ 를 거쳐야 한다")
        if zf == "EXTERNAL" and zt != "DMZ":
            errs.append(f"{c['id']}: 인터넷에서 DMZ 가 아닌 구역으로 들어오는 통로 ({zf} -> {zt})")
    for m in policy["must_deny"]:
        if allowed(policy, m["from"], m["to"]):
            errs.append(f"must_deny 인데 허용됨: {m['from']} -> {m['to']}")
    return errs


def nft(policy: dict) -> str:
    """통로 -> nftables. 주소는 구역별 집합(set)으로 두고 채우는 일은 운영자가 한다."""
    out = ["# 생성 파일 - network/render.py nft (policy.json 에서). 적용하지 않았다: 주소 집합을 채우고 시험 환경에서 먼저 확인할 것",
           "table inet zones {"]
    for z, v in policy["zones"].items():
        out.append(f"  set {z.lower()}_addrs {{ type ipv4_addr; flags interval; }}   # {v['desc'][:40]}")
    out += ["  chain forward {", "    type filter hook forward priority 0; policy drop;       # 기본 거부",
            "    ct state established,related accept                       # 응답 패킷"]
    for c in policy["conduits"]:
        if c["dir"] == "none":
            out.append(f"    # {c['id']} 거부: {c['from']} -> {c['to']}  ({c['why'][:50]})")
            continue
        zf, zt = zone_of(policy, c["from"]).lower(), zone_of(policy, c["to"]).lower()
        if c["proto"] == "can":                                   # IP 가 아닌 필드버스 - nftables 규칙이 없다 (구역 분리는 게이트웨이가 유일한 연결로 맡는다)
            out.append(f"    # {c['id']} CAN: {c['from']}->{c['to']} (nftables 대상 아님)")
            continue
        out.append(f"    ip saddr @{zf}_addrs ip daddr @{zt}_addrs {c['proto']} dport {c['port']} ct state new accept   # {c['id']} {c['from']}->{c['to']}")
    out += ['    log prefix "zones-drop " counter drop', "  }", "}"]
    return "\n".join(out)


def table(policy: dict) -> str:
    rows = ["| 통로 | 출발 → 도착 | 구역 | 포트 | 방향 | 인증 | 이유 | 구현 |", "|---|---|---|---|---|---|---|---|"]
    for c in policy["conduits"]:
        zf, zt = zone_of(policy, c["from"]), zone_of(policy, c["to"])
        port = "-" if c["dir"] == "none" else f"{c['proto']}/{c['port']}"
        verdict = "**거부**" if c["dir"] == "none" else c["dir"]
        rows.append(f"| {c['id']} | {c['from']} → {c['to']} | {zf} → {zt} | {port} | {verdict} | {c['auth']} | {c['why']} | {c['impl']} |")
    return "\n".join(rows)


if __name__ == "__main__":
    p = load()
    cmd = sys.argv[1] if len(sys.argv) > 1 else "check"
    if cmd == "nft":
        print(nft(p))
    elif cmd == "table":
        print(table(p))
    else:
        e = check(p)
        print("정책 검사:", "통과" if not e else "\n  " + "\n  ".join(e))
        sys.exit(1 if e else 0)
