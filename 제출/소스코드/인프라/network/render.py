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


# ── Kubernetes NetworkPolicy ─────────────────────────
# 구역 = 네임스페이스(rtu-<구역>), 구성원 = 파드 라벨 rtu/member=<이름>. CNI 가 NetworkPolicy 를 강제해야 의미가 있다(Calico · Cilium 등).
# EXTERNAL 은 우리가 통제하지 않는 쪽이라 정책을 두지 않는다 - 거부는 도착지의 ingress 가 맡는다 (인터넷 쪽이 아무 데나 보내도 막혀야 한다).
# FIELD_BUS 는 CAN 이라 IP 정책 대상이 아니다. C9(클라우드 AI)는 폐쇄망 기본값에 맞춰 넣지 않는다(cloud_ai=True 면 ipBlock 으로 연다).
K8S_SKIP_ZONES = ("FIELD_BUS",)
PRIVATE = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]


def k8s_ns(zone: str) -> str:
    return "rtu-" + zone.lower().replace("_", "-")


def k8s_members(policy: dict) -> dict[str, str]:
    """IP 로 시험할 구성원 -> 구역 (FIELD_BUS 제외, EXTERNAL 은 cloud_ai 빼고 internet 만 - 공격 출발지 역할)."""
    return {m: z for z, v in policy["zones"].items() if z not in K8S_SKIP_ZONES
            for m in v["members"] if m != "cloud_ai"}


def k8s_tcp_conduits(policy: dict, cloud_ai: bool = False) -> list[dict]:
    out = []
    for c in policy["conduits"]:
        if c["dir"] == "none" or c["proto"] != "tcp" or not c["port"]:
            continue
        if c["to"] == "cloud_ai" and not cloud_ai:
            continue
        out.append(c)
    return out


def _peer(policy: dict, member: str) -> dict:
    return {"namespaceSelector": {"matchLabels": {"rtu/zone": zone_of(policy, member)}},
            "podSelector": {"matchLabels": {"rtu/member": member}}}


def k8s(policy: dict, cloud_ai: bool = False) -> list[dict]:
    """정책 -> 쿠버네티스 객체 목록 (Namespace + NetworkPolicy). 통로 하나 = 출발지 egress 1개 + 도착지 ingress 1개 (양쪽에서 막는다)."""
    objs: list[dict] = []
    for z in policy["zones"]:
        if z in K8S_SKIP_ZONES:
            continue
        objs.append({"apiVersion": "v1", "kind": "Namespace",
                     "metadata": {"name": k8s_ns(z), "labels": {"rtu/zone": z}}})

    def np(ns: str, name: str, spec: dict) -> dict:
        return {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
                "metadata": {"name": name, "namespace": ns}, "spec": spec}

    for z in policy["zones"]:
        if z in K8S_SKIP_ZONES or z == "EXTERNAL":
            continue
        ns = k8s_ns(z)
        objs.append(np(ns, "default-deny", {"podSelector": {}, "policyTypes": ["Ingress", "Egress"]}))
        # 이름 풀이(DNS)만 클러스터 DNS 로 허용 - 서비스 이름으로 닿으려면 필요하다. 정책 통로가 아니라 기반 시설이다.
        objs.append(np(ns, "allow-dns", {"podSelector": {}, "policyTypes": ["Egress"], "egress": [{
            "to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
                    "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}}}],
            "ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}]}]}))
    for c in k8s_tcp_conduits(policy, cloud_ai):
        zf, zt = zone_of(policy, c["from"]), zone_of(policy, c["to"])
        port = [{"protocol": "TCP", "port": c["port"]}]
        name = f"{c['id'].lower()}-{c['from']}-to-{c['to']}".replace("_", "-")
        to = [{"ipBlock": {"cidr": "0.0.0.0/0", "except": PRIVATE}}] if zt == "EXTERNAL" else [_peer(policy, c["to"])]
        if zf != "EXTERNAL":
            objs.append(np(k8s_ns(zf), name + "-egress", {
                "podSelector": {"matchLabels": {"rtu/member": c["from"]}}, "policyTypes": ["Egress"],
                "egress": [{"to": to, "ports": port}]}))
        if zt != "EXTERNAL":
            objs.append(np(k8s_ns(zt), name + "-ingress", {
                "podSelector": {"matchLabels": {"rtu/member": c["to"]}}, "policyTypes": ["Ingress"],
                "ingress": [{"from": [_peer(policy, c["from"])], "ports": port}]}))
    return objs


def to_yaml(objs: list[dict]) -> str:
    """작은 YAML 출력기 (dict · list · str · int 만). PyYAML 없이 CI 에서도 같은 파일을 만들려고."""
    def scalar(v) -> str:
        if isinstance(v, bool):
            return "true" if v else "false"
        if isinstance(v, int):
            return str(v)
        s = str(v)
        risky = (not s or any(ch in s for ch in ":#{}[],&*!|>'\"%@`") or s[0] in "-? "
                 or s.lower() in ("true", "false", "null", "yes", "no", "on", "off", "y", "n")
                 or s.replace(".", "", 1).isdigit())
        return json.dumps(s, ensure_ascii=False) if risky else s

    def emit(v, ind: int) -> list[str]:
        pad = "  " * ind
        if isinstance(v, dict):
            out = []
            for k, x in v.items():
                if isinstance(x, (dict, list)) and x:
                    out.append(f"{pad}{k}:")
                    out += emit(x, ind + 1)
                else:
                    out.append(f"{pad}{k}: {'{}' if x == {} else '[]' if x == [] else scalar(x)}")
            return out
        if isinstance(v, list):
            out = []
            for x in v:
                sub = emit(x, ind + 1)
                out.append(pad + "- " + sub[0].lstrip())
                out += sub[1:]
            return out
        return [pad + scalar(v)]

    head = ["# 생성 파일 - python network/render.py k8s --write (policy.json 에서). 손으로 고치지 말 것",
            "# 실제 클러스터 확인: python network/k8s/lab.py verify (NetworkPolicy 를 강제하는 CNI 필요)"]
    return "\n".join(head + [line for o in objs for line in ["---"] + emit(o, 0)]) + "\n"


K8S_FILE = Path(__file__).with_name("k8s") / "networkpolicy.yaml"


if __name__ == "__main__":
    p = load()
    cmd = sys.argv[1] if len(sys.argv) > 1 else "check"
    if cmd == "k8s":
        text = to_yaml(k8s(p))
        if "--check" in sys.argv:
            same = K8S_FILE.exists() and K8S_FILE.read_text(encoding="utf-8") == text
            print("k8s 정책 파일:", "OK" if same else "policy.json 과 다르다 - python network/render.py k8s --write")
            sys.exit(0 if same else 1)
        if "--write" in sys.argv:
            K8S_FILE.parent.mkdir(exist_ok=True)
            K8S_FILE.write_text(text, encoding="utf-8", newline="\n")
            print(f"{K8S_FILE} (NetworkPolicy {text.count('kind: NetworkPolicy')}개)")
        else:
            sys.stdout.write(text)
    elif cmd == "nft":
        print(nft(p))
    elif cmd == "table":
        print(table(p))
    else:
        e = check(p)
        print("정책 검사:", "통과" if not e else "\n  " + "\n  ".join(e))
        sys.exit(1 if e else 0)
