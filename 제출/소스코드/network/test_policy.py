"""구역 정책 시험 - 정책 파일 자체의 규칙 + 정책이 실제 구현(compose · nginx · 게이트웨이 · 서버 소스)과 맞는지.
정책 문서가 구현과 어긋나면(문서만 그럴듯한 상태) 여기서 깨진다."""
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
import render  # noqa: E402


@pytest.fixture(scope="module")
def policy():
    return render.load()


def test_policy_is_self_consistent(policy):
    assert render.check(policy) == []


def test_default_deny_and_unlisted_flows_are_rejected(policy):
    assert policy["default"] == "deny"
    assert render.allowed(policy, "internet", "api") is None            # 인터넷 -> API 직접: 거부
    assert render.allowed(policy, "api", "rtu") is None                 # 서버 -> 장치: 거부 (장치로 연결을 열지 않는다)
    assert render.allowed(policy, "nginx", "api", 8000)["id"] == "C3"   # DMZ -> IT: 이 통로 하나
    assert render.allowed(policy, "nginx", "api", 22) is None           # 같은 출발 · 도착이어도 포트가 다르면 거부


def test_no_direct_it_ot_conduit_and_internet_only_reaches_dmz(policy):
    for c in policy["conduits"]:
        if c["dir"] == "none":
            continue
        zf, zt = render.zone_of(policy, c["from"]), render.zone_of(policy, c["to"])
        lv = policy["zones"]
        assert not (lv[zf]["level"] >= 4 and lv[zt]["level"] <= 2), c["id"]
        assert not (lv[zf]["level"] <= 2 and lv[zt]["level"] >= 4), c["id"]
        if zf == "EXTERNAL":
            assert zt == "DMZ", c["id"]


def test_ot_initiates_toward_it_never_the_reverse(policy):
    """IT 에서 OT 로 연결을 여는 통로가 없다: OT(게이트웨이)가 DMZ 로 먼저 나가서 읽는다."""
    for c in policy["conduits"]:
        if c["dir"] == "none":
            continue
        zf, zt = render.zone_of(policy, c["from"]), render.zone_of(policy, c["to"])
        assert not (zf in ("IT", "DMZ") and zt in ("OT_FIELD", "OT_CONTROL")), f"{c['id']} {zf}->{zt}"


def test_nft_ruleset_is_default_drop_and_one_rule_per_allowed_conduit(policy):
    text = render.nft(policy)
    assert "policy drop" in text and "ct state established,related accept" in text
    n_allowed = sum(1 for c in policy["conduits"] if c["dir"] != "none" and c["proto"] != "can")
    assert len(re.findall(r"ct state new accept", text)) == n_allowed
    for c in policy["conduits"]:
        if c["dir"] == "none":
            assert f"# {c['id']} 거부" in text


# ── 정책이 실제 구현과 맞는가 ──
def test_gateway_binds_loopback_by_default_and_writes_default_deny():
    src = (ROOT / "modbus" / "gateway.py").read_text(encoding="utf-8")
    assert 'ap.add_argument("--host", default="127.0.0.1"' in src        # C12: 인터넷에서 Modbus 로 오는 길 없음
    assert "open_writes" in src and 'MODBUS_WRITERS' in src              # C7: 쓰기 기본 거부 (3.21)


def test_compose_publishes_only_nginx_on_loopback():
    text = (ROOT / "server" / "docker-compose.yml").read_text(encoding="utf-8")
    ports = re.findall(r'ports:\s*\["([^"]+)"\]', text)
    assert ports == ["127.0.0.1:8090:80"]                                # C4/C11: 밖으로 게시되는 포트는 nginx 하나, 루프백만
    api_section = text.split("\n  api:")[1].split("\n  nginx:")[0]
    # api 는 게시 포트 없음. 'ports:' 키를 찾는다 - 글자 'ports' 를 세면 'reports' 같은 낱말까지 걸린다(12-16 보고서 폴더 마운트 때 오탐)
    assert re.search(r"^\s+ports\s*:", api_section, re.M) is None



def test_demo_compose_publishes_only_on_loopback_and_keeps_testbed_firewall():
    """통합 관제 앱 데모(demo/docker-compose.yml): 게시 포트는 전부 127.0.0.1, 라우터는 테스트베드와 같은 방화벽 규칙 파일,
    망 사이 통신은 Docker 28+ 직접 경로 보호 대응(trusted_host_interfaces)과 마스커레이드 끔을 그대로."""
    text = (ROOT / "demo" / "docker-compose.yml").read_text(encoding="utf-8")
    ports = re.findall(r'ports:\s*\["([^"]+)"\]', text)
    assert ports and all(p.startswith("127.0.0.1:") for p in ports), ports
    assert "rules_sidecar.nft" in text and (ROOT / "testbed" / "router" / "rules_sidecar.nft").is_file()
    for net in ("ot", "it", "atk"):
        line = next(l for l in text.splitlines() if l.startswith(f"  {net}:"))
        assert 'enable_ip_masquerade: "false"' in line and "trusted_host_interfaces" in line, net
    assert '${DEMO_TOKEN:-demo-operator}' in text and '${RTU_SECRET:-sec-rtu}' in text   # 터널로 열 때 바꿀 수 있어야 한다

def test_nginx_forwards_only_api_and_healthz():
    conf = (ROOT / "server" / "nginx.conf").read_text(encoding="utf-8")
    assert "proxy_pass http://api:8000" in conf and "location / { return 404; }" in conf    # C3: 그 밖은 404


def test_zone_overlay_puts_tunnel_and_api_on_different_networks():
    overlay = (HERE / "docker-compose.zones.yml").read_text(encoding="utf-8")
    assert "internal: true" in overlay
    for svc, nets in (("api", "[it_core]"), ("nginx", "[dmz, it_core]"), ("tunnel", "[dmz]")):
        assert re.search(rf"{svc}:\n\s+networks: !override {re.escape(nets)}", overlay), svc


def _docker_ok() -> bool:
    try:
        return subprocess.run(["docker", "compose", "version"], capture_output=True, timeout=20).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


@pytest.mark.skipif(not _docker_ok(), reason="docker compose 없음")
def test_overlay_resolves_with_docker_compose_and_api_has_no_dmz_network():
    r = subprocess.run(["docker", "compose", "-f", str(ROOT / "server" / "docker-compose.yml"), "-f", str(HERE / "docker-compose.zones.yml"),
                        "--profile", "tunnel", "config", "--format", "json"], capture_output=True, text=True, timeout=60,
                       env={**__import__("os").environ, "COMPOSE_ENV_FILES": ""})
    if r.returncode != 0 and ".env" in r.stderr:
        pytest.skip("server/.env 없음 (provision.py 먼저)")
    assert r.returncode == 0, r.stderr
    cfg = json.loads(r.stdout)
    nets = {s: sorted(v.get("networks", {})) for s, v in cfg["services"].items()}
    assert nets["api"] == ["it_core"] and nets["tunnel"] == ["dmz"] and nets["nginx"] == ["dmz", "it_core"]
    assert cfg["networks"]["it_core"]["internal"] is True


# ── Kubernetes NetworkPolicy (render.py k8s) ─────────
# 생성된 객체를 NetworkPolicy 의미대로 따로 해석하는 작은 판정기로, 판정(render.allowed)과 모든 (출발, 도착, 포트) 에서 같은지 본다.
# 실제 클러스터 확인은 network/k8s/lab.py verify (결과 docs/data/k8s_netpol.json).

def _np_selects(np, ns, labels):
    return np["metadata"]["namespace"] == ns and all(labels.get(k) == v for k, v in np["spec"]["podSelector"].get("matchLabels", {}).items())


def _peer_match(peer, ns_labels, pod_labels):
    if "ipBlock" in peer:
        return False                                    # 시험 파드는 모두 클러스터 안 (사설 주소) - ipBlock 은 바깥(EXTERNAL)용
    nsl = peer.get("namespaceSelector", {}).get("matchLabels", {})
    pdl = peer.get("podSelector", {}).get("matchLabels", {})
    return all(ns_labels.get(k) == v for k, v in nsl.items()) and all(pod_labels.get(k) == v for k, v in pdl.items())


def _k8s_allows(objs, policy, src, dst, port):
    zone = render.k8s_members(policy)
    nsl = {o["metadata"]["name"]: o["metadata"]["labels"] for o in objs if o["kind"] == "Namespace"}
    pols = [o for o in objs if o["kind"] == "NetworkPolicy"]
    s_ns, d_ns = render.k8s_ns(zone[src]), render.k8s_ns(zone[dst])
    s_lab, d_lab = {"rtu/member": src}, {"rtu/member": dst}

    def side(direction, ns, lab, peer_ns, peer_lab):
        sel = [p for p in pols if _np_selects(p, ns, lab) and direction in p["spec"]["policyTypes"]]
        if not sel:
            return True                                 # 그 파드를 고르는 정책이 없으면 그 방향은 열려 있다 (쿠버네티스 기본)
        key, peers = ("ingress", "from") if direction == "Ingress" else ("egress", "to")
        for p in sel:
            for rule in p["spec"].get(key, []):
                if any(pr.get("protocol", "TCP") == "TCP" and pr["port"] == port for pr in rule.get("ports", [])) and \
                        any(_peer_match(x, nsl[peer_ns], peer_lab) for x in rule.get(peers, [])):
                    return True
        return False

    return side("Egress", s_ns, s_lab, d_ns, d_lab) and side("Ingress", d_ns, d_lab, s_ns, s_lab)


def test_k8s_networkpolicy_matches_policy_judgement_for_every_flow(policy):
    objs = render.k8s(policy)
    mem = render.k8s_members(policy)
    ports = sorted({c["port"] for c in render.k8s_tcp_conduits(policy)} | {22})
    diff, opened = [], 0
    for s in mem:
        for d in mem:
            if s == d:
                continue
            for p in ports:
                c = render.allowed(policy, s, d, p)
                want = c is not None and c in render.k8s_tcp_conduits(policy)
                got = _k8s_allows(objs, policy, s, d, p)
                opened += got
                if want != got:
                    diff.append((s, d, p, want, got))
    assert diff == []
    assert opened == len([c for c in render.k8s_tcp_conduits(policy) if c["to"] in mem])   # 통로 하나에 열린 흐름 하나


def test_k8s_every_controlled_zone_is_default_deny_and_external_has_no_policy(policy):
    objs = render.k8s(policy)
    pols = [o for o in objs if o["kind"] == "NetworkPolicy"]
    zones = {render.k8s_ns(z) for z in render.k8s_members(policy).values()}
    for ns in zones - {"rtu-external"}:
        assert any(p["metadata"]["namespace"] == ns and p["metadata"]["name"] == "default-deny"
                   and p["spec"]["podSelector"] == {} and sorted(p["spec"]["policyTypes"]) == ["Egress", "Ingress"] for p in pols), ns
    assert not [p for p in pols if p["metadata"]["namespace"] == "rtu-external"]   # 인터넷 쪽 정책에 기대지 않는다
    assert all(not render.allowed(policy, "internet", m) for m in render.k8s_members(policy))


def test_k8s_cloud_ai_is_closed_by_default_and_only_public_ips_when_opened(policy):
    names = lambda objs: [o["metadata"]["name"] for o in objs if o["kind"] == "NetworkPolicy"]  # noqa: E731
    assert not [n for n in names(render.k8s(policy)) if "cloud-ai" in n]
    opened = [o for o in render.k8s(policy, cloud_ai=True) if "cloud-ai" in o["metadata"]["name"]]
    assert len(opened) == 1 and opened[0]["spec"]["egress"][0]["to"][0]["ipBlock"]["except"] == render.PRIVATE


def test_k8s_generated_file_is_current_and_parses_back(policy):
    text = render.to_yaml(render.k8s(policy))
    assert render.K8S_FILE.read_text(encoding="utf-8") == text, "python network/render.py k8s --write"
    yaml = pytest.importorskip("yaml")
    assert list(yaml.safe_load_all(text)) == render.k8s(policy)
