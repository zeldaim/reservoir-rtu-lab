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
    assert "api:" in text and text.split("api:")[1].split("nginx:")[0].count("ports") == 0   # api 는 게시 포트 없음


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
