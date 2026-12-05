#!/usr/bin/env python3
"""policy.json -> OPNsense 방화벽 규칙(API) 적용 + probe VM 에서 도달성 실측.

Hyper-V 사설 스위치 3개(IT · OT · DMZ) 를 OPNsense VM 이 라우팅하고, probe VM 이 구역마다
호스트 IP 를 달고(netns) 실제 TCP 연결을 시도한다. 기대값은 policy.json 에서 만든다.

  python lab.py setup      # probe 에 호스트 IP 와 리스너 준비 (재부팅하면 다시)
  python lab.py measure    # 현재 규칙에서 도달성 실측 (규칙 적용 전 = 양성 대조)
  python lab.py apply      # policy.json 의 통로를 OPNsense 규칙으로 넣고 LAN 기본 허용을 끈다
  python lab.py clear      # 우리가 넣은 규칙을 지우고 LAN 기본 허용을 되살린다

환경변수: OPN_BASE(기본 https://localhost:8443, probe 로 ssh -L 터널), OPN_KEYFILE, PROBE(user@host).
"""
import base64, json, os, pathlib, ssl, subprocess, sys, urllib.request

HERE = pathlib.Path(__file__).resolve().parent
POLICY = json.loads((HERE.parent / "policy.json").read_text(encoding="utf-8"))
BASE = os.environ.get("OPN_BASE", "https://localhost:8443")
KEYFILE = os.path.expanduser(os.environ.get("OPN_KEYFILE", "~/Downloads/OPNsense.internal_root_apikey.txt"))
PROBE = os.environ.get("PROBE", "probe@172.17.49.193")
TAG = "RTU-policy:"

# 구역 → (OPNsense 인터페이스, probe netns 이름 또는 None=루트)
SEG = {"IT": ("lan", None), "OT": ("opt1", "ot"), "DMZ": ("opt2", "dmz")}
# policy.json 의 호스트 → (구역, IP, 열어 둘 포트). 포트는 시험용 리스너.
HOSTS = {
    "api": ("IT", "10.20.0.10", 8000), "operator_pc": ("IT", "10.20.0.11", None),
    "modbus_gw": ("OT", "10.10.0.10", 502), "rtu": ("OT", "10.10.0.11", 502), "scada": ("OT", "10.10.0.12", None),
    "nginx": ("DMZ", "10.30.0.10", 80), "tunnel": ("DMZ", "10.30.0.11", 443),
}
SUBNET = {"IT": "10.20.0.0/24", "OT": "10.10.0.0/24", "DMZ": "10.30.0.0/24"}
IFACE = {"IT": "eth1", "OT": "eth2", "DMZ": "eth3"}


def cross(a, b):
    return a in HOSTS and b in HOSTS and HOSTS[a][0] != HOSTS[b][0]


def expectations():
    """[(src, dst, port, 허용여부)] - 구역을 넘는 통로와 must_deny 만."""
    out = []
    for c in POLICY["conduits"]:
        if c["dir"] != "none" and c["port"] and cross(c["from"], c["to"]):
            out.append((c["from"], c["to"], c["port"], True, c["id"]))
    for i, d in enumerate(POLICY["must_deny"]):
        if cross(d["from"], d["to"]):
            out.append((d["from"], d["to"], HOSTS[d["to"]][2], False, f"deny{i}"))
    return out


# ---------- OPNsense API ----------
def _ctx():
    c = ssl.create_default_context(); c.check_hostname = False; c.verify_mode = ssl.CERT_NONE
    return c


def api(path, body=None):
    kv = dict(l.strip().split("=", 1) for l in open(KEYFILE) if "=" in l)
    tok = base64.b64encode(f"{kv['key']}:{kv['secret']}".encode()).decode()
    req = urllib.request.Request(BASE + path, headers={"Authorization": "Basic " + tok, "Content-Type": "application/json"})
    if body is not None:
        req.data = json.dumps(body).encode()
    with urllib.request.urlopen(req, context=_ctx(), timeout=60) as r:
        return json.loads(r.read().decode() or "{}")


def rules():
    return api("/api/firewall/filter/search_rule", {"current": 1, "rowCount": 500})["rows"]


def clear():
    for r in rules():
        if r.get("description", "").startswith(TAG):
            api(f"/api/firewall/filter/del_rule/{r['uuid']}", {})
    api("/api/firewall/filter/apply", {})
    print("우리 규칙 제거 (LAN 기본 허용만 남음)")


def apply():
    # LAN 의 "Default allow LAN to any" 는 레거시 규칙이라 API 로 못 끈다.
    # 통로 허용 규칙(순번 낮음) 뒤에 LAN 전체 차단(순번 높음)을 두어 기본 거부로 만든다.
    clear()
    n = 0
    res = api("/api/firewall/filter/add_rule", {"rule": {
        "enabled": "1", "action": "block", "quick": "1", "interface": "lan", "direction": "in",
        "ipprotocol": "inet", "protocol": "any", "source_net": "any", "destination_net": "any",
        "sequence": "900000", "description": f"{TAG} default-deny IT(LAN)"}})
    assert res.get("result") == "saved", res
    for src, dst, port, ok, cid in expectations():
        if not ok:
            continue
        s, d = HOSTS[src], HOSTS[dst]
        res = api("/api/firewall/filter/add_rule", {"rule": {
            "enabled": "1", "action": "pass", "quick": "1", "interface": SEG[s[0]][0], "direction": "in",
            "ipprotocol": "inet", "protocol": "TCP", "source_net": s[1], "destination_net": d[1],
            "destination_port": str(port), "sequence": str(1000 + n), "description": f"{TAG} {cid} {src}->{dst}:{port}"}})
        assert res.get("result") == "saved", res
        n += 1
    api("/api/firewall/filter/apply", {})
    print(f"통로 {n}개 규칙 적용, LAN 기본 허용 끔 (나머지는 기본 거부)")


# ---------- probe ----------
def ssh(script):
    # 바이트로 보낸다: Windows 텍스트 모드는 \n 을 \r\n 으로 바꿔 probe 의 sh 가 깨진다
    r = subprocess.run(["ssh", "-o", "BatchMode=yes", PROBE, "doas sh -s"], input=script.encode(), capture_output=True, timeout=300)
    r.stdout, r.stderr = r.stdout.decode(errors="replace"), r.stderr.decode(errors="replace")
    return r


def nsx(seg):
    return f"ip netns exec {SEG[seg][1]} " if SEG[seg][1] else ""


def setup():
    sh = ["pkill -f 'nc -lk' || true"]
    for seg, (iface, ns) in {k: (IFACE[k], SEG[k][1]) for k in SEG}.items():
        if ns:
            sh += [f"ip netns add {ns} 2>/dev/null || true", f"ip link set {iface} netns {ns} 2>/dev/null || true",
                   f"ip -n {ns} link set {iface} up", f"ip -n {ns} link set lo up"]
        else:
            sh.append(f"ip link set {iface} up")
    for name, (seg, ip, port) in HOSTS.items():
        ifx = IFACE[seg]
        pre = f"-n {SEG[seg][1]} " if SEG[seg][1] else ""
        sh.append(f"ip {pre}addr replace {ip}/24 dev {ifx}")
        sh.append(f"ip {pre}route replace 10.0.0.0/8 via {ip.rsplit('.', 1)[0]}.1")  # 다른 구역은 OPNsense 경유
        if port:
            sh.append(f"{nsx(seg)}sh -c 'nohup nc -lk {ip} {port} >/dev/null 2>&1 &'")
    r = ssh("\n".join(sh))
    print("probe 준비", "완료" if r.returncode == 0 else f"실패 rc={r.returncode}")
    if r.stderr.strip():
        print(r.stderr.strip())


def measure():
    exp = expectations()
    sh = []
    for src, dst, port, ok, cid in exp:
        s, d = HOSTS[src], HOSTS[dst]
        sh.append(f"{nsx(s[0])}nc -z -w2 -s {s[1]} {d[1]} {port} >/dev/null 2>&1 && echo {cid} OPEN || echo {cid} CLOSED")
    r = ssh("\n".join(sh))
    got = dict(l.split() for l in r.stdout.splitlines() if l.strip())
    bad = 0
    print(f"{'id':7} {'출발':12} {'도착':10} {'포트':5} 기대   실측")
    for src, dst, port, ok, cid in exp:
        g = got.get(cid, "?")
        match = (g == "OPEN") == ok
        bad += not match
        print(f"{cid:7} {src:12} {dst:10} {port:<5} {'허용' if ok else '거부'}   {g:6} {'' if match else '<-- 불일치'}")
    print(f"불일치 {bad} / {len(exp)}")
    return bad


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    fn = {"setup": setup, "measure": measure, "apply": apply, "clear": clear}.get(cmd)
    if not fn:
        sys.exit(__doc__)
    sys.exit(1 if fn() else 0)
