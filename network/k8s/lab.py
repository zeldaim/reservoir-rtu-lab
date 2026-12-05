"""구역 정책(policy.json) -> NetworkPolicy 가 실제 클러스터에서 그대로 강제되는지 확인한다.

  python network/k8s/lab.py verify     시험 파드를 띄우고 (1) 정책 없이 전부 열리는지(양성 대조) (2) 정책 적용 뒤 판정과 같은지 본다
  python network/k8s/lab.py down       시험 네임스페이스를 지운다 (verify 는 끝나면 스스로 지운다, --keep 이면 남긴다)

클러스터: KUBECTL 환경 변수로 kubectl 을 부르는 방법을 준다. 이 PC 에서 쓴 것은 WSL 의 kind + Calico:
  KUBECTL="wsl -d Ubuntu -u root -- kubectl --context kind-rtu" python network/k8s/lab.py verify
없으면 D:\\cka 의 Vagrant VM 에 ssh 로 부른다 (Hyper-V 가 켜진 PC 에서는 VirtualBox 가 느린 모드로 떨어져 쓸 수 없었다). NetworkPolicy 를 강제하지 않는 CNI 면 (2) 에서 '열림'이 쏟아져 실패한다 - 그게 맞는 결과다.

구성원 하나 = 파드 하나(rtu/member 라벨). 모든 파드가 정책에 나오는 모든 포트 + 22 를 연다(받기만 함). 그래서 '막힘'은
듣는 곳이 없어서가 아니라 정책 때문이다 - (1) 양성 대조가 그것을 보여 준다. 판정 기준은 render.allowed() 다 (정책 파일의 해석 그대로).
한계: 파드는 서비스 흉내(포트만 연다)이고 실제 서버 · 게이트웨이 이미지가 아니다. 이름(DNS) 대신 파드 IP 로 시험한다.
      CAN(FIELD_BUS) · 클라우드 AI(C9, 폐쇄망 기본값이라 생성 안 함)는 대상 밖이다.
"""
from __future__ import annotations

import glob
import json
import os
import shlex
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE.parent))
import render  # noqa: E402

IMAGE = os.environ.get("K8S_LAB_IMAGE", "python:3.12-slim")
OUT = ROOT / "docs" / "data" / "k8s_netpol.json"


def kubectl_base() -> list[str]:
    if os.environ.get("KUBECTL"):
        return shlex.split(os.environ["KUBECTL"])
    keys = glob.glob(r"D:\cka\.vagrant\machines\*\virtualbox\private_key")
    if not keys:
        sys.exit("KUBECTL 환경 변수를 주거나 D:\\cka VM 을 켤 것")
    return ["ssh", "-i", keys[0], "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR",
            "vagrant@192.168.56.40", "sudo", "kubectl", "--kubeconfig", "/etc/kubernetes/admin.conf"]


KC = None


def kc(*args: str, stdin: str | None = None, check: bool = True) -> str:
    r = subprocess.run(KC + list(args), input=stdin, capture_output=True, text=True, encoding="utf8")
    if check and r.returncode:
        raise RuntimeError(f"kubectl {' '.join(args)} 실패: {r.stderr.strip()[-400:]}")
    return r.stdout


def ports(policy: dict) -> list[int]:
    return sorted({c["port"] for c in render.k8s_tcp_conduits(policy)} | {22})


def workloads(policy: dict) -> list[dict]:
    agent = (HERE / "agent.py").read_text(encoding="utf8")
    objs = [o for o in render.k8s(policy) if o["kind"] == "Namespace"]
    for z in {render.k8s_ns(z) for z in render.k8s_members(policy).values()}:
        objs.append({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "rtu-agent", "namespace": z},
                     "data": {"agent.py": agent}})
    for m, z in render.k8s_members(policy).items():
        objs.append({"apiVersion": "v1", "kind": "Pod",
                     "metadata": {"name": m.replace("_", "-"), "namespace": render.k8s_ns(z), "labels": {"rtu/member": m}},
                     "spec": {
                         "securityContext": {"runAsNonRoot": True, "runAsUser": 10001,
                                             "sysctls": [{"name": "net.ipv4.ip_unprivileged_port_start", "value": "0"}],
                                             "seccompProfile": {"type": "RuntimeDefault"}},
                         "terminationGracePeriodSeconds": 1, "automountServiceAccountToken": False,
                         "containers": [{"name": "agent", "image": IMAGE, "imagePullPolicy": "IfNotPresent",
                                         "command": ["python", "-u", "/lab/agent.py", "listen", *map(str, ports(policy))],
                                         "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                                                             "capabilities": {"drop": ["ALL"]}},
                                         "resources": {"limits": {"memory": "64Mi", "cpu": "100m"}},
                                         "volumeMounts": [{"name": "lab", "mountPath": "/lab"}]}],
                         "volumes": [{"name": "lab", "configMap": {"name": "rtu-agent"}}]}})
    return objs


def pod_ips(policy: dict) -> dict[str, str]:
    ips = {}
    for m, z in render.k8s_members(policy).items():
        ips[m] = kc("get", "pod", m.replace("_", "-"), "-n", render.k8s_ns(z), "-o", "jsonpath={.status.podIP}").strip()
    return ips


def probe_all(policy: dict, ips: dict[str, str]) -> dict[tuple, str]:
    res = {}
    mem = render.k8s_members(policy)
    for src, z in mem.items():
        targets = [[dst, ips[dst], p] for dst in mem if dst != src for p in ports(policy)]
        out = kc("exec", "-i", "-n", render.k8s_ns(z), src.replace("_", "-"), "--",
                 "python", "/lab/agent.py", "probe", "-", stdin=json.dumps(targets))
        for k, v in json.loads(out.strip().splitlines()[-1]).items():
            dst, p = k.rsplit(":", 1)
            res[(src, dst, int(p))] = v
    return res


def expected(policy: dict, src: str, dst: str, port: int) -> bool:
    c = render.allowed(policy, src, dst, port)
    return c is not None and c in render.k8s_tcp_conduits(policy)


def down(policy: dict) -> None:
    for z in render.k8s(policy):
        if z["kind"] == "Namespace":
            kc("delete", "namespace", z["metadata"]["name"], "--ignore-not-found", "--wait=false", check=False)


def verify(keep: bool) -> int:
    policy = render.load()
    t0 = time.time()
    kver = json.loads(kc("version", "-o", "json"))["serverVersion"]["gitVersion"]
    # 모든 네임스페이스에서 찾는다 (연산자로 설치한 Calico 는 calico-system 에 있다)
    names = kc("get", "pods", "-A", "-o", "jsonpath={.items[*].metadata.name}").split()
    cni = sorted({x for p in names for x in ("calico", "cilium", "flannel", "kindnet", "weave") if p.startswith(x)})
    print(f"클러스터 {kver} · CNI 후보 {cni or '모름'}")
    down(policy)
    for _ in range(60):                                          # 이전 실행의 네임스페이스가 다 지워질 때까지
        if not kc("get", "ns", "-l", "rtu/zone", "-o", "name", check=False).strip():
            break
        time.sleep(2)
    kc("apply", "-f", "-", stdin=render.to_yaml(workloads(policy)))
    for z in {render.k8s_ns(z) for z in render.k8s_members(policy).values()}:
        kc("wait", "--for=condition=Ready", "pod", "--all", "-n", z, "--timeout=300s")
    ips = pod_ips(policy)
    try:
        # (1) 양성 대조: 정책이 없으면 전부 열려야 한다 (막힘이 '듣는 곳 없음' 때문이 아님을 보인다)
        before = probe_all(policy, ips)
        closed_before = sorted(k for k, v in before.items() if v != "open")
        print(f"(1) 정책 없이: 시도 {len(before)} · 열림 {len(before) - len(closed_before)} · 안 열림 {len(closed_before)}")
        # (2) 정책 적용
        kc("apply", "-f", "-", stdin=render.K8S_FILE.read_text(encoding="utf8"))
        time.sleep(5)
        after = probe_all(policy, ips)
        wrong_open = sorted(k for k, v in after.items() if v == "open" and not expected(policy, *k))
        wrong_closed = sorted(k for k, v in after.items() if v != "open" and expected(policy, *k))
        opened = sorted(k for k, v in after.items() if v == "open")
        must = [(m["from"], m["to"]) for m in policy["must_deny"]
                if m["from"] in ips and m["to"] in ips]
        must_open = sorted(k for k in after if (k[0], k[1]) in must and after[k] == "open")
        print(f"(2) 정책 적용: 시도 {len(after)} · 열림 {len(opened)} (판정상 허용 {sum(expected(policy, *k) for k in after)})")
        print(f"    판정과 다름: 열리면 안 되는데 열림 {len(wrong_open)} · 열려야 하는데 막힘 {len(wrong_closed)}")
        print(f"    must_deny {len(must)}쌍 (클러스터에 있는 구성원만) 중 열린 것 {len(must_open)}")
        for k in opened:
            c = render.allowed(policy, *k)
            print(f"    열림 {k[0]} -> {k[1]}:{k[2]}  ({c['id'] if c else '정책에 없음!'})")
        for k in wrong_open + wrong_closed:
            print("    !! 어긋남", k, after[k])
        ok = not closed_before and not wrong_open and not wrong_closed and not must_open
        OUT.write_text(json.dumps({
            "when": time.strftime("%Y-%m-%d %H:%M"), "cluster": kver, "cni": cni, "image": IMAGE,
            "members": render.k8s_members(policy), "ports": ports(policy),
            "before": {"probes": len(before), "not_open": [list(k) for k in closed_before]},
            "after": {"probes": len(after), "open": [list(k) + [render.allowed(policy, *k)["id"]] for k in opened],
                      "wrong_open": [list(k) for k in wrong_open], "wrong_closed": [list(k) for k in wrong_closed],
                      "must_deny_pairs": len(must), "must_deny_open": [list(k) for k in must_open]},
            "networkpolicies": render.K8S_FILE.read_text(encoding="utf8").count("kind: NetworkPolicy"),
            "ok": ok, "seconds": round(time.time() - t0)}, ensure_ascii=False, indent=1) + "\n", encoding="utf8", newline="\n")
        print(("통과" if ok else "실패"), f"- 결과 {OUT.relative_to(ROOT)} ({round(time.time() - t0)}초)")
        return 0 if ok else 1
    finally:
        if not keep:
            down(policy)


if __name__ == "__main__":
    KC = kubectl_base()
    cmd = sys.argv[1] if len(sys.argv) > 1 else "verify"
    if cmd == "down":
        down(render.load())
        sys.exit(0)
    sys.exit(verify("--keep" in sys.argv))
