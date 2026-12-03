"""실제 Wazuh 매니저(Docker)가 서버 탐지 로그 파일을 수집해 알럿을 만드는지 확인한다 (localfile 수집).
서버 코드(Store.add_detection)가 쓴 로그 16줄 + wazuh/samples 25줄을 넣고, alerts.json 의 우리 룰(100100~) 알럿을 대조한다.
사용: python tools/wazuh_collect.py   (Docker 필요, 이미지가 이미 있으면 받지 않는다 - 환경변수 WAZUH_IMAGE 로 바꿀 수 있음)
한계: 에이전트 -> 매니저 전송이 아니라 매니저 컨테이너 안의 localfile 수집이다.
"""
import collections, json, os, subprocess, sys, tempfile, time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMG = os.environ.get("WAZUH_IMAGE", "wazuh/wazuh-manager:4.9.2")
NAME = "wz-collect"
env = dict(os.environ, MSYS_NO_PATHCONV="1")
sys.path.insert(0, str(ROOT / "server"))


def sh(*a):
    return subprocess.run(a, capture_output=True, text=True, encoding="utf8", env=env).stdout


def main() -> int:
    from app.store import Store
    tmp = Path(tempfile.mkdtemp())
    os.environ["DETECTION_LOG"] = str(tmp / "real.json")
    store = Store(tmp / "t.db")
    cat = json.loads((ROOT / "rules" / "catalog.json").read_text(encoding="utf8"))
    for r in cat["rules"]:
        store.add_detection("site-a", {"kind": r["kind"], "window": "w", "detail": "real-run", "src_ip": "10.0.0.9"}, 0)
    real = (tmp / "real.json").read_text(encoding="utf8")
    n_real = len(real.splitlines())
    samples = [json.loads(l) for l in (ROOT / "wazuh/samples/rtu_samples.jsonl").read_text(encoding="utf8").splitlines()]
    synth = "".join(json.dumps(s["log"], separators=(",", ":")) + "\n" for s in samples)
    sh("docker", "rm", "-f", NAME)
    sh("docker", "run", "-d", "--name", NAME, IMG)
    try:
        time.sleep(50)
        sh("docker", "cp", str(ROOT / "wazuh/rules/rtu_rules.xml"), f"{NAME}:/var/ossec/etc/rules/rtu_rules.xml")
        # ossec.conf 를 꺼내 첫 </ossec_config> 앞에 localfile 을 한 번만 넣고 되돌린다 (sed 는 블록이 둘이라 두 번 들어가거나 이스케이프가 깨진다)
        sh("docker", "exec", NAME, "sh", "-c", "chown wazuh:wazuh /var/ossec/etc/rules/rtu_rules.xml; mkdir -p /var/log/rtu; touch /var/log/rtu/detections.json; chmod 666 /var/log/rtu/detections.json")
        conf_path = tmp / "ossec.conf"
        sh("docker", "cp", f"{NAME}:/var/ossec/etc/ossec.conf", str(conf_path))
        block = ("  <localfile>\n    <log_format>json</log_format>\n"
                 "    <location>/var/log/rtu/detections.json</location>\n  </localfile>\n")
        text = conf_path.read_text(encoding="utf8")
        conf_path.write_text(text.replace("</ossec_config>", block + "</ossec_config>", 1), encoding="utf8", newline="\n")
        sh("docker", "cp", str(conf_path), f"{NAME}:/var/ossec/etc/ossec.conf")
        sh("docker", "exec", NAME, "/var/ossec/bin/wazuh-control", "restart")
        time.sleep(25)
        for name, text in (("real.json", real), ("synth.json", synth)):
            (tmp / name).write_text(text, encoding="utf8", newline="\n")
            sh("docker", "cp", str(tmp / name), f"{NAME}:/tmp/{name}")
            sh("docker", "exec", NAME, "sh", "-c", f"cat /tmp/{name} >> /var/log/rtu/detections.json")
            time.sleep(15)
        out = sh("docker", "exec", NAME, "cat", "/var/ossec/logs/alerts/alerts.json")
        conf = sh("docker", "exec", NAME, "grep", "-c", "detections.json", "/var/ossec/etc/ossec.conf").strip()
    finally:
        sh("docker", "rm", "-f", NAME)
    alerts = []
    for l in out.splitlines():
        try:
            a = json.loads(l)
        except ValueError:
            continue
        if 100100 <= int(a["rule"]["id"]) <= 100199:
            alerts.append(a)
    real_al = [a for a in alerts if a.get("data", {}).get("detail") == "real-run"]
    c = collections.Counter(a["data"]["kind"] for a in real_al)
    ok_real = len(real_al) == n_real and all(v == 1 for v in c.values()) and len(c) == n_real
    synth_al = len(alerts) - len(real_al)
    ok_synth = synth_al == len(samples) and sorted(int(a["rule"]["id"]) for a in alerts if a not in real_al) == sorted(s["expect_rule"] for s in samples)
    print(f"localfile 설정 {conf}곳 | 실제 서버 로그 {n_real}줄 -> 알럿 {len(real_al)}개 (종류별 1개: {ok_real}) | 합성 샘플 {len(samples)}줄 -> 알럿 {synth_al}개 (룰 번호 일치: {ok_synth})")
    return 0 if conf == "1" and ok_real and ok_synth else 1


if __name__ == "__main__":
    sys.exit(main())
