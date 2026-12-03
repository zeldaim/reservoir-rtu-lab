"""실제 Wazuh 매니저(Docker)에서 wazuh-logtest 로 wazuh/samples 를 대조한다.
사용: python tools/wazuh_logtest.py   (Docker 필요, 이미지 wazuh/wazuh-manager:4.9.2 약 1~2GB)
"""
import json, re, subprocess, sys, tempfile, time, os
IMG = "wazuh/wazuh-manager:4.9.2"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
env = dict(os.environ, MSYS_NO_PATHCONV="1")

def sh(*a, **k):
    return subprocess.run(a, capture_output=True, text=True, encoding="utf8", env=env, **k)

samples = [json.loads(l) for l in open(f"{ROOT}/wazuh/samples/rtu_samples.jsonl", encoding="utf8")]
sh("docker", "rm", "-f", "wz-logtest")
sh("docker", "run", "-d", "--name", "wz-logtest", IMG)
try:
    time.sleep(60)
    sh("docker", "cp", f"{ROOT}/wazuh/rules/rtu_rules.xml", "wz-logtest:/var/ossec/etc/rules/rtu_rules.xml")
    sh("docker", "exec", "wz-logtest", "chown", "wazuh:wazuh", "/var/ossec/etc/rules/rtu_rules.xml")
    sh("docker", "exec", "wz-logtest", "/var/ossec/bin/wazuh-control", "restart")
    time.sleep(25)
    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="utf8") as f:
        f.write("".join(json.dumps(s["log"], separators=(",", ":")) + "\n" for s in samples))
    sh("docker", "cp", f.name, "wz-logtest:/tmp/lt.txt")
    out = sh("docker", "exec", "wz-logtest", "sh", "-c", "/var/ossec/bin/wazuh-logtest < /tmp/lt.txt 2>&1").stdout
finally:
    sh("docker", "rm", "-f", "wz-logtest")
got = []
for b in out.split("**Phase 1")[1:]:
    m = re.search(r"Phase 3.*?id: '(\d+)'", b, re.S)
    got.append(int(m.group(1)) if m else None)
bad = [(i + 1, s["expect_rule"], g) for i, (s, g) in enumerate(zip(samples, got)) if s["expect_rule"] != g]
print(f"샘플 {len(samples)}개, 분석 {len(got)}개, 불일치 {bad or '없음'}")
sys.exit(1 if bad or len(got) != len(samples) else 0)
