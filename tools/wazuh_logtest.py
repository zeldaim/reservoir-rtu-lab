"""실제 Wazuh 매니저(Docker)에서 wazuh-logtest 로 wazuh/samples 를 대조한다.
사용: python tools/wazuh_logtest.py [실제로그.json ...]   (Docker 필요, 이미지 wazuh/wazuh-manager:4.9.2 약 1~2GB · WAZUH_IMG 로 바꿈)
인자로 준 파일은 테스트베드가 실제로 쓴 JSON 줄 로그(라우터 센서 events.json · 서버 DETECTION_LOG)다 - 2026-12-08 2차.
그 줄은 기대 룰 번호를 룰 파일에서 찾는다(kind 또는 type 이 같은 룰). 합성 샘플만으로는 '룰과 샘플이 같은 카탈로그에서 나와
서로 어긋난 필드를 못 알아챈다'는 한계가 있어서, 코드가 실제로 쓴 줄을 같이 넣는다.
"""
import json, re, subprocess, sys, tempfile, time, os
IMG = os.environ.get("WAZUH_IMG", "wazuh/wazuh-manager:4.9.2")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
env = dict(os.environ, MSYS_NO_PATHCONV="1")

def sh(*a, **k):
    return subprocess.run(a, capture_output=True, text=True, encoding="utf8", env=env, **k)

samples = [json.loads(l) for l in open(f"{ROOT}/wazuh/samples/rtu_samples.jsonl", encoding="utf8")]
n_synth = len(samples)
_xml = open(f"{ROOT}/wazuh/rules/rtu_rules.xml", encoding="utf8").read()
_ids = {}
for _rid, _body in re.findall(r'<rule id="(\d+)"[^>]*>(.*?)</rule>', _xml, re.S):
    _m = re.search(r'<field name="(kind|type)" type="pcre2">\(\?-i\)\^(\w+)\$</field>', _body)
    _src = re.search(r'<field name="source" type="pcre2">\(\?-i\)\^([\w-]+)\$</field>', _body)
    if _m and _src:
        _ids[(_src.group(1), _m.group(1), _m.group(2))] = int(_rid)
for path in sys.argv[1:]:
    for line in open(path, encoding="utf8"):
        try:
            log = json.loads(line)
        except ValueError:
            continue
        key = next(((log.get("source"), f, log.get(f)) for f in ("kind", "type") if (log.get("source"), f, log.get(f)) in _ids), None)
        if key:
            samples.append({"log": log, "expect_rule": _ids[key], "real": path})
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
n_real = len(samples) - n_synth
real_kinds = sorted({s["log"].get("kind") or s["log"].get("type") for s in samples[n_synth:]})
print(f"이미지 {IMG} · 합성 샘플 {n_synth}개 + 실제 로그 {n_real}줄({len(real_kinds)}종: {', '.join(real_kinds)}), 분석 {len(got)}개, 불일치 {bad or '없음'}")
sys.exit(1 if bad or len(got) != len(samples) else 0)
