"""실제 Wazuh 매니저(Docker)에 로그 파일을 넣고 우리 룰(100100~)의 알럿을 돌려받는 공용 함수 (wazuh_collect.py · wazuh_e2e.py 가 쓴다).

한계: 별도 에이전트가 아니라 매니저 컨테이너 안의 localfile(json) 수집이다. indexer · dashboard 는 없다.
"""
import json
import os
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMG = os.environ.get("WAZUH_IMAGE", "wazuh/wazuh-manager:4.9.2")
NAME = "wz-collect"
ENV = dict(os.environ, MSYS_NO_PATHCONV="1")      # Git Bash 가 컨테이너 안 경로를 윈도 경로로 바꾸는 것을 막는다


def sh(*a: str) -> str:
    return subprocess.run(a, capture_output=True, text=True, encoding="utf8", env=ENV).stdout


def collect(files: dict[str, str]) -> tuple[list[dict], str]:
    """files = {이름: 로그 텍스트(JSON 한 줄씩)}. 순서대로 넣고 알럿을 모아 (우리 룰 알럿 목록, localfile 설정 개수) 를 돌려준다."""
    tmp = Path(tempfile.mkdtemp())
    sh("docker", "rm", "-f", NAME)
    sh("docker", "run", "-d", "--name", NAME, IMG)
    try:
        conf = prepare(NAME, tmp)
        for name, text in files.items():
            (tmp / name).write_text(text, encoding="utf8", newline="\n")
            sh("docker", "cp", str(tmp / name), f"{NAME}:/tmp/{name}")
            sh("docker", "exec", NAME, "sh", "-c", f"cat /tmp/{name} >> /var/log/rtu/detections.json")
            time.sleep(15)
        out = sh("docker", "exec", NAME, "cat", "/var/ossec/logs/alerts/alerts.json")
    finally:
        sh("docker", "rm", "-f", NAME)
    return ours(out), conf


def ours(alerts_json: str) -> list[dict]:
    """alerts.json 텍스트에서 우리 룰(100100~100199)의 알럿만."""
    alerts = []
    for line in alerts_json.splitlines():
        try:
            a = json.loads(line)
        except ValueError:
            continue
        if 100100 <= int(a["rule"]["id"]) <= 100199:
            alerts.append(a)
    return alerts


def prepare(name: str, tmp: Path) -> str:
    """막 띄운 매니저 컨테이너에 우리 룰과 탐지 로그 수집(localfile)을 넣고 재시작한다. localfile 설정 개수를 돌려준다(1 이어야 정상)."""
    time.sleep(50)
    sh("docker", "cp", str(ROOT / "wazuh/rules/rtu_rules.xml"), f"{name}:/var/ossec/etc/rules/rtu_rules.xml")
    sh("docker", "exec", name, "sh", "-c",
       "chown wazuh:wazuh /var/ossec/etc/rules/rtu_rules.xml; mkdir -p /var/log/rtu; touch /var/log/rtu/detections.json; chmod 666 /var/log/rtu/detections.json")
    # ossec.conf 를 꺼내 첫 </ossec_config> 앞에 localfile 을 한 번만 넣고 되돌린다 (sed 는 블록이 둘이라 두 번 들어가거나 이스케이프가 깨진다)
    conf_path = tmp / "ossec.conf"
    sh("docker", "cp", f"{name}:/var/ossec/etc/ossec.conf", str(conf_path))
    block = ("  <localfile>\n    <log_format>json</log_format>\n"
             "    <location>/var/log/rtu/detections.json</location>\n  </localfile>\n")
    conf_path.write_text(conf_path.read_text(encoding="utf8").replace("</ossec_config>", block + "</ossec_config>", 1),
                         encoding="utf8", newline="\n")
    sh("docker", "cp", str(conf_path), f"{name}:/var/ossec/etc/ossec.conf")
    sh("docker", "exec", name, "/var/ossec/bin/wazuh-control", "restart")
    time.sleep(25)
    return sh("docker", "exec", name, "grep", "-c", "detections.json", "/var/ossec/etc/ossec.conf").strip()
