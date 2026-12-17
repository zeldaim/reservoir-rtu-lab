"""소스코드 모음의 시험을 묶음마다 따로 돌린다 (펌웨어의 config.py 와 다른 곳의 같은 이름 모듈이 섞이지 않게).

    pip install -r server/requirements.txt -r server/requirements-test.txt -r modbus/requirements.txt \\
                numpy scikit-learn cryptography paho-mqtt yowasp-yosys
    python run_tests.py            # 전체
    python run_tests.py server hw  # 일부만
"""
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SUITES = [('firmware', 'firmware/rtu_py/tests'), ('server', 'server/tests'), ('modbus', 'modbus'), ('plant', 'plant'), ('network', 'network'), ('supply-chain', 'supply-chain'), ('smartgrid', 'smartgrid'), ('testbed', 'testbed'), ('fieldbus', 'fieldbus'), ('hw', 'hw/can_ids/test_hw.py'), ('embedded', 'embedded-security/tests')]

bad = 0
for name, target in SUITES:
    if len(sys.argv) > 1 and name not in sys.argv[1:]:
        continue
    p = subprocess.run([sys.executable, "-m", "pytest", target, "-q", "-p", "no:cacheprovider"], cwd=ROOT, capture_output=True, text=True)
    out = p.stdout + p.stderr
    last = [l for l in out.splitlines() if re.search(r"passed|failed|error|no tests ran", l)]
    print(f"{'OK  ' if p.returncode == 0 else 'FAIL'} {name:13} {last[-1] if last else ''}")
    if p.returncode != 0:
        bad += 1
        print("\n".join(l for l in out.splitlines() if l.startswith(("FAILED", "ERROR")))[:3000])
sys.exit(1 if bad else 0)
