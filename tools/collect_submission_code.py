"""제출용 소스코드 모음 - 코드만, 저장소와 같은 폴더 구조로. 시연 · 공격 재생 · 녹화 도구와 문서 · 그림 · 산출물은 뺀다.

사용: python tools/collect_submission_code.py 제출/소스코드
git 에 올라간 파일만 복사한다 (비밀값 파일 · 결과물 · 캐시는 git 에 없으므로 자동으로 빠진다).

폴더를 임베디드 / 인프라로 나눠 옮기지 않는다: 시험이 저장소 기준 상대 경로로 서로의 파일을 읽어서
(예: fieldbus -> supply-chain/firmware, firmware -> server, modbus -> plant) 나누면 시험이 깨진다 (2026-12-17).
묶음 구분은 README 의 표로만 한다. 묶음 안에서 `python run_tests.py` 로 시험을 돌린다.
"""
import fnmatch
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = Path(sys.argv[1]).resolve()

GROUPS = {
    "임베디드 (현장 방어선)": {
        "firmware/rtu_py": "MicroPython 펌웨어 (제출 기준) - hal · logic · main · sign · transport · updater, 시험 tests/",
        "firmware/rtu": "Arduino C++ 원형 (FreeRTOS 작업 7개, C 센서 가드 사용)",
        "firmware/doorlock": "출입통제 단독 스케치 (1단계)",
        "embedded-security": "C 안전 라이브러리 (센서 가드 · 안전 로직 · 프레임 검사) · 공통 입력 · Python/C 동등성 시험",
        "fieldbus": "가상 CAN 필드버스 - 버스 · ECU · CAN-IDS · MAC+카운터 · 보안 부팅 모델 (선택 심화)",
        "hw/can_ids": "하드웨어 IDS (Verilog) · Yosys 합성 · cocotb 시험 (선택 심화)",
        "testbed/plc": "현장 PLC 제어 프로그램 (IEC 61131-3 ST) · 원격 I/O 시뮬레이터",
    },
    "인프라 (관제층)": {
        "server": "관제 서버 - FastAPI · nginx · 서명 검사 · 탐지 · 자동 대응 · 보고서 · compose",
        "modbus": "Modbus 게이트웨이 · 보안 사이드카 · SCADA 화면",
        "plant": "정수장 공정 모델 · 레지스터 표 · 관계 탐지 (서버 · Modbus · 펌웨어 시험이 불러 씀)",
        "testbed": "도커 테스트베드 - 세 망 compose · 방화벽 라우터(nftables) · 패킷 센서(ids.py) · RTU 에뮬레이터",
        "monitoring": "Prometheus · Grafana (대시보드 코드)",
        "wazuh": "Wazuh 룰 · 수집 설정",
        "rules": "탐지 규칙 목록 (catalog.json)",
        "supply-chain": "공급망 - SBOM · 취약점 게이트 · 악성 패키지 대조 · PyPI 감사 · 펌웨어 서명",
        "smartgrid": "인증 없는 원본 (비교 대상) · MQTT 인증 + ACL 구성",
        "spec": "API 명세 (OpenAPI) · API-BOM",
        "network": "구역 정책 · OPNsense · 쿠버네티스 배포(서비스 9개) · NetworkPolicy · Terraform (선택 심화)",
        ".github/workflows": "CI 워크플로 (시험 · 보안 검사)",
    },
}
# 폴더 밖이지만 시험이 불러 쓰는 코드 (tools/ 의 나머지는 측정 · 문서 생성 도구라 뺀다)
EXTRA = {
    "tools/apibom.py": "API-BOM 생성기 (server/tests/test_apibom.py 가 씀)",
    "tools/gen_wazuh_rules.py": "탐지 규칙 목록 -> Wazuh 룰 생성기 (server/tests/test_rule_catalog.py 가 씀)",
    "tools/gen_fieldbus_dashboard.py": "필드버스 Grafana 대시보드 생성기 (fieldbus/test_live.py 가 씀)",
    "demo/docker-compose.yml": "통합 관제 앱 데모 구성 (network/test_policy.py 가 게시 포트 · 방화벽을 검사)",
}
# 시연 · 공격 재생 · 화면 녹화 · 실험용 (구현이 아님)
EXCLUDE = [
    "testbed/scenarios/*",
    "fieldbus/socketcan_demo.py", "fieldbus/test_attack_chain.py", "fieldbus/test_ids_attack.py",
    "fieldbus/live/combo.html",
    "modbus/_metrics_demo.py", "modbus/_preview.py", "modbus/_shot.py", "modbus/scada_demo.py",
    "server/tools/bola_demo.py", "smartgrid/mqtt_security_demo.py",
]
# 코드가 아닌 것: 설명 문서 · 그림 · 실행 기록 · 서명 번들 · 서버 파일 사본 · 분석 결과
# (시험이 읽는 입력 - 공통 입력 벡터 · SBOM · 서명된 매니페스트 · 취약점 스캔 결과 - 은 남긴다)
NONCODE = [
    "*.md", "*.png", "*.svg", "*/.gitignore",
    "*.bundle", "supply-chain/run_log.txt", "supply-chain/signed-server-*", "supply-chain/summary-*.txt",
    "wazuh/samples/testbed_real_*", "plant/results.json", "plant/real_results.json",
    "*/__pycache__/*", "*.pyc",
]
# 묶음 안에서 돌리는 시험 (tools/run_all_tests.py 와 같은 이름, 묶음마다 따로 프로세스)
SUITES = [
    ("firmware", "firmware/rtu_py/tests"), ("server", "server/tests"), ("modbus", "modbus"), ("plant", "plant"),
    ("network", "network"), ("supply-chain", "supply-chain"), ("smartgrid", "smartgrid"), ("testbed", "testbed"),
    ("fieldbus", "fieldbus"), ("hw", "hw/can_ids/test_hw.py"), ("embedded", "embedded-security/tests"),
]

files = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, capture_output=True, text=True, encoding="utf-8").stdout.split("\0")
skip = EXCLUDE + NONCODE
if OUT.exists():
    shutil.rmtree(OUT)
counts = {}
picked_all = []
for group, dirs in GROUPS.items():
    for d in dirs:
        picked = [f for f in files if f.startswith(d + "/") and not any(fnmatch.fnmatch(f, p) for p in skip)
                  # testbed 는 인프라, testbed/plc 는 임베디드 - 같은 파일을 두 번 세지 않는다
                  and not (d == "testbed" and f.startswith("testbed/plc/"))]
        counts[d] = len(picked)
        picked_all += picked
picked_all += list(EXTRA)
for f in picked_all:
    dst = OUT / f
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(ROOT / f, dst)

# 제출물에는 저장소 주소를 남기지 않는다 (사본만 바꾼다, 원본 저장소는 그대로)
MASK = [("https://github.com/zeldaim/reservoir-rtu-lab", "<소스 저장소>"), ("github.com/zeldaim/reservoir-rtu-lab", "<소스 저장소>"),
        ("https://github.com/zeldaim/airgap-rag-lab", "<다른 실습 저장소>"), ("reservoir-rtu-lab", "rtu-lab"), ("zeldaim", "<사용자>")]
masked = 0
for f in OUT.rglob("*"):
    if f.is_file():
        try:
            t = f.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        t2 = t
        for a_, b_ in MASK:
            t2 = t2.replace(a_, b_)
        if t2 != t:
            f.write_text(t2, encoding="utf-8", newline="")
            masked += 1
print("주소 가린 파일", masked)

RUNNER = '''"""소스코드 모음의 시험을 묶음마다 따로 돌린다 (펌웨어의 config.py 와 다른 곳의 같은 이름 모듈이 섞이지 않게).

    pip install -r server/requirements.txt -r server/requirements-test.txt -r modbus/requirements.txt \\\\
                numpy scikit-learn cryptography paho-mqtt yowasp-yosys
    python run_tests.py            # 전체
    python run_tests.py server hw  # 일부만
"""
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SUITES = %r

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
        print("\\n".join(l for l in out.splitlines() if l.startswith(("FAILED", "ERROR")))[:3000])
sys.exit(1 if bad else 0)
''' % (SUITES,)
(OUT / "run_tests.py").write_text(RUNNER, encoding="utf-8")

total = len(picked_all) + 1
top = ["# 소스코드 모음 (임베디드 · 인프라)\n",
       "무인 배수지 원격감시 장치(RTU) 프로젝트의 구현 코드만 모았다. 설명은 구현 설명서 부록 C.",
       "폴더는 저장소와 같은 구조로 두었다 (시험이 서로의 파일을 상대 경로로 읽는다). 아래 표가 묶음 구분이다.\n"]
for g, dirs in GROUPS.items():
    top += [f"## {g}\n", "| 폴더 | 내용 | 파일 수 |", "|---|---|---|"]
    top += [f"| `{d}/` | {desc} | {counts[d]} |" for d, desc in dirs.items()]
    if g.startswith("인프라"):
        top += [f"| `{f}` | {desc} | 1 |" for f, desc in EXTRA.items()]
    top.append("")
top += [f"합계 {total}개 파일 (이 README 제외, 시험 실행기 `run_tests.py` 포함).\n",
        "## 시험 돌리기\n",
        "```",
        "pip install -r server/requirements.txt -r server/requirements-test.txt -r modbus/requirements.txt numpy scikit-learn cryptography paho-mqtt yowasp-yosys",
        "python run_tests.py",
        "```",
        "C 단위시험은 C 컴파일러(gcc 또는 clang)가 있어야 돈다.\n",
        "## 넣지 않은 것\n",
        "- 설명 문서 · 그림 · 실행 기록 · 서명 번들 · 분석 결과 (설명은 개발문서 · 구현설명서에 있다)",
        "- 시연 · 공격 재생 · 화면 녹화 도구: " + " · ".join(f"`{p}`" for p in EXCLUDE),
        "- `tools/` 의 측정 · 문서 생성 도구 · `ml/` · `reports/` (분석 · 보고서)",
        "- 비밀값 파일 (`rtu_secrets.py` · `secrets.h` · `.env`) 은 저장소에 없으므로 포함되지 않는다",
        "- 코드 · 주석 안의 저장소 주소는 `<소스 저장소>` 로 가렸다",
        "",
        "시험이 읽는 입력 파일(공통 입력 벡터 · SBOM · 서명된 펌웨어 매니페스트 · 취약점 스캔 결과)은 코드를 돌리는 데 필요해 남겼다."]
(OUT / "README.md").write_text("\n".join(top) + "\n", encoding="utf-8")
for d, n in counts.items():
    print(f"{d:22} {n}")
print("total", total, "->", OUT)
