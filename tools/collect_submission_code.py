"""제출용 소스코드 모음 - 임베디드(장치) 코드만, 저장소와 같은 폴더 구조로. 문서 · 그림 · 산출물은 뺀다.

사용: python tools/collect_submission_code.py 제출/소스코드
git 에 올라간 파일만 복사한다 (비밀값 파일 · 결과물 · 캐시는 git 에 없으므로 자동으로 빠진다).

2026-12-17: 사용자 요청으로 임베디드(장치 펌웨어)만 남겼다. 보안 라이브러리(embedded-security)도 뺐다. 관제 서버 · 테스트베드 등은 부가 제출물(통합 관제 앱 패키지)에 들어 있다.
장치를 서버 · 공정 · 기준 구현 · 릴리스와 대조하는 시험은 대상이 없으면 이유를 남기고 건너뛴다(저장소에서는 돈다).
- 폴더를 옮기면 시험이 상대 경로로 못 찾는다. 묶음 안에서 `python run_tests.py` 로 시험을 돌린다.
"""
import fnmatch
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = Path(sys.argv[1]).resolve()

GROUPS = {
    "임베디드 (현장 장치 펌웨어)": {
        "firmware/rtu_py": "MicroPython 펌웨어 (제출 기준) - hal · logic · main · sign · transport · updater, 시험 tests/",
        "firmware/rtu": "Arduino C++ 원형 (FreeRTOS 작업 7개, C 센서 가드 사용)",
        "firmware/doorlock": "출입통제 단독 스케치 (1단계)",
    },
}
# 임베디드와 관계없는 파일은 대조용이라도 넣지 않는다 (2026-12-17 사용자 요청).
# 장치를 서버 · 공정 레지스터 표 · 기준 구현 · 서명된 릴리스와 대조하는 시험 7개는 대상이 없으면 이유를 남기고 건너뛴다(저장소 CI 에서는 돈다).
SUPPORT = {}
# 시연 · 공격 재생 · 화면 녹화 · 실험용 (구현이 아님)
# 장치 본 동작(main.py)이 쓰지 않는 필드버스 공유 보안 로직과 그 시험 (2026-12-18 사용자 요청으로 뺌)
EXCLUDE = ["firmware/rtu_py/ecu_safety.py", "firmware/rtu_py/ecu_secoc.py", "firmware/rtu_py/ecu_selftest.py",
           "firmware/rtu_py/tests/test_ecu_core.py"]
# 코드가 아닌 것: 설명 문서 · 그림 · 실행 기록 · 서명 번들 · 서버 파일 사본 · 분석 결과
# (시험이 읽는 입력 - 공통 입력 벡터 · SBOM · 서명된 매니페스트 · 취약점 스캔 결과 - 은 남긴다)
NONCODE = [
    "*.md", "*.png", "*.svg", "*/.gitignore",
    "*.bundle", "supply-chain/run_log.txt", "supply-chain/signed-server-*", "supply-chain/summary-*.txt",
    "wazuh/samples/testbed_real_*", "plant/results.json", "plant/real_results.json",
    "*/__pycache__/*", "*.pyc",
]
# 묶음 안에서 돌리는 시험 (tools/run_all_tests.py 와 같은 이름, 묶음마다 따로 프로세스)
SUITES = [("firmware", "firmware/rtu_py/tests")]

files = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, capture_output=True, text=True, encoding="utf-8").stdout.split("\0")
skip = EXCLUDE + NONCODE
if OUT.exists():
    shutil.rmtree(OUT)
counts = {}
picked_all = []
for group, dirs in GROUPS.items():
    for d in dirs:
        picked = [f for f in files if f.startswith(d + "/") and not any(fnmatch.fnmatch(f, p) for p in skip)
]
        counts[d] = len(picked)
        picked_all += picked
support = [f for f in files if any(fnmatch.fnmatch(f, pat) for pat in SUPPORT)]
picked_all += support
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

    pip install pytest cryptography mpy-cross
    python run_tests.py              # 전체
    python run_tests.py firmware     # 일부만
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
# 코드 설명서 (PDF) - 원본은 제출/펌웨어_코드설명서.md, PDF 는 tools/md_to_pdf.py 로 만든다
GUIDE = ROOT / "제출" / "펌웨어_코드설명서.pdf"
shutil.copy2(GUIDE, OUT / GUIDE.name)

total = len(picked_all) + 1
top = ["# 소스코드 모음 (임베디드)\n",
       "무인 배수지 원격감시 장치(RTU)의 장치 펌웨어만 모았다. 설명은 구현 설명서 부록 C.",
       "관제 서버 · 테스트베드 · 대시보드 코드는 부가 제출물(통합 관제 앱 패키지)에 들어 있다.\n",
       "**코드 설명서: `펌웨어_코드설명서.pdf`** - 파일별 역할 · 작업 구성 · 핵심 흐름(수위 제어 · 위조 의심 래치 · PIN 해제 · 전송 · 업데이트) · 시리얼 출력 읽는 법 · 실행 방법.\n"]
for g, dirs in GROUPS.items():
    top += [f"## {g}\n", "| 폴더 | 내용 | 파일 수 |", "|---|---|---|"]
    top += [f"| `{d}/` | {desc} | {counts[d]} |" for d, desc in dirs.items()]
    top.append("")
top += [f"합계 {total}개 파일 (이 README · 코드 설명서 제외, 시험 실행기 `run_tests.py` 포함).\n",
        "## 시험 돌리기\n",
        "```",
        "pip install pytest cryptography mpy-cross",
        "python run_tests.py",
        "```",
        "장치를 관제 서버 서명 검사 · 공정 레지스터 표 · 서명된 릴리스와 대조하는 시험 3개는 그 대상이 이 묶음에 없어서 이유를 표시하고 건너뛴다(SKIPPED).\n",
        "## 넣지 않은 것\n",
        "- 관제 서버 · 테스트베드 · 대시보드 (부가 제출물 통합 관제 앱 패키지에 있다)",
        "- 보안 · 선택 심화 코드 (필드버스 공유 보안 로직 ecu_*.py, C 안전 · 보안 라이브러리 embedded-security, 가상 CAN 필드버스 · 하드웨어 IDS · 쿠버네티스 · 공급망 도구 등)",
        "- 설명 문서 · 그림 · 실행 기록 (설명은 개발문서 · 구현설명서에 있다)",
        "- 비밀값 파일 (`rtu_secrets.py` · `secrets.h`) 은 저장소에 없으므로 포함되지 않는다",
        "- 코드 · 주석 안의 저장소 주소는 `<소스 저장소>` 로 가렸다"]
(OUT / "README.md").write_text("\n".join(top) + "\n", encoding="utf-8")
for d, n in counts.items():
    print(f"{d:22} {n}")
print("total", total, "->", OUT)
