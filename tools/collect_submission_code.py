"""제출용 소스코드 모음 - 임베디드 / 인프라 두 묶음으로, 시연 · 공격 재생 · 녹화 도구는 뺀다.

사용: python tools/collect_submission_code.py <출력 폴더>
git 에 올라간 파일만 복사한다 (비밀값 파일 · 결과물 · 캐시는 git 에 없으므로 자동으로 빠진다).
"""
import fnmatch
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = Path(sys.argv[1]).resolve()

GROUPS = {
    "임베디드": {
        "firmware/rtu_py": "MicroPython 펌웨어 (제출 기준) - hal · logic · main · sign · transport · updater, 시험 tests/",
        "firmware/rtu": "Arduino C++ 원형 (FreeRTOS 작업 7개, C 센서 가드 사용)",
        "firmware/doorlock": "출입통제 단독 스케치 (1단계)",
        "embedded-security": "C 안전 라이브러리 (센서 가드 · 안전 로직 · 프레임 검사) · 공통 입력 · Python/C 동등성 시험",
        "fieldbus": "가상 CAN 필드버스 - 버스 · 센서/구동 ECU · CAN-IDS · MAC+카운터 · ECU 별 키 · 물질수지 · 보안 부팅 모델 · 실시간 관제(live)",
        "hw/can_ids": "하드웨어 IDS (Verilog) · Yosys 합성 · cocotb 시험",
        "testbed/plc": "현장 PLC 제어 프로그램 (IEC 61131-3 ST) · 원격 I/O 시뮬레이터",
    },
    "인프라": {
        "server": "관제 서버 - FastAPI · nginx · 서명 검사 · 탐지 · 자동 대응 · AI 보고서 · compose",
        "modbus": "Modbus 게이트웨이 · 보안 사이드카 · SCADA 화면",
        "network": "구역 정책 · OPNsense · 쿠버네티스 배포(서비스 9개) · NetworkPolicy · Terraform",
        "testbed": "도커 테스트베드 - 세 망 compose · 방화벽 라우터(nftables) · 패킷 센서(ids.py) · RTU 에뮬레이터",
        "monitoring": "Prometheus · Grafana (대시보드 코드)",
        "wazuh": "Wazuh 룰 · 수집 설정",
        "rules": "탐지 규칙 목록 (catalog.json)",
        "supply-chain": "공급망 - SBOM · 취약점 게이트 · 악성 패키지 대조 · PyPI 감사 · 펌웨어 서명",
        "smartgrid": "인증 없는 원본 (비교 대상) · MQTT 인증 + ACL 구성",
        "spec": "API 명세 (OpenAPI) · API-BOM",
        ".github/workflows": "CI 워크플로 (시험 · 보안 검사)",
    },
}
# 시연 · 공격 재생 · 화면 녹화 · 실험용 (구현이 아님)
EXCLUDE = [
    "testbed/scenarios/*", "testbed/plc/*",            # 시나리오 실행기 · 공격 재생기 (testbed/plc 는 임베디드 묶음에 따로 넣음)
    "fieldbus/attack.py", "fieldbus/socketcan_demo.py", "fieldbus/test_attack_chain.py", "fieldbus/test_ids_attack.py",
    "fieldbus/live/combo.html",
    "embedded-security/tools/mutation_demo.py",
    "modbus/_metrics_demo.py", "modbus/_preview.py", "modbus/_shot.py", "modbus/scada_demo.py",
    "server/tools/bola_demo.py", "smartgrid/mqtt_security_demo.py",
    "*/__pycache__/*", "*.pyc",
]

files = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, capture_output=True, text=True, encoding="utf-8").stdout.split("\0")
if OUT.exists():
    shutil.rmtree(OUT)
summary = []
for group, dirs in GROUPS.items():
    gdir = OUT / group
    lines = [f"# {group}\n", "| 폴더 | 내용 | 파일 수 |", "|---|---|---|"]
    for d, desc in dirs.items():
        picked = [f for f in files if f.startswith(d + "/")
                  and not (group == "인프라" and d == "testbed" and f.startswith("testbed/plc/"))
                  and not any(fnmatch.fnmatch(f, pat) for pat in EXCLUDE if not (d == "testbed/plc" and pat == "testbed/plc/*"))]
        for f in picked:
            dst = gdir / f
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / f, dst)
        lines.append(f"| `{d}/` | {desc} | {len(picked)} |")
        summary.append((group, d, len(picked)))
    lines += ["", "시연 · 공격 재생 · 화면 녹화용 파일은 넣지 않았다 (목록은 상위 README)."]
    (gdir / "README.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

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

total = sum(n for *_, n in summary)
top = ["# 소스코드 모음 (임베디드 · 인프라)\n",
       "무인 배수지 원격감시 장치(RTU) 프로젝트의 구현 코드만 모았다. 자세한 설명은 구현 설명서 부록 C.\n",
       "| 묶음 | 폴더 수 | 파일 수 |", "|---|---|---|"]
for g in GROUPS:
    top.append(f"| [{g}]({g}/README.md) | {len(GROUPS[g])} | {sum(n for gg, _, n in summary if gg == g)} |")
top += ["", f"합계 {total}개 파일.", "", "## 넣지 않은 것 (시연 · 공격 재생 · 녹화 · 실험)", ""]
top += [f"- `{p}`" for p in EXCLUDE if "__pycache__" not in p and p not in ("*.pyc", "testbed/plc/*")]
top += ["- `docs/video/` (시연 영상 편집) · `tools/` (측정 · 문서 생성 도구) · `ml/` · `plant/` · `reports/` (분석 · 보고서)",
        "- 비밀값 파일 (`rtu_secrets.py` · `secrets.h` · `.env`) 은 저장소에 없으므로 포함되지 않는다",
        "- 코드 · 주석 안의 저장소 주소는 `<소스 저장소>` 로 가렸다"]
(OUT / "README.md").write_text("\n".join(top) + "\n", encoding="utf-8")
for g, d, n in summary:
    print(f"{g:5} {d:22} {n}")
print("total", total, "->", OUT)
