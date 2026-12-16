#!/usr/bin/env python3
"""모든 시험을 한 번에 돌리고 한 표로 보여 준다 (README 의 "시험 N개" 숫자의 출처).

  pip install -r requirements-dev.txt
  python tools/run_all_tests.py            # 전체
  python tools/run_all_tests.py plant ml   # 일부만

묶음마다 따로 프로세스로 돌린다 (펌웨어의 config.py 와 다른 곳의 같은 이름 모듈이 섞이지 않게).
필요한 패키지가 없어서 시험을 불러오지 못하면 실패가 아니라 SKIP 으로 표시하고 이유를 보여 준다 (조용히 통과한 척하지 않는다).
"""
import re
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# (이름, pytest 대상, 설명)
SUITES = [
    ("firmware", "firmware/rtu_py/tests", "장치 펌웨어(MicroPython) 판단 로직 · 서명 · 업데이트 · 안전성"),
    ("server", "server/tests", "관제 서버 API · 탐지 규칙 · 대응 플레이북"),
    ("modbus", "modbus", "Modbus 게이트웨이 · 보안 사이드카 · 허니팟 · SCADA 화면"),
    ("plant", "plant", "정수장 공정 모델 · 센서 조작 · 관계 탐지 · 관제 모니터"),
    ("adapter", "adapter", "실제 연결 1 · 2단계: 읽기 전용 어댑터(현장 반출 CSV → 서명 사건, 이어 보내기) · 섀도 모드 측정"),
    ("ml", "ml", "ML 평가 (요청 통계 · 에이전트 · 공정 관계)"),
    ("network", "network", "구역 분리 정책"),
    ("supply-chain", "supply-chain", "공급망 (SBOM · 서명)"),
    ("smartgrid", "smartgrid", "스마트그리드 브리지"),
    ("testbed", "testbed", "Virtual OT 테스트베드 규칙 · 시나리오"),
    ("fieldbus", "fieldbus", "필드버스(가상 CAN) 층: 버스 · 센서/액추에이터 ECU · ADC/전력 모델 · 게이트웨이"),
    ("hw", "hw/can_ids/test_hw.py", "하드웨어(Verilog) CAN-IDS · 인터락: Yosys 합성 -> 넷리스트 시뮬레이션, 파이썬 기준과 공유 벡터 대조"),
    ("embedded", "embedded-security/tests", "C 안전 라이브러리: Python/C 동등성(공통 벡터) · C 단위시험(새니타이저) · C++ 펌웨어 연결 정적 검사 (C 컴파일러 없으면 CI 에서는 실패)"),
    ("serial", "tools/test_serial_frame.py", "시리얼 프레임 · 패리티 비트: 1비트 전부 검출 · 2비트 전부 놓침 · HMAC 은 잡음 (수업 10주차)"),
    ("calling", "tools/test_calling_programs.py", "다른 프로그램 부르기 규칙 (SQL · 셸 · eval · 명령줄 비밀값, LFD121 9장)"),
    ("kernel", "tools/kernel", "커널 분석 도구 (KEV 커널 CVE 판정 · Falco 경보 대조)"),
    ("kwater", "tools/test_kwater_table.py", "실제 정수장 수질 재생 표: 파이썬 · C++ 펌웨어 · 데모 CSV 같은 값 · 재생 간격 같음 · ADC 레일 밖"),
    ("locks", "tools/test_check_locks.py", "requirements 와 잠금 파일 일치 (Dependabot PR 이 lock 을 안 고치는 경우)"),
    ("reports", "reports/test_reports.py", "일일 · 종합 보고서: 상태 규칙 · LLM 문장 검증 · 규칙 기반 대체 · 추세"),
]


def run(name: str, target: str) -> tuple[str, int, int, str, float]:
    t0 = time.time()
    p = subprocess.run([sys.executable, "-m", "pytest", target, "-q", "-p", "no:cacheprovider"], cwd=ROOT, capture_output=True, text=True)
    out = p.stdout + p.stderr
    passed = int((re.search(r"(\d+) passed", out) or [0, 0])[1])
    failed = int((re.search(r"(\d+) failed", out) or [0, 0])[1])
    if passed == 0 and failed == 0 and re.search(r"ModuleNotFoundError|ImportError", out):
        miss = re.search(r"No module named '([^']+)'", out)
        name = miss.group(1).split(".")[0] if miss else "?"
        # 레포 안의 모듈을 못 찾은 것은 패키지 미설치가 아니라 고장이다 - SKIP 으로 가리지 않는다
        # (2026-12-01: plant/test_hai_eval.py 의 import 실수로 plant 시험 42개가 CI 에서 'SKIP' 으로 조용히 빠졌다)
        if any(ROOT.rglob(f"{name}.py")) or (ROOT / name).is_dir():
            return "FAIL", 0, 1, f"레포 안 모듈 import 실패: {name}", time.time() - t0
        return "SKIP", 0, 0, f"필요한 패키지 없음: {name}", time.time() - t0
    errors = int((re.search(r"(\d+) error", out) or [0, 0])[1])
    status = "OK" if p.returncode == 0 else "FAIL"
    return status, passed, failed + errors, "", time.time() - t0


def main() -> int:
    strict = "--strict" in sys.argv            # CI: 의존성을 다 설치하므로 SKIP 도 실패로 본다
    want = {a for a in sys.argv[1:] if a != "--strict"}
    rows, bad = [], False
    for name, target, desc in SUITES:
        if want and name not in want:
            continue
        status, passed, failed, note, secs = run(name, target)
        rows.append((name, status, passed, failed, secs, note or desc))
        bad |= status == "FAIL"
        print(f"{name:13s} {status:5s} 통과 {passed:3d} 실패 {failed:2d} ({secs:5.1f}s) {note}", flush=True)
    total = sum(r[2] for r in rows)
    skipped = [r[0] for r in rows if r[1] == "SKIP"]
    print(f"\n합계: 통과 {total}개" + (f" · 건너뜀: {', '.join(skipped)} (패키지 설치 필요)" if skipped else "") + (" · 실패 있음" if bad else ""))
    if strict and skipped:
        print(f"--strict: 건너뛴 묶음이 있으면 실패 ({', '.join(skipped)})")
        return 1
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
