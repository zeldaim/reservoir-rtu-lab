# 소스코드 모음 (임베디드)

무인 배수지 원격감시 장치(RTU)의 장치 펌웨어만 모았다. 설명은 구현 설명서 부록 C.
관제 서버 · 테스트베드 · 대시보드 코드는 부가 제출물(통합 관제 앱 패키지)에 들어 있다.

## 임베디드 (현장 장치 펌웨어)

| 폴더 | 내용 | 파일 수 |
|---|---|---|
| `firmware/rtu_py/` | MicroPython 펌웨어 (제출 기준) - hal · logic · main · sign · transport · updater, 시험 tests/ | 29 |
| `firmware/rtu/` | Arduino C++ 원형 (FreeRTOS 작업 7개, C 센서 가드 사용) | 9 |
| `firmware/doorlock/` | 출입통제 단독 스케치 (1단계) | 3 |

합계 42개 파일 (이 README 제외, 시험 실행기 `run_tests.py` 포함).

## 시험 돌리기

```
pip install pytest cryptography mpy-cross
python run_tests.py
```
장치를 서버 서명 검사 · 공정 레지스터 표 · 독립 기준 구현 · 서명된 릴리스와 대조하는 시험 7개는 그 대상이 이 묶음에 없어서 이유를 표시하고 건너뛴다(SKIPPED).

## 넣지 않은 것

- 관제 서버 · 테스트베드 · 대시보드 (부가 제출물 통합 관제 앱 패키지에 있다)
- 보안 · 선택 심화 코드 (C 안전 · 보안 라이브러리 embedded-security, 가상 CAN 필드버스 · 하드웨어 IDS · 쿠버네티스 · 공급망 도구 등)
- 설명 문서 · 그림 · 실행 기록 (설명은 개발문서 · 구현설명서에 있다)
- 비밀값 파일 (`rtu_secrets.py` · `secrets.h`) 은 저장소에 없으므로 포함되지 않는다
- 코드 · 주석 안의 저장소 주소는 `<소스 저장소>` 로 가렸다
