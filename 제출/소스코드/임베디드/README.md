# 임베디드

| 폴더 | 내용 | 파일 수 |
|---|---|---|
| `firmware/rtu_py/` | MicroPython 펌웨어 (제출 기준) - hal · logic · main · sign · transport · updater, 시험 tests/ | 29 |
| `firmware/rtu/` | Arduino C++ 원형 (FreeRTOS 작업 7개, C 센서 가드 사용) | 8 |
| `firmware/doorlock/` | 출입통제 단독 스케치 (1단계) | 3 |
| `embedded-security/` | C 안전 라이브러리 (센서 가드 · 안전 로직 · 프레임 검사) · 공통 입력 · Python/C 동등성 시험 | 32 |
| `fieldbus/` | 가상 CAN 필드버스 - 버스 · 센서/구동 ECU · CAN-IDS · MAC+카운터 · ECU 별 키 · 물질수지 · 보안 부팅 모델 · 실시간 관제(live) | 32 |
| `hw/can_ids/` | 하드웨어 IDS (Verilog) · Yosys 합성 · cocotb 시험 | 8 |
| `testbed/plc/` | 현장 PLC 제어 프로그램 (IEC 61131-3 ST) · 원격 I/O 시뮬레이터 | 6 |

시연 · 공격 재생 · 화면 녹화용 파일은 넣지 않았다 (목록은 상위 README).
