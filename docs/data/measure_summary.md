# 반복 측정 요약 (자동 생성 - testbed/scenarios/measure.py)

라운드 5회, 라운드마다 테스트베드를 새로 띄움. 측정 2026-12-08 20:04.

**오탐**: 정상 운전 10분(라운드당 120초) 동안 탐지 0건

| 시나리오 | 통과 | 탐지율 | 탐지 시간 중앙값(초) | 최대 | 대응 시간 중앙값(초) | 복구 시간 중앙값(초) | 함께 나온 다른 탐지 |
|---|---|---|---|---|---|---|---|
| S1 `PROCESS_MODEL_MISMATCH` | 5/5 | 5/5 | 2.06 | 20.24 | 2.06 | 9.05 | PROCESS_MASS_BALANCE |
| S2 `MODBUS_UNKNOWN_POLLER` | 5/5 | 5/5 | 0.46 | 0.47 | 0.46 | 8.33 | MODBUS_FLOOD |
| S3 `MODBUS_UNAUTH_WRITE` | 5/5 | 5/5 | 0.58 | 0.67 | 0.58 | 6.26 | MODBUS_FLOOD, MODBUS_OFFHOURS |
| S4 `MODBUS_INJECTION` | 5/5 | 5/5 | 0.59 | 0.92 | 0.59 | 6.58 | - |
| S5 `COMM_DEGRADED` | 5/5 | 5/5 | 1.28 | 2.09 | - | - | - |
| S6 `RTU_COMM_LOSS` | 5/5 | 5/5 | 12.76 | 14.85 | - | 14.90 | COMM_DEGRADED |

시간은 시나리오 시작(공격 · 고장 주입 직전)부터 잰 값이다. 복구 시간에는 운전원 조치를 흉내 낸 스크립트 대기(수 초)가 들어 있다.
S6 의 탐지(RTU_COMM_LOSS)는 RTU 가 보내는 보고라서 링크가 복구된 뒤 도착한다 - 단절 '탐지'는 S5 와 같은 COMM_DEGRADED 가 먼저 한다.
