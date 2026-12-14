# 통합 사고 타임라인 (자동 생성)

`testbed/scenarios/run_scenarios.py` 가 시나리오마다 증거를 모아 시각 순서로 합친 것. 손으로 고치지 않는다.
시각은 KST, 출처: 입력(공격 · 고장 주입) · 네트워크 센서(라우터 ids.py) · RTU 보고 · 서버 탐지 · 자동 대응 · 운전원 · 복구 확인.

| 시각 | 시나리오 | 출처 | 내용 |
|---|---|---|---|
| 12:45:34.7 | S1 | 시작 | 임계치 우회 센서 위조 (재생) |
| 12:45:36.2 | S1 | 입력 | rtu (현장 센서 경로 침해 모의): level_replay file=/tmp/rtu_fault |
| 12:45:36.3 | S1 | RTU 보고 | FAULT_SIM level_replay |
| 12:45:40.7 | S1 | 네트워크 센서 | PROC_MODEL res=8 pred=-42 act=-32 rtu=192.168.10.10 |
| 12:45:40.8 | S1 | 서버 탐지 | RTU-021 PROCESS_MODEL_MISMATCH - 모델 예측 불일치: 192.168.10.10 측정 변화 -32cm, 펌프 · 밸브로 예측한 변화 -42cm (차 8cm) - 센서 위조 · 고장 의심 |
| 12:45:40.8 | S1 | 자동 대응 | SAFE_MODE site - 모델 불일치 → 안전 모드 15분 + 센서 격리 (장치가 이 수위로 펌프를 돌리지 않음, 조작반 확인으로만 해제) |
| 12:45:40.8 | S1 | 자동 대응 | NOTIFY operator - 모델 예측 불일치: 192.168.10.10 측정 변화 -32cm, 펌프 · 밸브로 예측한 변화 -42cm (차 8cm) - 센서 위조 · 고장 의심 → 수위 센서 현장 점검 (넘침은 별도 고수위 스위치, 배수 부족은 운전원 판단) |
| 12:45:41.0 | S1 | RTU 보고 | SAFE_MODE on: auto + default setpoints |
| 12:45:41.0 | S1 | RTU 보고 | SENSOR_SUSPECT server: model mismatch |
| 12:45:41.1 | S1 | RTU 보고 | LEVEL_TEL L76 valve shut pump off |
| 12:45:41.1 | S1 | RTU 보고 | CONTROL L76 valve shut pump off |
| 12:45:42.2 | S1 | 운전원 | 운전원: 센서 경로 복구(위조 해제) → 안전 모드 해제 |
| 12:45:42.2 | S1 | 자동 대응 | SAFE_MODE_OFF site - 운전원 op 이 안전 모드 해제 (있었음) |
| 12:45:42.3 | S1 | RTU 보고 | FAULT_SIM cleared |
| 12:45:43.0 | S1 | RTU 보고 | SAFE_MODE off |
| 12:45:45.2 | S1 | 운전원 | 운전원: 현장 조작반 확인 (의심 래치 해제) |
| 12:45:45.3 | S1 | RTU 보고 | SUSPECT_CLR operator pin ack |
| 12:45:48.9 | S1 | 복구 확인 | 정상화 확인 |
| 12:45:50.6 | S2 | 시작 | 비정상 폴링 |
| 12:45:51.1 | S2 | RTU 보고 | LEVEL_TEL L54 valve shut pump off |
| 12:45:51.2 | S2 | RTU 보고 | CONTROL L54 valve shut pump off |
| 12:45:51.7 | S2 | 입력 | attacker 192.168.30.10: FC04 read x120 (고속)  |
| 12:45:52.7 | S2 | 네트워크 센서 | NET_POLL fc4 ip=192.168.30.10 dst=192.168.10.10 |
| 12:45:52.7 | S2 | 서버 탐지 | RTU-017 MODBUS_UNKNOWN_POLLER - 허용 목록 밖 Modbus 읽기: 192.168.30.10 → 192.168.10.10 (fc4) - 정찰 · 무단 감시 의심 |
| 12:45:52.7 | S2 | 자동 대응 | BLOCK_SOURCE 192.168.30.10 - 허용 목록 밖 폴링 → 192.168.30.10 차단 15분 (감시 장비라면 MODBUS_NEVER_BLOCK 에 등록) |
| 12:45:52.7 | S2 | 자동 대응 | NOTIFY operator - 허용 목록 밖 Modbus 읽기: 192.168.30.10 → 192.168.10.10 (fc4) - 정찰 · 무단 감시 의심 |
| 12:45:55.5 | S2 | RTU 보고 | CONTROL L50 valve shut pump on |
| 12:46:01.2 | S2 | RTU 보고 | LEVEL_TEL L77 valve shut pump on |
| 12:46:01.2 | S2 | RTU 보고 | CONTROL L77 valve shut pump on |
| 12:46:11.2 | S2 | RTU 보고 | LEVEL_TEL L121 valve shut pump on |
| 12:46:11.2 | S2 | RTU 보고 | CONTROL L121 valve shut pump on |
| 12:46:16.0 | S2 | 운전원 | 운전원: 출발지 확인 뒤 차단 해제 · 노출 닫기 (release) |
| 12:46:16.1 | S2 | 자동 대응 | UNBLOCK 192.168.30.10 - 운전원 op 이 차단 해제 (있었음) |
| 12:46:16.1 | S2 | 자동 대응 | SAFE_MODE_OFF site - 운전원 op 이 안전 모드 해제 (없었음) |
| 12:46:20.2 | S2 | 복구 확인 | 정상화 확인 |
| 12:46:21.2 | S3 | 시작 | 비인가 제어 명령 (설정값 변경) |
| 12:46:21.5 | S3 | 입력 | attacker 192.168.30.10: FC06 write holding 0 value=60 |
| 12:46:21.7 | S3 | 네트워크 센서 | MB_WRITE fc6 a0 v60 ip=192.168.30.10 |
| 12:46:21.7 | S3 | 서버 탐지 | RTU-002 MODBUS_UNAUTH_WRITE - 비인가 Modbus 쓰기 1건: 192.168.30.10 → fc6 주소 0 값 60 (읽기 전용 구간 - 통과함) |
| 12:46:21.7 | S3 | 자동 대응 | BLOCK_SOURCE 192.168.30.10 - 비인가 쓰기 1건 → 192.168.30.10 쓰기 차단 15분 |
| 12:46:21.7 | S3 | 자동 대응 | SAFE_MODE site - 비인가 Modbus 쓰기 탐지 → 안전 모드 15분 (모든 쓰기 거부) |
| 12:46:21.7 | S3 | RTU 보고 | MB_RX fc6 a0 v60 ip=192.168.30.10 ok |
| 12:46:21.8 | S3 | RTU 보고 | CFG_CHANGE LEVEL_HIGH 170->60 by 192.168.3 |
| 12:46:21.8 | S3 | RTU 보고 | CONTROL L163 valve open pump off |
| 12:46:22.1 | S3 | RTU 보고 | SAFE_MODE on: auto + default setpoints |
| 12:46:25.8 | S3 | 네트워크 센서 | MB_WRITE fc5 a2 v1 ip=192.168.20.20 |
| 12:46:25.8 | S3 | RTU 보고 | MB_RX fc5 a2 v1 ip=192.168.20.20 rej |
| 12:46:26.1 | S3 | 운전원 | 안전 모드 중 SCADA 콘솔 쓰기 거부 확인 (7단계) |
| 12:46:26.1 | S3 | 운전원 | 운전원: 출발지 확인 뒤 차단 · 안전 모드 해제 (release) |
| 12:46:26.1 | S3 | 자동 대응 | UNBLOCK 192.168.30.10 - 운전원 op 이 차단 해제 (있었음) |
| 12:46:26.1 | S3 | 자동 대응 | SAFE_MODE_OFF site - 운전원 op 이 안전 모드 해제 (있었음) |
| 12:46:26.2 | S3 | RTU 보고 | SAFE_MODE off |
| 12:46:27.0 | S3 | 네트워크 센서 | MB_RATE rate n=101 ip=192.168.20.20 |
| 12:46:27.0 | S3 | 서버 탐지 | RTU-005 MODBUS_FLOOD - Modbus 요청 폭주 의심: 분당 요청 과다 192.168.20.20 (n=101) |
| 12:46:27.0 | S3 | 자동 대응 | NOTIFY operator - Modbus 요청 폭주 의심: 분당 요청 과다 192.168.20.20 (n=101) → 운전원 알림 (읽기는 막지 않는다 - 감시 계속) |
| 12:46:27.0 | S3 | 복구 확인 | 정상화 확인 |
| 12:46:29.0 | S4 | 시작 | 명령 주입 (형식 위반 · 범위 밖 값) |
| 12:46:29.3 | S4 | 입력 | attacker 192.168.30.10: malformed Modbus x3 frames=proto=7, len=64, fc=90 |
| 12:46:29.5 | S4 | 네트워크 센서 | MB_BAD proto ip=192.168.30.10 |
| 12:46:29.5 | S4 | 서버 탐지 | RTU-022 MODBUS_INJECTION - 명령 주입 시도: 192.168.30.10 - 형식 위반 Modbus 요청(proto) |
| 12:46:29.5 | S4 | 자동 대응 | BLOCK_SOURCE 192.168.30.10 - 명령 주입 → 192.168.30.10 차단 15분 (요청은 이미 거부됨, 감사 기록) |
| 12:46:29.5 | S4 | 자동 대응 | NOTIFY operator - 명령 주입 시도: 192.168.30.10 - 형식 위반 Modbus 요청(proto) |
| 12:46:29.5 | S4 | RTU 보고 | MB_RX fc6 a0 v170 ip=192.168.30.10 ok |
| 12:46:29.7 | S4 | 네트워크 센서 | MB_WRITE fc6 a0 v170 ip=192.168.30.10 |
| 12:46:29.7 | S4 | 네트워크 센서 | MB_BAD len ip=192.168.30.10 |
| 12:46:31.2 | S4 | RTU 보고 | LEVEL_TEL L108 valve open pump off |
| 12:46:31.3 | S4 | RTU 보고 | CONTROL L108 valve open pump off |
| 12:46:34.2 | S4 | 입력 | hmi 192.168.20.20 (침해된 콘솔): FC06 write holding 0 value=999 |
| 12:46:34.4 | S4 | 네트워크 센서 | MB_WRITE fc6 a0 v999 ip=192.168.20.20 |
| 12:46:34.4 | S4 | RTU 보고 | MB_RX fc6 a0 v999 ip=192.168.20.20 ok |
| 12:46:34.5 | S4 | RTU 보고 | CFG_REJECT LEVEL_HIGH 999 by 192.168.20.20 |
| 12:46:34.5 | S4 | 서버 탐지 | RTU-022 MODBUS_INJECTION - 명령 주입 시도: 192.168.20.20 - 범위 밖 설정값 LEVEL_HIGH=999 (장치가 거부) |
| 12:46:34.5 | S4 | 자동 대응 | BLOCK_SKIPPED 192.168.20.20 - 192.168.20.20 는 차단하지 않는 출발지(목록 밖이거나 알 수 없음) → 기록만 |
| 12:46:34.5 | S4 | 자동 대응 | NOTIFY operator - 명령 주입 시도: 192.168.20.20 - 범위 밖 설정값 LEVEL_HIGH=999 (장치가 거부) |
| 12:46:34.7 | S4 | 운전원 | 운전원: 차단 해제 · 노출 닫기 (release) |
| 12:46:34.7 | S4 | 자동 대응 | UNBLOCK 192.168.30.10 - 운전원 op 이 차단 해제 (있었음) |
| 12:46:34.8 | S4 | 자동 대응 | SAFE_MODE_OFF site - 운전원 op 이 안전 모드 해제 (없었음) |
| 12:46:35.1 | S4 | 복구 확인 | 정상화 확인 |
| 12:46:41.2 | S5 | 시작 | 통신 지연 (800ms) |
| 12:46:41.3 | S5 | RTU 보고 | LEVEL_TEL L60 valve open pump off |
| 12:46:41.3 | S5 | RTU 보고 | CONTROL L60 valve open pump off |
| 12:46:41.5 | S5 | 입력 | router (장애 주입): tc netem delay 800ms dev=eth2 |
| 12:46:43.0 | S5 | 네트워크 센서 | MB_RESP_SLOW ms=800 rtu=192.168.10.10 |
| 12:46:43.0 | S5 | 서버 탐지 | RTU-018 COMM_DEGRADED - 통신 지연: 192.168.10.10 응답 800ms (기준 500ms) |
| 12:46:43.1 | S5 | 자동 대응 | NOTIFY operator - 통신 지연: 192.168.10.10 응답 800ms (기준 500ms) → 운전원 알림 (SCADA 값이 늦거나 멈춤 - RTU 자체 제어는 계속, 현장 확인) |
| 12:46:43.6 | S6 | 시작 | 통신 단절 (손실 100%) → 독립 안전 제어 |
| 12:46:43.8 | S6 | 입력 | router (장애 주입): tc netem loss 100% dev=eth2 |
| 12:46:47.8 | S6 | 네트워크 센서 | MB_NO_RESP n=1 rtu=192.168.10.10 |
| 12:46:47.9 | S6 | 서버 탐지 | RTU-018 COMM_DEGRADED - 통신 단절: 192.168.10.10 요청 1건 무응답 (3초) |
| 12:46:47.9 | S6 | 자동 대응 | NOTIFY operator - 통신 단절: 192.168.10.10 요청 1건 무응답 (3초) → 운전원 알림 (SCADA 값이 늦거나 멈춤 - RTU 자체 제어는 계속, 현장 확인) |
| 12:46:57.2 | S6 | 운전원 | 복구: 링크 정상화 (tc qdisc del) |
| 12:46:57.4 | S6 | RTU 보고 | CONTROL L50 valve shut pump on |
| 12:46:57.5 | S6 | RTU 보고 | LEVEL_TEL L86 valve shut pump on |
| 12:46:57.5 | S6 | RTU 보고 | CONTROL L86 valve shut pump on |
| 12:46:57.5 | S6 | RTU 보고 | COMM_LOSS hb 10s: local safe control |
| 12:46:57.5 | S6 | 서버 탐지 | RTU-023 RTU_COMM_LOSS - 통신 단절: rtu-ot 독립 안전 제어 전환 (hb 10s: local safe control) |
| 12:46:57.5 | S6 | 자동 대응 | NOTIFY operator - 통신 단절: rtu-ot 독립 안전 제어 전환 (hb 10s: local safe control) → 운전원 알림 (끊긴 동안 RTU 는 기본 설정값 자동 운전 · 원격 쓰기 거부) |
| 12:46:57.9 | S6 | RTU 보고 | COMM_RESTORED after 14s |
| 12:47:00.3 | S6 | 복구 확인 | 정상화 확인 |
