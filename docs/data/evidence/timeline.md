# 통합 사고 타임라인 (자동 생성)

`testbed/scenarios/run_scenarios.py` 가 시나리오마다 증거를 모아 시각 순서로 합친 것. 손으로 고치지 않는다.
시각은 KST, 출처: 입력(공격 · 고장 주입) · 네트워크 센서(라우터 ids.py) · RTU 보고 · 서버 탐지 · 자동 대응 · 운전원 · 복구 확인.

| 시각 | 시나리오 | 출처 | 내용 |
|---|---|---|---|
| 13:17:12.9 | S1 | 시작 | 임계치 우회 센서 위조 (재생) |
| 13:17:13.1 | S1 | 입력 | rtu (현장 센서 경로 침해 모의): level_replay file=/tmp/rtu_fault |
| 13:17:13.3 | S1 | RTU 보고 | FAULT_SIM level_replay |
| 13:17:13.7 | S1 | RTU 보고 | LEVEL_TEL L74 valve shut pump off |
| 13:17:13.8 | S1 | RTU 보고 | CONTROL L74 valve shut pump off |
| 13:17:23.8 | S1 | RTU 보고 | LEVEL_TEL L107 valve shut pump off |
| 13:17:23.8 | S1 | RTU 보고 | CONTROL L107 valve shut pump off |
| 13:17:33.8 | S1 | RTU 보고 | LEVEL_TEL L114 valve shut pump off |
| 13:17:33.8 | S1 | RTU 보고 | CONTROL L114 valve shut pump off |
| 13:17:43.9 | S1 | RTU 보고 | LEVEL_TEL L119 valve shut pump off |
| 13:17:43.9 | S1 | RTU 보고 | CONTROL L119 valve shut pump off |
| 13:17:53.9 | S1 | RTU 보고 | LEVEL_TEL L112 valve shut pump off |
| 13:17:53.9 | S1 | RTU 보고 | CONTROL L112 valve shut pump off |
| 13:18:03.9 | S1 | RTU 보고 | LEVEL_TEL L106 valve shut pump off |
| 13:18:03.9 | S1 | RTU 보고 | CONTROL L106 valve shut pump off |
| 13:18:07.5 | S1 | 네트워크 센서 | PROC_BALANCE res=-7 exp=-11 act=-18 rtu=192.168.10.10 |
| 13:18:07.5 | S1 | 서버 탐지 | RTU-019 PROCESS_MASS_BALANCE - 물질수지 위반: 192.168.10.10 수위 변화 -18cm, 유량으로 계산한 변화 -11cm (차 -7cm) - 센서 고장 · 위조 의심 |
| 13:18:07.5 | S1 | 자동 대응 | NOTIFY operator - 물질수지 위반: 192.168.10.10 수위 변화 -18cm, 유량으로 계산한 변화 -11cm (차 -7cm) - 센서 고장 · 위조 의심 → 수위 센서 · 유량계 현장 점검 (넘침은 별도 고수위 스위치가 막는다) |
| 13:18:07.9 | S1 | 네트워크 센서 | PROC_MODEL res=-9 pred=-9 act=-18 rtu=192.168.10.10 |
| 13:18:07.9 | S1 | 서버 탐지 | RTU-021 PROCESS_MODEL_MISMATCH - 모델 예측 불일치: 192.168.10.10 측정 변화 -18cm, 펌프 · 밸브로 예측한 변화 -9cm (차 -9cm) - 센서 위조 · 고장 의심 |
| 13:18:07.9 | S1 | 자동 대응 | SAFE_MODE site - 모델 불일치 → 안전 모드 15분 + 센서 격리 (장치가 이 수위로 펌프를 돌리지 않음, 조작반 확인으로만 해제) |
| 13:18:07.9 | S1 | 자동 대응 | NOTIFY operator - 모델 예측 불일치: 192.168.10.10 측정 변화 -18cm, 펌프 · 밸브로 예측한 변화 -9cm (차 -9cm) - 센서 위조 · 고장 의심 → 수위 센서 현장 점검 (넘침은 별도 고수위 스위치, 배수 부족은 운전원 판단) |
| 13:18:07.9 | S1 | RTU 보고 | SAFE_MODE on: auto + default setpoints |
| 13:18:08.5 | S1 | 운전원 | 운전원: 센서 경로 복구(위조 해제) → 안전 모드 해제 |
| 13:18:08.5 | S1 | RTU 보고 | FAULT_SIM cleared |
| 13:18:08.5 | S1 | RTU 보고 | LEVEL_JUMP 90->33cm 57cm/s |
| 13:18:08.6 | S1 | RTU 보고 | CONTROL L33 valve shut pump on |
| 13:18:08.6 | S1 | 자동 대응 | SAFE_MODE_OFF site - 운전원 op 이 안전 모드 해제 (있었음) |
| 13:18:08.9 | S1 | RTU 보고 | SAFE_MODE off |
| 13:18:11.0 | S1 | 운전원 | 운전원: 현장 조작반 확인 (의심 래치 해제) |
| 13:18:11.2 | S1 | RTU 보고 | SUSPECT_CLR operator pin ack |
| 13:18:12.0 | S1 | RTU 보고 | LEVEL_JUMP +1 in 10s max 47cm/s |
| 13:18:14.0 | S1 | RTU 보고 | LEVEL_TEL L45 valve shut pump on |
| 13:18:14.0 | S1 | RTU 보고 | CONTROL L45 valve shut pump on |
| 13:18:14.7 | S1 | 복구 확인 | 정상화 확인 |
| 13:18:15.5 | S2 | 시작 | 비정상 폴링 |
| 13:18:15.7 | S2 | 입력 | attacker 192.168.30.10: FC04 read x120 (고속)  |
| 13:18:15.9 | S2 | 네트워크 센서 | NET_POLL fc4 ip=192.168.30.10 dst=192.168.10.10 |
| 13:18:15.9 | S2 | 서버 탐지 | RTU-017 MODBUS_UNKNOWN_POLLER - 허용 목록 밖 Modbus 읽기: 192.168.30.10 → 192.168.10.10 (fc4) - 정찰 · 무단 감시 의심 |
| 13:18:15.9 | S2 | 자동 대응 | BLOCK_SOURCE 192.168.30.10 - 허용 목록 밖 폴링 → 192.168.30.10 차단 15분 (감시 장비라면 MODBUS_NEVER_BLOCK 에 등록) |
| 13:18:15.9 | S2 | 자동 대응 | NOTIFY operator - 허용 목록 밖 Modbus 읽기: 192.168.30.10 → 192.168.10.10 (fc4) - 정찰 · 무단 감시 의심 |
| 13:18:16.0 | S2 | 네트워크 센서 | MB_RATE rate n=101 ip=192.168.30.10 |
| 13:18:16.0 | S2 | 서버 탐지 | RTU-005 MODBUS_FLOOD - Modbus 요청 폭주 의심: 분당 요청 과다 192.168.30.10 (n=101) |
| 13:18:16.0 | S2 | 자동 대응 | NOTIFY operator - Modbus 요청 폭주 의심: 분당 요청 과다 192.168.30.10 (n=101) → 운전원 알림 (읽기는 막지 않는다 - 감시 계속) |
| 13:18:20.0 | S2 | 운전원 | 운전원: 출발지 확인 뒤 차단 해제 · 노출 닫기 (release) |
| 13:18:20.0 | S2 | 자동 대응 | UNBLOCK 192.168.30.10 - 운전원 op 이 차단 해제 (있었음) |
| 13:18:20.0 | S2 | 자동 대응 | SAFE_MODE_OFF site - 운전원 op 이 안전 모드 해제 (없었음) |
| 13:18:24.0 | S2 | RTU 보고 | LEVEL_TEL L93 valve shut pump on |
| 13:18:24.0 | S2 | RTU 보고 | CONTROL L93 valve shut pump on |
| 13:18:24.0 | S2 | 복구 확인 | 정상화 확인 |
| 13:18:25.0 | S3 | 시작 | 비인가 제어 명령 (설정값 변경) |
| 13:18:25.3 | S3 | 입력 | attacker 192.168.30.10: FC06 write holding 0 value=60 |
| 13:18:25.5 | S3 | 네트워크 센서 | MB_WRITE fc6 a0 v60 ip=192.168.30.10 |
| 13:18:25.5 | S3 | 서버 탐지 | RTU-002 MODBUS_UNAUTH_WRITE - 비인가 Modbus 쓰기 1건: 192.168.30.10 → fc6 주소 0 값 60 (읽기 전용 구간 - 통과함) |
| 13:18:25.5 | S3 | 자동 대응 | BLOCK_SOURCE 192.168.30.10 - 비인가 쓰기 1건 → 192.168.30.10 쓰기 차단 15분 |
| 13:18:25.5 | S3 | 자동 대응 | SAFE_MODE site - 비인가 Modbus 쓰기 탐지 → 안전 모드 15분 (모든 쓰기 거부) |
| 13:18:25.5 | S3 | RTU 보고 | MB_RX fc6 a0 v60 ip=192.168.30.10 ok |
| 13:18:25.6 | S3 | RTU 보고 | CFG_CHANGE LEVEL_HIGH 170->60 by 192.168.3 |
| 13:18:25.6 | S3 | RTU 보고 | CONTROL L100 valve open pump off |
| 13:18:26.0 | S3 | RTU 보고 | SAFE_MODE on: auto + default setpoints |
| 13:18:29.6 | S3 | 네트워크 센서 | MB_WRITE fc5 a2 v1 ip=192.168.20.20 |
| 13:18:29.6 | S3 | RTU 보고 | MB_RX fc5 a2 v1 ip=192.168.20.20 rej |
| 13:18:29.9 | S3 | 운전원 | 안전 모드 중 SCADA 콘솔 쓰기 거부 확인 (7단계) |
| 13:18:29.9 | S3 | 운전원 | 운전원: 출발지 확인 뒤 차단 · 안전 모드 해제 (release) |
| 13:18:29.9 | S3 | 자동 대응 | UNBLOCK 192.168.30.10 - 운전원 op 이 차단 해제 (있었음) |
| 13:18:29.9 | S3 | 자동 대응 | SAFE_MODE_OFF site - 운전원 op 이 안전 모드 해제 (있었음) |
| 13:18:30.0 | S3 | RTU 보고 | SAFE_MODE off |
| 13:18:30.8 | S3 | 복구 확인 | 정상화 확인 |
| 13:18:32.6 | S4 | 시작 | 명령 주입 (형식 위반 · 범위 밖 값) |
| 13:18:33.0 | S4 | 입력 | attacker 192.168.30.10: malformed Modbus x3 frames=proto=7, len=64, fc=90 |
| 13:18:33.2 | S4 | 네트워크 센서 | MB_BAD proto ip=192.168.30.10 |
| 13:18:33.2 | S4 | RTU 보고 | MB_RX fc6 a0 v170 ip=192.168.30.10 ok |
| 13:18:33.2 | S4 | 서버 탐지 | RTU-022 MODBUS_INJECTION - 명령 주입 시도: 192.168.30.10 - 형식 위반 Modbus 요청(proto) |
| 13:18:33.2 | S4 | 자동 대응 | BLOCK_SOURCE 192.168.30.10 - 명령 주입 → 192.168.30.10 차단 15분 (요청은 이미 거부됨, 감사 기록) |
| 13:18:33.2 | S4 | 자동 대응 | NOTIFY operator - 명령 주입 시도: 192.168.30.10 - 형식 위반 Modbus 요청(proto) |
| 13:18:33.4 | S4 | 네트워크 센서 | MB_WRITE fc6 a0 v170 ip=192.168.30.10 |
| 13:18:33.4 | S4 | 네트워크 센서 | MB_BAD len ip=192.168.30.10 |
| 13:18:34.0 | S4 | RTU 보고 | LEVEL_TEL L61 valve open pump off |
| 13:18:34.0 | S4 | RTU 보고 | CONTROL L61 valve open pump off |
| 13:18:36.8 | S4 | RTU 보고 | CONTROL L50 valve shut pump on |
| 13:18:37.9 | S4 | 입력 | hmi 192.168.20.20 (침해된 콘솔): FC06 write holding 0 value=999 |
| 13:18:38.1 | S4 | 네트워크 센서 | MB_WRITE fc6 a0 v999 ip=192.168.20.20 |
| 13:18:38.1 | S4 | RTU 보고 | MB_RX fc6 a0 v999 ip=192.168.20.20 ok |
| 13:18:38.2 | S4 | RTU 보고 | CFG_REJECT LEVEL_HIGH 999 by 192.168.20.20 |
| 13:18:38.2 | S4 | 서버 탐지 | RTU-022 MODBUS_INJECTION - 명령 주입 시도: 192.168.20.20 - 범위 밖 설정값 LEVEL_HIGH=999 (장치가 거부) |
| 13:18:38.2 | S4 | 자동 대응 | BLOCK_SKIPPED 192.168.20.20 - 192.168.20.20 는 차단하지 않는 출발지(목록 밖이거나 알 수 없음) → 기록만 |
| 13:18:38.2 | S4 | 자동 대응 | NOTIFY operator - 명령 주입 시도: 192.168.20.20 - 범위 밖 설정값 LEVEL_HIGH=999 (장치가 거부) |
| 13:18:38.6 | S4 | 운전원 | 운전원: 차단 해제 · 노출 닫기 (release) |
| 13:18:38.6 | S4 | 자동 대응 | UNBLOCK 192.168.30.10 - 운전원 op 이 차단 해제 (있었음) |
| 13:18:38.6 | S4 | 자동 대응 | SAFE_MODE_OFF site - 운전원 op 이 안전 모드 해제 (없었음) |
| 13:18:38.9 | S4 | 복구 확인 | 정상화 확인 |
| 13:19:13.7 | S5 | 시작 | 통신 지연 (800ms) |
| 13:19:13.9 | S5 | 입력 | router (장애 주입): tc netem delay 800ms dev=eth2 |
| 13:19:14.8 | S5 | 네트워크 센서 | MB_RESP_SLOW ms=801 rtu=192.168.10.10 |
| 13:19:14.9 | S5 | 서버 탐지 | RTU-018 COMM_DEGRADED - 통신 지연: 192.168.10.10 응답 801ms (기준 500ms) |
| 13:19:14.9 | S5 | 자동 대응 | NOTIFY operator - 통신 지연: 192.168.10.10 응답 801ms (기준 500ms) → 운전원 알림 (SCADA 값이 늦거나 멈춤 - RTU 자체 제어는 계속, 현장 확인) |
| 13:19:15.0 | S5 | RTU 보고 | LEVEL_TEL L155 valve open pump off |
| 13:19:15.4 | S6 | 시작 | 통신 단절 (손실 100%) → 독립 안전 제어 |
| 13:19:15.6 | S6 | 입력 | router (장애 주입): tc netem loss 100% dev=eth2 |
| 13:19:19.7 | S6 | 네트워크 센서 | MB_NO_RESP n=1 rtu=192.168.10.10 |
| 13:19:19.7 | S6 | 서버 탐지 | RTU-018 COMM_DEGRADED - 통신 단절: 192.168.10.10 요청 1건 무응답 (3초) |
| 13:19:19.7 | S6 | 자동 대응 | NOTIFY operator - 통신 단절: 192.168.10.10 요청 1건 무응답 (3초) → 운전원 알림 (SCADA 값이 늦거나 멈춤 - RTU 자체 제어는 계속, 현장 확인) |
| 13:19:28.9 | S6 | 운전원 | 복구: 링크 정상화 (tc qdisc del) |
| 13:19:29.3 | S6 | RTU 보고 | CONTROL L155 valve open pump off |
| 13:19:29.3 | S6 | RTU 보고 | LEVEL_TEL L99 valve open pump off |
| 13:19:29.3 | S6 | RTU 보고 | CONTROL L99 valve open pump off |
| 13:19:29.3 | S6 | RTU 보고 | COMM_LOSS hb 10s: local safe control |
| 13:19:29.3 | S6 | 서버 탐지 | RTU-023 RTU_COMM_LOSS - 통신 단절: rtu-ot 독립 안전 제어 전환 (hb 10s: local safe control) |
| 13:19:29.3 | S6 | 자동 대응 | NOTIFY operator - 통신 단절: rtu-ot 독립 안전 제어 전환 (hb 10s: local safe control) → 운전원 알림 (끊긴 동안 RTU 는 기본 설정값 자동 운전 · 원격 쓰기 거부) |
| 13:19:30.0 | S6 | RTU 보고 | COMM_RESTORED after 14s |
| 13:19:32.1 | S6 | 복구 확인 | 정상화 확인 |
