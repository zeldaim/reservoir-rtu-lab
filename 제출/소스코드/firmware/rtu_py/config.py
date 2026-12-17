# config.py - 핀과 설정값 (펌웨어 rtu.ino 의 const 들과 같은 값 · 같은 이름을 소문자 대신 대문자로)
# 이 값을 바꾸면 동작이 바뀐다. 코드 안에 숫자를 흩어 두지 않고 여기에 모은다.

# ── 핀 (diagram.json 과 같은 배선) ──
BTN_PINS = (13, 12, 14, 27)   # 조작반 버튼 1~4 (다른 쪽 GND, 내부 풀업 -> 눌리면 0)
PIN_DOOR = 18                 # 출입문 서보
PIN_VALVE = 23                # 유출 밸브 서보
PIN_PUMP = 32                 # 유입 펌프 (파란 LED)
PIN_BUZZER = 19
PIN_TRIG = 5                  # 수위계 (초음파)
PIN_ECHO = 17
PIN_PIR = 33                  # 침입 감지
PIN_DHT = 16                  # 설비실 온습도
PIN_LM35 = 34                 # 펌프 모터 온도 (Wokwi 에서는 가변저항). ADC1 핀 - ADC2 는 Wi-Fi 와 충돌
PIN_PH = 35                   # 정수장 센서 3종 (3.36). ESP32 ADC1 에서 남은 핀 - ADC2 는 Wi-Fi 와 충돌해서 못 쓴다
PIN_TURB = 36                 # (보드 표기 VP)
PIN_CL = 39                   # (보드 표기 VN)
PIN_LED_OK = 25
PIN_LED_NG = 26
PIN_SDA = 21                  # LCD (I2C)
PIN_SCL = 22
LCD_ADDR = 0x27

# ── 출입통제 ──
PASSWORD = "2413"
PW_LEN = 4
OPEN_MS = 5000                # 인증 성공 뒤 문이 열려 있는 시간
FAIL_LIMIT = 5                # 이 횟수만큼 틀리면 잠금
FAIL_WINDOW = 60000           # 실패를 세는 시간 창 (60초)
LOCKOUT_BASE = 30000          # 첫 잠금 30초, 반복하면 2배씩 (최대 16배)
AUTH_GRACE_MS = 60000         # 인증 성공 뒤 이 시간 안의 움직임은 정상 출입
DEBOUNCE_MS = 40              # 버튼 떨림 무시 시간
MSG_MS = 800                  # "DENIED" 같은 짧은 메시지를 보여 주는 시간

# ── 공정 (수위 · 밸브 · 펌프) ──
TANK_CM = 200                 # 탱크 깊이. 센서는 위에 달려 있어서 수위 = 깊이 - 거리
LEVEL_HIGH = 170              # 이 위면 밸브 열고 펌프 끔
LEVEL_LOW = 50                # 이 아래면 밸브 닫고 펌프 켬
LEVEL_HH = 190                # 넘침 경보
LEVEL_LL = 20                 # 고갈 경보
JUMP_CM_PER_S = 30            # 1초에 이만큼 넘게 변하면 이상 (센서 조작 · 누수 의심)
LEVEL_TEL_MS = 30000          # 이 간격으로 LEVEL_TEL 사건(수위 · 밸브 · 펌프)을 서버로 보낸다. 0 = 끔 (CONTROL 은 바뀔 때만이라 관제 수위가 낡았다, 12-10)
JUMP_WINDOW_MS = 10000        # 급변은 첫 건만 바로 기록하고, 이 시간 동안은 묶어서 한 줄
JUMP_RATE_WINDOW_MS = 1000    # 변화율은 이만큼 이상 떨어진 기준값과 비교하고, 짧은 간격도 이 시간으로 나눈다 (12-13, 위 '1초에' 를 글자 그대로 구현).
                              #   직전 샘플(200ms)과 비교하면 초음파가 7cm 만 튀어도 35cm/s 로 계산돼 LEVEL_JUMP 가 났다. 0 = 예전처럼 직전 샘플과 비교
                              #   대가: 1초 안의 30cm 미만 변화는 급변으로 안 본다 (물질수지 · 서버 탐지가 맡는다). C sensor_guard 와 ecu_safety 도 같은 방식
ALARM_DEADBAND = 5            # 경보 해제는 기준에서 이만큼(cm) 되돌아와야 (경계에서 떨림 방지)
# 센서 위조 방어 (3.24): 물리적으로 불가능한 변화는 위조 · 고장으로 보고 펌프를 끈 채 래치한다 (현장 PIN 확인 전까지 유지)
SENSOR_LATCH = True           # False 로 두면 이 방어를 끈다 (Wokwi 슬라이더를 크게 끌 때마다 걸리는 것이 거슬릴 때 - 시연 · 비교용)
JUMP_LATCH_CM = 100           # 30cm/s 를 넘는 변화 중 이만큼(cm) 이상 한 번에 바뀌면 위조로 본다 (탱크 깊이 200cm 의 절반)
LEVEL_FREEZE_MS = 0           # 펌프가 켜져 있는데(밸브 닫힘) 수위가 이 시간 동안 1cm 도 안 오르면 위조(재생) 의심. 0 = 끔
                              #   (Wokwi 에서는 사람이 슬라이더를 고정하므로 켜면 오탐이다. 실제 설비에서는 켜는 것이 맞다)
MOTOR_DROP_C = 40.0           # 인터록 중 모터 온도가 한 샘플(200ms)에 이만큼 넘게 떨어지면 위조 (실제 모터는 이렇게 빨리 식지 않는다. Wokwi 가변저항을 급히 돌리면 20도 정도는 흔하다)
MOTOR_MIN_C = -30.0           # LM35 정상 범위 밖 = 단선 · 단락 · 위조
MOTOR_MAX_C = 150.0
# 펌프 보호 가드 (3.35). 아이디어 출처: Samarth030312/arduino-water-level-control-lab (MIT) - 코드는 가져오지 않고 규칙만 다시 구현. THIRD_PARTY.md 참고.
# 안전 인터록(과열 · 위조 · 센서 오류)은 이 가드와 별개로 항상 우선이다. 가드는 "펌프를 켜는 쪽"만 막고, 끄는 쪽은 막지 않는다.
PUMP_MIN_ON_MS = 0            # 한 번 켜면 최소 이만큼은 유지 (잦은 on/off 로 모터 · 릴레이 마모 방지). 0 = 끔. 인터록 · 넘침 정지는 이 값을 무시한다
PUMP_MIN_OFF_MS = 0           # 한 번 끄면 최소 이만큼 쉰 뒤에 다시 켠다. 0 = 끔
PUMP_MAX_RUN_MS = 0           # 연속 가동 상한. 넘으면 강제로 끄고 PUMP_MIN_OFF_MS 만큼 쉰다. 0 = 끔
PUMP_MAX_STARTS_PER_H = 0     # 최근 1시간 안의 시작 횟수 상한. 넘으면 가장 오래된 시작이 1시간 지날 때까지 켜지 않는다. 0 = 끔
PUMP_DRY_MS = 0               # 건식 운전: 펌프를 켜 뒀는데 이 시간 동안 수위가 1cm 도 안 오르면 정지 (래치 없이 쉬었다 재시도). 0 = 끔
                              #   (LEVEL_FREEZE_MS 는 위조 의심으로 래치하고, 이쪽은 설비 보호용 정지. Wokwi 에서는 사람이 슬라이더를 고정하므로 켜면 오탐)
# 센서 필터 (3.35). 아이디어 출처: 같은 레포(HC-SR04 중앙값 필터) · DaniduZe/Smart-Water-Tank (N회 연속 확인)
LEVEL_MEDIAN_N = 1            # 최근 N개 거리값의 중앙값을 수위로 쓴다 (튀는 에코 한 개를 지운다). 1 = 끔. 급변 감지는 N-1 샘플 늦어진다
ALARM_CONFIRM_N = 1           # HH · LL 경보는 이 횟수만큼 연속으로 기준을 넘어야 울린다 (디바운스). 1 = 끔
PROCESS_MS = 200              # 공정 주기
MOTOR_HOT_C = 70.0            # 인터록: 모터가 이 위면 펌프 강제 정지
MOTOR_RESET_C = 60.0          #   이 아래로 식어야 다시 돌 수 있음 (히스테리시스)

# ── 정수장 센서 (3.36, 시뮬레이션: Wokwi 가변저항이 센서 모듈의 아날로그 출력 0~3.3V 를 대신한다) ──
PLANT_SENSORS = True          # False 면 이 작업을 만들지 않는다
PLANT_MS = 1000               # 읽기 주기 (수질은 천천히 변한다)
ADC_MAX = 4095                # ESP32 12비트
PLANT_AVG_N = 4               # 최근 N번 읽은 값의 평균 (ADC 잡음 제거)
# 채널별 (0V 일 때 값, 3.3V 일 때 값) - 선형 센서 가정. 레지스터 배율은 plant/regmap.py 와 같다 (pH x100 · 탁도 x1000 · 염소 x100)
PH_RANGE = (0.0, 14.0)
TURB_RANGE = (0.0, 5.0)       # NTU
CL_RANGE = (0.0, 5.0)         # mg/L
# 경보 기준은 plant/plant_hmi.py 의 시험용 값과 같다 (법정 기준 아님)
PH_LIMITS = (5.8, 8.5)
TURB_LIMITS = (0.0, 1.0)
CL_LIMITS = (0.1, 4.0)
PLANT_CONFIRM_N = 3           # 경보는 이 횟수 연속으로 기준 밖일 때만 (튀는 값 한 번으로 울리지 않게)
ADC_RAIL_RAW = 15             # 평균이 0 ~ 이 값, 또는 ADC_MAX - 이 값 ~ ADC_MAX 이면 단선 · 단락으로 본다 (센서 모듈의 정상 범위는 레일에 닿지 않는다)
PLANT_JUMP_PER_S = (2.0, 2.0, 2.0)   # (pH, 탁도, 염소) 1초에 이만큼 넘게 변하면 물리적으로 불가능 - 위조 · 접촉 불량 의심 (큰 수조의 수질은 이렇게 빨리 안 변한다)
PLANT_TEL_MS = 30000          # 이 간격으로 PLANT_TEL 사건(pH · 탁도 · 염소 값)을 서버로 보낸다. 0 = 끔 (정수장 에뮬레이터가 이 값을 받아 간다, 3.37)
PLANT_STUCK_MS = 0            # ADC 평균이 이 시간 동안 한 번도 안 변하면 고착 의심. 0 = 끔 (Wokwi 가변저항은 고정되어 있어서 켜면 오탐)
PLANT_SOURCE = "pot"          # "pot" = 가변저항(센서 모듈) ADC · "replay" = 실제 정수장 수질(kwater_table.py, K-water 공공데이터)을 평소 값으로 재생
PLANT_REPLAY_ROW_MS = 30000   # 재생할 때 표 한 행(실제 1시간)을 이 시간 동안 낸다 - 텔레메트리 한 번에 한 시간씩 (194행 = 약 97분 뒤 처음부터)

# ── 설비실 환경 ──
ENV_HOT_C = 40.0
ENV_HUMID_PCT = 85.0
# DHT22 읽기 주기. Wokwi 에서 읽기 한 번이 약 0.3초 동안 모든 작업을 멈춘다 (실측: 2초 주기에서 공정 간격 414~543ms,
# 입력 간격 287~394ms -> 거의 안 읽으면 233~250ms / 61~87ms). C++ 는 이 읽기만 다른 코어로 옮겨 해결했지만
# MicroPython 은 코어를 나눌 수 없어서, 방(온습도)은 천천히 변하는 값이라는 점을 이용해 읽기 주기를 늘려 완화했다.
ENV_READ_MS = 30000
DHT_FAIL_LOG_AFTER = 3        # 연속 실패가 이만큼일 때만 SENSOR_ERR (한두 번은 흔하다)

# ── 사건 전송 ──
NET_IN_LOOP = False           # True = 1단계 구조(전송이 끝날 때까지 부른 쪽이 멈춤). 분리 전 · 후 비교 실험용
FAKE_NET_MS = 2000            # 비밀값이 없을 때의 가짜 전송 시간
NET_BATCH_MAX = 10            # 한 번에 보내는 사건 수 (서버 최대 50 · 본문 8KB)
WIFI_BSSID = bytes((0x42, 0x13, 0x37, 0x55, 0xAA, 0x01))   # Wokwi-GUEST 가상 AP 의 주소 (Wokwi 시뮬레이터에서만 쓴다. 캡처에서 읽은 값). None = 스캔
TLS_ROOTS_MAX = 0              # 신뢰 인증서를 앞에서 이만큼만 올린다 (1 = WE1 만, 0 = 전부). 메모리 부족(X509_ALLOC_FAILED) 실험용. 아래 TLS_ECDSA_ONLY 는 쓰지 않는다
TLS_ECDSA_ONLY = True          # TLS 암호를 ECDSA 로 제한해 서버가 WE1 체인만 주게 하고, 신뢰 인증서도 하나만 올린다 (메모리 절약). False = 전부 올림
TLS_ROOT_FIRST = 0            # 신뢰 인증서를 하나만 올린다: ca_roots 의 이 번호부터 (0 = WE1, 1 = WR1). 12-08: 같은 mbedTLS(MicroPython 1.26 unix)로 터널에 붙으면 WE1 체인이 오고 WE1 하나로 통과.
                              # 체인이 안 맞으면 다음 번호로 바꾼다. None = 위 TLS_ROOTS_MAX 규칙 (둘 다 올리면 Wokwi 에서 X509_ALLOC_FAILED)
NET_WARMUP_MS = 25000         # 실제 전송일 때 제어 작업보다 먼저 서버 연결을 맺는 최대 시간 (TLS 메모리가 넉넉할 때). 0 = 끔. 그동안 펌프는 꺼진 채
NET_BACKOFF_MAX_MS = 30000    # 실패하면 1초 -> 2초 -> ... 30초까지 늘려 다시
NET_KEEPALIVE_MS = 30000      # 사건이 없을 때 이 간격으로 /healthz - 연결을 열어 둠
NET_COLLECT_MS = 300          # 묶음을 만들려고 다음 사건을 기다리는 시간
EVENT_QUEUE_MAX = 20
SOUND_QUEUE_MAX = 8
LOG_MAX = 50                  # 장치에 남기는 사고 기록 수
STAT_EVERY_MS = 10000

# ── 펌웨어 업데이트 (updater.py) ──
FW_CONFIRM_MS = 60000         # 업데이트 뒤 이 시간 동안 멀쩡히 돌면 새 펌웨어를 확인(confirm). 확인 못 한 채 3번 부팅하면 이전 버전으로 되돌린다
