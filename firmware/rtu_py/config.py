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
JUMP_WINDOW_MS = 10000        # 급변은 첫 건만 바로 기록하고, 이 시간 동안은 묶어서 한 줄
ALARM_DEADBAND = 5            # 경보 해제는 기준에서 이만큼(cm) 되돌아와야 (경계에서 떨림 방지)
PROCESS_MS = 200              # 공정 주기
MOTOR_HOT_C = 70.0            # 인터록: 모터가 이 위면 펌프 강제 정지
MOTOR_RESET_C = 60.0          #   이 아래로 식어야 다시 돌 수 있음 (히스테리시스)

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
NET_BACKOFF_MAX_MS = 30000    # 실패하면 1초 -> 2초 -> ... 30초까지 늘려 다시
NET_KEEPALIVE_MS = 30000      # 사건이 없을 때 이 간격으로 /healthz - 연결을 열어 둠
NET_COLLECT_MS = 300          # 묶음을 만들려고 다음 사건을 기다리는 시간
EVENT_QUEUE_MAX = 20
SOUND_QUEUE_MAX = 8
LOG_MAX = 50                  # 장치에 남기는 사고 기록 수
STAT_EVERY_MS = 10000
