# =====================================================================
# 무인 배수지 원격감시 장치 (RTU) - MicroPython 버전 (ESP32, Wokwi)
# 임베디드프로그래밍(아두이노) 기말 대체 과제
#
# 수업에서 배운 부품을 한 장치에 묶었다.
#   버튼+LCD(4·12주차) · LED(2주차) · 부저(5주차) · 서보(8주차)
#   LM35 아날로그 입력(9주차) · 시리얼(10주차) · DHT 온습도(11주차) · 초음파(13주차)
# 동작: 버튼 4개로 PIN 을 눌러 출입문을 열고, 수위에 따라 밸브·펌프를 자동 제어한다.
# =====================================================================
from machine import Pin, PWM, ADC, I2C, time_pulse_us   # 하드웨어 제어 모듈
import dht                                                # DHT 온습도 센서
import time                                               # 시간 · 지연

# ---------------------------------------------------------------------
# 1. 핀 번호 (diagram.json 의 배선과 같아야 한다)
# ---------------------------------------------------------------------
BTN_PINS  = (13, 12, 14, 27)   # 버튼 1~4 : 한쪽은 GND, 내부 풀업 사용
PIN_DOOR  = 18                 # 출입문 서보
PIN_VALVE = 23                 # 유출 밸브 서보
PIN_PUMP  = 32                 # 유입 펌프 (파란 LED)
PIN_BUZ   = 19                 # 부저
PIN_TRIG  = 5                  # 초음파 TRIG
PIN_ECHO  = 17                 # 초음파 ECHO
PIN_PIR   = 33                 # 인체 감지 (침입)
PIN_DHT   = 16                 # 온습도
PIN_LM35  = 34                 # 모터 온도 (Wokwi 에서는 가변저항)
PIN_LED_OK, PIN_LED_NG = 25, 26  # 초록(허용) · 빨강(거부)

# ---------------------------------------------------------------------
# 2. 설정값 (바꿔 보며 실험하는 곳)
# ---------------------------------------------------------------------
PASSWORD   = (1, 2, 3, 4)  # 운전원 PIN (버튼 번호 4개)
FAIL_LIMIT = 5             # 연속 틀리면 잠금
LOCK_MS    = 30000         # 잠금 시간(ms)
DOOR_MS    = 5000          # 문이 열려 있는 시간(ms)
TANK_CM    = 200           # 탱크 깊이. 센서는 위에 있어 수위 = 깊이 - 거리
LEVEL_HIGH = 170           # 이 위면 밸브 열고 펌프 끔
LEVEL_LOW  = 50            # 이 아래면 밸브 닫고 펌프 켬
LEVEL_HH   = 190           # 넘침 경보
LEVEL_LL   = 20            # 고갈 경보
TEMP_HOT   = 40            # 설비실 과열(°C)
HUMID_HI   = 85            # 결로·침수 의심(%)
MOTOR_TRIP = 70            # 펌프 모터 과열 -> 펌프 강제 정지(인터록)
MOTOR_OK   = 60            # 이 밑으로 내려와야 인터록 해제 (히스테리시스)

# ---------------------------------------------------------------------
# 3. 장치 준비 (부품마다 객체 하나)
# ---------------------------------------------------------------------
buttons = [Pin(p, Pin.IN, Pin.PULL_UP) for p in BTN_PINS]  # 누르면 0
led_ok, led_ng = Pin(PIN_LED_OK, Pin.OUT), Pin(PIN_LED_NG, Pin.OUT)
pump   = Pin(PIN_PUMP, Pin.OUT)
buzzer = Pin(PIN_BUZ, Pin.OUT)
trig, echo = Pin(PIN_TRIG, Pin.OUT), Pin(PIN_ECHO, Pin.IN)
pir    = Pin(PIN_PIR, Pin.IN)
sensor = dht.DHT22(Pin(PIN_DHT))

adc = ADC(Pin(PIN_LM35))
adc.atten(ADC.ATTN_11DB)          # 0~3.3V 범위로 읽기

door  = PWM(Pin(PIN_DOOR),  freq=50)   # 서보는 50Hz PWM
valve = PWM(Pin(PIN_VALVE), freq=50)

def servo(pwm, angle):
    """서보를 angle(0~180도)로 돌린다. 펄스 폭 0.5ms~2.5ms, 주기 20ms."""
    pulse_us = 500 + angle * 2000 // 180
    pwm.duty_u16(pulse_us * 65535 // 20000)

# ---------------------------------------------------------------------
# 4. LCD 1602 (I2C 백팩 PCF8574, 주소 0x27) - 4비트 모드로 직접 구동
# ---------------------------------------------------------------------
i2c = I2C(0, sda=Pin(21), scl=Pin(22), freq=100000)
LCD_ADDR, BACKLIGHT = 0x27, 0x08

def lcd_write4(nibble, rs):
    """4비트를 보내고 E 핀을 켰다 꺼서 LCD 가 읽게 한다."""
    data = (nibble << 4) | BACKLIGHT | rs
    i2c.writeto(LCD_ADDR, bytes([data | 0x04]))   # E=1
    i2c.writeto(LCD_ADDR, bytes([data & ~0x04]))  # E=0 (이때 래치)

def lcd_send(byte, rs=0):
    lcd_write4(byte >> 4, rs)      # 상위 4비트
    lcd_write4(byte & 0x0F, rs)    # 하위 4비트

def lcd_init():
    time.sleep_ms(50)
    for _ in range(3):             # 4비트 모드로 들어가는 초기화 순서
        lcd_write4(0x03, 0)
        time.sleep_ms(5)
    lcd_write4(0x02, 0)
    for cmd in (0x28, 0x0C, 0x06, 0x01):   # 2줄·표시 켬·자동 증가·화면 지움
        lcd_send(cmd)
        time.sleep_ms(2)

def lcd_show(line1, line2=""):
    """두 줄(각 16자)을 표시한다."""
    for row, text in enumerate((line1, line2)):
        lcd_send(0x80 | (0x40 * row))          # 커서를 줄 맨 앞으로
        for ch in "{:<16}".format(text)[:16]:  # 16자로 맞춤(남는 칸은 공백)
            lcd_send(ord(ch), 1)

# ---------------------------------------------------------------------
# 5. 센서 읽기
# ---------------------------------------------------------------------
def read_distance_cm():
    """초음파: TRIG 에 10us 펄스 -> ECHO 가 HIGH 인 시간으로 거리 계산."""
    trig.value(0)
    time.sleep_us(2)
    trig.value(1)
    time.sleep_us(10)
    trig.value(0)
    t = time_pulse_us(echo, 1, 30000)   # 최대 30ms 기다림
    if t < 0:
        return None                     # 반사 없음 = 측정 실패
    return t * 0.0343 / 2               # 음속 0.0343cm/us, 왕복이라 /2

def read_motor_temp():
    """LM35 는 1°C 당 10mV. read_uv()=마이크로볼트 -> mV -> °C."""
    return adc.read_uv() / 1000 / 10

# ---------------------------------------------------------------------
# 6. 사건 기록 (시리얼 = 10주차)
# ---------------------------------------------------------------------
events = []
def log(kind, detail=""):
    line = "{:>8} ms | {} {}".format(time.ticks_ms(), kind, detail)
    print(line)                 # 시리얼 모니터에 출력
    events.append(line)
    if len(events) > 50:        # 메모리가 작으니 최근 50건만 보관
        events.pop(0)

def beep(ms):
    buzzer.value(1)
    time.sleep_ms(ms)
    buzzer.value(0)

# ---------------------------------------------------------------------
# 7. 출입통제: PIN 입력 / 틀리면 잠금
# ---------------------------------------------------------------------
entered = []          # 지금까지 누른 버튼
fails = 0             # 연속 실패 횟수
locked_until = 0      # 이 시각까지 입력 무시
door_open_until = 0   # 이 시각에 문을 닫는다 (0 = 닫힘)

def check_buttons():
    """버튼을 누르는 순간 한 번만 인식하고 PIN 을 모아 판정한다."""
    global entered, fails, locked_until, door_open_until
    for i, b in enumerate(buttons):
        if b.value() != 0:
            continue                             # 안 눌림
        time.sleep_ms(30)                        # 채터링(떨림) 무시
        if b.value() != 0:
            continue
        while b.value() == 0:                    # 뗄 때까지 기다림
            time.sleep_ms(10)
        if time.ticks_diff(locked_until, time.ticks_ms()) > 0:
            log("LOCKED_PRESS")                  # 잠금 중 입력은 무시
            beep(50)
            return
        entered.append(i + 1)
        beep(20)
        if len(entered) < len(PASSWORD):
            return                               # 아직 4자리 안 됨
        if tuple(entered) == PASSWORD:           # 맞음
            fails = 0
            servo(door, 90)                      # 문 열기
            door_open_until = time.ticks_add(time.ticks_ms(), DOOR_MS)
            led_ok.value(1)
            log("ACCESS_OK")
        else:                                    # 틀림
            fails += 1
            led_ng.value(1)
            log("ACCESS_FAIL", "count=%d" % fails)
            beep(300)
            if fails >= FAIL_LIMIT:              # 5회 틀림 -> 잠금
                locked_until = time.ticks_add(time.ticks_ms(), LOCK_MS)
                fails = 0
                log("DOOR_LOCKED", "%ds" % (LOCK_MS // 1000))
        entered = []
        return

# ---------------------------------------------------------------------
# 8. 공정 제어: 수위 -> 밸브·펌프 / 경보 / 모터 과열 인터록
# ---------------------------------------------------------------------
state = {"alarm": None, "interlock": False, "valve_open": False}

def control_process(level, motor):
    """수위에 따라 밸브·펌프를 자동 제어한다. 경보는 상태가 바뀔 때만 기록."""
    # 모터 인터록: 70°C 넘으면 정지, 60°C 아래로 내려와야 해제
    if motor >= MOTOR_TRIP and not state["interlock"]:
        state["interlock"] = True
        log("INTERLOCK", "motor=%.0fC" % motor)
    elif motor <= MOTOR_OK and state["interlock"]:
        state["interlock"] = False
        log("INTERLOCK_CLEAR")

    if level >= LEVEL_HIGH:            # 너무 높음: 밸브 열고 펌프 끔
        state["valve_open"] = True
        want_pump = False
    elif level <= LEVEL_LOW:           # 너무 낮음: 밸브 닫고 펌프 켬
        state["valve_open"] = False
        want_pump = True
    else:                              # 그 사이는 현재 상태 유지(히스테리시스)
        want_pump = bool(pump.value())
    servo(valve, 90 if state["valve_open"] else 0)
    pump.value(1 if (want_pump and not state["interlock"]) else 0)

    alarm = None
    if level >= LEVEL_HH:
        alarm = "OVERFLOW"
    elif level <= LEVEL_LL:
        alarm = "DRY"
    if alarm != state["alarm"]:        # 바뀔 때만 기록 -> 로그 폭주 방지
        state["alarm"] = alarm
        if alarm:
            log("ALARM_" + alarm, "level=%dcm" % level)

# ---------------------------------------------------------------------
# 9. 메인 루프: 버튼은 빠르게, 센서는 주기마다 (millis 방식, delay 로 멈추지 않음)
# ---------------------------------------------------------------------
lcd_init()
servo(door, 0)
servo(valve, 0)
lcd_show("RTU boot", "ready")
log("BOOT")

t_level = t_env = t_lcd = last_pir = 0
temp = humid = 0
level = 100
while True:
    now = time.ticks_ms()
    door_closed = (door_open_until == 0)
    check_buttons()                                    # 매 바퀴(수 ms)

    # 문 닫기: 열린 시간이 지나면
    if door_open_until and time.ticks_diff(now, door_open_until) >= 0:
        servo(door, 0)
        led_ok.value(0)
        door_open_until = 0
        log("DOOR_CLOSE")

    # 침입: 문이 닫힌 상태에서 움직임 감지 (5초에 한 번만 기록)
    if pir.value() and door_closed and time.ticks_diff(now, last_pir) > 5000:
        last_pir = now
        log("INTRUSION")
        beep(500)

    # 수위·모터 온도: 0.2초마다
    if time.ticks_diff(now, t_level) >= 200:
        t_level = now
        d = read_distance_cm()
        if d is None:
            log("SENSOR_ERR", "ultrasonic")
        else:
            level = max(0, TANK_CM - d)
            control_process(level, read_motor_temp())

    # 온습도: DHT 는 2초 이상 간격이 필요
    if time.ticks_diff(now, t_env) >= 2500:
        t_env = now
        try:
            sensor.measure()
            temp, humid = sensor.temperature(), sensor.humidity()
            if temp >= TEMP_HOT:
                log("ENV_HOT", "%.1fC" % temp)
            if humid >= HUMID_HI:
                log("ENV_HUMID", "%d%%" % humid)
        except OSError:
            log("SENSOR_ERR", "dht")

    # LCD: 0.5초마다 갱신 (V=밸브 O/C, P=펌프 0/1, I=인터록)
    if time.ticks_diff(now, t_lcd) >= 500:
        t_lcd = now
        pump_txt = "I" if state["interlock"] else str(pump.value())
        lcd_show("Lv%3dcm V%s P%s" % (level, "O" if state["valve_open"] else "C", pump_txt),
                 "%2dC %2d%% %s" % (temp, humid, state["alarm"] or "OK"))
        led_ng.value(0)                                # 거부 LED 는 한 번 보여주고 끔
    time.sleep_ms(5)
