# hal.py - 하드웨어 계층(Hardware Abstraction Layer). 핀을 직접 읽고 쓰는 일은 전부 여기서만 한다.
# MicroPython 전용이다 (machine 모듈이 필요). 판단 로직은 logic.py, 이 파일은 "센서 값 읽기 / 출력 켜기"만.
# 그래서 main.py 는 이 클래스와 같은 메서드를 가진 가짜(시험용)로도 돌릴 수 있다.
import time

import dht
from machine import ADC, I2C, PWM, Pin, time_pulse_us

import config as C
from lcd1602 import Lcd1602


class Servo:
    """서보모터 - 50Hz PWM 의 펄스 폭(0.544~2.4ms)이 각도(0~180도)를 정한다. (Arduino Servo 라이브러리와 같은 범위)"""

    def __init__(self, pin):
        self.pwm = PWM(Pin(pin), freq=50)
        self.angle = None

    def write(self, angle):
        if angle == self.angle:                             # 같은 각도면 다시 쓰지 않는다
            return
        self.angle = angle
        pulse_us = 544 + angle * (2400 - 544) // 180
        self.pwm.duty_u16(pulse_us * 65535 // 20000)        # 주기 20ms 중 펄스 폭의 비율


class RealHal:
    def __init__(self):
        # 입력: 버튼은 내부 풀업이라 눌리면 0 이 읽힌다
        self.buttons_pin = [Pin(p, Pin.IN, Pin.PULL_UP) for p in C.BTN_PINS]
        self.pir_pin = Pin(C.PIN_PIR, Pin.IN)
        self.trig = Pin(C.PIN_TRIG, Pin.OUT, value=0)
        self.echo = Pin(C.PIN_ECHO, Pin.IN)
        self.dht = dht.DHT22(Pin(C.PIN_DHT))
        self.adc = ADC(Pin(C.PIN_LM35))
        self.adc.atten(ADC.ATTN_11DB)                       # 0~3.3V 범위로 읽기
        self.plant_adc = []                                 # 정수장 센서 3종 (pH · 탁도 · 염소), ADC1 핀
        for p in (C.PIN_PH, C.PIN_TURB, C.PIN_CL):
            a = ADC(Pin(p))
            a.atten(ADC.ATTN_11DB)
            self.plant_adc.append(a)
        # 출력
        self.pump_pin = Pin(C.PIN_PUMP, Pin.OUT, value=0)
        self.led_ok_pin = Pin(C.PIN_LED_OK, Pin.OUT, value=0)
        self.led_ng_pin = Pin(C.PIN_LED_NG, Pin.OUT, value=0)
        self.door_servo = Servo(C.PIN_DOOR)
        self.valve_servo = Servo(C.PIN_VALVE)
        self.door_servo.write(0)
        self.valve_servo.write(0)
        self.buzzer = PWM(Pin(C.PIN_BUZZER), freq=1000, duty_u16=0)   # 소리 = 주파수를 정하고 듀티를 켠다
        # LCD (I2C)
        i2c = I2C(0, scl=Pin(C.PIN_SCL), sda=Pin(C.PIN_SDA), freq=400000)
        self.lcd = Lcd1602(i2c, C.LCD_ADDR)
        # 시리얼 콘솔 입력을 기다리지 않고 읽으려고 poll 을 쓴다
        import select
        import sys
        self._poll = select.poll()
        self._poll.register(sys.stdin, select.POLLIN)
        self._stdin = sys.stdin

    # ── 입력 ──
    def buttons(self):
        """눌린 버튼이면 True 인 4개짜리 튜플."""
        return tuple(p.value() == 0 for p in self.buttons_pin)

    def pir(self):
        return self.pir_pin.value() == 1

    def distance_cm(self):
        """초음파 거리(cm). 응답이 없으면 -1. 소리가 왕복하는 시간(us)을 58 로 나누면 cm 다."""
        self.trig.value(0)
        time.sleep_us(2)
        self.trig.value(1)
        time.sleep_us(10)
        self.trig.value(0)
        us = time_pulse_us(self.echo, 1, 30000)             # echo 핀이 HIGH 인 시간 (30ms 넘으면 포기)
        return -1 if us < 0 else us // 58

    def plant_raw(self):
        """pH · 탁도 · 염소의 ADC 원시값(0~4095) 3개. 한 번에 8번 읽어 평균한다."""
        return tuple(sum(a.read() for _ in range(8)) // 8 for a in self.plant_adc)

    def motor_c(self):
        """펌프 모터 온도(도). LM35 는 1도당 10mV. read_uv 는 ESP32 가 보정한 마이크로볼트."""
        try:
            mv = self.adc.read_uv() / 1000
        except AttributeError:                              # 오래된 MicroPython: 보정 안 된 0~4095 값으로 근사
            mv = self.adc.read() * 3300 / 4095
        return mv / 10.0

    def dht_read(self):
        """(온도, 습도). 읽기 실패하면 OSError 가 난다."""
        self.dht.measure()
        return self.dht.temperature(), self.dht.humidity()

    def console_read(self):
        """시리얼로 들어온 글자를 기다리지 않고 읽는다 (없으면 빈 문자열)."""
        out = ""
        while self._poll.poll(0):
            out += self._stdin.read(1)
        return out

    # ── 출력 ──
    def door(self, is_open):
        self.door_servo.write(90 if is_open else 0)

    def valve(self, is_open):
        self.valve_servo.write(90 if is_open else 0)

    def pump(self, on):
        self.pump_pin.value(1 if on else 0)

    def led_ok(self, on):
        self.led_ok_pin.value(1 if on else 0)

    def led_ng(self, on):
        self.led_ng_pin.value(1 if on else 0)

    def tone(self, freq):
        self.buzzer.freq(freq)
        self.buzzer.duty_u16(32768)

    def no_tone(self):
        self.buzzer.duty_u16(0)

    def lcd_line(self, row, text):
        self.lcd.line(row, text)

    def heap_free(self):
        import gc
        return gc.mem_free()
