// 무인 배수지 원격감시 장치(RTU) — 2단계: FreeRTOS 작업 분리 (Wokwi · ESP32)
//
//  출입통제  버튼 4개 PIN · 레이트 리밋 잠금(60초 5회 → 30초, 반복 시 2배) · 출입문 서보
//            PIR 침입 감지 — 인증 없이 움직임이 있으면 INTRUSION
//  공정      초음파 = 수위계 (탱크 깊이 200cm) · 서보 = 유출 밸브 · 파란 LED = 유입 펌프
//            자동 제어: 수위 170cm 넘으면 밸브 열고 펌프 끔 / 50cm 아래면 밸브 닫고 펌프 켬
//            경보: 190cm 넘음(넘침 위험) · 20cm 아래(고갈) · 1초에 30cm 넘게 변함(센서 조작 · 누수 의심)
//  사건 기록 메모리 + 시리얼 한 줄 JSON (3단계에서 서버로 전송 · 서명)
//
// 왜 FreeRTOS 로 나누나: 3단계에서 사건을 서버로 보내면 통신(1~3초) 동안 loop() 하나짜리 구조는
// 버튼 · 침입 감지 · **수위 제어까지 멈춘다** — 물이 넘쳐도 밸브를 못 연다. 그래서:
//
//   process 우선순위 4  수위 측정 · 밸브 · 펌프 · 공정 경보 · 모터 과열 인터록(LM35 70°C)   ← 제일 중요 (안전)
//   input   우선순위 3  버튼 · 출입 상태 · LCD 1줄
//   sound   우선순위 3  부저
//   sensor  우선순위 2  PIR 침입 감지
//   env     우선순위 1  설비실 온습도(DHT: 40°C↑ 과열 · 85%↑ 결로/침수) — **코어 0** (읽는 동안 인터럽트를 막아서)
//   net     우선순위 1  사건 전송 — secrets.h 가 있으면 실제 전송(Wi-Fi · NTP · HMAC 서명 · HTTPS), 없으면 2초 가짜 전송
//   console 우선순위 1  시리얼 명령(log · stat) · 10초마다 STAT
//
// 측정: process · input 작업이 한 바퀴 도는 간격의 최댓값을 10초마다 STAT 으로 출력.
//   NET_IN_LOOP 0 (기본) : 전송은 net 작업이 함                          → 간격 수십 ms 이하
//   NET_IN_LOOP 1        : 사건을 만든 작업이 직접 전송함 (1단계 구조) → 간격 ≈ 2000ms

#include <Wire.h>
#include <LiquidCrystal_I2C.h>
#include <ESP32Servo.h>
#include <DHT.h>                           // Adafruit DHT sensor library (수업 11주차 온습도 센서)

// Wokwi 에는 DHT22 만 있다 — 실물 DHT11 이면 DHT11 로 바꾼다 (배선 · 코드는 같음)
#ifndef DHT_TYPE
#define DHT_TYPE DHT22
#endif

#ifndef NET_IN_LOOP
#define NET_IN_LOOP 0
#endif

// 시리얼 프레임 형식 (수업 10주차): 기본 8N1 = 데이터 8비트 · 패리티 없음 · 정지 1비트.
// 1 이면 8E1(짝수 패리티) - 받는 쪽(PC 시리얼 모니터)도 8E1 이어야 글자가 깨지지 않는다(Arduino IDE 모니터는 8N1 고정이라 기본은 0).
// 패리티는 1비트 · 3비트처럼 홀수 개 오류만 잡고 2비트 오류는 다른 글자로 조용히 받아들인다(tools/serial_frame.py 전수 시험).
// 서버로 가는 사건의 무결성은 패리티가 아니라 HMAC 서명이 지킨다 (개발문서 제출본 3.6 · 3.11).
#ifndef SERIAL_PARITY_EVEN
#define SERIAL_PARITY_EVEN 0
#endif

// 1 이면 수위 · 모터 판단(제어 · 급변 · 위조 의심 래치 · 모터 인터락)을 embedded-security 의 C 센서 가드(sensor_guard.c)가 한다.
// 이 판단은 MicroPython 제출본(firmware/rtu_py/logic.py)과 같은 규칙이고, Python 과 같은 답을 내는지 공통 벡터로 검증한다 (docs/개발문서_필드버스.md).
// 0 이면 예전의 인라인 로직(아래 #else 쪽)을 그대로 쓴다 - 문제가 생기면 이 한 줄만 0 으로.
// 달라지는 동작(1 일 때): 수위 급변(100cm 이상) · 모터 센서 범위 밖/급냉이면 SENSOR_SUSPECT 로 펌프를 끈 채 래치, 조작반 PIN 이 맞아야 풀린다 (예전 C++ 에는 기록만 있었다).
#ifndef USE_ECU_CORE
#define USE_ECU_CORE 1
#endif

// 1 이면 정수장 센서 3종(pH · 탁도 · 염소)을 가변저항 대신 실제 정수장 수질 표(kwater_table.h, K-water 공공데이터)로 재생한다 (2026-12-17).
// 표 값을 ADC 원시값으로 되돌려 같은 판정(단선 · 단락 · 불가능한 변화 · 경보)과 PLANT_TEL 을 거친다 - MicroPython 의 PLANT_SOURCE = "replay" 와 같다.
// 이 값이 '평소 값' 이고, 공격(위조 사건 · 센서 조작)은 이 위에서 벗어난 값으로 보여 서버의 기준선 탐지(PLANT_BASELINE_DEVIATION)가 잡는다.
#ifndef PLANT_SOURCE_REPLAY
#define PLANT_SOURCE_REPLAY 0
#endif
#if PLANT_SOURCE_REPLAY
#include "kwater_table.h"
const uint32_t PLANT_REPLAY_ROW_MS = 30000;            // 표 한 행(실제 1시간)을 30초 동안 - 텔레메트리 한 번에 한 시간씩 (파이썬과 같은 값)
#endif

// 진단용: 1 이면 서버 인증서 확인을 끔(setInsecure). TLS 가 느린 원인이 인증서 체인 확인인지 가르는 한 번짜리 시험.
// 끝나면 반드시 0 으로 — 확인을 끄면 가짜 서버에 사건을 보내도 모른다 (서명 · 일련번호는 그대로라 위조 · 재전송은 막힘)
#ifndef NET_TLS_INSECURE_TEST
#define NET_TLS_INSECURE_TEST 0
#endif

// 3단계: secrets.h(provision.py 가 만듦 · git 에 안 올라감)가 있으면 서버로 실제 전송.
// 없으면 2초 가짜 전송 — 비밀값 없이도 2단계 실험은 그대로 돈다. NET_IN_LOOP 1 비교 모드도 가짜 전송을 쓴다
// (제어 작업 스택 3~4KB 로는 TLS 가 안 돌아서 — 대신 실제 전송 시간을 STAT net_last_ms 로 재서 2초와 비교).
#if __has_include("secrets.h") && !NET_IN_LOOP
#define NET_REAL 1
#include "secrets.h"
#include "ca_roots.h"
#include <WiFi.h>
#include <WiFiClientSecure.h>
#include <HTTPClient.h>
#include <time.h>
#include "mbedtls/md.h"
#else
#define NET_REAL 0
#endif

// ── 핀 ───────────────────────────────────────────────
const int BTN_PINS[4] = {13, 12, 14, 27};  // 조작반 버튼 1~4 (다른 쪽 GND, 내부 풀업)
const int PIN_DOOR    = 18;                // 출입문 서보
const int PIN_VALVE   = 23;                // 유출 밸브 서보
const int PIN_PUMP    = 32;                // 유입 펌프 (파란 LED)
const int PIN_BUZZER  = 19;
const int PIN_TRIG    = 5;                 // 수위계 (초음파)
const int PIN_ECHO    = 17;
const int PIN_PIR     = 33;                // 침입 감지
const int PIN_DHT     = 16;                // 설비실 온습도 (DHT)
const int PIN_LM35    = 34;                // 펌프 모터 온도 (LM35 · Wokwi 에선 가변저항). ADC1 핀 — ADC2 는 Wi-Fi 와 충돌
const int PIN_LED_OK  = 25;
const int PIN_LED_NG  = 26;

// ── 출입통제 설정 ────────────────────────────────────
const char PASSWORD[5]       = "2413";
const int  PW_LEN            = 4;
const uint32_t OPEN_MS       = 5000;
const int  FAIL_LIMIT        = 5;
const uint32_t FAIL_WINDOW   = 60000;
const uint32_t LOCKOUT_BASE  = 30000;
const uint32_t AUTH_GRACE_MS = 60000;      // 인증 성공 뒤 이 시간 안의 움직임은 정상 출입
const uint32_t DEBOUNCE_MS   = 40;
const uint32_t MSG_MS        = 800;

// ── 공정 설정 ────────────────────────────────────────
const int TANK_CM       = 200;             // 탱크 깊이 (센서는 위에 달려 있음: 수위 = 깊이 - 거리)
const int LEVEL_HIGH    = 170;             // 이 위면 밸브 열고 펌프 끔
const int LEVEL_LOW     = 50;              // 이 아래면 밸브 닫고 펌프 켬
const int LEVEL_HH      = 190;             // 넘침 경보
const int LEVEL_LL      = 20;              // 고갈 경보
const int JUMP_CM_PER_S = 30;              // 1초에 이만큼 넘게 변하면 이상
const uint32_t LEVEL_TEL_MS = 30000;       // 이 간격으로 LEVEL_TEL(수위 · 밸브 · 펌프)을 보낸다. 0 = 끔 (CONTROL 은 바뀔 때만이라 관제 수위가 낡았다, 12-10)
const uint32_t JUMP_WINDOW_MS = 10000;     // 급변은 첫 건만 바로, 이 시간 동안은 묶어서 한 줄
const int ALARM_DEADBAND = 5;              // 경보 해제는 기준에서 이만큼(cm) 되돌아와야
const uint32_t PROCESS_MS = 200;
const float MOTOR_HOT_C   = 70.0;          // 인터록: 펌프 모터가 이 위면 펌프 강제 정지
const float MOTOR_RESET_C = 60.0;          //   이 아래로 식어야 다시 돌 수 있음 (히스테리시스)
// 센서 위조 · 고장 의심 (USE_ECU_CORE 1 일 때만 쓰임) - 값은 firmware/rtu_py/config.py 와 같다
const int   JUMP_LATCH_CM = 100;           // 급변 중 이만큼(cm) 이상 한 번에 바뀌면 위조로 보고 래치 (탱크 깊이의 절반)
const float MOTOR_MIN_C   = -30.0;         // LM35 정상 범위 밖 = 단선 · 단락 · 위조
const float MOTOR_MAX_C   = 150.0;
const float MOTOR_DROP_C  = 40.0;          // 인터록 중 한 샘플(200ms)에 이만큼 넘게 식으면 위조

// ── 설비실 환경 설정 ─────────────────────────────────
const float ENV_HOT_C      = 40.0;         // 이 위면 설비(펌프 · 제어반) 과열 위험
const float ENV_HUMID_PCT  = 85.0;         // 이 위면 결로 · 침수 의심
const uint32_t ENV_READ_MS = 2000;         // DHT22 는 2초, DHT11 은 1초에 한 번까지

const uint32_t FAKE_NET_MS   = 2000;
const int      NET_BATCH_MAX = 10;         // 한 번에 보내는 사건 수 (서버 최대 50 · 본문 8KB)
const uint32_t NET_BACKOFF_MAX_MS = 30000; // 실패하면 1초 → 2초 → … 30초까지 늘려 다시
const uint32_t NET_KEEPALIVE_MS   = 30000; // 사건이 없을 때 이 간격으로 /healthz — TLS 연결을 열어 둠
const uint32_t STAT_EVERY_MS = 10000;

LiquidCrystal_I2C lcd(0x27, 16, 2);
Servo door, valve;
DHT dht(PIN_DHT, DHT_TYPE);

// ── 작업 사이 통로 ───────────────────────────────────
struct Event { uint32_t ms; char type[16]; char detail[32]; };   // type 은 15자까지 (SENSOR_SUSPECT 14자가 잘리지 않게 12 -> 16)
struct Sound { uint16_t freq; uint16_t ms; uint8_t count; };

QueueHandle_t eventQ, soundQ;
SemaphoreHandle_t lcdMutex, logMutex;
TaskHandle_t hProcess, hInput, hSound, hSensor, hNet, hConsole, hEnv, hPlant;
volatile float plantVal[3] = {NAN, NAN, NAN};   // 정수장 센서 값 (plantTask 가 쓰고 STAT · 콘솔이 읽음). 믿을 수 없으면 NAN

volatile uint32_t lastAuthAt = 0;          // input 이 쓰고 sensor 가 읽음 (0 = 아직 없음)
volatile bool     doorOpen   = false;
volatile uint32_t gapInputUs = 0, gapProcessUs = 0;
volatile uint32_t netSent    = 0;         // 서버가 받은 사건 수 (가짜 전송이면 보낸 횟수)
volatile uint32_t netFail    = 0;          // 실패한 전송 시도 수
volatile uint32_t netLastMs  = 0;          // 마지막 전송에 걸린 시간 (TLS 연결 포함)
volatile int      netLastStatus = 0;       // 마지막 HTTP 상태 (음수 = 연결 실패)
#if NET_REAL
extern volatile uint32_t netConnNew, netPings;
#define NET_CONN_NEW netConnNew
#define NET_PINGS netPings
#else
#define NET_CONN_NEW 0
#define NET_PINGS 0
#endif
volatile int      levelNow   = -1;
volatile float    tempNow    = NAN, humNow = NAN, motorNow = NAN;

// ── 사고 기록 ────────────────────────────────────────
const int LOG_MAX = 50;
Event logBuf[LOG_MAX];
int logCount = 0, logHead = 0;

// 주의: Arduino 는 함수 선언을 파일 맨 위에 자동으로 만들어 넣는다 — 그래서 함수 인자에 이 파일의 struct(Event 등)를
// 쓰면 'does not name a type' 오류가 난다. 인자에는 기본 타입만 쓰고, 기본값 인자(= 1)도 쓰지 않는다.
void fakeNetworkSend() {                   // 3단계: 서버로 HTTP POST (서명 포함) — 그때 보낼 사건을 큐에서 꺼내 넘긴다
  vTaskDelay(pdMS_TO_TICKS(FAKE_NET_MS));
  netSent = netSent + 1;                   // net 작업만 씀 (volatile 에 ++ 는 경고)
}

void logEvent(const char* type, const char* detail) {
  Event e;
  e.ms = millis();
  strlcpy(e.type, type, sizeof(e.type));
  strlcpy(e.detail, detail, sizeof(e.detail));

  xSemaphoreTake(logMutex, portMAX_DELAY);
  logBuf[logHead] = e;
  logHead = (logHead + 1) % LOG_MAX;
  if (logCount < LOG_MAX) logCount++;
  Serial.printf("EVENT {\"t\":%lu,\"type\":\"%s\",\"detail\":\"%s\"}\n",
                (unsigned long)(e.ms / 1000), e.type, e.detail);
  xSemaphoreGive(logMutex);

#if NET_IN_LOOP
  fakeNetworkSend();                       // 1단계 구조: 부른 작업이 전송 끝날 때까지 멈춤
#else
  if (xQueueSend(eventQ, &e, 0) != pdTRUE) {   // 큐가 차면 기다리지 않음 (제어가 우선)
    xSemaphoreTake(logMutex, portMAX_DELAY);
    Serial.println("WARN 사건 큐가 가득 참 — 전송 못 한 사건은 기록에만 남음");
    xSemaphoreGive(logMutex);
  }
#endif
}

// 사고 기록(링 버퍼)을 시리얼에 출력 — 콘솔 명령 `log`. 가장 오래된 것부터 T+분:초 순서로.
// 기록은 다른 작업도 쓰므로 뮤텍스(logMutex)를 잡고 읽는다.
void printLog() {
  xSemaphoreTake(logMutex, portMAX_DELAY);
  Serial.printf("=== 사고 기록 %d건 ===\n", logCount);
  int start = (logHead - logCount + LOG_MAX) % LOG_MAX;
  for (int i = 0; i < logCount; i++) {
    const Event& e = logBuf[(start + i) % LOG_MAX];
    Serial.printf("T+%02lu:%02lu  %-10s %s\n", (unsigned long)(e.ms / 60000),
                  (unsigned long)((e.ms / 1000) % 60), e.type, e.detail);
  }
  xSemaphoreGive(logMutex);
}

// 작업별 측정값을 한 줄(STAT)로 출력 — 10초마다 · 콘솔 명령 `stat`. gap = 작업이 한 바퀴 도는 간격의 최댓값(읽고 0 으로 되돌림).
// 이 값이 작아야 통신 중에도 제어 · 입력이 멈추지 않았다는 증거다 (FreeRTOS 분리 전 · 후 비교에 쓴 값).
void printStat() {
  uint32_t gi = gapInputUs, gp = gapProcessUs;
  gapInputUs = 0; gapProcessUs = 0;
  xSemaphoreTake(logMutex, portMAX_DELAY);
  // stack_free_B = 그 작업이 지금까지 가장 깊이 썼을 때 남은 바이트 (0 에 가까우면 넘칠 위험)
  Serial.printf("STAT mode=%s gap_max_ms process=%.1f input=%.1f level_cm=%d motor_c=%.1f room_c=%.1f room_hum_pct=%.1f"
                " stack_free_B process=%u input=%u sound=%u sensor=%u net=%u console=%u env=%u"
                " heap_free_B=%u net=%s net_sent=%u net_fail=%u net_last_ms=%u net_status=%d net_queue=%u net_conn_new=%u net_ping=%u ph=%.2f ntu=%.3f cl=%.2f\n",
                NET_IN_LOOP ? "net_in_loop" : "tasks", gp / 1000.0, gi / 1000.0, levelNow, motorNow, tempNow, humNow,
                (unsigned)uxTaskGetStackHighWaterMark(hProcess), (unsigned)uxTaskGetStackHighWaterMark(hInput),
                (unsigned)uxTaskGetStackHighWaterMark(hSound), (unsigned)uxTaskGetStackHighWaterMark(hSensor),
                (unsigned)uxTaskGetStackHighWaterMark(hNet), (unsigned)uxTaskGetStackHighWaterMark(hConsole), (unsigned)uxTaskGetStackHighWaterMark(hEnv),
                (unsigned)ESP.getFreeHeap(), NET_REAL ? "real" : "fake", (unsigned)netSent, (unsigned)netFail,
                (unsigned)netLastMs, netLastStatus, (unsigned)uxQueueMessagesWaiting(eventQ),
                (unsigned)NET_CONN_NEW, (unsigned)NET_PINGS,
                (float)plantVal[0], (float)plantVal[1], (float)plantVal[2]);
  xSemaphoreGive(logMutex);
}

// ── LCD (1줄 = 출입 · 2줄 = 공정) · 소리 ─────────────
void showLine(int row, const char* text) {
  char pad[17];
  snprintf(pad, sizeof(pad), "%-16s", text);   // 남은 칸은 공백으로 지움
  xSemaphoreTake(lcdMutex, portMAX_DELAY);
  lcd.setCursor(0, row);
  lcd.print(pad);
  xSemaphoreGive(lcdMutex);
}

// 부저 요청을 큐에 넣고 바로 돌아온다 — 호출한 작업이 소리가 끝나길 기다리지 않게 (실제 소리는 soundTask 가 낸다).
void sound(uint16_t freq, uint16_t ms, uint8_t count) {
  Sound s = {freq, ms, count};
  xQueueSend(soundQ, &s, 0);
}

// sound 작업: 큐에서 요청을 하나씩 꺼내 freq Hz 를 ms 동안 count 번 울린다. 요청이 없으면 잠들어 CPU 를 쓰지 않는다.
void soundTask(void*) {
  Sound s;
  for (;;) {
    if (xQueueReceive(soundQ, &s, portMAX_DELAY) == pdTRUE) {
      for (int i = 0; i < s.count; i++) {
        tone(PIN_BUZZER, s.freq, s.ms);
        vTaskDelay(pdMS_TO_TICKS(s.ms + 50));
      }
    }
  }
}

// 이번 바퀴와 지난 바퀴 사이 시간(µs)을 재서 최댓값을 갱신 — 작업 간격 측정용.
void trackGap(volatile uint32_t& maxGap, int64_t& last) {
  int64_t t = esp_timer_get_time();
  uint32_t gap = (uint32_t)(t - last);
  if (gap > maxGap) maxGap = gap;
  last = t;
}

// ── process 작업: 수위 · 밸브 · 펌프 ─────────────────
long readDistanceCm() {
  digitalWrite(PIN_TRIG, LOW);  delayMicroseconds(2);
  digitalWrite(PIN_TRIG, HIGH); delayMicroseconds(10);
  digitalWrite(PIN_TRIG, LOW);
  long us = pulseIn(PIN_ECHO, HIGH, 30000);
  return us == 0 ? -1 : us / 58;
}

// LM35: 1°C 당 10mV. analogReadMilliVolts 는 ESP32 가 보정한 mV (우노라면 analogRead()*5.0/1024*100)
float readMotorTempC() {
  return analogReadMilliVolts(PIN_LM35) / 10.0;
}

#if USE_ECU_CORE
#include "sensor_guard.h"                  // embedded-security 의 C 센서 가드 (firmware/rtu/ 에 복사본, 원본과 같은지 시험이 확인)
static sg_t guardSg;                       // processTask 만 만진다 (다른 작업은 아래 플래그로 요청)
static volatile bool ackRequested = false; // inputTask: 조작반 PIN 이 맞았다 -> processTask 가 위조 의심 래치를 푼다
static bool ecuReady = false;
static void ecuEvent(void*, const char* type, const char* detail) {
  logEvent(type, detail);                  // 사건 기록 (서버 전송 포함)
  if (!strcmp(type, "SENSOR_SUSPECT")) sound(2200, 250, 4);
  else if (!strcmp(type, "INTERLOCK") && strstr(detail, "forced off")) sound(1500, 400, 3);
}
#endif

// process 작업 (우선순위 4, 가장 중요): 수위 측정 → 밸브 · 펌프 자동 제어 → 경보 · 급변 감지 → 모터 과열 인터록 → LCD 2줄.
// 통신이 느려도 이 작업은 멈추지 않는다 (vTaskDelayUntil 로 일정한 주기를 지킴).
void processTask(void*) {
  bool valveOpen = false, pumpOn = false;
  bool interlock = false;                  // 모터 과열로 펌프 강제 정지 중
  bool hhActive = false, llActive = false, sensorErr = false;
  int lastLevel = -1;
  uint32_t lastLevelAt = 0;
  uint32_t jumpWindowStart = 0;            // 급변 묶음: 첫 급변은 바로, 이후 JUMP_WINDOW_MS 동안은 세기만
  int jumpCount = 0, jumpMaxRate = 0;
  char lastLine[17] = "";                  // LCD 2줄 — 바뀔 때만 쓴다
  int64_t lastIter = esp_timer_get_time();
  TickType_t lastWake = xTaskGetTickCount();
  char d[32];
  uint32_t levelTelAt = 0;                 // LEVEL_TEL 을 마지막으로 보낸 시각
  bool levelTelSent = false;
#if USE_ECU_CORE
  {
    sg_config_t cfg;
    sg_config_default(&cfg);
    cfg.tank_cm = TANK_CM;  cfg.level_high = LEVEL_HIGH;  cfg.level_low = LEVEL_LOW;  cfg.level_hh = LEVEL_HH;
    cfg.jump_cm_per_s = JUMP_CM_PER_S;  cfg.jump_window_ms = (int64_t)JUMP_WINDOW_MS;  cfg.jump_latch_cm = JUMP_LATCH_CM;
    cfg.sensor_latch = 1;  cfg.level_freeze_ms = 0;  cfg.level_median_n = 1;     // 수위 고정 검사 · 중앙값 필터는 예전 C++ 에도 없었다 (끔)
    cfg.motor_min_c = MOTOR_MIN_C;  cfg.motor_max_c = MOTOR_MAX_C;  cfg.motor_drop_c = MOTOR_DROP_C;
    cfg.motor_hot_c = MOTOR_HOT_C;  cfg.motor_reset_c = MOTOR_RESET_C;
    ecuReady = (sg_init(&guardSg, &cfg, ecuEvent, nullptr) == ECU_OK);
    if (!ecuReady) logEvent("ECU_INIT_ERR", "sensor guard init failed");   // 판단 로직을 못 쓰면 펌프를 끈 채로 둔다 (아래)
  }
#endif

  for (;;) {
    trackGap(gapProcessUs, lastIter);
    uint32_t now = millis();
    long dist = readDistanceCm();

#if USE_ECU_CORE
    if (!ecuReady) {
      digitalWrite(PIN_PUMP, LOW);         // 안전 쪽으로: 판단 로직이 없으면 펌프를 켜지 않는다
    } else {
      if (ackRequested) {                  // 조작반 PIN 이 맞았다 - 센서 위조 의심 래치를 푼다 (값이 계속 위조면 다시 걸린다)
        ackRequested = false;
        sg_operator_ack(&guardSg);
      }
      float motor = readMotorTempC();
      bool wasErr = guardSg.sensor_err;
      sg_step(&guardSg, esp_timer_get_time() / 1000, (double)dist, (double)motor);
      sensorErr = guardSg.sensor_err;
      if (sensorErr) {
        if (!wasErr) {                     // 들어갈 때 한 번
          showLine(1, "LEVEL SENSOR ERR");
          lastLine[0] = '\0';
        }
        digitalWrite(PIN_PUMP, LOW);       // 수위를 모르면 펌프를 끈다 (sg_step 이 SENSOR_ERR 를 기록했다)
      } else {
        int level = guardSg.level_now;
        levelNow = level;
        motorNow = motor;
        valveOpen = guardSg.valve_open;
        pumpOn = guardSg.pump_on;
        interlock = guardSg.interlock;
        valve.write(guardSg.valve_cmd ? 90 : 0);
        digitalWrite(PIN_PUMP, guardSg.pump_cmd ? HIGH : LOW);

        // 공정 경보 (HH/LL) - 예전과 같다
        if (level >= LEVEL_HH && !hhActive) {
          snprintf(d, sizeof(d), "HH %dcm overflow risk", level);
          logEvent("ALARM", d);
          sound(1800, 300, 2);
          hhActive = true;
        } else if (hhActive && level < LEVEL_HH - ALARM_DEADBAND) {
          hhActive = false;
        }
        if (level <= LEVEL_LL && !llActive) {
          snprintf(d, sizeof(d), "LL %dcm tank low", level);
          logEvent("ALARM", d);
          sound(500, 300, 2);
          llActive = true;
        } else if (llActive && level > LEVEL_LL + ALARM_DEADBAND) {
          llActive = false;
        }

        // 수위 주기 보고 (12-10, 아래 #else 판 · Python logic.py 와 같은 형식) - CONTROL 은 바뀔 때만이라 관제 수위가 낡았다
        if (LEVEL_TEL_MS && (!levelTelSent || now - levelTelAt >= LEVEL_TEL_MS)) {
          levelTelAt = now; levelTelSent = true;
          snprintf(d, sizeof(d), "L%d valve %s pump %s", level, valveOpen ? "open" : "shut", pumpOn ? "on" : "off");
          logEvent("LEVEL_TEL", d);
        }

        // LCD 2줄 - SU = 센서 위조 의심(래치), IL = 인터록으로 정지
        char l2[17];
        snprintf(l2, sizeof(l2), "L%3d V%s P%s", level, valveOpen ? "OPN" : "SHT",
                 guardSg.suspect != SG_SUSPECT_NONE ? "SU" : (interlock ? "IL" : (pumpOn ? "ON" : "OF")));
        if (strcmp(l2, lastLine) != 0) {
          showLine(1, l2);
          strlcpy(lastLine, l2, sizeof(lastLine));
        }
      }
    }
#else
    if (dist < 0) {
      if (!sensorErr) {                    // 들어갈 때 한 번
        logEvent("SENSOR_ERR", "level sensor no echo");
        showLine(1, "LEVEL SENSOR ERR");
        lastLine[0] = '\0';                // 회복하면 2줄을 다시 쓰게
      }
      sensorErr = true;
      digitalWrite(PIN_PUMP, LOW);         // 안전 쪽으로: 수위를 모르면 펌프를 끈다 (넘침 방지)
    } else {
      sensorErr = false;
      int level = constrain(TANK_CM - (int)dist, 0, TANK_CM);
      levelNow = level;

      // 변화 속도 — 물리적으로 불가능하게 빠르면 센서 조작 · 누수 의심.
      // Wokwi 실측: 슬라이더를 끌면 몇 초에 급변 수십 건 → 전송 큐(20칸)가 차서 다른 사건까지 못 보냈다.
      // 그래서 첫 급변만 바로 기록하고, 이후 10초는 세기만 하다가 묶어서 한 줄 (경보 묶음 · throttle)
      if (lastLevel >= 0 && now > lastLevelAt) {
        int rate = abs(level - lastLevel) * 1000 / (int)(now - lastLevelAt);
        if (rate > JUMP_CM_PER_S) {
          if (jumpWindowStart == 0) {
            snprintf(d, sizeof(d), "%d->%dcm %dcm/s", lastLevel, level, rate);
            logEvent("LEVEL_JUMP", d);
            jumpWindowStart = now; jumpCount = 0; jumpMaxRate = 0;
          } else {
            jumpCount++;
            if (rate > jumpMaxRate) jumpMaxRate = rate;
          }
        }
      }
      if (jumpWindowStart && now - jumpWindowStart >= JUMP_WINDOW_MS) {
        if (jumpCount > 0) {
          snprintf(d, sizeof(d), "+%d in 10s max %dcm/s", jumpCount, jumpMaxRate);
          logEvent("LEVEL_JUMP", d);
        }
        jumpWindowStart = 0;
      }
      lastLevel = level; lastLevelAt = now;

      // 자동 제어 (히스테리시스: HIGH 와 LOW 사이에서는 지금 상태 유지)
      if (level >= LEVEL_HIGH && (!valveOpen || pumpOn)) {
        valveOpen = true; pumpOn = false;
        snprintf(d, sizeof(d), "L%d valve open pump off", level);
        logEvent("CONTROL", d);
      } else if (level <= LEVEL_LOW && (valveOpen || !pumpOn)) {
        valveOpen = false; pumpOn = true;
        snprintf(d, sizeof(d), "L%d valve shut pump on", level);
        logEvent("CONTROL", d);
      }
      // 수위 주기 보고 (Python 판 logic.py 와 같은 형식)
      if (LEVEL_TEL_MS && (!levelTelSent || now - levelTelAt >= LEVEL_TEL_MS)) {
        levelTelAt = now; levelTelSent = true;
        snprintf(d, sizeof(d), "L%d valve %s pump %s", level, valveOpen ? "open" : "shut", pumpOn ? "on" : "off");
        logEvent("LEVEL_TEL", d);
      }
      // 인터록: 모터가 뜨거우면 제어 판단과 상관없이 펌프를 끈다 (식을 때까지)
      float motor = readMotorTempC();
      motorNow = motor;
      if (!interlock && motor >= MOTOR_HOT_C) {
        interlock = true;
        snprintf(d, sizeof(d), "motor %.0fC pump forced off", motor);
        logEvent("INTERLOCK", d);
        sound(1500, 400, 3);
      } else if (interlock && motor <= MOTOR_RESET_C) {
        interlock = false;
        snprintf(d, sizeof(d), "motor %.0fC pump allowed", motor);
        logEvent("INTERLOCK", d);
      }

      valve.write(valveOpen ? 90 : 0);
      digitalWrite(PIN_PUMP, (pumpOn && !interlock) ? HIGH : LOW);

      // 공정 경보 — 들어갈 때 한 번, ALARM_DEADBAND 만큼 되돌아와야 해제
      // (Wokwi 실측: 190cm 언저리에서 HH 가 190 · 193 … 거듭 울렸다 — 경계에서 떨림)
      if (level >= LEVEL_HH && !hhActive) {
        snprintf(d, sizeof(d), "HH %dcm overflow risk", level);
        logEvent("ALARM", d);
        sound(1800, 300, 2);
        hhActive = true;
      } else if (hhActive && level < LEVEL_HH - ALARM_DEADBAND) {
        hhActive = false;
      }
      if (level <= LEVEL_LL && !llActive) {
        snprintf(d, sizeof(d), "LL %dcm tank low", level);
        logEvent("ALARM", d);
        sound(500, 300, 2);
        llActive = true;
      } else if (llActive && level > LEVEL_LL + ALARM_DEADBAND) {
        llActive = false;
      }

      // LCD 는 I2C 라 느리다 — 0.2초마다 다시 쓰면 공정 작업 주기가 늘고(실측 256ms) 입력 작업이 LCD 를 기다린다
      char l2[17];
      snprintf(l2, sizeof(l2), "L%3d V%s P%s", level, valveOpen ? "OPN" : "SHT",
               interlock ? "IL" : (pumpOn ? "ON" : "OF"));       // IL = 인터록으로 정지
      if (strcmp(l2, lastLine) != 0) {
        showLine(1, l2);
        strlcpy(lastLine, l2, sizeof(lastLine));
      }
    }
#endif  // USE_ECU_CORE
    // 고정 주기: vTaskDelay(200) 은 "일한 뒤 200ms 쉼"이라 주기 = 200 + 일한 시간 (Wokwi 실측 256~261ms).
    // vTaskDelayUntil 은 "지난번 깨어난 때부터 200ms" — 일이 200ms 안에 끝나면 주기가 정확히 200ms
    vTaskDelayUntil(&lastWake, pdMS_TO_TICKS(PROCESS_MS));
  }
}

// ── input 작업: 조작반 PIN · 출입문 ──────────────────
enum State { LOCKED, OPEN, LOCKOUT };
State state = LOCKED;
uint32_t stateUntil = 0, msgUntil = 0;
char input[PW_LEN + 1] = "";
int inputLen = 0;
uint32_t failTimes[FAIL_LIMIT];
int failIdx = 0, failCount = 0, lockoutCount = 0;

// LCD 1줄에 입력한 PIN 자릿수만큼 * 를 보여 준다 (PIN 값 자체는 화면에 안 보임).
void showInput() {
  char stars[PW_LEN + 1];
  for (int i = 0; i < PW_LEN; i++) stars[i] = (i < inputLen) ? '*' : '_';   // PIN 은 화면에 안 보이게
  stars[PW_LEN] = '\0';
  char l1[17];
  snprintf(l1, sizeof(l1), "PIN %s", stars);
  showLine(0, l1);
}

bool checkPassword() {                     // 끝까지 비교 (응답 시간으로 자릿수 추측 방지)
  int diff = 0;
  for (int i = 0; i < PW_LEN; i++) diff |= (input[i] ^ PASSWORD[i]);
  return diff == 0;
}

// 최근 FAIL_WINDOW(60초) 안의 PIN 실패 횟수 — 오래된 실패는 세지 않는다.
int recentFailures(uint32_t now) {
  int n = 0;
  for (int i = 0; i < failCount; i++)
    if (now - failTimes[i] <= FAIL_WINDOW) n++;
  return n;
}

// PIN 이 틀렸을 때: 실패 시각을 원형 버퍼(FAIL_LIMIT 칸)에 적고 FAIL 사건을 기록한다.
// 60초 안에 FAIL_LIMIT(5)번이면 LOCKOUT 으로 전환 — 잠금 시간은 LOCKOUT_BASE 에서 시작해 반복할 때마다 2배(최대 16배).
void onWrongPassword(uint32_t now) {
  failTimes[failIdx] = now;
  failIdx = (failIdx + 1) % FAIL_LIMIT;
  if (failCount < FAIL_LIMIT) failCount++;
  int n = recentFailures(now);
  char d[32];
  snprintf(d, sizeof(d), "%d/%d in 60s", n, FAIL_LIMIT);
  logEvent("FAIL", d);
  digitalWrite(PIN_LED_NG, HIGH);

  if (n >= FAIL_LIMIT) {
    uint32_t dur = LOCKOUT_BASE << min(lockoutCount, 4);
    lockoutCount++;
    state = LOCKOUT;
    stateUntil = now + dur;
    failCount = 0; failIdx = 0;
    snprintf(d, sizeof(d), "#%d %lus", lockoutCount, (unsigned long)(dur / 1000));
    logEvent("LOCKOUT", d);
    sound(1000, 150, 3);
  } else {
    sound(300, 300, 1);
    char l1[17];
    snprintf(l1, sizeof(l1), "DENIED %d/%d", n, FAIL_LIMIT);
    showLine(0, l1);
    msgUntil = now + MSG_MS;
  }
}

// 버튼 하나가 눌렸을 때: 잠금 중이면 무시하고 KEY_LOCKED 로 기록, 열림 중이면 무시.
// 아니면 숫자를 PIN 버퍼에 쌓고, PW_LEN 자리가 차면 checkPassword 로 판정한다 (맞으면 문 열림, 틀리면 onWrongPassword).
void onKey(int key, uint32_t now) {
  if (state == LOCKOUT) { logEvent("KEY_LOCKED", "input during lockout"); sound(200, 80, 1); return; }
  if (state == OPEN) return;
  if (msgUntil) { msgUntil = 0; digitalWrite(PIN_LED_NG, LOW); }

  sound(1500, 30, 1);
  input[inputLen++] = '0' + key;
  input[inputLen] = '\0';
  showInput();
  if (inputLen < PW_LEN) return;

  if (checkPassword()) {
    state = OPEN;
    stateUntil = now + OPEN_MS;
    failCount = 0; failIdx = 0;
    lastAuthAt = now;
    doorOpen = true;
    logEvent("OPEN", "pin ok");
#if USE_ECU_CORE
    ackRequested = true;                   // 조작반 PIN 이 맞으면 센서 위조 의심 래치도 푼다 (현장 운전원 확인) - processTask 가 처리
#endif
    door.write(90);
    digitalWrite(PIN_LED_OK, HIGH);
    sound(2000, 100, 1);
    showLine(0, "DOOR OPEN");
  } else {
    onWrongPassword(now);
  }
  inputLen = 0; input[0] = '\0';
}

// input 작업 (우선순위 3): 버튼 4개를 읽어 디바운스(DEBOUNCE_MS 안의 떨림은 무시)한 뒤 onKey 로 넘긴다.
// 출입 상태와 LCD 1줄도 이 작업이 맡는다.
void inputTask(void*) {
  bool btnLast[4] = {HIGH, HIGH, HIGH, HIGH};
  uint32_t btnChanged[4] = {0, 0, 0, 0};
  uint32_t lastDraw = 0;
  int64_t lastIter = esp_timer_get_time();
  showInput();

  for (;;) {
    trackGap(gapInputUs, lastIter);
    uint32_t now = millis();

    for (int i = 0; i < 4; i++) {
      bool v = digitalRead(BTN_PINS[i]);
      if (v != btnLast[i] && now - btnChanged[i] > DEBOUNCE_MS) {
        btnChanged[i] = now;
        btnLast[i] = v;
        if (v == LOW) onKey(i + 1, now);
      }
    }

    if (msgUntil && now >= msgUntil) {
      msgUntil = 0;
      digitalWrite(PIN_LED_NG, LOW);
      showInput();
    }
    if (state == OPEN && now >= stateUntil) {
      state = LOCKED;
      doorOpen = false;
      door.write(0);
      digitalWrite(PIN_LED_OK, LOW);
      logEvent("CLOSE", "auto lock");
      showInput();
    }
    if (state == LOCKOUT) {
      if (now >= stateUntil) {
        state = LOCKED;
        digitalWrite(PIN_LED_NG, LOW);
        logEvent("UNLOCK", "lockout ended");
        showInput();
      } else if (now - lastDraw > 1000) {
        lastDraw = now;
        char l1[17];
        snprintf(l1, sizeof(l1), "LOCKED %lus", (unsigned long)((stateUntil - now) / 1000 + 1));
        showLine(0, l1);
      }
    }
    vTaskDelay(pdMS_TO_TICKS(5));
  }
}

// ── env 작업 (코어 0): 설비실 온습도 ─────────────────
// DHT 는 마이크로초 단위 타이밍으로 읽어서, 읽는 동안 라이브러리가 인터럽트를 막는다. 처음에는 sensor 작업(코어 1)에서
// 읽었더니 Wokwi 실측에서 ① 읽기가 8초마다 실패하고 ② 같은 코어의 공정 작업이 최대 0.41초(원래 0.2초 주기),
// 입력 작업이 0.16초(원래 0.005초) 멈췄다. 그래서 제어 작업이 없는 코어 0 의 따로 작업으로 옮겼다.
// 3단계 Wi-Fi 도 코어 0 에서 돌아서, 그때 다시 잰다.
const int DHT_FAIL_LOG_AFTER = 3;          // 연속 실패가 이만큼일 때만 SENSOR_ERR (한두 번은 흔하다)

void checkEnvironment() {
  float t = dht.readTemperature();
  float h = dht.readHumidity();
  static int fails = 0;
  static bool errActive = false, hotActive = false, humidActive = false;
  char d[32];
  if (isnan(t) || isnan(h)) {
    fails++;
    if (fails == DHT_FAIL_LOG_AFTER) {
      snprintf(d, sizeof(d), "dht %d reads failed", fails);
      logEvent("SENSOR_ERR", d);
      errActive = true;
    }
    return;
  }
  if (errActive) logEvent("SENSOR_OK", "dht recovered");
  fails = 0;
  errActive = false;
  tempNow = t; humNow = h;
  bool hot = t >= ENV_HOT_C, humid = h >= ENV_HUMID_PCT;
  if (hot && !hotActive)     { snprintf(d, sizeof(d), "room %.1fC overheat", t); logEvent("ENV_HOT", d);   sound(1200, 200, 2); }
  if (humid && !humidActive) { snprintf(d, sizeof(d), "room %.0f%% humid", h);    logEvent("ENV_HUMID", d); sound(900, 200, 2); }
  hotActive = hot; humidActive = humid;
}

// env 작업 (코어 0): ENV_READ_MS 마다 설비실 온습도(DHT)를 읽어 과열 · 결로를 판정한다 (checkEnvironment).
// DHT 는 읽는 동안 인터럽트를 막으므로, 제어 작업이 멈추지 않게 다른 코어에 둔다.
void envTask(void*) {
  for (;;) {
    checkEnvironment();
    vTaskDelay(pdMS_TO_TICKS(ENV_READ_MS));
  }
}

// ── sensor 작업: PIR 침입 감지 ───────────────────────
void sensorTask(void*) {
  bool lastMotion = false;
  for (;;) {
    bool motion = digitalRead(PIN_PIR) == HIGH;
    if (motion && !lastMotion) {           // 움직임이 새로 시작될 때 한 번 판단
      uint32_t now = millis(), auth = lastAuthAt;
      bool authorized = doorOpen || (auth != 0 && now - auth <= AUTH_GRACE_MS);
      if (authorized) {
        logEvent("MOTION", "after pin auth");
      } else {
        logEvent("INTRUSION", "motion without pin auth");
        sound(2500, 200, 5);
      }
    }
    lastMotion = motion;
    vTaskDelay(pdMS_TO_TICKS(100));
  }
}

// ── net 작업: 사건 전송 ──────────────────────────────
#if NET_REAL
// 서버 계약 (server/app/security.py):
//   POST {SERVER_URL}/api/v1/sites/{SITE_ID}/events   본문 {"events":[{"t","type","detail"}, ...]}
//   Authorization: Bearer 토큰 · X-Timestamp: 유닉스 초 · X-Seq: 계속 커지는 번호
//   X-Signature: hex(HMAC_SHA256(비밀, "ts\nseq\n" + 본문))
// 비밀값은 서명에만 쓰고 보내지 않는다. 서버는 시각 ±300초 · 이미 받은 번호 이하를 거부한다(다시 보내기 공격 차단).
Event netBatch[NET_BATCH_MAX];
int netBatchN = 0;
uint64_t netSeq = 0;                       // 첫 시각 맞춤 때 유닉스 초 × 1000 에서 시작 → 재부팅해도 커진다
char netBody[2048];

void netLog(const char* msg) {
  xSemaphoreTake(logMutex, portMAX_DELAY);
  Serial.println(msg);
  xSemaphoreGive(logMutex);
}

// Wi-Fi 연결 + NTP 시각 맞춤 (서명 시각이 맞아야 서버가 받는다). 둘 다 되면 true
bool netWifiStarted = false;
int  netWifiFails    = 0;

// Wi-Fi 연결을 보장한다 — 연결 시작은 처음 한 번만 하고 최대 20초 기다린다. 못 붙으면 false 를 돌려주고,
// 호출한 netTask 가 잠시 쉬었다 다시 시도한다.
bool netEnsure() {
  if (WiFi.status() != WL_CONNECTED) {
    if (!netWifiStarted) {                 // begin 은 한 번만 — 다시 부르면 진행 중이던 연결이 처음부터 다시 시작됨
      WiFi.mode(WIFI_STA);
      WiFi.setAutoReconnect(true);
      if (strcmp(WIFI_SSID, "Wokwi-GUEST") == 0) WiFi.begin(WIFI_SSID, WIFI_PASS, 6);   // Wokwi 는 채널 6 지정이 빠름
      else WiFi.begin(WIFI_SSID, WIFI_PASS);
      netWifiStarted = true;
    }
    for (int i = 0; i < 200 && WiFi.status() != WL_CONNECTED; i++) vTaskDelay(pdMS_TO_TICKS(100));   // 최대 20초
    if (WiFi.status() != WL_CONNECTED) {
      char f[80];
      netWifiFails++;
      snprintf(f, sizeof(f), "NET wifi 연결 실패 status=%d (%d회 연속) — 다시 시도", (int)WiFi.status(), netWifiFails);
      netLog(f);
      if (netWifiFails >= 3) { WiFi.disconnect(); netWifiStarted = false; netWifiFails = 0; }   // 3번 실패하면 처음부터
      return false;
    }
    netWifiFails = 0;
    char m[64];
    snprintf(m, sizeof(m), "NET wifi 연결 ip=%s", WiFi.localIP().toString().c_str());
    netLog(m);
    configTime(0, 0, "pool.ntp.org", "time.google.com");
  }
  for (int i = 0; i < 100 && time(nullptr) < 1700000000; i++) vTaskDelay(pdMS_TO_TICKS(100));
  if (time(nullptr) < 1700000000) { netLog("NET 시각 맞춤(NTP) 실패 — 다시 시도"); return false; }
  if (netSeq == 0) netSeq = (uint64_t)time(nullptr) * 1000ULL;
  return true;
}

// JSON 문자열 안에 넣을 수 있게 " \ 제어문자를 바꾼다
size_t jsonPut(char* out, size_t cap, size_t pos, const char* s) {
  for (; *s && pos + 7 < cap; s++) {
    unsigned char c = (unsigned char)*s;
    if (c == '"' || c == '\\') { out[pos++] = '\\'; out[pos++] = c; }
    else if (c < 0x20) pos += snprintf(out + pos, cap - pos, "\\u%04x", c);
    else out[pos++] = c;
  }
  out[pos] = 0;
  return pos;
}

// netBatch → netBody. 사건 시각은 유닉스 초로 바꿔 보낸다 (지금 시각 - 지난 시간)
size_t netBuildBody() {
  uint32_t nowMs = millis();
  time_t nowS = time(nullptr);
  size_t pos = snprintf(netBody, sizeof(netBody), "{\"events\":[");
  for (int i = 0; i < netBatchN && pos + 128 < sizeof(netBody); i++) {
    long t = (long)(nowS - (time_t)((nowMs - netBatch[i].ms) / 1000));
    pos += snprintf(netBody + pos, sizeof(netBody) - pos, "%s{\"t\":%ld,\"type\":\"", i ? "," : "", t);
    pos = jsonPut(netBody, sizeof(netBody), pos, netBatch[i].type);
    pos += snprintf(netBody + pos, sizeof(netBody) - pos, "\",\"detail\":\"");
    pos = jsonPut(netBody, sizeof(netBody), pos, netBatch[i].detail);
    pos += snprintf(netBody + pos, sizeof(netBody) - pos, "\"}");
  }
  pos += snprintf(netBody + pos, sizeof(netBody) - pos, "]}");
  return pos;
}

// HMAC-SHA256(DEVICE_SECRET, prefix + body) 를 16진 문자열 64자로 만든다. 서버가 본문 · 시각 · 일련번호가
// 중간에 안 바뀌었는지 확인하는 서명이다 (prefix 는 '시각, 줄바꿈, 일련번호, 줄바꿈' 순서의 문자열 - 서버 security.py 와 같은 규칙).
void hmacHex(const char* prefix, const char* body, size_t bodyLen, char* outHex) {
  uint8_t mac[32];
  mbedtls_md_context_t ctx;
  mbedtls_md_init(&ctx);
  mbedtls_md_setup(&ctx, mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), 1);
  mbedtls_md_hmac_starts(&ctx, (const unsigned char*)DEVICE_SECRET, strlen(DEVICE_SECRET));
  mbedtls_md_hmac_update(&ctx, (const unsigned char*)prefix, strlen(prefix));
  mbedtls_md_hmac_update(&ctx, (const unsigned char*)body, bodyLen);
  mbedtls_md_hmac_finish(&ctx, mac);
  mbedtls_md_free(&ctx);
  for (int i = 0; i < 32; i++) sprintf(outHex + i * 2, "%02x", mac[i]);
  outHex[64] = 0;
}

// 연결 재사용: TLS 핸드셰이크는 Wokwi 에서 11~12초 (Cloudflare 가 약 17초에 끊음 — 한계에 걸침).
// 그래서 한 번 맺은 연결을 계속 쓴다 (HTTP keep-alive). 사건이 없을 때는 NET_KEEPALIVE_MS 마다 /healthz 로
// 연결을 살려 둔다 — 서버 쪽에서는 "장치가 살아 있다"는 신호도 된다. 끊겨 있으면 버리고 새로 맺는다.
WiFiClientSecure netSec;
WiFiClient netPlain;
HTTPClient netHttp;
bool netClientReady = false;
bool netTls = false;
String netBase;                            // https://호스트 (끝의 / · 앞뒤 공백 정리)
volatile uint32_t netConnNew = 0;          // 새로 맺은 연결 수 (재사용이 되면 거의 안 늘어남)
volatile uint32_t netPings   = 0;          // 연결 유지 요청 성공 수

void netSetupClient() {
  if (netClientReady) return;
  netBase = String(SERVER_URL);
  netBase.trim();                          // 붙여 넣다 들어간 앞뒤 공백 (" https://…" 이면 begin 이 바로 실패: -100)
  while (netBase.endsWith("/")) netBase.remove(netBase.length() - 1);
  netTls = netBase.startsWith("https://");
  if (netTls) {
#if NET_TLS_INSECURE_TEST
    netSec.setInsecure();                  // 진단용 (위 설명) — 제출 · 시연 코드에서는 0
#else
    netSec.setCACert(CA_ROOTS);            // 신뢰 목록(중간 인증서 WE1 + 루트)으로 서버 인증서 확인
#endif
    netSec.setHandshakeTimeout(30);        // 초 — 시뮬레이터(Wokwi)에서는 TLS 계산이 느림
  }
  netHttp.setReuse(true);                  // 응답 뒤에도 연결을 닫지 않음
  netHttp.setConnectTimeout(20000);        // TCP 연결 + TLS 핸드셰이크까지
  netHttp.setTimeout(15000);
  netClientReady = true;
}

// 서버와의 연결(TLS 또는 평문)이 지금 열려 있는가.
bool netConnected() {
  return netTls ? netSec.connected() : netPlain.connected();
}

// 연결을 닫는다 — 오류 뒤에 반쯤 깨진 연결을 다시 쓰지 않게.
void netDropConnection() {
  netHttp.end();
  if (netTls) netSec.stop(); else netPlain.stop();
}

// 요청 한 번. body 가 nullptr 이면 GET. 돌려주는 값 = HTTP 상태 (음수 = 연결 실패)
int netRequest(const char* path, const char* body, size_t len, const char* ts, const char* seq, const char* sig) {
  netSetupClient();
  bool fresh = !netConnected();            // 열린 연결이 없으면 이번에 새로 맺는다 (느림)
  String url = netBase + path;
  bool ok = netTls ? netHttp.begin(netSec, url) : netHttp.begin(netPlain, url);
  if (!ok) {                               // 주소 형식 오류 — 연결도 안 해 봄. secrets.h 의 SERVER_URL 확인
    netLog("NET 주소 형식 오류 — secrets.h 의 SERVER_URL 이 https://… 로 시작하는지 확인");
    return -100;
  }
  netHttp.setUserAgent("reservoir-rtu/3");
  int st;
  if (body) {
    netHttp.addHeader("Content-Type", "application/json");
    netHttp.addHeader("Authorization", String("Bearer ") + DEVICE_TOKEN);
    netHttp.addHeader("X-Timestamp", ts);
    netHttp.addHeader("X-Seq", seq);
    netHttp.addHeader("X-Signature", sig);
    st = netHttp.POST((uint8_t*)body, len);
  } else {
    st = netHttp.GET();
  }
  if (st < 0) {                            // 연결 실패 원인을 시리얼에 — HTTPClient 오류 + TLS(mbedTLS) 오류
    char e[100], m[200];
    e[0] = 0;
    int tlsErr = netTls ? netSec.lastError(e, sizeof(e)) : 0;
    snprintf(m, sizeof(m), "NET 연결 오류 %s http=%s tls=%d %s heap=%u", fresh ? "(새 연결)" : "(재사용 연결)",
             HTTPClient::errorToString(st).c_str(), tlsErr, e, (unsigned)ESP.getFreeHeap());
    netLog(m);
    netDropConnection();                   // 다음에는 새로 맺는다
    return st;
  }
  if (fresh) netConnNew = netConnNew + 1;
  netHttp.getString();                     // 응답 본문을 다 읽어야 같은 연결로 다음 요청 가능
  netHttp.end();                           // setReuse(true) 라 연결은 열어 둠
  return st;
}

// netBatch 를 한 번 보낸다. 돌려주는 값 = HTTP 상태 (음수 = 연결 실패)
int netSendBatch() {
  size_t len = netBuildBody();
  unsigned long long seq = ++netSeq;       // 다시 보낼 때도 새 번호 · 새 시각 · 새 서명
  long ts = (long)time(nullptr);
  char prefix[48], sig[65], tsS[24], seqS[24];
  snprintf(prefix, sizeof(prefix), "%ld\n%llu\n", ts, seq);
  hmacHex(prefix, netBody, len, sig);
  snprintf(tsS, sizeof(tsS), "%ld", ts);
  snprintf(seqS, sizeof(seqS), "%llu", seq);
  String path = String("/api/v1/sites/") + SITE_ID + "/events";
  uint32_t t0 = millis();
  int st = netRequest(path.c_str(), netBody, len, tsS, seqS, sig);
  netLastMs = millis() - t0;
  netLastStatus = st;
  return st;
}

// 연결 유지 — 사건이 없을 때만. 실패하면 연결을 버리고 조용히 넘어감 (다음 사건 때 새로 맺음)
void netKeepAlive() {
  if (!netClientReady || !netConnected() || WiFi.status() != WL_CONNECTED) return;
  int st = netRequest("/healthz", nullptr, 0, nullptr, nullptr, nullptr);
  if (st == 200) netPings = netPings + 1;
}

// net 작업 (실제 전송): 사건을 큐에서 모아(최대 NET_BATCH_MAX 건, 0.3초 안) 서명해서 서버로 보낸다.
// 사건이 없으면 NET_KEEPALIVE_MS 마다 연결 유지 요청을 보내고, 실패하면 대기 시간(backoff)을 늘려 다시 시도한다.
void netTask(void*) {
  uint32_t backoff = 1000;
  char m[128];
  for (;;) {
    if (netBatchN == 0) {                  // 사건을 기다리다 NET_KEEPALIVE_MS 동안 없으면 연결 유지 요청
      if (xQueueReceive(eventQ, &netBatch[0], pdMS_TO_TICKS(NET_KEEPALIVE_MS)) != pdTRUE) {
        netKeepAlive();
        continue;
      }
      netBatchN = 1;
    }
    while (netBatchN < NET_BATCH_MAX && xQueueReceive(eventQ, &netBatch[netBatchN], pdMS_TO_TICKS(300)) == pdTRUE) netBatchN++;
    if (!netEnsure()) {
      netFail = netFail + 1;
      vTaskDelay(pdMS_TO_TICKS(backoff));
      backoff = min(backoff * 2, NET_BACKOFF_MAX_MS);
      continue;
    }

    uint32_t connBefore = netConnNew;
    int st = netSendBatch();
    if (st == 200) {
      if (NET_TLS_INSECURE_TEST) netLog("NET 경고: 인증서 확인 꺼짐(NET_TLS_INSECURE_TEST 1) — 진단 끝나면 0 으로");
      netSent = netSent + netBatchN;
      snprintf(m, sizeof(m), "NET 보냄 %d건 status=200 %ums (%s)", netBatchN, (unsigned)netLastMs,
               netConnNew != connBefore ? "새 연결" : "연결 재사용");
      netLog(m);
      netBatchN = 0;
      backoff = 1000;
    } else if (st == 400 || st == 403 || st == 409 || st == 413) {
      // 다시 보내도 안 되는 거절 (본문 · 사이트 · 번호) — 버리고 기록. 사건은 장치 log 에 남아 있다
      netFail = netFail + 1;
      snprintf(m, sizeof(m), "NET 거절 status=%d — 이 묶음 %d건 버림 (장치 log 에는 있음)", st, netBatchN);
      netLog(m);
      netBatchN = 0;
    } else {
      // 401(시각 · 서명) · 429(레이트 리밋) · 5xx · 연결 실패 → 묶음을 그대로 두고 점점 늦게 다시
      netFail = netFail + 1;
      snprintf(m, sizeof(m), "NET 실패 status=%d %ums — %u초 뒤 다시 (%d건 대기)", st, (unsigned)netLastMs,
               (unsigned)(backoff / 1000), netBatchN);
      netLog(m);
      if (st == 401) configTime(0, 0, "pool.ntp.org", "time.google.com");   // 시각이 틀렸을 수 있음
      vTaskDelay(pdMS_TO_TICKS(backoff));
      backoff = min(backoff * 2, NET_BACKOFF_MAX_MS);
    }
  }
}
#else
// 서버 설정(secrets.h)이 없을 때의 가짜 전송: 2초 걸리는 전송을 흉내 내서, 통신이 느릴 때도 제어가 멈추지 않는지 시험한다.
void netTask(void*) {
  Event e;
  for (;;) {
    if (xQueueReceive(eventQ, &e, portMAX_DELAY) == pdTRUE) fakeNetworkSend();
  }
}
#endif

// ── console 작업 ─────────────────────────────────────
// ── plant 작업: 정수장 센서 3종 (pH · 탁도 · 잔류염소), 시뮬레이션 ──────────
// 파이썬 펌웨어(firmware/rtu_py/logic.py 의 PlantSensors)와 같은 규칙이다. Wokwi 에서는 가변저항이 센서 모듈의 0~3.3V 출력을 대신한다.
// ADC1 핀(35 · 36 · 39)만 쓴다 - ADC2 는 Wi-Fi 와 충돌. 30초마다 PLANT_TEL 사건을 서버로 보내고, 정수장 에뮬레이터(plant/rtu_feed.py)가 그 값을 센서 값으로 쓴다.
const int PIN_PH = 35, PIN_TURB = 36, PIN_CL = 39;
const uint32_t PLANT_MS = 1000, PLANT_TEL_MS = 30000;
const int PLANT_AVG_N = 4, ADC_MAX_RAW = 4095, ADC_RAIL_RAW = 15, PLANT_CONFIRM_N = 3;
const float PLANT_HI[3]   = {14.0, 5.0, 5.0};          // 3.3V 일 때 값 (0V 는 0): pH 0~14 · 탁도 0~5 NTU · 염소 0~5 mg/L (선형 가정)
const float PLANT_ALO[3]  = {5.8, 0.0, 0.1};           // 경보 기준 (시험용, 법정 기준 아님)
const float PLANT_AHI[3]  = {8.5, 1.0, 4.0};
const float PLANT_JUMP_PER_S = 2.0;                    // 1초에 이만큼 넘게 변하면 불가능 - 위조 · 접촉 불량 의심
const char* const PLANT_NAME[3] = {"ph", "turb", "cl"};

void plantTask(void*) {
  int buf[3][PLANT_AVG_N] = {};
  int cnt = 0;
  float last[3] = {NAN, NAN, NAN};
  int badN[3] = {0, 0, 0};
  int alarm[3] = {0, 0, 0};                            // -1 낮음 · 1 높음 · 0 정상
  bool fault[3] = {false, false, false}, jumping[3] = {false, false, false};
  const int pins[3] = {PIN_PH, PIN_TURB, PIN_CL};
  uint32_t lastTel = 0, lastAt = 0;
  for (;;) {
    uint32_t now = millis();
    float dt = lastAt ? (now - lastAt) / 1000.0f : 0;
    lastAt = now;
    for (int i = 0; i < 3; i++) {
#if PLANT_SOURCE_REPLAY
      const float scale[3] = {100.0f, 1000.0f, 100.0f};    // 표 배율 (pH x100 · 탁도 x1000 · 염소 x100)
      float val = KWATER_TABLE[(now / PLANT_REPLAY_ROW_MS) % KWATER_ROWS][i] / scale[i];
      int r = (int)(val * ADC_MAX_RAW / PLANT_HI[i] + 0.5f);
      buf[i][cnt % PLANT_AVG_N] = r < 0 ? 0 : (r > ADC_MAX_RAW ? ADC_MAX_RAW : r);
#else
      long sum = 0;
      for (int k = 0; k < 8; k++) sum += analogRead(pins[i]);
      buf[i][cnt % PLANT_AVG_N] = sum / 8;
#endif
    }
    cnt++;
    int n = cnt < PLANT_AVG_N ? cnt : PLANT_AVG_N;
    for (int i = 0; i < 3; i++) {
      long s = 0;
      for (int k = 0; k < n; k++) s += buf[i][k];
      int raw = s / n;
      char d[32];
      if (raw <= ADC_RAIL_RAW || raw >= ADC_MAX_RAW - ADC_RAIL_RAW) {   // 단선 · 단락
        if (!fault[i]) {
          fault[i] = true;
          snprintf(d, sizeof(d), "%s raw %d open/short", PLANT_NAME[i], raw);
          logEvent("PSENS_ERR", d);
        }
        plantVal[i] = NAN; last[i] = NAN; badN[i] = 0;
        continue;
      }
      fault[i] = false;
      float v = PLANT_HI[i] * raw / ADC_MAX_RAW;
      if (!isnan(last[i]) && dt > 0 && fabsf(v - last[i]) / dt > PLANT_JUMP_PER_S) {
        if (!jumping[i]) {
          jumping[i] = true;
          snprintf(d, sizeof(d), "%s %.2f->%.2f", PLANT_NAME[i], last[i], v);
          logEvent("PLANT_JMP", d);
        }
      } else {
        jumping[i] = false;
      }
      last[i] = v; plantVal[i] = v;
      int side = v < PLANT_ALO[i] ? -1 : (v > PLANT_AHI[i] ? 1 : 0);
      badN[i] = side ? badN[i] + 1 : 0;
      if (side == 0) {
        alarm[i] = 0;
      } else if (badN[i] >= PLANT_CONFIRM_N && alarm[i] != side) {      // 기준 밖이 3번 연속이어야 경보 (튀는 값 한 번으로 울리지 않게)
        alarm[i] = side;
        snprintf(d, sizeof(d), "%s %.2f %s", PLANT_NAME[i], v, side < 0 ? "low" : "high");
        logEvent("PLANT_ALM", d);
      }
    }
    // 30초마다 서버로: 'ph=7.20 ntu=0.400 cl=0.80' (믿을 수 없는 값은 '-')
    if (cnt >= PLANT_AVG_N && (lastTel == 0 || now - lastTel >= PLANT_TEL_MS)) {
      bool any = false;
      char t[32], a[3][10];
      for (int i = 0; i < 3; i++) {
        if (isnan(plantVal[i])) strcpy(a[i], "-");
        else { snprintf(a[i], sizeof(a[i]), i == 1 ? "%.3f" : "%.2f", (float)plantVal[i]); any = true; }
      }
      if (any) {
        snprintf(t, sizeof(t), "ph=%s ntu=%s cl=%s", a[0], a[1], a[2]);
        logEvent("PLANT_TEL", t);
        lastTel = now;
      }
    }
    vTaskDelay(pdMS_TO_TICKS(PLANT_MS));
  }
}

void consoleTask(void*) {
  uint32_t lastStat = millis();
  String buf;
  for (;;) {
    while (Serial.available()) {
      char c = Serial.read();
      if (c == '\n' || c == '\r') {
        buf.trim();
        if (buf == "log") printLog();
        else if (buf == "stat") printStat();
        else if (buf == "plant") Serial.printf("PLANT ph=%.2f ntu=%.3f cl=%.2f\n", (float)plantVal[0], (float)plantVal[1], (float)plantVal[2]);
        buf = "";
      } else if (buf.length() < 32) {
        buf += c;
      }
    }
    if (millis() - lastStat >= STAT_EVERY_MS) { lastStat = millis(); printStat(); }
    vTaskDelay(pdMS_TO_TICKS(20));
  }
}

// ── 시작 ─────────────────────────────────────────────
void setup() {
#if SERIAL_PARITY_EVEN
  Serial.begin(115200, SERIAL_8E1);
#else
  Serial.begin(115200);                    // = SERIAL_8N1 (ESP32 기본)
#endif
  for (int i = 0; i < 4; i++) pinMode(BTN_PINS[i], INPUT_PULLUP);
  pinMode(PIN_BUZZER, OUTPUT);
  pinMode(PIN_TRIG, OUTPUT);
  pinMode(PIN_ECHO, INPUT);
  pinMode(PIN_PIR, INPUT);
  pinMode(PIN_PUMP, OUTPUT);
  pinMode(PIN_LED_OK, OUTPUT);
  pinMode(PIN_LED_NG, OUTPUT);
  door.attach(PIN_DOOR);
  valve.attach(PIN_VALVE);
  door.write(0);
  valve.write(0);
  analogSetPinAttenuation(PIN_LM35, ADC_11db);   // 0~3.3V 범위로 읽기
  analogSetPinAttenuation(35, ADC_11db);         // 정수장 센서 (plantTask)
  analogSetPinAttenuation(36, ADC_11db);
  analogSetPinAttenuation(39, ADC_11db);
  dht.begin();
  Wire.begin(21, 22);
  lcd.init();
  lcd.backlight();

  eventQ   = xQueueCreate(20, sizeof(Event));
  soundQ   = xQueueCreate(8, sizeof(Sound));
  lcdMutex = xSemaphoreCreateMutex();
  logMutex = xSemaphoreCreateMutex();

  logEvent("BOOT", NET_IN_LOOP ? "mode net_in_loop" : "mode tasks");
  Serial.println("시리얼 명령: log = 사고 기록 전체 · stat = 지금 측정값 (10초마다 자동)");

  // 제어 작업은 전부 코어 1 — 한 코어를 우선순위로 나눠 쓰는 걸 보이려고. DHT 만 코어 0
  xTaskCreatePinnedToCore(processTask, "process", 4096, nullptr, 4, &hProcess, 1);
  xTaskCreatePinnedToCore(inputTask,   "input",   4096, nullptr, 3, &hInput,   1);
  xTaskCreatePinnedToCore(soundTask,   "sound",   2048, nullptr, 3, &hSound,   1);
  xTaskCreatePinnedToCore(sensorTask,  "sensor",  3072, nullptr, 2, &hSensor,  1);
  xTaskCreatePinnedToCore(netTask,     "net",     NET_REAL ? 10240 : 4096, nullptr, 1, &hNet, 1);   // TLS 는 스택을 많이 씀
  xTaskCreatePinnedToCore(plantTask,   "plant",   3072, nullptr, 1, &hPlant,   1);
  xTaskCreatePinnedToCore(consoleTask, "console", 4096, nullptr, 1, &hConsole, 1);
  xTaskCreatePinnedToCore(envTask,     "env",     3072, nullptr, 1, &hEnv,     0);   // DHT 는 코어 0 (위 설명)
}

void loop() {
  vTaskDelete(nullptr);                    // Arduino 기본 loop 작업은 쓰지 않음
}
