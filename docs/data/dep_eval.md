# 직접 의존성 평가 (2026-12-01, deps.dev · api.scorecard.dev)

| 패키지 | 쓰임 | 쓰는 버전 (공개일) | 최신 | 라이선스 | 알려진 취약점 | 출처 저장소 | Scorecard (Maintained · Code-Review · Vulns) | 다시 볼 것 |
|---|---|---|---|---|---|---|---|---|
| fastapi | 관제 서버 웹 프레임워크 | 0.165.0 (2026-11-18) | 0.165.0 | MIT | 0 | github.com/fastapi/fastapi | - | Scorecard 결과 없음 |
| uvicorn | ASGI 서버 | 0.32.1 (2024-11-20) | 0.55.0 | BSD-3-Clause | 0 | github.com/encode/uvicorn | 7.8 (10 · 9 · -) | 최신 버전 아님, 쓰는 버전이 1년 넘음 |
| pydantic | 입력 검증 | 2.10.4 (2024-12-18) | 2.14.4 | MIT | 0 | github.com/pydantic/pydantic | 6.8 (10 · 5 · -) | 최신 버전 아님, 쓰는 버전이 1년 넘음 |
| anthropic | AI 보고서(선택) | 1.17.0 (2026-10-20) | 2.15.0 | MIT | 0 | github.com/anthropics/anthropic-sdk-python | - | 최신 버전 아님, Scorecard 결과 없음 |
| httpx | HTTP 클라이언트(시험 전용) | 0.28.1 (2024-12-06) | 1.0.0.dev6 | BSD-3-Clause | 0 | github.com/encode/httpx | 5.6 (6 · 9 · -) | 최신 버전 아님, 쓰는 버전이 1년 넘음 |
| pytest | 시험 전용 (3.51 부터 운영 이미지에서 뺌) | 9.2.0 (2026-10-27) | 9.2.0 | MIT | 0 | github.com/pytest-dev/pytest | 7.9 (10 · 10 · -) | - |
| pymodbus | Modbus 게이트웨이 · 사이드카 | 3.7.4 (2024-10-22) | 3.16.2 | BSD-3-Clause | 0 | github.com/pymodbus-dev/pymodbus | - | 최신 버전 아님, 쓰는 버전이 1년 넘음, Scorecard 결과 없음 |
| paho-mqtt | MQTT 브리지 | 2.2.0 (2026-11-04) | 2.2.0 | BSD-3-Clause OR EPL-2.0 | 0 | github.com/eclipse-paho/paho.mqtt.python | - | Scorecard 결과 없음 |
| cryptography | 펌웨어 서명 빌드 · MQTT 인증서 | 50.0.2 (2026-09-30) | 50.0.2 | Apache-2.0 OR BSD-3-Clause | 0 | github.com/pyca/cryptography | 8.5 (10 · 10 · -) | - |
| numpy | 탐지 · ML | 2.5.5 (2026-11-15) | 2.5.5 | 0BSD AND BSD-3-Clause AND CC0-1.0 AND MIT AND Zlib | 0 | github.com/numpy/numpy | 8 (10 · 9 · 10) | - |
| scikit-learn | ML 평가 | 1.9.1 (2026-09-10) | 1.9.1 | BSD-3-Clause | 0 | github.com/scikit-learn/scikit-learn | 9.4 (10 · 10 · -) | - |

## Arduino 라이브러리 (firmware/rtu/libraries.txt - 버전 고정 없음, Wokwi 가 그때의 최신을 받는다)

| 라이브러리 | 쓰임 | 저장소 | Scorecard (Maintained · Code-Review · Vulns) |
|---|---|---|---|
| LiquidCrystal I2C | LCD | github.com/johnrickman/LiquidCrystal_I2C | - |
| ESP32Servo | 밸브 서보 | github.com/madhephaestus/ESP32Servo | - |
| DHT sensor library | 온습도 | github.com/adafruit/DHT-sensor-library | 3.3 (0 · 5 · -) |
| Adafruit Unified Sensor | 센서 공통 | github.com/adafruit/Adafruit_Sensor | 2.9 (0 · 1 · -) |
