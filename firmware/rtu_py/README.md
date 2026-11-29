# rtu_py - MicroPython 펌웨어 (파이썬 구현)

`firmware/rtu/rtu.ino`(Arduino C++)와 **같은 기능**을 MicroPython 으로 다시 구현한 것. Wokwi 시뮬레이터의 ESP32 에서 돌린다.
C++ 버전은 그대로 남겨 두었다 (측정값과 비교 · 원형으로). 서버가 받는 사건 형식과 서명 규칙은 두 버전이 같다.

## 파일
| 파일 | 역할 | 하드웨어 필요 |
|---|---|---|
| `main.py` | 부팅 · 작업(task) 7개 · 효과를 하드웨어와 연결 | (hal 은 장치에서만) |
| `logic.py` | **판단 로직**: 출입통제 · 공정 제어 · 환경 · 침입 · 사고 기록 | 없음 (PC 에서 시험) |
| `sign.py` | 본문 만들기 · HMAC-SHA256 서명 (서버 `security.py` 와 같은 규칙) | 없음 |
| `netclient.py` | 사건 묶기 · 다시 시도 · 거절 처리 정책 | 없음 |
| `transport.py` | 실제 HTTPS 전송 (Wi-Fi · NTP · TLS · HTTP 연결 재사용) | 장치 전용 |
| `hal.py` | 핀 읽기/쓰기 (센서 · 서보 · LED · 부저 · LCD) | 장치 전용 |
| `lcd1602.py` | I2C LCD 드라이버 | 장치 전용 |
| `config.py` | 핀 · 설정값 | 없음 |
| `compat.py` | MicroPython / PC 파이썬 호환 | 없음 |
| `ca_roots.py` | 서버 인증서를 확인할 신뢰 목록 (공개 인증서, 생성 파일) | 없음 |
| `rtu_secrets.py` | 장치 비밀값 (**git 에 안 올라감**, `provision.py` 가 만듦) | 없음 |
| `diagram.json` | Wokwi 배선 (C++ 버전과 같은 회로) | |
| `tests/` | PC 시험 (가짜 하드웨어) | 없음 |

판단 로직(`logic.py`)과 하드웨어(`hal.py`)를 나눈 이유: 하드웨어가 없어도 로직을 시험으로 검증하려고. 로직은 값을 받아서 "무엇을 할지"만 정하고,
화면 · 소리 · 문 · 기록은 `Effects` 라는 통로로 시킨다. 시험에서는 그 통로를 가짜로 바꿔 끼운다.

## Wokwi 에서 실행
1. wokwi.com -> New Project -> **ESP32** 에서 **MicroPython** 템플릿을 고른다.
2. 위 표의 파일들(`main.py` · `config.py` · `compat.py` · `logic.py` · `sign.py` · `netclient.py` · `transport.py` · `hal.py` · `lcd1602.py` · `ca_roots.py`)을
   프로젝트에 같은 이름으로 넣는다 (파일 탭의 추가 / 업로드 사용, 안 되면 하나씩 붙여 넣기). `diagram.json` 도 덮어쓴다.
3. ▶ 로 실행. 처음에는 서버 없이 **가짜 전송**(`net=fake`)으로 돈다.
4. 서버에 실제로 보내려면: `python server/tools/provision.py --py-only` 로 `rtu_secrets.py` 를 만들고 Wokwi 프로젝트에 추가 (`SERVER_URL` 은 터널 주소로).
   **`rtu_secrets.py` 를 넣은 채로 Wokwi 프로젝트를 저장 · 공유하지 않는다** (프로젝트 링크로 남에게 보일 수 있다). 저장했다면 `provision.py --force` 로 새로 만든다.

조작은 C++ 버전과 같다: 초음파 센서 거리 슬라이더 = 수위, PIR 클릭 = 침입, DHT22 = 설비실, 가변저항 = 모터 온도(시작 전에 낮게),
버튼 4개로 PIN(`2413`). 시리얼 모니터에 `log` · `stat` 입력.

## 시험 (PC)
```
cd firmware/rtu_py
python -m pytest tests -q          # 33개: 로직 27 + 가짜 하드웨어 통합 6
```
- 로직 시험은 `now`(ms)를 직접 넣어서 돌린다. 통합 시험은 가짜 하드웨어로 작업 7개를 실제로 돌린다.
- **서명은 서버의 진짜 `verify()` 가 받아 주는지** 시험한다 (`tests/test_sign.py`).
- 통합 시험 중 하나는 분리 전 / 후 비교를 PC 에서 재현한다: 같은 느린 전송(0.3초)에서 분리 후에는 공정 주기가 유지되고, 분리 전(`NET_IN_LOOP`)에는 전송 시간만큼 멈춘다.
- MicroPython 문법 호환: `pip install mpy-cross` 후 `python -m mpy_cross <파일>.py` 로 9개 모듈 전부 컴파일됨 (MicroPython v1.29).

## 구조: C++(FreeRTOS)와 다른 점
| | C++ 버전 | 파이썬(이 폴더) |
|---|---|---|
| 작업 | FreeRTOS 작업 7개, **우선순위** 4~1 | asyncio 작업 7개, 우선순위 없음 |
| 코어 | DHT 만 코어 0, 나머지 코어 1 | 한 코어에서 번갈아 (양보할 때 다음 작업이 돈다) |
| 통신 중 제어 | 다른 작업이 선점해서 계속 돈다 | **통신이 양보 없이 오래 걸리면 제어도 멈춘다** |
| 분리 전 비교 | `NET_IN_LOOP 1` | `config.NET_IN_LOOP = True` |

그래서 "통신이 느려도 제어가 멈추지 않는다"는 말은 이 구현에서는 **비동기(asyncio) 통신을 써서** 지키는 것이고, TLS 핸드셰이크의 암호 계산처럼
C 코드가 한 번에 끝까지 도는 구간은 그동안 다른 작업도 멈춘다. 이 부분은 Wokwi 에서 `stat` 의 `gap_max_ms` 로 직접 재 봐야 한다 (아래).

## 확인한 것과 못 한 것 (솔직하게)
**PC 에서 확인함** (33개 시험 + MicroPython 컴파일):
출입통제(PIN · 잠금 · 2배 증가 · 최대 16배) · 공정 제어(히스테리시스 · 경보 데드밴드 · 급변 묶음 · 센서 오류 · 인터록) · 환경 · 침입 · 사고 기록 형식 ·
서명이 서버 `verify()` 를 통과 · 전송 재시도 / 거절 / 백오프 · 분리 전 / 후 간격 비교.

**Wokwi 에서 아직 확인하지 못함 (이 PC 에서는 시뮬레이터를 못 돌린다):**
- 하드웨어 계층(`hal.py` · `lcd1602.py`): 핀 번호 · PWM 서보 각도 · 부저 · LCD 초기화 · DHT22 읽기 · ADC 전압 -> 온도
- `transport.py`: Wi-Fi 연결 · NTP · **TLS 인증서 확인** · 실제 서버 전송 (C++ 에서는 핸드셰이크가 Wokwi 에서 11~12초였고, 파이썬에서는 다를 수 있다)
- Wokwi 의 MicroPython 버전이 `asyncio.open_connection(ssl=...)` · `SSLContext.load_verify_locations(cadata=...)` · `ADC.read_uv()` 를 지원하는지
- 메모리 부족(`MemoryError`) 여부 - 파일이 크다
- 분리 전 / 후 간격의 **실측값** (Wokwi 에서 `stat` 으로 재서 문서에 넣어야 한다)

실행했을 때 오류가 나면 시리얼 모니터의 오류 줄을 그대로 알려 주면 거기서부터 고친다.

## 측정 방법 (문서 3.2 와 같은 실험)
- 기본(`NET_IN_LOOP = False`): 서버 없이 가짜 전송(2초)을 쓰면서 수위를 움직이고 10초마다 나오는 `STAT` 의 `gap_max_ms process=` 를 기록.
- 분리 전: `config.py` 에서 `NET_IN_LOOP = True` 로 바꾸고 같은 조작을 한 뒤 같은 값을 기록.
- 두 값을 나란히 놓으면 된다. (C++ 버전의 실측: 분리 전 2,062~4,067ms, 분리 후 200~203ms)
