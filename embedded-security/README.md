# embedded-security — ECU 안전 라이브러리 (C) 와 Python/C 동등성 검증

RTU(원격감시 장치)의 안전 판단을 **C 로 다시 구현**하고, 같은 입력에서 **Python 구현과 같은 답**을 내는지 공통 벡터로 자동 검증한다.
Python 은 이 프로젝트의 제출 펌웨어(`firmware/rtu_py`)와 같은 파일이고, C 는 C++ 펌웨어(`firmware/rtu/rtu.ino`)에 연결된다.

> **정직하게:** 호스트(PC)에서 gcc/clang 으로 빌드하고 시험한 결과다. 실제 MCU 에서의 동작 시험, 실물 CAN 버스 검증은 하지 않았다.
> `rtu.ino` 연결은 ESP32 용으로 **컴파일**까지 확인했고 Wokwi 에서 실행한 결과는 아직 없다.

## 구성

| 모듈 | 하는 일 | Python 기준 구현 |
|---|---|---|
| `sensor_guard` | 수위 급변 · 센서 위조 의심 래치(운전원 확인으로만 해제) · 수위 고정 · 모터 범위 · 급냉 · 모터 과열 인터락 · HIGH/LOW 제어 · 강제 정지 | `firmware/rtu_py/logic.py` 의 `Process.step` (일부) |
| `ecu_safety` | 안전 인터락 · 와치독 · 입력 타당성(범위 · 변화율 · 신선도) · 비상정지 · 래치/비래치 | `firmware/rtu_py/ecu_safety.py` |
| `frame_validator` | CAN 메시지 인증(카운터 + MAC 4바이트) 검증 · 재전송 차단 | `firmware/rtu_py/ecu_secoc.py` |
| `sha256_hmac` | SHA-256 · HMAC-SHA256 (NIST · RFC 4231 알려진 답으로 확인) | 표준 `hmac` · `hashlib` |
| `event_log` | 고정 크기 링 버퍼 사건 기록 | (Python 기준 없음, C 단위시험만) |

설계 원칙: 동적 메모리 할당 없음 · 모든 버퍼 크기는 호출자가 주고 경계를 검사 · 정수 오버플로 방지 · 실패는 명시적 반환 코드 · 하드웨어 의존 코드와 판단 로직 분리 · `-Wall -Wextra -Wpedantic -Werror`.

## 시험

```
sh embedded-security/tools/run_all.sh        # 리눅스/WSL: 일반 + 새니타이저 빌드 ctest, 동등성, 고장 낸 C 감지
python tools/run_all_tests.py embedded       # 전체 시험 묶음의 일부 (Windows 에서는 C 부분을 건너뛴다, CI 에서는 건너뛰지 않고 실패)
python embedded-security/tools/mutation_demo.py [--list|--pick N]   # 시연: C 를 일부러 고장 내고 벡터가 잡는 모습
python3 embedded-security/tools/auto_mutants.py [--json out.json]   # 리눅스/WSL: 비교 · 논리 연산자를 하나씩 바꾼 자동 뮤턴트 전부 (수 분, CI 밖)
```

- **C 단위시험 5개 묶음**(`tests/*.c`): SHA-256 · HMAC 표준 답, 프레임 검증(경계 · 오류 코드), 안전 로직, 센서 가드, 이벤트 로그. 일반 빌드와 AddressSanitizer + UndefinedBehaviorSanitizer 빌드 둘 다 통과.
- **동등성**(`tests/test_equivalence.py`): 공통 벡터 82개(약 5,901줄)를 Python 기준 구현과 C 실행기(`tools/ecu_runner.c`)가 각각 처리해 출력이 글자 단위로 같아야 한다. 기대 출력(golden)은 Python 기준 구현이 만든다.
- **고장 낸 C 감지**: 사람이 고른 뮤턴트 12개(`tests/mutants.py`, CI 가 전부 돌린다) 중 동등 뮤턴트 2개를 빼고 10개를 벡터가 모두 잡는지 시험한다 - 비교 연산자 한 글자 7개 + wrap · 0 나누기 · 해제 조건 3개.
  - **자동 뮤테이션(2026-12-13, `tools/auto_mutants.py`)**: 사람이 고르지 않은 분모 - 세 안전 소스의 비교 · 논리 연산자를 하나씩 모두 바꾸고(ASan/UBSan 빌드, 벡터 + C 단위시험) 165개 중 150개를 잡는다(90.9%). 첫 실행(벡터만, 165개 중 109개 = 66.1%)에서 살아남은 것 가운데 정확한 경계값 빈자리(HH 190cm, 모터 -30/150C, 범위 끝, ID 2048 등)는 벡터를 더해 막았고, 남은 15개는 [검증 대응](../docs/검증보고서_대응_2026-12-13.md) §3-2 에 하나씩 분류했다.
  - 한계: 동등성은 'C 가 Python 을 그대로 옮겼다'는 증거다. 같은 사람이 옮겼고 기대값도 Python 이 만든다 - 명세의 잘못은 양쪽에 같이 들어간다.
  - **시연 도구 확장(2026-12-03, `tools/mutation_demo.py`)**: 비교 연산자 밖의 결함 5종을 더해 12종이 됐다(`--list` · `--pick N`, 12-06 부터 CI 와 같은 목록). 새 5종의 결과: **잡힘 3종** - 카운터 16비트 wrap 처리 오류(#9) · 같은 시각 샘플의 0 으로 나누기(#10) · 인터락 해제 조건 완화(#12). **동등 뮤턴트 2종(못 잡는 게 정상)** - 전류 유효 하한 제거(#8, `amps > max` 가 먼저라 음수 전류는 원래 트립하지 않음) · 센서 초기 상태 우회(#11, 0 초기화와 `now_ms > stale_ms` 조건 때문에 결과가 같음). 동등하다는 판단은 코드를 읽고 한 것이고 형식적으로 증명하지 않았다. 요청받은 '시각 역행 허용'은 이 소스에 시각 역행을 거부하는 코드가 없어 그대로는 만들 수 없었다(재생 방어는 시각이 아니라 카운터가 맡음) - 대신 시각 가드 `>` → `>=` 로 바꿨다.
- **펌웨어 연결**(`tests/test_firmware_sync.py`): `firmware/rtu/` 의 복사본이 원본과 같은지, 설정값이 Python 제출본과 같은지, (도구가 있으면) ESP32 컴파일.

벡터는 `vectors/{normal,sensor_spoof,overflow,malformed_frame}.json` 이고 `verification/gen_vectors.py` 로 다시 만든다 (`--check` 로 최신인지 확인).

## 알려진 차이 (C 가 일부러 더 엄격한 곳) · 한계

- 프레임: 64바이트 초과 · 11비트 밖 ID 는 C 가 오류 코드로 거부한다 (Python 구현에는 이런 검사가 없어 어댑터가 같은 규칙을 흉내 낸다).
- 센서 가드: 거리가 NaN · 무한대면 센서 무응답으로 본다 (Python 은 `int(nan)` 에서 예외로 죽는다), 탱크 깊이를 훨씬 넘는 거리는 정수 변환 전에 막는다.
- 공통 벡터에 없는 입력의 동등성은 보장하지 않는다. 벡터 82개는 정상 · 위조 · 넘침 · 깨진 프레임 · 고정 시드 무작위를 섞은 것이다.
- **입력의 신뢰도까지만 안전하다:** 천천히 바꾼 위조(초당 20cm 이하의 수위 위조, 초당 0.01m)는 변화율 검사를 통과한다 - 이것도 "통과해야 하는 시나리오"로 벡터에 넣었다 (`*_KNOWN_LIMIT`).
- 공유 대칭키(ECU 한 대가 털리면 위조 가능), MAC 4바이트(키 없는 위조 시도당 2^-32), 카운터 16비트는 줄인 값이다.
- **카운터 동기화(2026-12-13):** 기본은 처음 본 값을 믿는다(TOFU) - 수신기 재시작 직후 녹음한 유효 프레임 하나가 통과하고, 1000 넘게 끊기면 정상 프레임이 계속 `FV_REPLAY`(벡터 `frame_tofu_*_KNOWN_LIMIT`). `fv_receiver_set_sync(rx, 1, n)` 이면 수신기 nonce(8바이트, 부르는 쪽 난수기) → 송신기 `fv_sender_sync_response` → 수신기 `fv_receiver_sync` 로 맞춘 ID 만 받고(`FV_UNSYNCED`), MAC 이 맞는 replay 가 n 번 이어지면 `FV_RESYNC` 로 다시 맞춘다. 이미 맞춘 ID 의 동기화 답은 `FV_ALREADY_SYNCED` 로 무시한다(되돌리기 방지).
- **센서 가드(2026-12-13):** 급변은 1초 기준(`jump_rate_window_ms`, 0 = 예전처럼 직전 샘플) - 1초 안의 30cm 미만 순간 변화는 급변 아님. 수위 센서 무응답 때 펌프 끔 · 밸브 마지막 상태 유지 · 모터 검사와 인터락은 계속. 수위 고정 검사는 기본 꺼짐, 모터 급냉 검사는 인터락 중에만.
- 제외한 것: 펌프 보호 가드(기본 꺼짐), HH/LL 경보 이벤트 · LCD · 소리 (C++ 펌웨어 쪽 코드가 그대로 한다).

## C++ 펌웨어(rtu.ino) 연결

`firmware/rtu/rtu.ino` 의 `USE_ECU_CORE`(기본 1)가 켜지면 수위 · 모터 판단을 이 라이브러리의 `sensor_guard` 가 한다. 0 으로 바꾸면 예전 인라인 로직(`#else`)이 그대로 돈다.
Arduino/Wokwi 는 스케치 폴더 밖 파일을 못 쓰므로 `sensor_guard.{c,h}`, `safety_types.h` 를 `firmware/rtu/` 에 복사해 둔다 (`tools/sync_to_firmware.py`, 어긋나면 시험 실패).
달라지는 동작: 수위가 100cm 이상 한 번에 바뀌거나 모터 센서가 범위 밖/급냉이면 `SENSOR_SUSPECT` 로 펌프를 끈 채 래치하고 조작반 PIN 이 맞아야 풀린다 (예전 C++ 에는 기록만 있었다, MicroPython 제출본과 같은 규칙).
