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
```

- **C 단위시험 5개 묶음**(`tests/*.c`): SHA-256 · HMAC 표준 답, 프레임 검증(경계 · 오류 코드), 안전 로직, 센서 가드, 이벤트 로그. 일반 빌드와 AddressSanitizer + UndefinedBehaviorSanitizer 빌드 둘 다 통과.
- **동등성**(`tests/test_equivalence.py`): 공통 벡터 58개(약 5,200줄)를 Python 기준 구현과 C 실행기(`tools/ecu_runner.c`)가 각각 처리해 출력이 글자 단위로 같아야 한다. 기대 출력(golden)은 Python 기준 구현이 만든다.
- **고장 낸 C 감지**: 비교 연산자 한 글자를 바꾼 C 7종을 벡터가 모두 잡는지 시험한다 (시험이 헛돌지 않는다는 증거).
  - **시연 도구 확장(2026-12-03, `tools/mutation_demo.py`, 브랜치 `feat/more-mutants`)**: 비교 연산자 밖의 결함 5종을 더해 12종이 됐다(`--list` · `--pick N`). CI 시험(`test_equivalence.py`)은 여전히 7종이다. 새 5종의 결과: **잡힘 3종** - 카운터 16비트 wrap 처리 오류(#9) · 같은 시각 샘플의 0 으로 나누기(#10) · 인터락 해제 조건 완화(#12). **동등 뮤턴트 2종(못 잡는 게 정상)** - 전류 유효 하한 제거(#8, `amps > max` 가 먼저라 음수 전류는 원래 트립하지 않음) · 센서 초기 상태 우회(#11, 0 초기화와 `now_ms > stale_ms` 조건 때문에 결과가 같음). 동등하다는 판단은 코드를 읽고 한 것이고 형식적으로 증명하지 않았다. 요청받은 '시각 역행 허용'은 이 소스에 시각 역행을 거부하는 코드가 없어 그대로는 만들 수 없었다(재생 방어는 시각이 아니라 카운터가 맡음) - 대신 시각 가드 `>` → `>=` 로 바꿨다.
- **펌웨어 연결**(`tests/test_firmware_sync.py`): `firmware/rtu/` 의 복사본이 원본과 같은지, 설정값이 Python 제출본과 같은지, (도구가 있으면) ESP32 컴파일.

벡터는 `vectors/{normal,sensor_spoof,overflow,malformed_frame}.json` 이고 `verification/gen_vectors.py` 로 다시 만든다 (`--check` 로 최신인지 확인).

## 알려진 차이 (C 가 일부러 더 엄격한 곳) · 한계

- 프레임: 64바이트 초과 · 11비트 밖 ID 는 C 가 오류 코드로 거부한다 (Python 구현에는 이런 검사가 없어 어댑터가 같은 규칙을 흉내 낸다).
- 센서 가드: 거리가 NaN · 무한대면 센서 무응답으로 본다 (Python 은 `int(nan)` 에서 예외로 죽는다), 탱크 깊이를 훨씬 넘는 거리는 정수 변환 전에 막는다.
- 공통 벡터에 없는 입력의 동등성은 보장하지 않는다. 벡터 58개는 정상 · 위조 · 넘침 · 깨진 프레임 · 고정 시드 무작위를 섞은 것이다.
- **입력의 신뢰도까지만 안전하다:** 천천히 바꾼 위조(초당 20cm 이하의 수위 위조, 초당 0.01m)는 변화율 검사를 통과한다 - 이것도 "통과해야 하는 시나리오"로 벡터에 넣었다 (`*_KNOWN_LIMIT`).
- 공유 대칭키(ECU 한 대가 털리면 위조 가능), MAC 4바이트, 카운터 16비트는 줄인 값이다.
- 제외한 것: 펌프 보호 가드(기본 꺼짐), HH/LL 경보 이벤트 · LCD · 소리 (C++ 펌웨어 쪽 코드가 그대로 한다).

## C++ 펌웨어(rtu.ino) 연결

`firmware/rtu/rtu.ino` 의 `USE_ECU_CORE`(기본 1)가 켜지면 수위 · 모터 판단을 이 라이브러리의 `sensor_guard` 가 한다. 0 으로 바꾸면 예전 인라인 로직(`#else`)이 그대로 돈다.
Arduino/Wokwi 는 스케치 폴더 밖 파일을 못 쓰므로 `sensor_guard.{c,h}`, `safety_types.h` 를 `firmware/rtu/` 에 복사해 둔다 (`tools/sync_to_firmware.py`, 어긋나면 시험 실패).
달라지는 동작: 수위가 100cm 이상 한 번에 바뀌거나 모터 센서가 범위 밖/급냉이면 `SENSOR_SUSPECT` 로 펌프를 끈 채 래치하고 조작반 PIN 이 맞아야 풀린다 (예전 C++ 에는 기록만 있었다, MicroPython 제출본과 같은 규칙).
