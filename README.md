# reservoir-rtu-lab — 무인 배수지 원격감시 장치(RTU) 보안 관제

ESP32 원격감시 장치(Wokwi 시뮬레이터)와, 그 장치를 지키는 관제 서버.
**출입통제(물리 침입) + 수위·밸브 공정(사이버 조작)** 을 한 장치에서 다루고, 공격 · 방어를 측정한다.
임베디드프로그래밍(아두이노) 과제로 시작해 기반시설(OT) 보안 포트폴리오로 확장했다. 시뮬레이터(Wokwi)와 가짜 장치로 측정한 결과이고 실제 시설은 아니다.

```
현장 RTU (ESP32 · MicroPython / C++)               관제 서버 (PC · Docker)
 출입: 조작반 PIN · 레이트 리밋 잠금 · PIR 침입   ──▶   nginx 레이트 리밋 · 차단 목록
 공정: 수위(초음파) · 밸브(서보) · 펌프 자동 제어        API (사이트 토큰) — BOLA 시연·수정
       넘침 · 고갈 · 급변 · 위조 의심 래치               탐지: 룰(명세에서 자동 생성) + ML
 사건 기록 (HMAC 서명) · 서명된 업데이트만 적용          AI 사고 리포트 · 자동 대응
 LCD 에 요약 · 부저                               ◀──   (출발지 차단 · 현장 안전 모드 · 알림)

필드버스 (가상 CAN · SocketCAN, 시뮬레이션)         안전 판단의 이중 구현 (Python ⇄ C)
 센서 ECU → 가상 CAN 버스 ← 액추에이터 ECU(안전 로직)   Python 기준 구현 ──┐ 공통 벡터 83개
        └→ CAN-IDS (Python · Verilog)  메시지 인증          C 라이브러리 ────┘ 출력이 글자 단위로 같아야 통과
```

## 시연 영상

| 전체 시연 (12분 14초) | 통합 관제 앱 (1분 45초) |
|:---:|:---:|
| [![전체 시연 영상](docs/img/demo_full_thumb.jpg)](제출/시연파일.mp4) | [![통합 관제 앱 시연 영상](docs/img/demo_console_thumb.jpg)](제출/부가_통합관제앱/통합관제앱_시연.mp4) |
| 장치(Wokwi) 정상 운전 → 공격 → 탐지 → 차단 → 안전 모드 → 복구 | 사건 처리 · 판정 · 일일/종합 보고서 화면 |

그림을 누르면 GitHub 에서 영상이 재생된다. 제출판(9:58)과 장면별 클립은 [영상 받기](docs/MEDIA.md).

## 이 레포가 보여 주는 것

- **장치가 속지 않는다.** 센서 값이 물리적으로 불가능하게 바뀌면 장치가 펌프를 끈 채 래치하고, 현장 PIN 확인 전까지 풀지 않는다. 통신이 끊기거나 느려도 제어 주기(200ms)는 유지된다(C++ 펌웨어 기준. MicroPython 은 첫 TLS 핸드셰이크 동안 약 7초 멈춘다 - 개발문서 3.15).
- **서버가 장치가 못 보는 것을 본다.** 장치의 레이트 리밋 아래로 천천히 하는 무차별 대입을 10번째 실패에서 잡고, 사이트 A 계정으로 사이트 B 를 조회하는 것(BOLA)을 막는다.
- **Modbus 쓰기를 사이드카가 막는다.** 신원 · 역할 · 값 범위 · 분당 횟수 정책을 실제 망 테스트베드에서 시험한다.
- **값이 말이 되는지 본다.** 정수장 센서 하나를 속이면 센서 사이의 물리 관계가 깨져, 임계값 안에서도 탐지된다. 탐지는 플레이북으로 안전 모드와 알림 대응에 이어진다.
- **측정 사슬이 끝까지 이어진다.** 가변저항 → ESP32 ADC → 서명한 사건 → 서버 → 정수장 에뮬레이터 → SCADA 화면 (C++ 장치, Wokwi 확인).
- **실제 공공데이터에서도 시험했다.** K-water 정수장 수질(36곳)에서 규정 범위 안의 위조를 고정 임계값 규칙은 거의 못 잡고, 시설별 기준선은 잡았다. 다만 결과가 센서 분해능 가정에 크게 의존하고, **데이터를 15일로 늘리자 여러 시설의 느린 pH 변화 때문에 오탐이 평균 3.7%(최악 시설 49.5%)로 늘었다**는 것도 같이 적었다 (3.44).
- **ML 은 규칙을 대체하지 않고 보완한다.** 규칙이 못 보는 자리(센서 위조 · 설정값 조작)에서만 도움이 되고, 수위 · 요청 통계만으로는 규칙을 못 이긴다.
- **장치 아래 버스도 본다 (필드버스, 시뮬레이션).** 가상 CAN 에서 위조 · 재전송 · 플러딩 · 위조 명령을 주입하고, 메시지 인증(카운터 + MAC)과 CAN-IDS 가 막고 알아챈다. **안전 로직은 IDS 와 독립**이라 IDS 를 꺼도 과전류 · 와치독 · 비상정지에서 펌프가 멈춘다. 리눅스 SocketCAN(`vcan0`)에서 `candump` · `cansend` 로도 확인했다. 한계: 실물 CAN 아님, 인증은 공유 키라 키를 가진 내부자의 위조는 통과한다([필드버스 개발문서](docs/개발문서_필드버스.md)).
- **안전 판단을 Python 과 C 두 번 구현하고 같은 답이 나오는지 자동으로 확인한다.** C 안전 라이브러리(`embedded-security/`)와 Python 기준 구현에 같은 입력 83개(5,915줄)를 넣어 출력이 글자 단위로 같아야 통과한다. 사람이 고른 고장 낸 C 12개 중 동등 1개를 뺀 11개를 모두 잡고(자동 뮤테이션은 91.5%), 메모리 새니타이저 빌드에서도 같다. 한계: 같은 사람이 옮긴 것이라 이식 오류만 잡고 명세의 잘못은 못 잡는다, 호스트 시험이며 벡터 밖 입력은 보장하지 않는다([검증 보고서](docs/검증_보고서_동등성.md)). 이 C 라이브러리는 C++ 펌웨어(`rtu.ino`)에 `USE_ECU_CORE` 로 연결돼 C++ 원형도 MicroPython 제출본과 같은 위조 의심 래치를 갖는다 - **ESP32 컴파일과 Wokwi 실행(부팅 · 제어 주기 · 기존 기능 · 위조 의심 래치 · PIN 해제)까지 확인했다 - Wokwi 쪽은 사용자 보고이고 래치 단계의 시리얼 로그는 없다**.
- **하드웨어(Verilog) CAN-IDS · 인터락.** Yosys 로 합성한 넷리스트를 파이썬 기준 구현과 같은 벡터로 대조하고, CI 에서 cocotb(Icarus) RTL 시뮬레이션도 통과한다. 시뮬레이션과 합성 가능성까지만 주장한다.
- **펌웨어 무결성 · 공급망.** 서명(ECDSA) · 롤백 거부 · 전원 차단 시험(Secure Boot 는 동작 모델), 펌웨어 SBOM 을 소스와 어긋나면 시험이 실패하게 관리하고 취약/미고정 구성요소를 거부한다. 서버 이미지는 syft · grype · KEV 게이트. 2026-12-10 보강: 설치 전 악성 패키지 목록 대조 · PURL 검사 · OpenVEX 내보내기 · grype↔Trivy 교차검증 · 기준선 대비 재검증 ([`supply-chain/`](supply-chain/README.md) · 문서 3.62).

시간에 따라 보는 화면은 Grafana 대시보드(`monitoring/`, 코드로 프로비저닝)다.

개발 중 짐작이 틀렸거나 시험이 구멍을 찾아낸 순간을 순서대로 엮은 글: **[개발 서사 보고서](docs/STORY.md)**.
숫자와 확인 방법, 한계는 한 표에 모았다: **[결과 요약](docs/RESULTS.md)**. 직접 돌려 보는 방법: **[재현 방법](docs/REPLICATE.md)**.
구조와 신뢰 경계: **[Architecture](docs/ARCHITECTURE.md)** · 공격별 성공률 · 탐지율 · 차단 지연 · 오탐 · 우회: **[Security Validation Report](docs/VALIDATION_REPORT.md)** · 정상 → 공격 → 탐지 → 차단 → 안전 모드 → 복구 시연 순서: **[Demonstration](docs/DEMO.md)**.
이번에 더한 것: 위협 모델과 시나리오 S1~S8 · 증거 표 **[시나리오 매트릭스](docs/시나리오_매트릭스.md)** · **[Python/C 동등성 검증 보고서](docs/검증_보고서_동등성.md)** · 필드버스 · 하드웨어 · C 라이브러리 · 공급망을 잇는 **[전체 시연 시나리오](docs/시연_시나리오.md)** · **[필드버스 개발문서](docs/개발문서_필드버스.md)**([PDF](https://github.com/zeldaim/reservoir-rtu-lab/releases/download/media-2026-12-13/fieldbus-devdoc.pdf)) · C 라이브러리 안내 **[embedded-security](embedded-security/README.md)**.

```
pip install -r requirements-dev.txt
python tools/run_all_tests.py        # 묶음별 통과 수 (필요한 패키지 · 도구가 없으면 SKIP 으로 표시). 2026-12-10 이 PC(Windows)에서 724개 통과(12-09 702개에서 공급망 시험 21개 등이 늘었다), `hw` 묶음 7개만 실패(Verilog 합성 도구 `yowasp_yosys` 가 이 PC 에 없어서 - 환경 문제, 코드 아님)
```

**정직하게:** 모든 값은 시뮬레이터(Wokwi)와 합성 데이터이며 실제 시설이 아니다. MicroPython 장치의 Wokwi → 서버 TLS 전송은 11-29 에 한 번 성공(200, 개발 문서 3.15.1)했지만 11-30 같은 경로에서 재현되지 않았다(정수장 측정 사슬은 C++ 장치로 확인, 3.38). GitHub Actions 에서 서버 · ml · C 빌드까지 전부 `--strict` 로 통과한다 (2026-12-08, 16묶음 전체 812개, 커밋 `63f4971`). Wokwi 에서 확인한 것: MicroPython 공유 로직 자가시험 32/32 통과(2026-12-03, 수동 실행). Wokwi 의 `rtu.ino` 위조 의심 래치 · PIN 해제는 사용자 보고(시리얼 로그는 없음). 실제 Wazuh 매니저는 `wazuh-logtest` · 매니저 안 수집까지 확인했다(12-03 샘플 · 서버 로그, 12-08 테스트베드 실제 로그 40줄 - [wazuh/README](wazuh/README.md)). 아직 확인하지 못한 것: 에이전트 → 매니저 전송 · 알림, 실물 CAN/MCU([시나리오 매트릭스](docs/시나리오_매트릭스.md) §4).

## 증거 등급 · 알려진 한계 (2026-12-13 외부 검증 반영)

외부 검증 보고서의 지적을 코드로 다시 확인하고 고친 기록: **[검증 대응](docs/검증보고서_대응_2026-12-13.md)**. 주장마다 어떻게 확인됐는지 등급을 붙인다.
`[CI]` = 푸시마다 GitHub Actions 가 다시 확인 · `[수동]` = 사람이 한 번 실행해 확인(재현 방법은 있음) · `[미확인]` = 아직 확인 못 함.

| 주장 | 등급 | 근거 |
|---|---|---|
| 장치 안전 판단(위조 의심 래치 · 인터락 · 급변 · 수위 센서 무응답)이 Python 과 C 에서 같다 | `[CI]` | `embedded` 묶음 - 공통 벡터 83개 · ASan/UBSan 빌드 |
| 서버 탐지 · 대응(느린 무차별 대입 · BOLA · 재전송 거부 · 동시 요청 순번) | `[CI]` | `server` 묶음 (`test_concurrent_claim_exactly_one_wins` 등) |
| 필드버스 공격 · 방어(가상 CAN, 51/51), CAN 카운터 동기화 | `[CI]` | `fieldbus` 묶음 · `tools/attack_suite.py` · `fieldbus/test_secoc_sync.py` |
| Verilog CAN-IDS · 인터락, 펌웨어 서명 · SBOM 이 소스와 일치 | `[CI]` | `hw.yml` · `supply-chain` 묶음 · `fieldbus/test_ecu_update.py` |
| Modbus 사이드카 · 테스트베드 실제 망 측정, PLC(OpenPLC) 7/7 | `[수동]` | 규칙은 `[CI]`(`testbed` 묶음), 도커 망 실측은 런북 · `testbed/scenarios/` |
| Wokwi: MicroPython 공유 로직 자가시험 32/32 (12-03), `rtu.ino` 위조 의심 래치 · PIN 해제 | `[수동]` | 자가시험은 시리얼 출력, 래치 · PIN 은 사용자 보고(로그 없음) |
| 실제 Wazuh 매니저의 룰 동작, K-water 15일 · HAI 21.03 평가 | `[수동]` | `wazuh-logtest`, `plant/hai_eval.py` 등 한 번 실행한 결과 |
| 12-13 변경(급변 1초 기준 · 무응답 안전 상태 · CAN 동기화)의 Wokwi 실행 | `[미확인]` | 호스트 시험만. 장치에서는 `ecu_selftest.py` 를 다시 돌려야 한다 |
| 에이전트 → Wazuh 매니저 전송 · 알림, 실물 CAN · MCU · FPGA, 11-30 이후 MicroPython TLS(탐침 `tools/wokwi/tls_probe.py` 준비, 문서 3.70), Redis 호출자 인증서 이름 확인(8.2 미지원, 3.68), 외부 대형 모델 에이전트에 대한 속도 탐지(로컬 7B 기록만 재생, 3.69) | `[미확인]` | [시나리오 매트릭스](docs/시나리오_매트릭스.md) §4 |

**장치 안전 판단의 알려진 한계** (C 는 `embedded-security/include/sensor_guard.h` 머리말에도 같은 내용):
- **수위 고정(재생) 검사는 기본 꺼짐**(`LEVEL_FREEZE_MS = 0`) - Wokwi 에서는 사람이 슬라이더를 고정하므로 켜면 오탐이 난다. 출하 설정의 장치는 값을 고정해 재생하는 위조를 혼자서는 못 본다.
- **급변은 1초 기준**(`JUMP_RATE_WINDOW_MS = 1000`): 1초 안의 30cm 미만 순간 변화는 급변으로 보지 않는다(벡터 `guard_instant_jump_25cm_not_flagged_KNOWN_LIMIT`). 직전 샘플과 비교하던 예전 방식은 초음파 7cm 노이즈를 35cm/s 로 부풀렸다.
- **모터 급냉 위조 검사는 인터락 중에만** 의미가 있다 - 처음부터 범위(-30~150C) 안의 낮은 온도를 보내는 위조는 못 본다.
- **수위 센서 무응답:** 펌프는 끄고, 밸브는 마지막 상태를 유지한다(유입이 멈추니 닫혀 있어도 넘치지 않고, 수위를 모른 채 열면 탱크를 비울 수 있다). 모터 위조 검사 · 과열 인터락은 계속 돈다.

**CAN 메시지 인증의 알려진 한계** (`firmware/rtu_py/ecu_secoc.py` · `embedded-security/include/frame_validator.h`):
- **MAC 4바이트:** 키 없는 무작위 위조는 시도당 2^-32. 500kbit/s 버스를 통째로 써서 초당 약 4,000 프레임을 보내도 성공 확률 50% 까지 약 2^31 번 = 약 6일이고, 첫 실패부터 `CAN_AUTH_FAIL` 경보가 난다. AUTOSAR SecOC 도 줄인 MAC 을 쓴다 - 단 실제 차량은 대개 더 긴 MAC 과 신선도 값을 쓴다.
- **카운터 동기화는 선택:** 기본은 처음 본 값을 믿는다(TOFU) - 수신기 재시작 직후 녹음해 둔 유효 프레임 하나가 통과하고, 1000 프레임 넘게 끊기면 정상 프레임이 계속 거부된다(벡터 `frame_tofu_*_KNOWN_LIMIT`). `require_sync=True`(C: `fv_receiver_set_sync`)면 수신기의 무작위 값(nonce)에 키를 가진 송신기만 답할 수 있는 challenge-response 로 카운터를 맞추고, 긴 단절 뒤에는 다시 맞춘다. 필드버스 시뮬레이션은 기존 결과를 바꾸지 않으려고 기본값(TOFU)을 그대로 쓴다.
- **공유 키:** ECU 별 키(12-13)로 남의 ID 위조는 막지만, 게이트웨이 · 액추에이터처럼 여러 키를 가진 ECU 가 털리면 그 키로 위조할 수 있다.

**검증 방법의 한계:**
- **Python/C 동등성은 '옮긴 C 가 Python 과 같다'는 증거이지 명세가 맞다는 증거가 아니다.** 같은 사람이 Python 을 보고 C 로 옮겼고 기대 출력도 Python 이 만든다 - 명세의 잘못은 양쪽에 똑같이 들어간다(12-13 외부 검증이 찾은 급변 기준 불일치가 그 예다). 서로 독립된 두 구현(N-버전)의 이점은 없다.
- **고장 낸 C(뮤턴트):** 사람이 고른 12개 중 동등 뮤턴트 1개를 빼고 11개를 모두 잡는다. 자동 뮤테이션(`embedded-security/tools/auto_mutants.py`, 비교 · 논리 연산자를 하나씩 바꿈)은 165개 중 151개를 잡는다(91.5%). 살아남은 14개는 [검증 대응](docs/검증보고서_대응_2026-12-13.md) §3-2 에 하나씩 분류했다.
- **탐지 성능 수치는 직접 만든 시뮬레이터에 직접 주입한 공격으로 잰 것이다** - 공격의 종류 · 세기를 정한 사람과 방어를 만든 사람이 같다. 남이 만든 공정 · 공격으로는 공개 데이터셋 HAI 21.03 결과가 있다([결과 요약](docs/RESULTS.md)).
- **직접 구현한 암호:** SHA-256 · HMAC(C `sha256_hmac.c`, MicroPython `sign.py`)와 ECDSA P-256 검증기(`ecdsa_p256.py`, 공개 값만 다루는 검증 전용 - 서명은 PC 에서 `cryptography` 라이브러리로)는 교육 목적 구현이다. MAC 비교는 상수 시간(`ct_equal` · `hmac.compare_digest`)이지만 해시 연산의 부채널 성질은 측정하지 않았다. 표준 시험 벡터 통과는 정확성의 증거일 뿐이다.

### 폴더 역할

| 층 | 폴더 | 이 층의 질문 |
|---|---|---|
| 핵심 (먼저 볼 것) | `firmware/` `embedded-security/` `server/` `plant/` | 장치가 속지 않는가, 서버가 장치가 못 보는 것을 보는가 |
| 탐지 · 대응 | `rules/` `wazuh/` `ml/` `modbus/` `testbed/` `monitoring/` | 탐지가 어떻게 만들어지고 평가됐는가 |
| 확장 (실험) | `fieldbus/` `hw/` `network/` `smartgrid/` `supply-chain/` `plc/` | 같은 주제를 다른 층으로 넓힌 것 |
| 증거 · 산출물 | `docs/` `reports/` `spec/` | 숫자와 근거 (`docs/archive/개발문서_초안.md` 는 개발 일지 - 색인으로 찾아 읽는다) |
| 보관 | `docs/archive/` | 개발 일지 원본 · 색인 · 작업 기록 (읽는 용도가 아니라 찾는 용도) |
| 보조 | `tools/` `ci/` `security/` `dist/` | 시험 실행기 · 문서 생성기 · CI 요구사항 · Nuclei 템플릿 · Wokwi 에 올릴 묶음 |

## 관련 저장소

이 레포는 "소프트웨어 공급망 보안 + OT 보안" 이라는 같은 주제를 이루는 저장소 중 **OT 쪽**이다.

| 저장소 | 하는 일 | 이 레포와의 관계 |
|---|---|---|
| [api-security-supply-chain](https://github.com/zeldaim/api-security-supply-chain) | API-BOM · SBOM · VEX 로 "무엇이 정상 API 이고 무엇으로 만들어졌나"를 표준 형식으로, 명세에서 탐지 룰 자동 생성 | 이 레포의 서버 API 명세(라우트 자체)와 `supply-chain/` 의 같은 생각을 장치 서버에 적용 |
| [api-defense-lab](https://github.com/zeldaim/api-defense-lab) | 방어하는 쪽이 자기 룰 · 모델을 같은 조건에서 채점하는 연습장 (BOLA 탐지, 자동 차단) | 같은 접근(규칙과 ML 을 직접 비교하고 못 이긴 결과도 기록)을 Modbus · 센서에 적용 |

## 인프라 토폴로지

![인프라 토폴로지](docs/img/topology.png)

초록 = 인증 · 서명 있는 구간, 빨강 점선 = 인증 없는 구간(공격 표면), 회색 점선 = 연결하지 않음 · 미확인. 실제로 만들고 실행해 본 구성만 그렸다 (원본 `docs/img/topology.svg` · 생성 `tools/gen_topology.py`). 위쪽 ①~⑥ 은 장치 · 망 · 서버 · SCADA · 정수장 · 스마트그리드, 아래쪽 **⑦ 필드버스(가상 CAN · SocketCAN)** 와 **⑧ C 안전 라이브러리 · Python/C 동등성 검증**이 이번에 더한 부분이다. ⑧ 의 `rtu.ino` 연결과 ⑦ 의 서버 연결은 회색 점선(실서버 연결 미확인, Wokwi 래치 · PIN 해제는 사용자 보고)으로 그렸다.

추가 그림 (2026-12-08): 쿠버네티스 마이크로서비스 토폴로지 `docs/img/topology_k8s.png`(`gen.py` 의 허용 호출 표에서 생성) · 도커 테스트베드 탐지 층 · 장애/공격 시나리오 `docs/img/topology_testbed.png` · 장치 → 서버 전송 경로와 트러블슈팅 `docs/img/topology_device_tls.png`([`docs/archive/트러블슈팅_2026-12-08.md`](docs/archive/트러블슈팅_2026-12-08.md)).

문서가 많아서 목적별 안내를 따로 뒀다: [`docs/README.md`](docs/README.md).

장애 · 공격 런북 (2026-12-08): 도커 테스트베드에 탱크 물질수지 모델 · 패킷 센서의 비정상 폴링 · 응답 지연/단절 · 물질수지 탐지를 더하고, 비정상 폴링 · 임계치 우회 · 센서 고정 · 통신 지연/단절을 재현 → 탐지 → 복구 → 복구 확인까지 자동화(15/15) - [`docs/런북_장애_공격.md`](docs/런북_장애_공격.md), 개발 문서 3.57.

2차 고도화 (2026-12-08 오후): 시나리오 6종을 **공격 전 상태 · 입력 · pcap(sha256) · 룰 번호 · 탐지 근거 · 대응 · 복구 확인**이 남는 증거 묶음으로 바꾸고, 네트워크 센서 · 물리 모델 · 서버 탐지 · 자동 대응 · RTU 보고를 **하나의 사고 타임라인**([`docs/data/evidence/timeline.md`](docs/data/evidence/timeline.md))으로 합쳤다. 새로 만든 것: 유량계와 독립인 **예측 모델 탐지**(수위 · 유량을 함께 속이는 위조도 잡음) → 센서 격리 · 안전 모드, Modbus **형식 검사**(명령 주입), RTU 의 **heartbeat 타임아웃 → 독립 안전 제어**. 반복 측정 [`docs/data/measure_summary.md`](docs/data/measure_summary.md), 개발 문서 3.58, 런북 6절.

## 부품 → 역할

| 수업 부품 | 역할 | 수업 |
|---|---|---|
| 버튼 4개 + LCD | 현장 조작반 · 운전원 PIN | 4 · 12주차 |
| 서보 ×2 | 출입문 · 유출 밸브 | 8주차 |
| 초음파 | 수위계 (탱크 200cm) | 13주차 |
| PIR | 침입 감지 | — |
| LED (초록 · 빨강 · 파랑) | 열림 · 거부 · 유입 펌프 | 2주차 |
| 부저 | 출입 · 공정 경보 | 5주차 |
| 온습도 DHT11 (Wokwi: DHT22) | 설비실 온습도 — 40°C↑ 과열 · 85%↑ 결로/침수 | 11주차 |
| 포텐셔미터 ×3 (Wokwi) | 정수장 센서 3종의 아날로그 출력을 대신한다: pH(GPIO35) · 탁도(GPIO36) · 염소(GPIO39). 실물은 pH · 탁도 · 잔류염소 센서 | 시뮬레이션 (회로 · 제품명: `docs/img/circuit_labeled.png`) |
| LM35 (Wokwi: 가변저항) | 펌프 모터 온도 — 70°C↑ 펌프 강제 정지(인터록), 60°C↓ 해제 | 9 · 11주차 |

**시뮬레이터 대체 부품:** Wokwi 에 없는 부품은 같은 방식으로 흉내 낸다.

| 실물 | Wokwi | 다른 점 |
|---|---|---|
| DHT11 | DHT22 | 같은 계열 · 같은 라이브러리. 코드 `DHT_TYPE` 한 줄 (DHT11 은 정밀도 낮고 1초마다 읽기 가능) |
| LM35 | 가변저항 (GPIO34) | 출력 전압을 손으로 만든다. 계산식(1°C = 10mV)은 실물과 같음 |
| 시리얼 | 사건 기록 · 측정값 | 10주차 |

## 단계

| 단계 | 내용 | 상태 |
|---|---|---|
| 1 | 출입통제 본체 (`firmware/doorlock`): PIN · 레이트 리밋 잠금 · 배회 감지 · 사건 기록 | 코드 완료 · 출입통제 동작은 RTU 안에서 Wokwi 확인(PIN · 5회 잠금 · INTRUSION/MOTION), 단독 `doorlock` 스케치는 따로 안 돌림 |
| 2 | **RTU + FreeRTOS 작업 분리** (`firmware/rtu`, Arduino C++ 원형): 공정 제어 추가, 통신 중에도 제어 · 입력이 멈추지 않게. 분리 전 · 후 간격 측정 (`NET_IN_LOOP`) | Wokwi 컴파일 · 실행 완료(2026-11-22) — DHT 코어 0 이동(입력 간격 120~197 → 11~12 ms), vTaskDelayUntil(공정 주기 261 → 200 ms). `NET_IN_LOOP` 비교: 단일 구조 공정 2,062~4,067 ms · 밸브 열기 4초 지연 ↔ 작업 분리 200~203 ms (문서 3.2) |
| 2b | **장치 펌웨어를 MicroPython(파이썬)으로 재구현** (`firmware/rtu_py`, C++ 는 유지) - 판단 로직과 하드웨어를 나눠 PC 에서 시험 | **PC 검증 완료** - 펌웨어 시험 117개 (최신 수는 `python tools/run_all_tests.py`), 서명이 서버 `verify()` 통과, MicroPython 컴파일 확인, 분리 전·후 비교 PC 재현 (문서 3.15). **Wokwi 실행 확인(2026-11-29, MicroPython v1.28.0)** - 부팅 · PIN · 잠금 · 침입 · 수위 · 인터록 · DHT, 분리 전 2,291~6,103 ms ↔ 분리 후 233~250 ms, 서버 전송 200(첫 TLS 연결 동안 약 7초 제어 정지). 11-30 서버 전송은 재현 실패(문서 3.38) |
| 3 | 관제 서버 + 사건 전송(HMAC 서명) + AI 사고 리포트 (AI API 키는 서버에만) | **Wokwi → 터널 → 서버 전송 확인(2026-11-23)** — 인증서 확인 켠 채 200, 첫 연결 13.0초 → 연결 재사용 0.8초. 과정은 `docs/archive/개발문서_초안.md` 3.3. 규칙 기반 보고서 · 사이트별 권한(다른 사이트 403) 확인, **AI 보고서는 API 키를 넣은 뒤 확인**. **로컬 LLM 엔진 추가·실측(2026-11-25)** — Ollama(Qwen2.5 7B, 외부 호출 없음, 망분리 흉내)로 실제 사고 리포트 생성 확인. **발견**: 인젝션 문장을 줬더니 로컬 모델이 `suspicious_inputs`엔 정확히 적으면서도 `risk_level`은 인젝션이 시킨 대로 낮춰 답하는 모순이 실측됨(Claude보다 인젝션 저항 약함) — `risk_floor()`로 사건 종류 기준 최저 위험도를 사후에 강제해 고침, 실제 재현 테스트로 확인(문서 3.10) |
| 4 | 서버 ML — 레이트 리밋 아래 느린 무차별 대입 · 공정값 이상(설정값 조작) 탐지, 레이트 리밋과 비교 표. **정상 패턴은 실제 K-water 공공데이터로 학습** — 데이터 계층은 별도 공개 레포 [aquaflow-pipeline](https://github.com/zeldaim/aquaflow-pipeline) (수집 → ORC → DuckDB 얇은 버전) · 센서 값 재생 · 저장 전 품질 검증(조작 값 · 학습 데이터 오염 방지) | **4a 완료** — 느린 무차별 대입 서버 탐지(30분 10회 · 24시간 20회): 장치 레이트 리밋이 0회 잠근 공격을 10번째 실패에 탐지 (문서 3.4). 4b 예비: 실제 K-water 수위 변화 기준선(시간당 최대 44.5cm ↔ 장치 기준 1초 30cm, 약 2,400배 느슨) — **ML 3갈래 평가 완료(2026-11-30)** — ① 수위 · 요청 통계만 보면 ML 이 규칙을 못 이김, 정상이 바뀌면 오탐 17~47%(문서 3.16 · 3.18 · 3.27, `ml/`, `ml/traffic/`) ② **공정 관계 이상탐지(3.29, `ml/process/`)**: 펌프·밸브·수위·모터의 관계를 정상에서 배워 처음 보는 이상 8종을 시험 - 모터 센서 위조 · 펌프 약화 · 설정값 조작은 규칙 0 → ML 60~80%, 밸브 고장은 규칙이 더 나음(보완이지 대체 아님) ③ **AI 에이전트 · 이상행위 두 층(3.28, `ml/agent/`)**: 로컬 LLM 에이전트 44세션 실로그 + 사람 200세션 + 스크립트 이상 4종 - 규칙이 못 잡는 유효 토큰 이상행위를 학습 층 · 경고 층이 0% → 약 50%. 모두 합성 · 7B 에이전트 한계 명시, 배포 아닌 방법론 검증. **AI 룰 초안 제안 에이전트**(`server/tools/ai_rule_propose.py`, 2026-11-25) — 4a 두 창을 피하는 느린 시도(90분 간격)를 AI가 새 창(6시간/4회)으로 제안, 자동 검증(빠져나간 사례는 잡고 정상 운전 기록은 안 잡아야 통과) 통과까지 확인. **한 번 묻고 끝이 아니라 반복**(`propose_loop`) — 검증 실패 이유를 AI에게 다시 보여주고 재시도(기본 3번), 통과하면 바로 멈춤. AI는 초안만, 실제 반영은 사람이 `detect.py`에 손으로 (문서 3.9) |
| 5 | API 보안 — 사이트 A 계정으로 사이트 B 조회 · 제어(BOLA) 시연 → 수정 → 탐지 · 원격 명령 레이트 리밋 | **완료(원격 명령 레이트 리밋 제외)** — 취약 경로 v0(`LAB_VULN_BOLA=1` 일 때만)에서 다른 사이트 운전원이 사건 81건 조회 → 고친 v1 은 403, 둘 다 당한 사이트 탐지 기록에 남음 (문서 3.5) |
| 6 | API-BOM (명세 + 관측 트래픽 → API 목록 · 숨은 API) · 명세에서 탐지 룰 자동 생성 · CI 룰 시험 | **완료** — 명세는 FastAPI 라우트 자체(파일로 안 둬 drift 없음), `tools/gen_openapi.py` 로 문서용 추출(6개 작업). 전역 404·405 처리기가 명세 밖 호출을 `SHADOW_API_PROBE` 로 기록 — 5단계 취약 경로 `/api/v0`(기본 꺼짐)가 실제 "숨은 API" 사례. 시험 21개 통과 (문서 3.7) |
| 7 | 자동 대응 — 경보 → 플레이북 (출발지 차단 · 현장 안전 모드: 원격 명령 거부 · 알림) | **Modbus 구간 완료(2026-11-29)** — 탐지 → 출발지 차단 + 안전 모드(15분 TTL), 게이트웨이가 쓰기 거부, 운전원 해제, 실제 연결 시험 확인 (`server/app/respond.py`, 문서 3.11). **쓰기 기본 거부로 첫 쓰기까지 막음(3.21)**, 장치 펌웨어는 안전 모드를 받지 않음 |
| 8 | 공급망 — 라이브러리 버전 고정 · 펌웨어/서버 SBOM · 취약점 검사 · CI 빌드 서명 · 서명된 업데이트만 적용 | **서버 부분 완료(2026-11-26)** — 이미지·의존성 다이제스트/해시 고정, SBOM, 취약점 스캔, 서명·검증([`supply-chain/`](supply-chain/README.md)). 스캔이 찾은 starlette High 3건을 fastapi 업그레이드로 0건으로 만들고 테스트 26개 통과 확인. **펌웨어 부분 구현(2026-11-29, 문서 3.23)** - ECDSA P-256 서명 · SBOM(CycloneDX) · 서명된 업데이트만 적용(롤백 · 전원 차단 복구, 시험 42개). 전달 채널 · 실제 장치 실행은 아직. CI 서명(cosign keyless)은 2026-12-03 에 서버 SBOM · 취약점 결과 · 펌웨어 manifest 에 적용. **공급망 보강 5가지(2026-12-10, 문서 3.62)** - 설치 전 악성 목록 대조 · PURL · OpenVEX · grype↔Trivy 교차검증 · 기준선 대비 재검증, 시험 28개 · Actions 실행 확인(12-10) · OpenVEX 를 Trivy · grype 가 받아들임 |
| 9 | 점검 보고서 자동화 — KISA 주요정보통신기반시설 취약점 분석·평가 가이드를 기준으로 서버 · 장치 점검 → 양호/취약/해당없음 · 근거 · 조치 보고서 (구조는 기존 `kisa-windows-hardening-lab` 의 취약 조성 → 점검 → 하드닝 → 재점검을 재사용, 서버는 Unix 항목) | **거의 완료** — 공식 2026년판 가이드 118개 항목 확보(`docs/data/kisa_checklist.json`), 적용성 분류(`docs/data/kisa_applicability.md`), **증거 있는 16개 항목**을 `docs/data/kisa_evidence.json`에 정리해 `server/tools/kisa_report.py`가 AI(Claude)로 항목별 양호/취약/평가불가/해당없음·근거·조치를 생성 — 증거 없는 항목은 추측하지 않고 건너뜀. 스키마·AI 없는 대체 경로까지 확인, **실제 AI 판정은 API 키 없어서 아직 미확인** (나머지 102개 항목은 증거 보강 필요) |
| 10 | (선택) 기기 ML — 조작반 입력 리듬으로 운전원 판별 (TinyML) · Modbus TCP | **Modbus TCP 게이트웨이 완료(2026-11-29)** — 서버 상태를 `pymodbus` 로 SCADA 에 내보내고, 인증 없는 쓰기를 서버가 `MODBUS_UNAUTH_WRITE` 로 탐지 (`modbus/`, 문서 3.13). 장치 구간은 HTTPS 그대로(장치가 Modbus 를 직접 말하는 것은 아님) · 탐지만 하고 차단은 안 함. TinyML 은 안 함 |
| 10a | 발전 · 양수 연결 — 수위 · 밸브로 계산한 전력 ↔ 계량 보고 일관성 탐지 (스마트그리드 모사) | **완료(2026-11-29)** — `server/app/grid.py`, 서버 시험 37개 통과. 가정값 식이며 실제 스마트그리드 프로토콜이 아니고 수위 위조는 못 잡는다 (문서 3.12) |
| 10b | 스마트그리드 스택 연결 — Docker Hub 이미지(`siuj/smartgrid-flask`)에서 꺼낸 소스(`smartgrid/`)에 RTU 상태를 브리지로 전달 | **완료(2026-11-29)** — RTU 서버 → 브리지 → Flask → MongoDB · MQTT, 구독자 수신까지 확인 (문서 3.14). 스택은 인증이 없고 브리지→Flask 구간도 마찬가지(위조 POST 가 그대로 저장되는 것 확인). Grafana 는 연결 안 함 |
| 12 | 보강 5종(2026-11-29): 쓰기 기본 거부(3.21) · 구역 분리 정책 + 컨테이너 검증(3.22, `network/`) · 안전성 검증과 센서 위조 방어(3.24) · 공격 · 방어 측정(3.25, `tools/measure_defense.py`) · SCADA 화면(`modbus/scada_hmi.py`) | 완료 - 한계는 각 절에 |
| 13 | **Virtual OT 테스트베드**(2026-11-29): 실제 IP 대역 3개 · nftables 라우터 · 네트워크 센서 · RTU 에뮬레이터(펌웨어와 같은 `logic.py`) · 공격 · 방어 8단계 + 추가 시나리오 자동 실행 | 11/11 통과 (문서 3.26, `testbed/`) → 12-08 장애 · 공격 4개 추가 15/15 (3.57, [런북](docs/런북_장애_공격.md)) → 2차: S1~S6 증거 묶음 · 통합 타임라인 · 반복 측정 17/17 (3.58). 한 PC 의 도커이며 OPNsense · OpenPLC · Kali 는 쓰지 않음 |
| 14 | **룰 카탈로그 · Wazuh 룰 생성 · 인증 거부 탐지**(2026-12-02): 탐지 16종을 `rules/catalog.json` 한 곳에 모으고(코드와 어긋나면 시험 실패) Wazuh 룰 XML 을 거기서 생성(`tools/gen_wazuh_rules.py`, `wazuh/`), 서버 탐지를 JSON 로그로 내보냄(`DETECTION_LOG`), 장치 구간 서명 위조 · 재전송 거부를 탐지로 기록 | 서버 시험 84 → 104개 (문서 3.54). 실제 Wazuh 매니저 `wazuh-logtest`: 12-03 샘플 25/25 · 12-08 실제 로그 포함 79/79 (3.58) |
| 15 | **필드버스(가상 CAN) · C 안전 라이브러리 · 하드웨어 · 공급망 확장**(2026-12-02~03): 가상 CAN 버스 · 센서/액추에이터 ECU · 메시지 인증 · CAN-IDS(경보 5종 → 카탈로그 → Wazuh 룰) · IDS 와 독립인 안전 로직(와치독 · 인터락 · 비상정지) · 전력 이상 탐지 · 리눅스 SocketCAN · Verilog CAN-IDS/인터락(Yosys 넷리스트 + cocotb) · Secure Boot/롤백/전원 차단 모델 · RTOS 태스크 모델 · 펌웨어 SBOM 게이트 · **C 안전 라이브러리와 Python/C 동등성 검증(공통 벡터 62개)** · rtu.ino 연결. **전부 시뮬레이션**, CI 통과. Wokwi 확인: MicroPython 공유 로직 자가시험 32/32 통과(수동). Wokwi rtu.ino 의 부팅 · 주기 · 기존 기능 · 위조 의심 래치 · PIN 해제는 사용자 보고(래치 시리얼 로그는 없음). 미확인: 실제 Wazuh 매니저, 실물 CAN/MCU ([개발문서](docs/개발문서_필드버스.md) · [시나리오 매트릭스](docs/시나리오_매트릭스.md) · [검증 보고서](docs/검증_보고서_동등성.md)) | **구현 · CI 통과** |
| 16 | **서버 서비스 분리 · NetworkPolicy · mTLS · Terraform**(2026-12-06): 같은 코드를 역할별 서비스 9개로, 탐지 · 대응은 Redis Streams 워커. 허용 표에서 생성한 NetworkPolicy(양성 대조 54/54 → 14개만 열림), 서비스 사이 mTLS(HTTP 3구간 + Redis + PostgreSQL), Terraform 재현 72개 리소스 - `docs/마이크로서비스_분리.md`, 개발 문서 3.56 | **구현 · CI 통과** |
| 11 | 개발 문서(PDF) · 시연 영상(5~10분) · 스마트그리드(AMI) 적용 절 | **문서 · 영상 완료(2026-12-14), AMI 절은 안 씀** — 개발 문서 [PDF](제출/개발문서.pdf)(29쪽) · 구현 설명서 [PDF](제출/구현설명서.pdf)(23쪽) · 결과보고서 [PDF](제출/결과보고서.pdf)(44장), 목록은 [`제출/`](제출/README.md). 영상은 5~10분 기준에 맞춘 제출판 9:58 과 전체판 12:41 ([받기](docs/MEDIA.md)). 제출 폴더의 `시연파일.mp4` 는 전체판(12:40)이라 10분을 넘는다. AMI(스마트 계량) 적용 절은 따로 쓰지 않았다 — 계량값과 공정 상태의 일관성 탐지(10a)와 스마트그리드 스택 연결(10b)이 가장 가까운 결과이고, 실제 AMI 프로토콜(DLMS/COSEM 등) 적용은 하지 않았다 |

## 실행 (단계 1~2)
- **Wokwi (MicroPython, 제출 버전):** `firmware/rtu_py/README.md` 의 순서대로 (MicroPython 템플릿에 `main.py` 등 파일을 넣고 ▶)
- **Wokwi (C++ 원형):** wokwi.com → New Project → ESP32 → `firmware/rtu/` 의 `rtu.ino`(→ sketch.ino) · `diagram.json` · `libraries.txt` 붙여 넣기 → ▶
  - 수위: 초음파 센서 클릭 → 거리 슬라이더 (거리가 짧을수록 수위가 높음. 30cm = 수위 170cm → 밸브 열림)
  - 침입: PIR 클릭 → 움직임 시뮬레이션 (PIN 인증 없이 → `INTRUSION`)
  - 설비실: DHT22 클릭 → 온도 40°C↑ `ENV_HOT` · 습도 85%↑ `ENV_HUMID`
  - 모터 과열: 가변저항을 돌려 0.7V(=70°C) 넘기면 `INTERLOCK` · LCD 에 `PIL`. **시작 전 가변저항을 낮게** (가운데면 약 165°C 라 바로 인터록)
  - 시리얼: `log` = 사고 기록 · `stat` = 작업별 간격 · 스택 여유
  - 비교: 코드 맨 위 `#define NET_IN_LOOP 0` 을 `1` 로 바꾸면 1단계 구조(전송 중 멈춤)
- **컴파일 (로컬):** `arduino-cli compile --fqbn esp32:esp32:esp32 firmware/rtu`

## 실행 (단계 3 — 장치 → 서버)
1. 비밀값 (처음 한 번): `python server/tools/provision.py` → `server/.env` · `firmware/rtu/secrets.h` (둘 다 git 에 안 올라감)
2. 서버: `cd server && docker compose up -d --build` → `curl http://127.0.0.1:8090/healthz`
3. 터널 (시험할 때만): `docker compose --profile tunnel up -d tunnel` → `docker compose logs tunnel | grep trycloudflare` 의 주소를 `secrets.h` 의 `SERVER_URL` 에
4. Wokwi: 기존 탭에 **`secrets.h` · `ca_roots.h` 탭 추가** → ▶. 시리얼에 `NET wifi 연결` → `NET 보냄 N건 status=200 …ms`
   - `secrets.h` 탭이 없으면 2단계처럼 가짜 전송 (`STAT … net=fake`)
   - **`secrets.h` 를 넣은 채로 Wokwi 프로젝트를 저장하지 않는다** (Wokwi 프로젝트는 링크로 남에게 보일 수 있음). 저장했다면 `provision.py --force` 로 새로 만든다
5. 확인: `docker compose logs api` — 거절은 이유가 로그에만 남는다 (`bad_signature` · `stale_timestamp` · `replayed_seq` …)
6. 다 쓰면 터널 닫기: `docker compose --profile tunnel stop tunnel`

장치 쪽 동작: 사건을 0.3초 모아 최대 10건씩 보냄 · 실패(401 · 429 · 5xx · 연결)는 그 묶음을 들고 1→2→…30초 간격으로 다시 · 다시 보내도 안 되는 거절(400 · 403 · 409 · 413)은 버림(장치 `log` 에는 남음) · 보낼 때마다 새 번호 · 새 시각 · 새 서명. **연결 재사용:** Wokwi 에서 TLS 핸드셰이크가 11~12초(Cloudflare 가 약 17초에 끊음)라 한 번 맺은 연결을 계속 쓰고, 사건이 없으면 30초마다 `/healthz` 로 연결을 살려 둠 — STAT `net_conn_new`(새 연결 수) · `net_ping`(유지 요청 수)로 확인. 신뢰 목록 앞에 중간 인증서 WE1 을 넣어 무거운 P-384 확인을 건너뜀. 서버 인증서는 `ca_roots.h` 의 루트 CA 로 확인 (`setInsecure` 안 씀, 다시 만들기 `python server/tools/make_ca_roots.py`).

## 관제 앱 (2026-12-16 · 12-17 갱신)
흩어져 있던 관제 화면을 왼쪽 메뉴 하나로 모은 앱. 운전원 토큰으로 로그인하면 HttpOnly 세션 쿠키(8시간)로 바뀐다.

| 메뉴 | 내용 |
|---|---|
| 관제 · 개요 / 사건 / 규칙별 오탐률 | 맡은 사이트의 장치 · 안전 모드 · 차단 · 오늘 점검 상태, 탐지를 사건으로 확인 · 담당 · 종결(판정 필수), 판정 기반 규칙별 오탐률 (3.72 · 3.73) |
| 점검 · 보고서 · 점검 항목 | 매일 도는 점검 30개 항목(CI · 취약점 · 커널 KEV · Nuclei · API-BOM · KISA · Dependabot · 서버)의 오늘 값 · 전날 · 지난 기록 |
| 점검 · 보고서 · 보고서 | 자동 일일 보고서(상태 · 이유 · 근거 확인을 통과한 서술 · 다음 할 일 · 검증에서 버린 문장)와 종합 보고서 |
| 대시보드 (플러그인) | Grafana 3개 · Prometheus 경보 · SCADA HMI · 정수장 HMI · 필드버스 실시간을 앱 안에서 (iframe) |

- 주소: compose `http://127.0.0.1:8090/console/`, kind 는 게이트웨이 `/console/`
- 보고서 폴더 연결: `RTU_REPORT_DIR=D:/rtu-reports docker compose up -d` (서버는 읽기 전용으로만 본다)
- 대시보드 목록 바꾸기: `server/.env` 에 `CONSOLE_PLUGINS=[{"id":"grafana","group":"Grafana","name":"…","url":"http://…"}]` - CSP 는 이 목록의 출처만 앱 안에 띄우게 허용한다. Grafana 는 `GF_SECURITY_ALLOW_EMBEDDING=true`(monitoring/docker-compose.yml)
- 설계 · 보안 판단 · 확인: `docs/archive/개발문서_초안.md` 3.72 · 3.73 · 3.74

**화면 (2026-12-17, 왼쪽 메뉴 순서)** - 데모 그대로 찍은 것. 시연 영상 `제출/부가_통합관제앱/통합관제앱_시연.mp4` (1분 45초).

| | | |
|---|---|---|
| **개요**<br><img src="제출/부가_통합관제앱/img/console_app_overview.png" width="300"> | **사건**<br><img src="제출/부가_통합관제앱/img/console_app_cases.png" width="300"> | **규칙별 오탐률**<br><img src="제출/부가_통합관제앱/img/console_app_rules.png" width="300"> |
| **점검 항목**<br><img src="제출/부가_통합관제앱/img/console_app_checks.png" width="300"> | **보고서**<br><img src="제출/부가_통합관제앱/img/console_app_report.png" width="300"> | **Prometheus 경보**<br><img src="제출/부가_통합관제앱/img/console_app_prom_alerts.png" width="300"> |
| **SCADA HMI (배수지)**<br><img src="제출/부가_통합관제앱/img/console_app_scada.png" width="300"> | **Grafana 배수지 RTU 상태**<br><img src="제출/부가_통합관제앱/img/console_app_grafana_reservoir.png" width="300"> | **정수장 공정 HMI (실제 수질)**<br><img src="제출/부가_통합관제앱/img/console_app_plant_hmi.png" width="300"> |
| **Grafana 정수장 보안 관제**<br><img src="제출/부가_통합관제앱/img/console_app_grafana_plant.png" width="300"> | **필드버스 HMI (공격 중)**<br><img src="제출/부가_통합관제앱/img/console_app_fieldbus_hmi.png" width="300"> | **Grafana 필드버스 실시간 (공격 중)**<br><img src="제출/부가_통합관제앱/img/console_app_grafana_fieldbus.png" width="300"> |

**실제 정수장 수질 위의 탐지 (12-17):** 정수장 센서의 평소 값은 실제 기록(성남정수장, 한국수자원공사 공공데이터 194시간)을 재생한다 - MicroPython 펌웨어 `PLANT_SOURCE = "replay"` · C++ 펌웨어 `PLANT_SOURCE_REPLAY 1` · 데모 장치가 같은 표(`tools/gen_kwater_table.py`). 훔친 장치 키로 pH 7.30(먹는물 기준 안)을 보내면 그 시설의 평소 값에서 벗어나 1분 안에 '공정 기준선 이탈' 사건 (`demo/attack_plant_spoof.py`).

**다른 PC 에서:** `demo/` - Docker Desktop 만 있으면 `start.cmd`(또는 `cd demo && docker compose up -d --build`) 한 번으로 관제 앱 + 가상 테스트베드 + 지표 + Grafana 가 전부 뜬다. 
**원격으로: `demo/tunnel.ps1`(열 때마다 토큰 · 장치 비밀을 무작위로). 자세히는 `demo/README.md` · 개발 문서 3.75.

## 실제 관제에 연결하려면 (2026-12-17)
주소만 바꾼다고 실제 정수장에 붙지 않는다. 단계는 `docs/실제연결_단계.md` 에 정리했다.

1. **읽기 전용 어댑터** `adapter/historian_csv.py` - 현장 반출 CSV → 서명된 사건, 이어 보내기, 원본에는 쓰지 않음
2. **섀도 모드** 서버 `SHADOW_MODE=1`(탐지 · 사건은 만들고 차단 · 알림은 안 함) · `adapter/shadow_eval.py`(성남 194시간: 화면 고정 pH 경고선이 평소 7.2% 울림)
3. **개인 계정 · 2단계 인증(TOTP) · 역할(viewer / operator)** `server/app/accounts.py` - TLS · 비밀 관리 · 이중화는 아직
4. 보안 심사 → 정식 협약 아래 시범 운영 (기관 승인 사항)

## 알려 둘 제약
- 이 PC 는 Windows 애플리케이션 제어 정책이 ESP32 컴파일러를 막는다 — 실행은 Wokwi 에서 한다 (2026-11-22 실행 확인, 측정값은 `docs/archive/개발문서_초안.md` 3.2). 컴파일만은 WSL Ubuntu 의 `arduino-cli` 로 확인할 수 있다 (2026-12-03, `rtu.ino` 가 ESP32 코어 3.2.0 으로 컴파일됨).
- Wokwi 웹의 가상 Wi-Fi 는 **인터넷으로만** 나간다. 내 PC(localhost)로 들어오는 Private Gateway 는 유료라, 3단계 서버 연결 방식(터널 등)은 따로 정한다.
- Wokwi 공개 게이트웨이는 트래픽을 모니터링한다 — 실제 비밀값은 보내지 않는다.
- 실제 PLC · 산업 프로토콜이 아닌 **흉내**다. 공정 제어는 히스테리시스 한 개짜리 단순 제어.

## 라이선스

[Apache License 2.0](LICENSE). 참고한 외부 프로젝트의 고지는 [THIRD_PARTY.md](THIRD_PARTY.md).
