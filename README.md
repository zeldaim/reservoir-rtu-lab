# reservoir-rtu-lab — 무인 배수지 원격감시 장치(RTU) 보안 관제

ESP32 원격감시 장치(Wokwi 시뮬레이터)와, 그 장치를 지키는 관제 서버.
**출입통제(물리 침입) + 수위·밸브 공정(사이버 조작)** 을 한 장치에서 다루고, 공격 · 방어를 측정한다.
임베디드프로그래밍(아두이노) 과제로 시작해 기반시설(OT) 보안 포트폴리오로 확장했다. 시뮬레이터(Wokwi)와 가짜 장치로 측정한 결과이고 실제 시설은 아니다.

```
현장 RTU (ESP32 · MicroPython)                     관제 서버 (PC · Docker)
 출입: 조작반 PIN · 레이트 리밋 잠금 · PIR 침입   ──▶   nginx 레이트 리밋 · 차단 목록
 공정: 수위(초음파) · 밸브(서보) · 펌프 자동 제어        API (사이트 토큰) — BOLA 시연·수정
       넘침 · 고갈 · 급변 경보                           탐지: 룰(명세에서 자동 생성) + ML
 사건 기록 (HMAC 서명) · 서명된 업데이트만 적용          AI 사고 리포트 · 자동 대응
 LCD 에 요약 · 부저                               ◀──   (출발지 차단 · 현장 안전 모드 · 알림)
```

## 인프라 토폴로지

![인프라 토폴로지](docs/img/topology.png)

초록 = 인증 · 서명 있는 구간, 빨강 점선 = 인증 없는 구간(공격 표면), 회색 점선 = 연결하지 않음. 실제로 만들고 실행해 본 구성만 그렸다 (원본 `docs/img/topology.svg` · 생성 `tools/gen_topology.py`).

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
| 2b | **장치 펌웨어를 MicroPython(파이썬)으로 재구현** (`firmware/rtu_py`, C++ 는 유지) - 판단 로직과 하드웨어를 나눠 PC 에서 시험 | **PC 검증 완료(2026-11-29)** - 시험 33개(로직 27 + 통합 6), 서명이 서버 `verify()` 통과, MicroPython 컴파일 확인, 분리 전·후 비교 PC 재현 (문서 3.15). **Wokwi 실행은 아직** (`hal.py` · `transport.py` 미확인, `firmware/rtu_py/README.md` 에 목록) |
| 3 | 관제 서버 + 사건 전송(HMAC 서명) + AI 사고 리포트 (AI API 키는 서버에만) | **Wokwi → 터널 → 서버 전송 확인(2026-11-23)** — 인증서 확인 켠 채 200, 첫 연결 13.0초 → 연결 재사용 0.8초. 과정은 `docs/개발문서_초안.md` 3.3. 규칙 기반 보고서 · 사이트별 권한(다른 사이트 403) 확인, **AI 보고서는 API 키를 넣은 뒤 확인**. **로컬 LLM 엔진 추가·실측(2026-11-25)** — Ollama(Qwen2.5 7B, 외부 호출 없음, 망분리 흉내)로 실제 사고 리포트 생성 확인. **발견**: 인젝션 문장을 줬더니 로컬 모델이 `suspicious_inputs`엔 정확히 적으면서도 `risk_level`은 인젝션이 시킨 대로 낮춰 답하는 모순이 실측됨(Claude보다 인젝션 저항 약함) — `risk_floor()`로 사건 종류 기준 최저 위험도를 사후에 강제해 고침, 실제 재현 테스트로 확인(문서 3.10) |
| 4 | 서버 ML — 레이트 리밋 아래 느린 무차별 대입 · 공정값 이상(설정값 조작) 탐지, 레이트 리밋과 비교 표. **정상 패턴은 실제 K-water 공공데이터로 학습** — 데이터 계층은 별도 공개 레포 [aquaflow-pipeline](https://github.com/zeldaim/aquaflow-pipeline) (수집 → ORC → DuckDB 얇은 버전) · 센서 값 재생 · 저장 전 품질 검증(조작 값 · 학습 데이터 오염 방지) || **4a 완료** — 느린 무차별 대입 서버 탐지(30분 10회 · 24시간 20회): 장치 레이트 리밋이 0회 잠근 공격을 10번째 실패에 탐지 (문서 3.4). 4b 예비: 실제 K-water 수위 변화 기준선(시간당 최대 44.5cm ↔ 장치 기준 1초 30cm, 약 2,400배 느슨) — **ML 평가 완료(2026-11-29): 실제 K-water 8일 데이터로 IsolationForest 를 규칙과 비교 - ML 이 나은 점 없어 배포 안 함 (문서 3.16, `ml/`)**. **AI 룰 초안 제안 에이전트**(`server/tools/ai_rule_propose.py`, 2026-11-25) — 4a 두 창을 피하는 느린 시도(90분 간격)를 AI가 새 창(6시간/4회)으로 제안, 자동 검증(빠져나간 사례는 잡고 정상 운전 기록은 안 잡아야 통과) 통과까지 확인. **한 번 묻고 끝이 아니라 반복**(`propose_loop`) — 검증 실패 이유를 AI에게 다시 보여주고 재시도(기본 3번), 통과하면 바로 멈춤. AI는 초안만, 실제 반영은 사람이 `detect.py`에 손으로 (문서 3.9) |
| 5 | API 보안 — 사이트 A 계정으로 사이트 B 조회 · 제어(BOLA) 시연 → 수정 → 탐지 · 원격 명령 레이트 리밋 || **완료(원격 명령 레이트 리밋 제외)** — 취약 경로 v0(`LAB_VULN_BOLA=1` 일 때만)에서 다른 사이트 운전원이 사건 81건 조회 → 고친 v1 은 403, 둘 다 당한 사이트 탐지 기록에 남음 (문서 3.5) |
| 6 | API-BOM (명세 + 관측 트래픽 → API 목록 · 숨은 API) · 명세에서 탐지 룰 자동 생성 · CI 룰 시험 | **완료** — 명세는 FastAPI 라우트 자체(파일로 안 둬 drift 없음), `tools/gen_openapi.py` 로 문서용 추출(6개 작업). 전역 404·405 처리기가 명세 밖 호출을 `SHADOW_API_PROBE` 로 기록 — 5단계 취약 경로 `/api/v0`(기본 꺼짐)가 실제 "숨은 API" 사례. 시험 21개 통과 (문서 3.7) |
| 7 | 자동 대응 — 경보 → 플레이북 (출발지 차단 · 현장 안전 모드: 원격 명령 거부 · 알림) | **Modbus 구간 완료(2026-11-29)** — 탐지 → 출발지 차단 + 안전 모드(15분 TTL), 게이트웨이가 쓰기 거부, 운전원 해제, 실제 연결 시험 확인 (`server/app/respond.py`, 문서 3.11). **쓰기 기본 거부로 첫 쓰기까지 막음(3.21)**, 장치 펌웨어는 안전 모드를 받지 않음 |
| 8 | 공급망 — 라이브러리 버전 고정 · 펌웨어/서버 SBOM · 취약점 검사 · CI 빌드 서명 · 서명된 업데이트만 적용 | **서버 부분 완료(2026-11-26)** — 이미지·의존성 다이제스트/해시 고정, SBOM, 취약점 스캔, 서명·검증([`supply-chain/`](supply-chain/README.md)). 스캔이 찾은 starlette High 3건을 fastapi 업그레이드로 0건으로 만들고 테스트 26개 통과 확인. **펌웨어 부분 구현(2026-11-29, 문서 3.23)** - ECDSA P-256 서명 · SBOM(CycloneDX) · 서명된 업데이트만 적용(롤백 · 전원 차단 복구, 시험 42개). 전달 채널 · CI 자동 서명 · 실제 장치 실행은 아직 |
| 9 | 점검 보고서 자동화 — KISA 주요정보통신기반시설 취약점 분석·평가 가이드를 기준으로 서버 · 장치 점검 → 양호/취약/해당없음 · 근거 · 조치 보고서 (구조는 기존 `kisa-windows-hardening-lab` 의 취약 조성 → 점검 → 하드닝 → 재점검을 재사용, 서버는 Unix 항목) | **거의 완료** — 공식 2026년판 가이드 118개 항목 확보(`docs/data/kisa_checklist.json`), 적용성 분류(`docs/data/kisa_applicability.md`), **증거 있는 16개 항목**을 `docs/data/kisa_evidence.json`에 정리해 `server/tools/kisa_report.py`가 AI(Claude)로 항목별 양호/취약/평가불가/해당없음·근거·조치를 생성 — 증거 없는 항목은 추측하지 않고 건너뜀. 스키마·AI 없는 대체 경로까지 확인, **실제 AI 판정은 API 키 없어서 아직 미확인** (나머지 102개 항목은 증거 보강 필요) |
| 10 | (선택) 기기 ML — 조작반 입력 리듬으로 운전원 판별 (TinyML) · Modbus TCP | **Modbus TCP 게이트웨이 완료(2026-11-29)** — 서버 상태를 `pymodbus` 로 SCADA 에 내보내고, 인증 없는 쓰기를 서버가 `MODBUS_UNAUTH_WRITE` 로 탐지 (`modbus/`, 문서 3.13). 장치 구간은 HTTPS 그대로(장치가 Modbus 를 직접 말하는 것은 아님) · 탐지만 하고 차단은 안 함. TinyML 은 안 함 |
| 10a | 발전 · 양수 연결 — 수위 · 밸브로 계산한 전력 ↔ 계량 보고 일관성 탐지 (스마트그리드 모사) | **완료(2026-11-29)** — `server/app/grid.py`, 서버 시험 37개 통과. 가정값 식이며 실제 스마트그리드 프로토콜이 아니고 수위 위조는 못 잡는다 (문서 3.12) |
| 10b | 스마트그리드 스택 연결 — Docker Hub 이미지(`siuj/smartgrid-flask`)에서 꺼낸 소스(`smartgrid/`)에 RTU 상태를 브리지로 전달 | **완료(2026-11-29)** — RTU 서버 → 브리지 → Flask → MongoDB · MQTT, 구독자 수신까지 확인 (문서 3.14). 스택은 인증이 없고 브리지→Flask 구간도 마찬가지(위조 POST 가 그대로 저장되는 것 확인). Grafana 는 연결 안 함 |
| 12 | 보강 5종(2026-11-29): 쓰기 기본 거부(3.21) · 구역 분리 정책 + 컨테이너 검증(3.22, `network/`) · 안전성 검증과 센서 위조 방어(3.24) · 공격 · 방어 측정(3.25, `tools/measure_defense.py`) · SCADA 화면(`modbus/scada_hmi.py`) | 완료 - 한계는 각 절에 |
| 13 | **Virtual OT 테스트베드**(2026-11-29): 실제 IP 대역 3개 · nftables 라우터 · 네트워크 센서 · RTU 에뮬레이터(펌웨어와 같은 `logic.py`) · 공격 · 방어 8단계 + 추가 시나리오 자동 실행 | 11/11 통과 (문서 3.26, `testbed/`). 한 PC 의 도커이며 OPNsense · Wazuh · OpenPLC · Kali 는 쓰지 않음 |
| 11 | 개발 문서(PDF) · 시연 영상(5~10분) · 스마트그리드(AMI) 적용 절 | |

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

## 알려 둘 제약
- 이 PC 는 Windows 애플리케이션 제어 정책이 ESP32 컴파일러를 막는다 — 컴파일 · 실행은 Wokwi 에서 한다 (2026-11-22 실행 확인, 측정값은 `docs/개발문서_초안.md` 3.2).
- Wokwi 웹의 가상 Wi-Fi 는 **인터넷으로만** 나간다. 내 PC(localhost)로 들어오는 Private Gateway 는 유료라, 3단계 서버 연결 방식(터널 등)은 따로 정한다.
- Wokwi 공개 게이트웨이는 트래픽을 모니터링한다 — 실제 비밀값은 보내지 않는다.
- 실제 PLC · 산업 프로토콜이 아닌 **흉내**다. 공정 제어는 히스테리시스 한 개짜리 단순 제어.
