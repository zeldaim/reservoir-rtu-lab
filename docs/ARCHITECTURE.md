# Architecture Document — 구조와 신뢰 경계

RTU(현장 장치)부터 서버, 보안 사이드카, MQTT, 공급망까지의 구성과, **어디서 누가 누구를 믿는가**를 한곳에 정리한다.
모든 구성은 시뮬레이터(Wokwi)와 한 PC 의 Docker 에서 실제로 만들어 돌려 본 것만 적었고, 실제 설비가 아니다.
측정값은 [Security Validation Report](VALIDATION_REPORT.md), 시연 순서는 [Demonstration](DEMO.md).

## 1. 전체 구조

```mermaid
flowchart LR
  subgraph FIELD["현장 OT 구역 192.168.10.0/24"]
    RTU["RTU 에뮬레이터 / ESP32<br/>Modbus 502 · 인증 없음"]
    SC["보안 사이드카 :5021<br/>역할 · 값 범위 · 분당 횟수"]
    PLC["현장 PLC OpenPLC .14 :502 (PLC 구성만)<br/>ST 수위 제어 100ms · 서버 미연동"]
    IOS["원격 I/O .15 :502<br/>탱크 · 모터 · 유량계 물리"]
  end
  subgraph IT["관제 IT 구역 192.168.20.0/24"]
    HMI["SCADA 화면 :8095"]
    SRV["관제 서버 FastAPI<br/>탐지 · 대응 · 보고서<br/>API 박자 검사(에이전트 속도)"]
    PIVOT["침해 가정 PC .66"]
  end
  subgraph ATK["공격망 192.168.30.0/24"]
    ATT["공격자 .10"]
  end
  FW{{"라우터 nftables<br/>기본 거부 + IDS"}}
  MQ["MQTT 브로커<br/>TLS 8883 · 인증 · ACL"]
  GR["Grafana / Prometheus"]

  HMI -->|"Modbus 읽기·제한된 쓰기"| SC --> RTU
  RTU -->|"HTTPS 사건 · HMAC 서명"| SRV
  SRV -->|"차단 목록 1초 폴링"| FW
  SRV -->|"안전 모드 15분 TTL"| SC
  ATT -.->|"기본 차단"| FW
  PIVOT -.->|"기본 차단"| FW
  FW --- RTU
  FW -.->|"운전원 PC 만 502 허용"| PLC
  PLC <-->|"Modbus 폴링"| IOS
  SRV --> MQ --> GR
```

실선 = 허용된 통로, 점선 = 방화벽이 기본으로 막는 통로. 실제 그림: `docs/img/topology.png` (초록 = 인증 · 서명 구간, 빨강 점선 = 인증 없는 구간). 슬라이드용 ①~⑥ 에 ⑭ 현장 PLC 를 더한 그림은 `docs/img/topology_core.png`, 한 화면 판은 `docs/ppt/img/topology_onepage.png` (2026-12-12).

### 1.1 어디서 도는가 · 망 구역과 통로 · 데이터와 근거의 흐름 (2026-12-02, 스마트그리드 · 보고서 · Nuclei · CI 포함)

![호스트 배치: PC 한 대 안의 Docker 묶음 네 개와 바깥과 닿는 세 선](img/topology_hosts.svg)

PC 한 대(Windows, RAM 16GB, RTX 5060) 안에 묶음 여섯 개(관제 서버 · 테스트베드 · 관측과 TLS MQTT · **스마트그리드**(Flask · MongoDB · Mosquitto, 원본 그대로 인증 없음) · 보고서용 로컬 LLM · ZenSOC)가 돈다. 바깥과 닿는 선: 장치 사건(Cloudflare 터널, PC 로 들어오는 포트 없음) · GitHub(코드 push, 매일 **보고서 push** 는 공개 레포 [`rtu-reports`](https://github.com/zeldaim/rtu-reports), CI 결과 읽기) · Slack 알림. 점선 상자는 계획(Rocky VM)이거나 필요할 때만 띄우는 것(Falco · Ollama · 캡처).

![망 구역: IT · OT · 공격망이 라우터로만 이어지고 허용 통로는 구성마다 정해져 있다](img/topology_zones.svg)

라우터의 기본 정책은 거부다. 기본 구성의 열린 통로는 ① SCADA → RTU:502(Modbus) ② RTU → 관제 서버:8000 둘뿐이고, 사이드카 구성은 ①을 SCADA → 사이드카:5021(+지표 9102)로, 정수장 구성은 SCADA · 정수장 화면 → 사이드카:5022 를 더한다. 두 구성은 서로 다른 덮어쓰기 파일(`rules_sidecar.nft` · `rules_plant.nft`)이라 함께 켜지 않으며 그림은 둘을 겹쳐 그렸다. RTU → 서버 구간은 라우터가 출발지를 바꿔(masquerade) 서버가 응답 경로를 모르게 한다. 서버는 판단만 하고 집행은 라우터 · 사이드카가 서버의 차단 목록을 1초마다 읽어서 한다. 빨간 점선 = 기본으로 막히는 경로.

![데이터와 근거의 흐름: 운영 데이터는 스마트그리드 · MQTT · 화면으로, 보증 근거는 CI 에서 매일 보고서 · 공개 레포로](img/topology_flows.svg)

위 줄은 운영 데이터(브리지가 관제 서버 API 를 읽어 스마트그리드 Flask · MongoDB · Mosquitto 로, 정수장 브리지가 TLS MQTT 로 보내 exporter · Prometheus · Grafana 까지), 아래 줄은 보증 근거(CI 결과 · 레포 파일 → 수집기 → 코드 규칙이 상태, 로컬 LLM 이 서술 → 검증기 → 보고서 · 대시보드 · 캡처 → `rtu-reports`). 빨간 점선 = 인증 없는 구간 - 스마트그리드 쪽 익명 `grid/data` 위조는 아직 통한다(3.42).

![쿠버네티스 마이크로서비스 토폴로지: 밖 → gateway → ingest · operator → report, 워커 3종, 모든 서비스가 Redis · PostgreSQL 에 mTLS](img/topology_k8s.png)

쿠버네티스로 나눈 서버(개발 문서 3.56): 화살표 14개가 NetworkPolicy 로 열린 경로 전부다. 원본 `network/k8s/microservices/gen.py` 의 `SERVICES` · `FLOWS` 에서 `tools/gen_topology_extra.py` 가 그린다.

![장치 → 서버 전송 경로와 2026-12-08 트러블슈팅 다섯 지점](img/topology_device_tls.png)

장치 → 서버 전송 경로(Wokwi → Cloudflare 빠른 터널 → cloudflared · nginx · FastAPI)와 2026-12-08 에 막힌 지점: `docs/archive/트러블슈팅_2026-12-08.md`.

![도커 테스트베드: 세 망 · 라우터 패킷 센서 · 탱크 물리 · 장애/공격 시나리오 주입 지점과 측정표](img/topology_testbed.png)

도커 테스트베드의 탐지 층(개발 문서 3.57 · 3.58): 라우터의 패킷 센서가 SCADA 폴링을 엿들어 폴링 출발지 · 속도 · 응답 지연/무응답 · 물질수지(수위 ↔ 유입 - 유출) · 예측 모델(펌프 · 밸브 → 수위, 유량계와 독립) · Modbus 형식 위반을 본다. RTU 는 서버 heartbeat 를 10초 잃으면 스스로 독립 안전 제어로 간다. 시나리오 S1~S6 · T · F1 의 재현 · 탐지 · 복구 절차는 `docs/런북_장애_공격.md`, 시나리오별 증거와 통합 사고 타임라인은 `docs/data/evidence/`. 표의 측정값은 `docs/data/testbed_scenarios.json` 에서 그림을 만들 때 읽는다.

**호스트를 나눌 때 바꿀 연결:** 장치 · 게이트웨이 → 서버(127.0.0.1 에만 연 포트를 호스트 IP 로 + 두 호스트 사이 방화벽 허용) · Prometheus → 지표(같음) · Wazuh → ZenSOC 봇(`alerts.json` 파일 공유라 호스트를 못 넘음 → 봇을 매니저 쪽에 두거나 syslog 로) · 서버 → Ollama(주소만, 같은 IT 구역 안에서) · 사이드카 → RTU(평문 Modbus 라 자르지 않는다 - OT 구역은 한 호스트에). 자르는 선이 IT ↔ OT 경계와 겹치면 라우터 역할을 실제 방화벽이 맡게 된다.

그림 원본은 SVG 자체다(좌표를 직접 쓴 파일, 텍스트 편집기로 고친다). 위 1 절의 Mermaid 그림은 글로 쓰는 요약판이다.

### 1.2 필드버스 구역 (가상 CAN, 시뮬레이션 · 2026-12-02)
실선 = 구현되어 시험을 통과한 부분. IDS 는 버스를 엿보는 수동 탭이고 안전 로직은 IDS 와 독립이다. 상세 · 한계는 개발 문서 3.55.
```mermaid
flowchart LR
  subgraph FIELD["필드 구역 FIELD_BUS (가상 CAN)"]
    S["센서 ECU<br/>ADC 양자화 · 펌프 전력"]
    A["액추에이터 ECU<br/>안전 로직: 와치독 · 인터락 · 비상정지"]
    BUS(("가상 CAN 버스<br/>프레임 = 페이로드+카운터+MAC"))
    ATK["공격 주입<br/>위조 · 재전송 · 플러딩"]
    IDS["CAN-IDS (수동 탭)"]
    S --- BUS
    A --- BUS
    ATK -.-> BUS
    BUS --> IDS
  end
  subgraph OT["OT 구역"]
    GW["게이트웨이 = RTU 에뮬레이터<br/>FIELD_TEL"]
  end
  subgraph IT["IT/관제 구역"]
    SV["서버: 사건으로 저장 (탐지 연결은 아직)"]
    CAT["rules/catalog.json"] --> WZ["Wazuh 룰 (자동 생성)"]
  end
  BUS --> GW --> SV
  IDS -- "경보 JSON" --> CAT
```

### 1.3 안전 판단의 이중 구현 (Python ⇄ C) 과 공통 검증 층 (2026-12-03)
같은 안전 판단(센서 위조 래치 · 모터 인터락 · 안전 인터락 · 프레임 검증)을 Python 과 C 로 구현하고, **공통 벡터**로 출력이 글자 단위로 같은지 자동으로 확인한다. 기대 출력은 Python 기준 구현이 만든다. 상세: `docs/검증_보고서_동등성.md`.
```mermaid
flowchart LR
  subgraph PY["Python (제출 펌웨어 · 기준 구현)"]
    LG["firmware/rtu_py/logic.py<br>ecu_safety.py · ecu_secoc.py"]
  end
  subgraph CC["C (embedded-security/, 호스트에서 시험)"]
    CL["sensor_guard · ecu_safety<br>frame_validator · sha256_hmac"]
  end
  VEC["공통 벡터 83개<br>(정상 · 위조 · 넘침 · 깨진 프레임 · 무작위)"]
  CMP["출력 글자 단위 비교<br>+ 새니타이저 + 고장 낸 C 11/11 · 자동 뮤테이션 91.5%"]
  INO["rtu.ino (C++ 원형)<br>USE_ECU_CORE · 복사본"]
  VEC --> LG --> CMP
  VEC --> CL --> CMP
  CL -. "복사 (어긋나면 시험 실패)" .-> INO
  INO -. "ESP32 컴파일 · Wokwi 실행 확인(래치 단계 로그는 없음)" .-> DEV["Wokwi ESP32"]
```
실선 = 자동 시험이 확인한 연결, 점선 = 컴파일까지만 확인했거나 미확인인 연결.

## 2. 구성요소

| 계층 | 구성 | 위치 | 역할 |
|---|---|---|---|
| 장치 | RTU 펌웨어 (MicroPython 제출본, C++ 원형) | `firmware/rtu_py`, `firmware/rtu` | 수위 · 밸브 · 펌프 자동 제어, PIN 출입통제, 센서 위조 래치, 사건 HMAC 서명, 서명된 업데이트만 적용, 시리얼 사건 로그(패리티 옵션 8E1, 수업 10주차) |
| 장치 | RTU 에뮬레이터 | `testbed/rtu_emulator` | 펌웨어와 **같은 `logic.py`** + 탱크 물리 모델 + Modbus TCP. 의도적으로 인증 없음 |
| 현장 PLC | OpenPLC v3 (IEC 61131-3 ST `reservoir.st`) · 원격 I/O `iosim` | `testbed/plc/`, `testbed/docker-compose.plc.yml` | 100ms 주기 수위 제어, HH 인터록, 모터 과열 · 센서 위조 우선, 설정값 입력 검증. OT 망 .14 / .15, 방화벽은 운전원 PC → 502 만 허용. 기존 공격 재생기로 7/7 측정(`docs/data/testbed_plc.json`, 12-12). 관제 서버와는 연동하지 않음 |
| 정수장 | 정수장 에뮬레이터 · 센서 19개 | `plant/` | pH · 탁도 · 염소 측정 사슬, 관계 탐지, 재생(K-water 실데이터) |
| 필드버스 | 가상 CAN 버스 · 센서/액추에이터 ECU · CAN-IDS · 메시지 인증 · 안전 로직 · ECU 업데이트 거부 | `fieldbus/` | 프레임 수준 시뮬레이션. 게이트웨이는 RTU 에뮬레이터에 붙는다(`attach_field`), 경보는 카탈로그 · Wazuh 룰로 이어진다 |
| 안전 판단 C 구현 | C 안전 라이브러리 · Python/C 동등성 검증 | `embedded-security/` | 센서 가드 · 안전 인터락 · 프레임 검증 · SHA-256/HMAC. 공통 벡터 62개로 Python 기준 구현과 대조(일반 + 새니타이저 빌드), `rtu.ino` 에 `USE_ECU_CORE` 로 연결 |
| 현장 방어 | 보안 사이드카 (Modbus 프록시) | `modbus/sidecar.py`, `testbed/sidecar_policy.json` | RTU 앞에서 신원 · 역할 · 쓰기 주소 · 값 범위 · 분당 횟수 검사, `/metrics` |
| 현장 방어 | 게이트웨이 · 허니팟 | `modbus/gateway.py` | 쓰기 기본 거부, 가짜 포트 접촉 시 선제 차단 |
| 망 | 라우터 (nftables + IDS) | `testbed/router` | 기본 거부, 허용 통로 2개, 포트 스캔 · 쓰기 · IT→OT 이동 탐지, 서버 차단 목록을 방화벽에 반영 |
| 서버 | 관제 서버 | `server/app` | 사이트별 토큰 · BOLA 차단, 탐지(`detect.py` · `plant_detect.py` · `modbus_detect.py`), 대응(`respond.py`), 사고 보고서, 에이전트 속도 공격 탐지(`agent_tempo.py`, 12-16 - 실패 뒤 즉시 재시도 · 토큰 뿌리기 · 새 토큰 즉시 사용 · 기계 박자) |
| 서버 | nginx | `server/nginx.conf` | 레이트 리밋 · 차단 목록 |
| 메시징 | MQTT 브리지 · 브로커 | `smartgrid/` | 정수장 센서 · 경보 발행, 인증 + ACL + TLS 포트별 정책 |
| 관측 | Prometheus · Grafana | `monitoring/` | 사이드카 · 정수장 · MQTT · 서버 탐지 패널, 경보 룰 9개(정책에서 생성) |
| 공급망 | SBOM · 서명 · 배포 게이트 · 설치 전 차단 | `supply-chain/` | 의존성 해시 고정, CycloneDX SBOM(PURL 검사), cosign 서명, 취약점 게이트, 알려진 악성 패키지 대조(`pre-block`), OpenVEX 내보내기, grype↔Trivy 교차검증, 기준선 대비 재검증 (12-10), 설치 해시 고정 누락 제거 · PyPI 소스 감사 매일(`pypi_audit.py`, 12-12), 외부 이미지 다이제스트 · 외부 소스 커밋 고정 검사(`pin_check.py`, CI, 12-16) |

## 3. 데이터 흐름

1. **제어 흐름 (OT 안).** SCADA 화면 → 사이드카(:5021) → RTU(:502). 방화벽이 SCADA 의 RTU 직접 경로를 없애므로 사이드카가 유일한 통로다.
2. **사건 보고 (OT → IT).** RTU 가 사건을 0.3초 모아 최대 10건씩 HTTPS 로 보낸다. 토큰 + 시각 + 일련번호 + HMAC 서명을 붙이고, 서버는 서명 · 시각 · 일련번호를 검증한다(위조 401, 재전송 409). 서버 인증서는 루트 CA 를 고정해 확인한다(`setInsecure` 안 씀).
3. **탐지 → 대응 (서버).** 사건 · 게이트웨이 · 센서(IDS) 보고 → 탐지 규칙 → `respond.py` 플레이북 → **출발지 차단**(방화벽 반영) + **안전 모드**(15분 TTL, 원격 쓰기 거부) + 운전원 알림. 해제는 운전원이 한다. 서버 API 요청 자체의 박자(에이전트 속도)도 탐지하며, 이 탐지는 출발지 차단 + 알림만 하고 **안전 모드는 걸지 않는다** - 공정 쪽 증거 없이 망 신호만으로 현장 쓰기를 멈추지 않는다.
4. **정수장 측정 사슬.** 센서(가변저항) → ESP32 ADC → 서명한 `PLANT_TEL` 사건 → 서버 → 에뮬레이터 → SCADA 화면. 서버 · 사이드카 모니터가 센서 사이의 관계(투입 → pH 등)를 보고 깨지면 `PLANT_RELATION_BREAK`.
5. **MQTT.** `plant_bridge` 가 `plant/sensors` · `plant/alerts` 를 발행한다. 운영 포트는 TLS 8883 + 인증 + ACL, 평문 포트에는 진짜 자격증명을 보내도 `plant/#` 에 못 쓴다.

## 4. 신뢰 경계

| # | 경계 | 넘는 것 | 신원 · 검증 | 실패하면 | 남은 위험 (측정으로 확인한 것) |
|---|---|---|---|---|---|
| B1 | 공격망 → OT/IT | 모든 패킷 | nftables 기본 거부 | 스캔 · 접속 불가 (nmap 열린 포트 0) | 방화벽 오설정 · 직접 개방 시 무효 |
| B2 | IT → OT (SCADA → RTU) | Modbus 읽기 · 쓰기 | 사이드카: IP 신원(시연) 또는 mTLS CN, 역할 · 주소 · 값 범위 · 분당 횟수 | 쓰기 거부, RTU 불변 | **RTU:502 가 직접 열리면 사이드카 우회** (SC6 · PL6). IP 신원은 같은 망 안 위조에 약함 |
| B3 | RTU → 서버 (HTTPS) | 사건 묶음 | 토큰 + HMAC + 시각 + 일련번호 + 루트 CA 고정 | 401 / 409 거부 | 거부는 탐지(`DEVICE_AUTH_REJECT`)로 남는다(사이트 · 이유마다 60초 1건). MicroPython 은 TLS 동안 약 7초 제어 정지, **Wokwi ESP32 의 TLS 전송은 12-08 이후 실패 - 원인 확인 전**(탐침 `tools/wokwi/tls_probe.py`) |
| B4 | 서버 → 방화벽 · 사이드카 | 차단 목록, 안전 모드 | 서버가 판단, 1초 폴링으로 집행 | 차단 지연 약 0.3~1초 | 폴링 간격만큼 지연, 장치 펌웨어는 안전 모드를 직접 받지 않음 |
| B5 | 서버 API (사이트 간) | 사건 · 탐지 조회 | 사이트별 토큰 + 요청 박자 검사(12-16) | 다른 사이트 접근 403 · 기계 속도 시도는 출발지 차단 | 취약 경로 `/api/v0` 는 시연용(기본 꺼짐). 속도 탐지: 로컬 LLM 에이전트 실제 기록 재생 50~89% (mistral 7B 4세션은 0%), 대부분 '빠른 재시도' - 생각 시간이 긴 외부 대형 모델 · 느린 시도는 빠져나갈 수 있다. 사람 쪽은 합성 기록만 |
| B6 | 브로커 (MQTT) | 센서 · 경보 | TLS + 인증 + ACL | 위조 발행 미도달 | **익명 `grid/data` 위조는 원본 Flask 호환 때문에 통함**, 시험용 자체 CA (갱신 · 폐기 없음) |
| B7 | 빌드 → 배포 | 이미지 · 의존성 · 펌웨어 | 해시 고정 · SBOM · cosign · ECDSA P-256 서명 · 배포 게이트 | 서명 불일치 시 적용 거부 · 알려진 악성 패키지 이름이면 이미지 빌드 전에 중단 | 펌웨어 전달 채널 미완 (CI 서명은 서버 SBOM · 취약점 결과 · 펌웨어 manifest 에 적용됨) · 목록에 없는 새 악성 패키지. 외부 이미지 · 소스는 다이제스트 · 커밋으로 고정(12-16, 예외 1개), 빌드 중 apt · pip 다운로드는 고정 밖 |
| B8 | 사람 (운전원) | 해제 · 설정 | 운전원 토큰, 현장 PIN | — | 토큰 탈취 시 신원 탈취 |
| B9 | 서비스 → 저장소 (쿠버네티스 판) | DB · 공유 상태 | 같은 CA 의 클라이언트 인증서(mTLS). PostgreSQL 은 인증서 이름(CN)을 허용 호출 표에서 만든 맵과 대조(12-16) | 맵에 없는 서비스 인증서는 DB 접속 거부(e2e ⑧) | **Redis 는 CA 만 본다**(8.2 에 CN 매핑 없음). PostgreSQL 은 이 방식 때문에 비밀번호 확인이 빠졌다 |

신뢰하지 않는 것: 공격망, 침해 가정 PC(.66), 인증 없는 RTU Modbus 자체, 센서 값(그래서 관계 · 범위로 검사한다), 허용된 출발지에서 온 명령(그래서 값 범위와 SCADA ↔ 장치 일치를 본다).

## 5. 방어 층

한 층이 뚫려도 다음 층이 막도록 겹쳤다. 층마다 못 막는 것을 알고 있다.

| 층 | 막는 것 | 못 막는 것 |
|---|---|---|
| 방화벽 기본 거부 | 스캔 · 무단 접속 | 오설정 · 허용된 통로 안의 공격 |
| 사이드카 정책 | 무인증 쓰기, 권한 밖 쓰기, 범위 밖 값 | 사이드카를 거치지 않는 경로, 정상 흉내 |
| 게이트웨이 · 허니팟 | 첫 쓰기 거부, 스캔 선제 차단 | 출발지를 계속 바꾸는 공격(IP 기준) |
| 서버 탐지 · 대응 | 느린 무차별 대입, 쓰기 시도, 관계 깨짐 | 관계를 지키며 센서 둘을 같이 속이는 것 |
| 서버 API 박자 검사 | 실패 뒤 즉시 재시도 · 토큰 뿌리기 · 찾은 토큰 즉시 사용 (자동화 · AI 에이전트) | 사람 속도로 느리게 시도하는 공격, 출발지를 나눠 보내는 공격 |
| 장치 자체 방어 | 불가능한 수위 변화 래치, 모터 과열 인터록 | 천천히 일관되게 위조하는 것 |
| PLC 프로그램 안 방어 | 수위 넘침(HH 인터록) · 범위 밖 설정값 · 모터 과열 · 센서 위조 래치 | 웹 화면 기본 계정(openplc/openplc)으로 프로그램 교체 · STOP — 알려진 취약점, 방화벽을 열면 닿음 |
| 공급망 | 변조된 의존성 · 펌웨어 · 알려진 악성 패키지(설치 전) | 아직 안 닫은 전달 채널 · 새 악성 패키지 · 이름이 비슷한 패키지(typosquat) |

## 6. 설계 판단

- **RTU 는 인증 없는 채로 두고 앞에 프록시를 세운다.** 기존 장비를 못 바꾸는 OT 현장 방식. 펌웨어를 고치지 않고 정책 한 줄로 막는다.
- **허용된 운영 콘솔은 자동 차단 대상이 아니다.** 신원이 맞는 쪽의 정책 위반(분당 초과 · 안전 범위 위반)은 `MB_BLOCK` + `policy <이유>` 로 보고하고 `MB_WRITE`(차단 입력)로는 안 보낸다.
- **거부와 탐지는 다르다.** 거부만 하고 기록이 없으면 공격이 계속돼도 운전원은 모른다 (B3 의 알려진 빈틈).
- **ML 은 규칙을 대체하지 않고 규칙이 못 보는 자리(센서 위조 · 설정값 조작)에 둔다.** 요청 통계만으로는 규칙을 못 이겨 배포하지 않았다.
- **자동 차단에는 오탐이 거의 없는 신호만 쓴다.** 허니팟 접촉은 즉시 차단, 이상행위 학습 층은 경고만.
- **보안 자동 대응과 안전 계층을 나눈다 (12-16).** 망에서 본 신호(에이전트 속도 등)는 출발지 차단 · 알림까지만 하고, 현장 쓰기를 멈추는 안전 모드는 공정 · Modbus 쪽 증거가 있을 때만 건다. 오탐 하나가 설비 운전을 멈추지 않게 하려는 것이다.

## 7. 한계

한 PC 의 Docker 이고 방화벽은 nftables 컨테이너다(OPNsense 등 실장비 아님). 물리 모델은 단순하고 모든 값은 시뮬레이션이다. MicroPython 장치의 Wokwi → 서버 TLS 전송은 11-29 에 한 번 성공(3.15.1)했지만 그 뒤 재현되지 않았다(C++ 로 확인, 개발 문서 3.38). 같은 코드가 MicroPython unix 에서는 통과해 ESP32 쪽 메모리를 의심하지만 확인 전이다(3.70). 현장 PLC 는 OpenPLC 런타임이지만 실제 정수장 PLC 가 아니고, 관제 서버에 보고하지 않아 방어를 서버 탐지가 아니라 PLC 가 한 행동으로 판정했다(설치 스크립트 의존성은 해시 고정이 아님). 근거: `docs/archive/개발문서_초안.md` 3.26 · 3.30 · 3.32 · 3.34 · 3.67~3.71, `docs/보고서_2026-12-12_PLC_공급망.md`.
