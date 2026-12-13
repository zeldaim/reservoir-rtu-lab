# 계획: 필드버스(CAN) 층 + 하드웨어 IDS

상태: **1~8단계 구현 완료(시험 통과, 2026-12-02). E6 · E8 은 하지 않았다. 6단계의 cocotb(RTL) 시험은 로컬 PC 에 Icarus 가 없어 로컬 미실행이나 GitHub Actions 에서 통과했다(2026-12-03). 이후 SocketCAN · MicroPython 공유 로직 · SBOM 관리를 추가했다.** 단계별 시험 로그: `docs/test_logs/phase-N.txt`, 태그 `phase-N-complete`, 결과 요약은 개발 문서 3.55. 1단계는 가상 CAN 프레임 수준 시뮬레이션이며 실제 장비 검증이 아니다. (2026-12-02 작성) 다른 컴퓨터에서 이어서 하기 위한 인수인계 문서.

## 목적
지금 프로젝트는 "서버와 망에서 보는 보안"이다. 장치 바로 아래 버스(CAN)에서 보는 보안을 더하고, 반도체 교육에서 배운
MCU/펌웨어 · Verilog · 센서/전력 내용을 구현한다. 하드웨어는 사지 않고 시뮬레이션으로만 한다.
같은 구조로 발전소(밸브 · 터빈 ECU)와 차량(속도 · 브레이크 ECU)을 이름만 바꿔 설명한다.

## 구조
```
기존:  plant 에뮬레이터 --Modbus--> 사이드카 --> RTU --HTTPS--> 서버 --> 탐지/룰/Wazuh
추가:  plant 모델 -> [센서ECU · 액추에이터ECU] --CAN--> [게이트웨이 = testbed/rtu_emulator 확장]
                                    ^
                              CAN-IDS (Python 기준 + Verilog)
```
위쪽(서버 · 탐지 · 대응 · 룰 카탈로그 · Wazuh)은 그대로 재사용한다.

## 토폴로지 (계획 - 아직 만들지 않은 구성. 기존 토폴로지 그림은 docs/img/topology_*.svg)
GitHub 에서 그림으로 보인다. 점선 = 새로 추가할 부분.
```mermaid
flowchart LR
  subgraph FIELD["필드 구역 (신규, 가상 CAN)"]
    S["센서 ECU<br/>수위 · 전력"]
    A["액추에이터 ECU<br/>밸브 · 차단기"]
    BUS(("가상 CAN 버스"))
    ATK["공격 주입<br/>스푸핑 · 재전송 · 플러딩"]
    HW["CAN-IDS<br/>Python 기준 + Verilog"]
    S --- BUS
    A --- BUS
    ATK -.-> BUS
    BUS -.-> HW
  end
  subgraph OT["OT 구역 (기존)"]
    GW["게이트웨이 = RTU 에뮬레이터<br/>(CAN 수신 확장)"]
    SC["Modbus 사이드카"]
    PL["플랜트 에뮬레이터"]
  end
  subgraph IT["IT/관제 구역 (기존)"]
    SV["FastAPI 서버<br/>탐지 · 자동 대응"]
    CAT["rules/catalog.json"]
    WZ["Wazuh 룰 (자동 생성)"]
  end
  PL -. "값 발행" .-> S
  BUS --> GW
  GW --> SC
  SC --> SV
  HW -. "탐지 JSON" .-> SV
  SV --> CAT --> WZ
```
- 필드 구역은 `network/policy.json` 에 새 구역으로 추가하고, 게이트웨이만 상위 구역과 연결한다.
- 실선은 기존 경로를 그대로 쓰는 부분, 점선은 신규 구현이다.

## 새로 만들 것
| 만들 것 | 연결되는 기존 것 |
|---|---|
| `fieldbus/bus.py` 가상 CAN 버스 | `network/policy.json` 에 "필드" 구역 추가, 게이트웨이만 상위로 연결 |
| `fieldbus/ecu_sensor.py` · `ecu_actuator.py` | `plant/model.py` 값을 CAN 프레임으로 발행 |
| `fieldbus/can_ids.py` 기준 IDS | `rules/catalog.json` 에 탐지 종류 추가 (CAN_ID_UNKNOWN, CAN_PERIOD_ANOMALY, CAN_FLOOD, CAN_REPLAY - 이름은 제안) |
| `fieldbus/attack.py` | `testbed/scenarios/` 와 같은 형식 |
| `hw/can_ids/*.v` + cocotb 시험 | 같은 시험 벡터(`vectors.json`)를 Python 과 Verilog 가 공유, 결과가 다르면 CI 실패 |
| ATT&CK for ICS 열 | `rules/catalog.json` -> `tools/gen_wazuh_rules.py` 가 룰 생성 |

새 탐지 종류를 카탈로그에 넣으면 `server/tests/test_rule_catalog.py` 가 코드와의 일치를 강제하고 Wazuh 룰이 자동으로 만들어진다.

## 순서 (단계마다 시험이 통과하는 상태로 끝낸다) - 외부 제안 검토 후 개정(아래 절 참고)
**MVP (1/15 전에 끝낼 범위)**
1. **[완료]** 필드 구역 + 가상 버스 + 센서/액추에이터 ECU + 센서·ADC·전력 모델 + 게이트웨이 연동 (정상 데이터가 기존 서버까지 올라간다 - 게이트웨이는 `FIELD_TEL` 사건으로 기존 RTU 보고 경로에 실린다. 한계: 액추에이터 ECU 는 상태만 보관하고 plant 펌프를 직접 바꾸지 않는다(3단계). 서버 시험은 이 PC 에서 못 돌려 서버 코드는 건드리지 않았다)
2. **[완료]** 공격 주입 + Python CAN-IDS + 메시지 인증(E1) + 카탈로그/Wazuh 연결 (포트폴리오 핵심)
3. **[완료]** 안전 로직 + 와치독 + 비상정지/인터록 (S1, E3) - 탐지가 실패해도 설비는 안전 상태로 간다
4. **[완료]** 펌웨어 SBOM + 취약 버전 업데이트 거부 (S3) - 기존 `supply-chain/` 재사용이라 싸다
5. **[완료]** 개발문서 새 절(3.55) + 토폴로지 그림 + ATT&CK 매핑
**그 다음 (시간이 남을 때)**
6. **[완료]** Verilog CAN-IDS + 하드웨어 인터록 + cocotb + 벡터 공유 CI
7. **[완료]** Secure Boot + 롤백 방지 (E4)
8. **[완료(모델)]** FreeRTOS 태스크 구조 (E5), 합성 가능성 검사(Yosys)

## 외부 제안 검토 (2026-12-02)
다른 AI 가 낸 "8개 영역 + 8단계" 제안을 읽고 판단한 결과. 항목은 대부분 유효하지만 그대로 채택하지 않는다.

**채택 (계획에 추가)**
| # | 항목 | 이유 |
|---|---|---|
| S1 | 안전 로직: 비상정지 · fail-safe 전환 · 과전류/과전압 보호 · 비정상 명령 거부 · 인터록 | 탐지는 틀릴 수 있다. 탐지와 무관하게 설비를 안전하게 두는 마지막 방어선이다. 기존 문서의 fail-closed vs fail-safe 논점과 이어진다 |
| S2 | 센서 · 전력 모델 (ADC 양자화 · 노이즈, 전압 · 전류 · 부하), 제어 명령과 실제 전력 상태 비교 | 센서 스푸핑과 "명령 vs 실제 상태 불일치" 탐지의 입력이다. E6 과 합친다 |
| S3 | 펌웨어 SBOM · 취약 라이브러리 탐지 · 서명 검증 · OTA 공격 시나리오 · 취약/구 버전 배포 거부 | 이미 있는 supply-chain 철학의 확장이라 비용 대비 효과가 가장 크다 |
| S4 | Verilog 하드웨어 인터록 (`valve_enable = command_valid && pressure_safe && temperature_safe && interlock_ok` 꼴) | 반도체 교육과 보안의 좋은 연결점. 단 아래 "한계" 참고 |

**수정해서 채택**
- 제안의 흐름도는 `CAN IDS → Gateway ECU → Actuator ECU → Safety Logic` 을 직렬로 그렸다. 이대로면 IDS 가 고장나거나 공격받을 때 제어가 같이 멈추거나(fail-closed) 뚫린다(fail-open). **IDS 는 버스를 엿보는 수동 탭으로 두고(제어 경로 밖), 안전 로직은 액추에이터 바로 앞에서 IDS 와 독립적으로 둔다.**
- 제안의 "Gateway ECU" 를 새로 만들지 않는다. 기존 `testbed/rtu_emulator` 를 확장해 게이트웨이 역할을 맡긴다(중복 방지).
- 메모리 보호 · Root of Trust · 키 관리는 시뮬레이션에서 실제 MPU/eFuse 를 못 쓰므로 **"동작 모델과 시험"** 으로만 쓴다(구현했다고 쓰지 않는다).

**채택하지 않음 / 보류**
- "8개 영역 전부": ① 펌웨어 보안과 ⑥ 신뢰 체계, ② 센서와 ⑦ 전력이 서로 겹친다. 중복을 합치면 MVP 5단계로 줄어든다.
- "Phase 8 FPGA 합성 및 추가 검증": 시뮬레이션과 합성 가능성 검사(Yosys)까지만. 실제 FPGA 결과는 약속하지 않는다.
- 제안의 "Verilog IDS 를 필수 3단계" 는 안전 로직(S1)보다 뒤로 미뤘다. 안전 로직이 직무(관제 · 대응)에도, 문서의 논점에도 더 직결된다.

**한계 (문서에도 쓴다)**
- **인터록은 입력의 신뢰도까지만 안전하다.** `pressure_safe` 가 스푸핑된 센서 값에서 나오면 인터록은 뚫린다. 독립된 이중 센서나 타당성 검사(E2)를 입력 앞단에 둬야 의미가 있다.
- FreeRTOS 를 호스트(Windows/리눅스)에서 돌린 지연 · 우선순위 역전 측정은 **실시간 증거가 아니다.** OS 스케줄러가 끼기 때문이다. "구조를 구현하고 논리를 시험했다"까지만 쓴다. (호스트용 FreeRTOS 포트가 있는 것으로 알지만 이 환경에서 확인하지 못했다.)
- 다이어그램의 Wazuh 는 실제 매니저에서 검증하지 못했다(`wazuh/README.md` 참고).
- 목표 직무가 SOC 관제라서, 펌웨어 쪽을 아무리 깊게 해도 **탐지 · 로그 · 대응으로 이어지는 이야기**가 없으면 점수가 낮다. 모든 항목은 "서버에서 어떻게 보이는가"까지 연결한다.

## 임베디드(펌웨어) 추가 항목 - 전부 계획에 넣는다
`firmware/` 내부는 아직 읽지 않았다. 이미 있는 것과 겹치는지 시작 전에 확인한다. 시뮬레이션이라 "동작 로직을 모델링해서 시험했다"까지만 주장한다(실제 칩의 부트롬 · eFuse 는 검증 못 함).

| # | 항목 | 내용 | 교육 연결 | 단계 |
|---|---|---|---|---|
| E1 | CAN 메시지 인증 | 프레임에 카운터 + 짧은 MAC (SecOC 방식). 재전송 · 위조 방지, CAN-IDS 와 짝 | 통신 · 암호 | 2 |
| E2 | 장치 단 센서 검증 | 범위 · 변화율 · 이중 센서 교차 검증을 펌웨어에서 (서버의 PLANT_RELATION_BREAK 를 장치로 내림) | 센서 · ADC | 1~2 |
| E3 | 와치독 · 안전 상태 | 하드웨어 타이머로 무응답 감지, 통신 단절 · 이상 시 안전 상태(밸브 닫힘 등) 전환 | MCU | 1~2 |
| E4 | Secure Boot + 롤백 방지 | 기존 ECDSA 서명을 부트 단계에서 검증, 버전 카운터로 구버전 재설치 차단 | 신뢰 루트 | 3 이후 |
| E5 | RTOS 태스크 구조 | 센서 · 통신 · 탐지를 태스크로 분리, 우선순위와 지연 시간 측정 | MCU/RTOS | 3 이후 |
| E6 | 전력 · 부하 이상 탐지 | 소비 전류 패턴 모델링으로 비정상 동작 감지 | 회로 · 전력 | 3 이후 |
| E7 | 부팅 · 업데이트 장애 시험 | 전원 차단 · 업데이트 중단 · 잘못된 서명에서 안전하게 복구되는지 시험 | MCU | 3 이후 |
| E8 | MicroPython 7초 정지 개선 | 개발문서에 적힌 첫 TLS 핸드셰이크 정지, C++ 펌웨어와의 차이를 줄임 | MCU | 마지막 |

**우선순위**: E1~E3 을 필드버스 1~2단계와 함께 한다(같은 ECU 코드 안에서 "막고 · 알아채고 · 안전하게 멈춘다"가 한 이야기로 이어진다). E4 는 기존 서명 체계의 확장이라 그 다음, E5~E8 은 시간이 남을 때.
**위험**: 전부 하면 1/15 지원 마감 전에 끝나지 않을 수 있다. 단계마다 시험이 통과한 상태로 끝내고, 못 한 항목은 문서의 "한계/향후" 에 정직하게 남긴다.

## 코드를 읽고 확인한 것 (2026-12-02)
- **S3 는 상당 부분 이미 있다.** `firmware/rtu_py/updater.py` 에 롤백 차단(`ver <= cur_version` 이면 서명이 맞아도 거부)이 있고, `supply-chain/firmware/build_release.py` 가 매니페스트 · SBOM(CycloneDX) · ECDSA P-256 서명을 만든다. 남은 일 = "취약 버전 거부"(SBOM 의 취약 라이브러리를 막는 규칙)와 ECU 펌웨어로의 확장.
- **플랜트는 발전소가 아니라 정수장 모델**이다(`plant/model.py`, 센서 19개, `plant/regmap.py` 가 Modbus 레지스터 지도). 전력 모델은 새로 만든다 - 펌프 모터 전류 · 소비전력(원수 펌프 P-101, 송수 펌프 P-1001)이 자연스럽다.
- 센서 값이 장치로 들어오는 기존 경로: `plant/rtu_feed.py`(RTU 가 보낸 PLANT_TEL 3개 태그를 에뮬레이터에 반영). 필드버스는 이 앞단(센서 -> ECU -> CAN -> 게이트웨이)에 끼운다.
- **새 시험은 `tools/run_all_tests.py` 의 `SUITES` 에 등록해야** CI(`--strict`)가 돌린다. 등록 안 하면 조용히 빠진다.
- 이 PC(2026-12-02)에는 Icarus Verilog · Verilator 가 없다. Yosys 는 `pip install yowasp-yosys`(WebAssembly 판)로 쓸 수 있어 합성 + 넷리스트 시뮬레이션은 로컬에서 돌렸고, RTL 시뮬레이션(cocotb)만 CI 용이다.

## 시작하는 법
1. `git clone https://github.com/zeldaim/reservoir-rtu-lab.git && cd reservoir-rtu-lab && git checkout feat/fieldbus`
2. 이 문서를 읽는다. Claude Code 를 그 폴더에서 열고 첫 말로 "docs/archive/PLAN_fieldbus.md 읽고 1단계부터 시작해" 라고 한다.
3. 새 세션에는 이전 대화 · 기억이 없다. 처음에 알려 줄 것: 직설적 평가를 원한다 · 커밋과 PR 에 Claude 표기를 넣지 않는다 · 호칭은 편한 대로.
4. 단계 하나가 끝날 때마다: 시험 통과(`python tools/run_all_tests.py --strict`) -> 커밋 -> 푸시. 시험이 안 통과한 기능은 영상 · PPT · 문서에 넣지 않는다.

## 확인하지 못한 것 (시작 전에 확인)
- `firmware/`, `plant/model.py`, `testbed/rtu_emulator` 의 내부 - 연결 지점을 읽고 확정해야 한다.
- Windows 에서는 `vcan` 을 못 쓴다. Docker Desktop(WSL2) 커널의 `vcan` 지원 여부도 모른다. `python-can` virtual 인터페이스나 메모리 버스를 쓰면 로컬(Windows)과 CI(리눅스)가 같은 코드로 돈다.
- Wokwi 의 CAN 컨트롤러 지원 범위 (필요할 때만).
- Verilog 도구(Icarus Verilog / Verilator / cocotb / Yosys)가 새 컴퓨터에 설치되는지.

## 한계로 문서에 쓸 것
- CAN 시뮬레이션은 프레임 수준 모델이다. 실제 버스의 중재 · 비트 타이밍 · 오류 프레임은 재현하지 않는다.
- Verilog 는 시뮬레이션과 합성 가능성까지만 주장한다. 실제 FPGA 합성 결과 · 타이밍은 보증하지 않는다.
- "발전소/차량 보안을 구현했다"가 아니라 "그 환경의 위협 모델을 축소 재현했다"로 쓴다.

## main 에 합치는 기준
기술적 제약은 없다. 시험 · CI 통과 + 개발문서 갱신이 같이 되면 합친다. 제출 파일은 태그(`submission-2026-11-29`) 기준으로 따로 만든다.
브랜치: `feat/fieldbus`. 제출(12/8~14) 전에는 1~2단계까지만 현실적이다.

## 다른 컴퓨터에서 이어서 하기
```
git clone https://github.com/zeldaim/reservoir-rtu-lab.git
cd reservoir-rtu-lab
git checkout feat/fieldbus
```
- 환경 준비와 시험 실행은 `docs/REPLICATE.md` 를 따른다.
- 서버 시험: `cd server && python -m pytest`
- 룰 생성 일치 확인: `python tools/gen_wazuh_rules.py --check`
