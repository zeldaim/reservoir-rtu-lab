# 계획: 필드버스(CAN) 층 + 하드웨어 IDS

상태: **계획만 있다. 코드는 아직 없다.** (2026-12-02 작성) 다른 컴퓨터에서 이어서 하기 위한 인수인계 문서.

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

## 순서 (단계마다 시험이 통과하는 상태로 끝낸다)
1. 필드 구역 + 가상 버스 + ECU 2개 + 게이트웨이 연동 (정상 데이터가 기존 서버까지 올라간다)
2. 공격 주입 + Python CAN-IDS + 카탈로그/Wazuh 연결 (포트폴리오 핵심)
3. Verilog IDS + cocotb + 벡터 공유 CI
4. 개발문서 새 절(3.55) + 토폴로지 그림 + ATT&CK 매핑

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
