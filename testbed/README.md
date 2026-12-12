# Virtual OT 테스트베드

기존 ESP32 펌웨어(Wokwi)는 그대로 두고, **실제 네트워크와 방화벽 위에서** 공격 · 방어를 재현하는 두 번째 실행 모드.

| 모드 | 목적 | 무엇이 도나 |
|---|---|---|
| **Simulation** | 펌웨어 · 장치 로직 시험 | Wokwi 의 ESP32 (`firmware/rtu_py`, `firmware/rtu`) |
| **Virtual OT** | 실제 망 · 방화벽 기반 공격 · 방어 | 이 폴더: RTU 에뮬레이터(같은 `logic.py`) + 라우터(nftables 방화벽 + 네트워크 센서) + 서버 + SCADA 화면 + 공격자 |

```
 공격망 192.168.30.0/24          라우터 (nftables 기본 거부 + IDS)           OT 192.168.10.0/24
  attacker .10  ───────────────▶  .254                                  ┌────────────────────┐
                                    │  허용 통로만: SCADA→RTU:502         │ rtu .10            │
 IT 192.168.20.0/24                 │              RTU→서버:8000         │ RTU 에뮬레이터      │
  server .10 (FastAPI · 탐지 · 대응) │  서버의 차단 목록을 1초마다 방화벽에 반영 │ Modbus TCP 502     │
  hmi    .20 (SCADA 화면 :8095)  ◀──┘                                    └────────────────────┘
  pivot  .66 (침해됐다고 가정한 PC)
```

## 실행
```
docker build 가 필요하다 (이미지 한 개: python:3.12-slim + nmap · nftables · iproute2). 서버는 기존 rtu-api:latest 이미지를 쓴다.
docker compose -f testbed/docker-compose.yml up -d --build
python testbed/scenarios/run_scenarios.py          # 시나리오 17개를 자동 실행 (약 2분, 12-08 측정 123초)
브라우저: http://127.0.0.1:8095                     SCADA 화면 (이 PC 에서만 열린다)
docker compose -f testbed/docker-compose.yml down -v
```
공격자 컨테이너에서 직접 해 보기: `docker exec otlab-attacker-1 python /repo/testbed/scenarios/attack.py scan 192.168.10.10`
방화벽을 일부러 열어 보기(시연): `docker exec otlab-router-1 python /repo/testbed/router/fw.py expose 192.168.30.10` (닫기: `unexpose`)

## 구성 요소
| 경로 | 역할 |
|---|---|
| `rtu_emulator/` | 가상 RTU - 펌웨어와 **같은 `logic.py`** + 탱크 물리 모델 + Modbus TCP 서버(입력 · 코일 · 홀딩 레지스터) + 서버 보고 + 안전 모드 수신. 의도적으로 인증이 없다 |
| `router/rules.nft` | 정적 방화벽 규칙 (기본 거부, 허용 통로 2개) |
| `router/fw.py` | 서버의 차단 목록을 방화벽 집합에 반영 (자동 대응의 패킷 수준 집행) |
| `router/ids.py` | 네트워크 센서 - 원시 패킷에서 Modbus 쓰기 · 포트 스캔 · IT→OT 이동 시도 · 비정상 폴링 · 응답 지연/무응답 · 물질수지 · 예측 모델 불일치 · 형식 위반을 서버에 보고, Wazuh 용 JSON 로그와 Modbus pcap 도 남김 |
| `scenarios/attack.py` | 공격 도구 (nmap · pymodbus · 고속 폴링 · 형식 위반 프레임 · 재전송) |
| `scenarios/run_scenarios.py` | 시나리오 실행기 (17단계) - 증거와 시간을 `docs/data/testbed_scenarios.json` 에 저장 |
| `scenarios/evidence.py` | 시나리오 S1~S6 증거 묶음(`docs/data/evidence/S*.json` · `S*.pcap`) · 통합 사고 타임라인 `timeline.md` |
| `scenarios/measure.py` | 반복 측정 (라운드마다 새로 띄움 · 정상 운전 오탐 · 탐지/대응/복구 시간) → `docs/data/measure_summary.md` |
| `docker-compose.yml` · `Dockerfile` | 망 3개 + 컨테이너 7개 |

## PLC 구성 (OpenPLC v3, 2026-12-12)

RTU 에뮬레이터 옆에 **실제 PLC 런타임**을 둔다. 판단은 IEC 61131-3 구조화 텍스트(`plc/reservoir.st`)가 OpenPLC 안에서 100 ms 주기로 하고,
현장 입출력은 원격 I/O(`plc/iosim.py`, 탱크 물리 `rtu_emulator/physics.py` 재사용)가 맡는다. OpenPLC 가 원격 I/O 를 Modbus 마스터로 폴링한다.

```
docker build -t otlab-openplc testbed/plc            # OpenPLC 소스 빌드 + reservoir.st 컴파일 (이미지 약 1.4GB)
docker compose -f testbed/docker-compose.yml -f testbed/docker-compose.plc.yml up -d
docker exec otlab-hmi-1 python /repo/testbed/plc/probe.py 192.168.10.14 read      # 운전원 PC 에서 PLC 읽기
```

| 주소 | 역할 |
|---|---|
| `plc` 192.168.10.14 | OpenPLC 런타임 (커밋 `b5d4135`), Modbus 서버 502 · 웹 8080(어디에도 열지 않음) |
| `iosim` 192.168.10.15 | 원격 I/O: 입력 레지스터 0 수위 · 1 모터 x10 · 2 유입 · 3 유출, 코일 0 밸브 · 1 펌프. 장애 주입 `motor_hot` · `level_jump` |

PLC 의 SCADA 쪽 레지스터 지도는 RTU 에뮬레이터와 같다 (`reservoir.st` 머리말). 방화벽(`router/rules_plc.nft`)은 운전원 PC → PLC 502 만 연다.

확인한 것: 자동 제어(수위 139 → 168cm 에서 밸브 열림 · 펌프 정지, 상태 비트 0), ST 컴파일, `plc/test_iosim.py`.
첫 실행에서 시작 직후 입력 0 → 120cm 가 급변 래치를 걸어 펌프가 멈췄다 - 시작 2초(20 주기)는 급변 판정을 하지 않게 고쳤다.

한계: 펌웨어 `logic.py` 중 제어 · 인터록 · 경보 · 설정값 검증만 옮겼다(중앙값 필터 · 펌프 가드 · 사건 보고 · 서버 안전 모드는 없다).
PLC 는 관제 서버에 보고하지 않는다. OpenPLC 웹 화면은 기본 계정(openplc/openplc)을 그대로 쓴다 - 방화벽으로만 막았다.
OpenPLC 설치 스크립트가 받는 파이썬 패키지는 해시 고정이 아니고 `pypi-audit` 대상도 아니다. 공격 · 방어 시나리오 실행기는 아직 없다.

## 두 노트북으로 옮기기 (확장 가이드 - 아직 실행해 보지 않았다)
공격 쪽만 두 번째 노트북으로 옮기는 것이 1차 목표다.
1. 노트북 A(방어): 이 테스트베드를 띄우고 라우터에 **물리 LAN 쪽 인터페이스**를 하나 더 준다. Docker Desktop(Windows)은 macvlan 이 안 되므로 **리눅스 호스트(WSL2 가 아닌 실제 리눅스 또는 VM 브리지 모드)** 가 필요하다.
2. 노트북 B(공격): 같은 공유기(인터넷이 끊긴 격리 공유기 또는 핫스팟)에 붙이고 Kali 또는 `nmap` 으로 A 의 라우터 외부 주소를 스캔한다.
3. 달라지는 것: 센서가 보는 출발지 IP 가 실제 노트북 B 의 주소가 된다. 나머지(규칙 · 탐지 · 대응)는 같다.
**격리된 두 대의 노트북 안에서만 한다. 학교 · 회사 · 공용 와이파이에는 스캔하지 않는다.**

## 한계 (솔직하게)
- 한 PC 의 도커 위다. 방화벽은 **진짜 방화벽 장비(OPNsense 등)가 아니라 리눅스 라우터 컨테이너의 nftables** 다. Node-RED · Kali 는 쓰지 않았다(OpenPLC 는 12-12 에 별도 구성으로 추가 - 위 'PLC 구성'. SCADA 는 우리 최소 화면, 탐지는 서버 규칙, 공격은 nmap + 자작 스크립트). Wazuh 는 이 테스트베드에 붙이지 않고, 테스트베드가 쓴 로그를 실제 매니저의 `wazuh-logtest` 에 넣어 확인했다(12-08).
- 서버 컨테이너는 기존 이미지에 `ip` 명령이 없어 기본 경로를 지우지 못했다(나머지 컨테이너는 인터넷으로 나가는 길이 없는 것을 확인).
- RTU 에뮬레이터의 물리 모델은 단순하다(탱크 물질수지 · 펌프 곡선 · 토리첼리 밸브 · 1차 지연 모터, 값은 가정). 실제 설비 동역학이 아니다.
- 센서는 IPv4 TCP 만 본다. 정상 흉내 공격(허용 출발지 · 정상 속도)은 못 잡는다 - 시나리오 3 · 4 가 보여 주듯 이 경우 단서는 **데이터 무결성(SCADA 값 ↔ 장치 상태)과 운전 시간**뿐이다.
