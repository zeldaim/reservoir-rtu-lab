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
python testbed/scenarios/run_scenarios.py          # 공격 · 방어 8단계 + 추가 시나리오 11개를 자동 실행 (약 1분)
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

## 두 노트북으로 옮기기 (확장 가이드 - 아직 실행해 보지 않았다)
공격 쪽만 두 번째 노트북으로 옮기는 것이 1차 목표다.
1. 노트북 A(방어): 이 테스트베드를 띄우고 라우터에 **물리 LAN 쪽 인터페이스**를 하나 더 준다. Docker Desktop(Windows)은 macvlan 이 안 되므로 **리눅스 호스트(WSL2 가 아닌 실제 리눅스 또는 VM 브리지 모드)** 가 필요하다.
2. 노트북 B(공격): 같은 공유기(인터넷이 끊긴 격리 공유기 또는 핫스팟)에 붙이고 Kali 또는 `nmap` 으로 A 의 라우터 외부 주소를 스캔한다.
3. 달라지는 것: 센서가 보는 출발지 IP 가 실제 노트북 B 의 주소가 된다. 나머지(규칙 · 탐지 · 대응)는 같다.
**격리된 두 대의 노트북 안에서만 한다. 학교 · 회사 · 공용 와이파이에는 스캔하지 않는다.**

## 한계 (솔직하게)
- 한 PC 의 도커 위다. 방화벽은 **진짜 방화벽 장비(OPNsense 등)가 아니라 리눅스 라우터 컨테이너의 nftables** 다. OpenPLC · Node-RED · Kali 는 쓰지 않았다(SCADA 는 우리 최소 화면, 탐지는 서버 규칙, 공격은 nmap + 자작 스크립트). Wazuh 는 이 테스트베드에 붙이지 않고, 테스트베드가 쓴 로그를 실제 매니저의 `wazuh-logtest` 에 넣어 확인했다(12-08).
- 서버 컨테이너는 기존 이미지에 `ip` 명령이 없어 기본 경로를 지우지 못했다(나머지 컨테이너는 인터넷으로 나가는 길이 없는 것을 확인).
- RTU 에뮬레이터의 물리 모델은 단순하다(탱크 물질수지 · 펌프 곡선 · 토리첼리 밸브 · 1차 지연 모터, 값은 가정). 실제 설비 동역학이 아니다.
- 센서는 IPv4 TCP 만 본다. 정상 흉내 공격(허용 출발지 · 정상 속도)은 못 잡는다 - 시나리오 3 · 4 가 보여 주듯 이 경우 단서는 **데이터 무결성(SCADA 값 ↔ 장치 상태)과 운전 시간**뿐이다.
