# PLC 관련 코드 모음

PLC(OpenPLC v3) 시험과 그와 함께 만든 PyPI 공급망 감사 코드를 한곳에서 찾기 위한 목록이다.
파일은 원래 자리에 그대로 두었다 — 옮기면 CI · compose · Dockerfile 경로가 깨진다. 아래 링크로 찾아간다.

## 1. PLC 본체 (`testbed/plc/`)

| 파일 | 하는 일 |
|---|---|
| [`reservoir.st`](../testbed/plc/reservoir.st) | PLC 제어 프로그램 (IEC 61131-3 ST). 자동 제어 · 모터 과열 인터록 · HH 넘침 정지 · 센서 위조 래치 · 설정값 검증 |
| [`iosim.py`](../testbed/plc/iosim.py) | 원격 I/O — 탱크 물리를 Modbus 슬레이브로 낸다. 판단 없음. 장애 주입 `motor_hot` · `level_jump` |
| [`test_iosim.py`](../testbed/plc/test_iosim.py) | iosim 단위 시험 |
| [`probe.py`](../testbed/plc/probe.py) | PLC 레지스터 · 코일 읽기/쓰기 (판정용) |
| [`plc_start.sh`](../testbed/plc/plc_start.sh) | 빌드 때 `reservoir.st` 등록 · 컴파일 · 원격 I/O 등록, 실행 때 웹서버(런타임) 시작 |
| [`Dockerfile`](../testbed/plc/Dockerfile) | `otlab-openplc` 이미지 (OpenPLC 를 `OPENPLC_REF` 로 받아 커밋을 `/openplc/COMMIT` 에 기록) |

## 2. 시험망 구성

| 파일 | 하는 일 |
|---|---|
| [`testbed/docker-compose.plc.yml`](../testbed/docker-compose.plc.yml) | 기본 compose 위에 `plc`(192.168.10.14) · `iosim`(192.168.10.15) 를 얹는다 |
| [`testbed/router/rules_plc.nft`](../testbed/router/rules_plc.nft) | 방화벽 — 운전원 PC → PLC 502 만 허용 |

## 3. 공격 · 방어 측정

| 파일 | 하는 일 |
|---|---|
| [`testbed/scenarios/run_plc.py`](../testbed/scenarios/run_plc.py) | 기존 공격 재생기 `attack.py` 로 PLC 를 때리고 PLC 의 행동으로 판정 (7개 시나리오) |
| [`testbed/scenarios/attack.py`](../testbed/scenarios/attack.py) | 공격 재생기 (RTU 시나리오와 공용, PLC 용으로 새로 쓰지 않음) |
| [`docs/data/testbed_plc.json`](../docs/data/testbed_plc.json) | 최근 측정 결과 |

## 4. PyPI 공급망 감사 (같은 12-12 작업)

| 파일 | 하는 일 |
|---|---|
| [`supply-chain/pypi_audit.py`](../supply-chain/pypi_audit.py) | 잠금 파일의 휠을 해시 검증으로 받아 **실행하지 않고** 풀어서 검사 (RECORD · sdist 비교 · 발행 증명) |
| [`supply-chain/pypi_audit_baseline.json`](../supply-chain/pypi_audit_baseline.json) | 발행 증명 기준선 |
| [`.github/workflows/pypi-audit.yml`](../.github/workflows/pypi-audit.yml) | 매일 06:41 KST 실행 |

## 실행

```sh
docker build -t otlab-openplc testbed/plc
docker compose -f testbed/docker-compose.yml -f testbed/docker-compose.plc.yml up -d
python testbed/scenarios/run_plc.py          # 결과 docs/data/testbed_plc.json
docker compose -f testbed/docker-compose.yml -f testbed/docker-compose.plc.yml down
```

PLC 시험은 GitHub CI 에 없다 — Docker 시험망이 필요해 로컬에서만 돈다.

## 측정 기록

| 날짜 | 결과 | 시간 |
|---|---|---|
| 2026-12-12 | 7/7 | 149초 |
| 2026-12-13 | 7/7 (재측정, 표본 수만 차이) | 154초 |

설명 · 한계: [`docs/보고서_2026-12-12_PLC_공급망.md`](../docs/보고서_2026-12-12_PLC_공급망.md)
