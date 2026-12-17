# 소스코드 모음 (임베디드 · 인프라)

무인 배수지 원격감시 장치(RTU) 프로젝트의 구현 코드만 모았다. 설명은 구현 설명서 부록 C.
폴더는 저장소와 같은 구조로 두었다 (시험이 서로의 파일을 상대 경로로 읽는다). 아래 표가 묶음 구분이다.

## 임베디드 (현장 방어선)

| 폴더 | 내용 | 파일 수 |
|---|---|---|
| `firmware/rtu_py/` | MicroPython 펌웨어 (제출 기준) - hal · logic · main · sign · transport · updater, 시험 tests/ | 29 |
| `firmware/rtu/` | Arduino C++ 원형 (FreeRTOS 작업 7개, C 센서 가드 사용) | 9 |
| `firmware/doorlock/` | 출입통제 단독 스케치 (1단계) | 3 |
| `embedded-security/` | C 안전 라이브러리 (센서 가드 · 안전 로직 · 프레임 검사) · 공통 입력 · Python/C 동등성 시험 | 32 |
| `fieldbus/` | 가상 CAN 필드버스 - 버스 · ECU · CAN-IDS · MAC+카운터 · 보안 부팅 모델 (선택 심화) | 33 |
| `hw/can_ids/` | 하드웨어 IDS (Verilog) · Yosys 합성 · cocotb 시험 (선택 심화) | 8 |
| `testbed/plc/` | 현장 PLC 제어 프로그램 (IEC 61131-3 ST) · 원격 I/O 시뮬레이터 | 6 |

## 인프라 (관제층)

| 폴더 | 내용 | 파일 수 |
|---|---|---|
| `server/` | 관제 서버 - FastAPI · nginx · 서명 검사 · 탐지 · 자동 대응 · 보고서 · compose | 69 |
| `modbus/` | Modbus 게이트웨이 · 보안 사이드카 · SCADA 화면 | 13 |
| `plant/` | 정수장 공정 모델 · 레지스터 표 · 관계 탐지 (서버 · Modbus · 펌웨어 시험이 불러 씀) | 24 |
| `testbed/` | 도커 테스트베드 - 세 망 compose · 방화벽 라우터(nftables) · 패킷 센서(ids.py) · RTU 에뮬레이터 | 19 |
| `monitoring/` | Prometheus · Grafana (대시보드 코드) | 9 |
| `wazuh/` | Wazuh 룰 · 수집 설정 | 2 |
| `rules/` | 탐지 규칙 목록 (catalog.json) | 1 |
| `supply-chain/` | 공급망 - SBOM · 취약점 게이트 · 악성 패키지 대조 · PyPI 감사 · 펌웨어 서명 | 45 |
| `smartgrid/` | 인증 없는 원본 (비교 대상) · MQTT 인증 + ACL 구성 | 18 |
| `spec/` | API 명세 (OpenAPI) · API-BOM | 2 |
| `network/` | 구역 정책 · OPNsense · 쿠버네티스 배포(서비스 9개) · NetworkPolicy · Terraform (선택 심화) | 19 |
| `.github/workflows/` | CI 워크플로 (시험 · 보안 검사) | 9 |
| `tools/apibom.py` | API-BOM 생성기 (server/tests/test_apibom.py 가 씀) | 1 |
| `tools/gen_wazuh_rules.py` | 탐지 규칙 목록 -> Wazuh 룰 생성기 (server/tests/test_rule_catalog.py 가 씀) | 1 |
| `tools/gen_fieldbus_dashboard.py` | 필드버스 Grafana 대시보드 생성기 (fieldbus/test_live.py 가 씀) | 1 |
| `demo/docker-compose.yml` | 통합 관제 앱 데모 구성 (network/test_policy.py 가 게시 포트 · 방화벽을 검사) | 1 |

합계 355개 파일 (이 README 제외, 시험 실행기 `run_tests.py` 포함).

## 시험 돌리기

```
pip install -r server/requirements.txt -r server/requirements-test.txt -r modbus/requirements.txt numpy scikit-learn cryptography paho-mqtt yowasp-yosys
python run_tests.py
```
C 단위시험은 C 컴파일러(gcc 또는 clang)가 있어야 돈다.

## 넣지 않은 것

- 설명 문서 · 그림 · 실행 기록 · 서명 번들 · 분석 결과 (설명은 개발문서 · 구현설명서에 있다)
- 시연 · 공격 재생 · 화면 녹화 도구: `testbed/scenarios/*` · `fieldbus/socketcan_demo.py` · `fieldbus/test_attack_chain.py` · `fieldbus/test_ids_attack.py` · `fieldbus/live/combo.html` · `modbus/_metrics_demo.py` · `modbus/_preview.py` · `modbus/_shot.py` · `modbus/scada_demo.py` · `server/tools/bola_demo.py` · `smartgrid/mqtt_security_demo.py`
- `tools/` 의 측정 · 문서 생성 도구 · `ml/` · `reports/` (분석 · 보고서)
- 비밀값 파일 (`rtu_secrets.py` · `secrets.h` · `.env`) 은 저장소에 없으므로 포함되지 않는다
- 코드 · 주석 안의 저장소 주소는 `<소스 저장소>` 로 가렸다

시험이 읽는 입력 파일(공통 입력 벡터 · SBOM · 서명된 펌웨어 매니페스트 · 취약점 스캔 결과)은 코드를 돌리는 데 필요해 남겼다.
