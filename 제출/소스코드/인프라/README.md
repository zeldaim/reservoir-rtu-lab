# 인프라

| 폴더 | 내용 | 파일 수 |
|---|---|---|
| `server/` | 관제 서버 - FastAPI · nginx · 서명 검사 · 탐지 · 자동 대응 · AI 보고서 · compose | 56 |
| `modbus/` | Modbus 게이트웨이 · 보안 사이드카 · SCADA 화면 | 13 |
| `network/` | 구역 정책 · OPNsense · 쿠버네티스 배포(서비스 9개) · NetworkPolicy · Terraform | 21 |
| `testbed/` | 도커 테스트베드 - 세 망 compose · 방화벽 라우터(nftables) · 패킷 센서(ids.py) · RTU 에뮬레이터 | 20 |
| `monitoring/` | Prometheus · Grafana (대시보드 코드) | 9 |
| `wazuh/` | Wazuh 룰 · 수집 설정 | 5 |
| `rules/` | 탐지 규칙 목록 (catalog.json) | 1 |
| `supply-chain/` | 공급망 - SBOM · 취약점 게이트 · 악성 패키지 대조 · PyPI 감사 · 펌웨어 서명 | 53 |
| `smartgrid/` | 인증 없는 원본 (비교 대상) · MQTT 인증 + ACL 구성 | 19 |
| `spec/` | API 명세 (OpenAPI) · API-BOM | 2 |
| `.github/workflows/` | CI 워크플로 (시험 · 보안 검사) | 9 |

시연 · 공격 재생 · 화면 녹화용 파일은 넣지 않았다 (목록은 상위 README).
