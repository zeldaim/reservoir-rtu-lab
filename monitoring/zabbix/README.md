# Zabbix 템플릿: RTU Sidecar by HTTP

RTU 사이드카(`modbus/sidecar_proxy.py --metrics-port 9102`)의 Prometheus 지표를 Zabbix 가 HTTP 로 읽어 항목과 경보로 만든다.
기존 Prometheus + Grafana(`monitoring/`)는 그대로 두고, 같은 지표를 Zabbix 로도 감시하는 보조 경로다.

## 쓰는 법 (Zabbix 7.0)
1. Data collection → Templates → Import → `rtu-sidecar-by-http.yaml`
2. 호스트를 만들고 템플릿 `RTU Sidecar by HTTP` 를 연결한 뒤 매크로를 맞춘다.
   - `{$RTU.METRICS.HOST}` 사이드카 주소 (기본 `host.docker.internal`), `{$RTU.METRICS.PORT}` 기본 9102
   - `{$RTU.LEVEL.HH}` 190 · `{$RTU.LEVEL.LL}` 20 (`tools/gen_prom_rules.py` 의 envelope 와 같은 값)

## 항목 (7개) 과 경보 (8개)
| 항목 | 경보 | Prometheus 룰 대응 |
|---|---|---|
| `rtu.metrics.get` (HTTP, 30초) | 2분간 데이터 없음 | RtuMetricsMissing |
| `rtu.level_cm` | ≥ HH (High) · ≤ LL (High) | RtuLevelOverflowRisk · RtuLevelDryRisk |
| `rtu.safe_mode` | = 1 (Average) | RtuSafeModeOn |
| `rtu.blocked_sources` | > 0 (Average) | RtuSourcesBlocked |
| `rtu.denied.unsafe` | 최근 5분 증가 (Average) | RtuUnsafeCommandDenied |
| `rtu.denied.rate` | 최근 5분 증가 (Average) | RtuWriteRateLimited |
| `rtu.denied.unauthorized` | 최근 5분 증가 (High) | RtuUnauthorizedWriteAttempt |

## 검증 (2026-12-20, 홈랩 Zabbix 7.0.32)
- 사이드카와 같은 형식의 지표를 내주는 모사 서버(nginx)로 시험했다. **실제 사이드카에는 연결해 보지 않았다.**
- 정상 값 → 항목 7개 모두 올바른 값 수집, 문제 0건.
- 장애 값(수위 195cm · 안전 모드 · 차단 2 · 거부 카운터 증가) → 경보 6개 발화(수위 넘침 · 안전 모드 · 차단 · 안전 위반 거부 · 쓰기 제한 · 권한 위반). 정상 값으로 되돌리면 모두 해소.
- 모사 서버를 멈추면 "2분간 데이터 없음" 발화.
- **시험하지 못한 것:** 수위 고갈(≤ LL) 경보, 지표가 `NaN` 일 때의 동작.

## 알아 둘 점
- Zabbix 의 Prometheus 패턴은 `sum()` 집계를 받지 않고, 여러 시계열이 매칭되면 값을 못 뽑는다. 그래서 함수 코드(fc)별 시계열을 합쳐야 하는 `RtuRequestSpike`(요청 폭주)는 옮기지 못했다.
- 마스터 항목은 이력 보관을 1시간으로 둔다. `history: 0` 이면 `nodata()` 경보가 켜지지 않는 것을 실측으로 확인했다.
- 거부 카운터 경보는 "최근 5분 안에 값이 늘었는가"(`last - min(5m) > 0`)로 만들었다. Prometheus 의 `increase(...[5m])` 와 비슷하지만 같지는 않다.
