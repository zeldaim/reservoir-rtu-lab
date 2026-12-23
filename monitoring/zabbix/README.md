# Zabbix 템플릿: RTU Sidecar by HTTP

RTU 사이드카(`modbus/sidecar_proxy.py --metrics-port 9102`)의 Prometheus 지표를 Zabbix 가 HTTP 로 읽어 항목과 경보로 만든다.
기존 Prometheus + Grafana(`monitoring/`)는 그대로 두고, 같은 지표를 Zabbix 로도 감시하는 보조 경로다.

## 쓰는 법 (Zabbix 7.0)
1. Data collection → Templates → Import → `rtu-sidecar-by-http.yaml`
2. 호스트를 만들고 템플릿 `RTU Sidecar by HTTP` 를 연결한 뒤 매크로를 맞춘다.
   - `{$RTU.METRICS.HOST}` 사이드카 주소 (기본 `host.docker.internal`), `{$RTU.METRICS.PORT}` 기본 9102
   - `{$RTU.LEVEL.NODATA}` 5m (이 시간 동안 수위 값이 없으면 "수위 미확인") · `{$RTU.LEVEL.HH}` 190 · `{$RTU.LEVEL.LL}` 20 · `{$RTU.REQ.PER.MIN}` 300 (`tools/gen_prom_rules.py` 의 envelope · RATE_PER_MIN 과 같은 값)

## 항목 (8개) 과 경보 (10개)
| 항목 | 경보 | Prometheus 룰 대응 |
|---|---|---|
| `rtu.metrics.get` (HTTP, 30초) | 2분간 데이터 없음 | RtuMetricsMissing |
| `rtu.level_cm` | ≥ HH (High) · ≤ LL (High) · **수위 미확인 (Warning, `{$RTU.LEVEL.NODATA}` 동안 값 없음)** | RtuLevelOverflowRisk · RtuLevelDryRisk (미확인 경보는 Zabbix 에만 있음) |
| `rtu.safe_mode` | = 1 (Average) | RtuSafeModeOn |
| `rtu.blocked_sources` | > 0 (Average) | RtuSourcesBlocked |
| `rtu.denied.unsafe` | 최근 5분 증가 (Average) | RtuUnsafeCommandDenied |
| `rtu.denied.rate` | 최근 5분 증가 (Average) | RtuWriteRateLimited |
| `rtu.denied.unauthorized` (no_role + fc + addr 합산) | 최근 5분 증가 (High) | RtuUnauthorizedWriteAttempt |
| `rtu.requests.rate` (함수 코드별 합산 후 초당 변화량) | 분당 > 매크로 (Average) | RtuRequestSpike |

## 검증 (2026-12-20, 홈랩 Zabbix 7.0.32)
**실제 `modbus/sidecar_proxy.py`** 를 Docker 컨테이너에서 돌리고, 그 뒤에 RTU 대역(수위를 돌려주는 Modbus 스텁)을 두고, 트래픽 생성기가 요청을 보냈다 (`home-soc-lab/homelab-zabbix-wazuh/rtu-real/`). 지표는 사이드카 코드가 만든 것이다. **실제 RTU 장치(ESP32)에는 연결하지 않았다.**

| 상황 | 결과 |
|---|---|
| 정상 (수위 120cm, 읽기만) | 항목 8개 정상 수집, 경보 0 |
| 장애 (수위 195cm + 위험한 쓰기) | 수위 넘침 · 안전 위반 거부 · 쓰기 제한 · 권한 위반 경보 발화 (거부 사유 `addr` 15 + `fc` 15 가 `rtu.denied.unauthorized` 에 합산됨) |
| 수위 15cm | 수위 고갈 경보 발화 |
| 호스트 매크로 `{$RTU.REQ.PER.MIN}` 을 50 으로 낮춤 | 요청 폭주 경보 발화 (초당 1.9건 ≈ 분당 116건) |
| 정상으로 복귀 | 경보 전부 해소 |
| 지표 서버 중지 (모사 서버로 시험) | "2분간 데이터 없음" 발화 |

**게이트웨이로 추가 시험 (2026-12-21)** — 실제 `modbus/gateway.py` 를 가짜 관제 서버(`/events` · `/blocklist` 만 흉내)와 함께 돌렸다. 장치 비밀값 파일은 쓰지 않고 가짜 값으로 만들었다.

| 가짜 서버 상태 | 결과 |
|---|---|
| 정상 | `rtu.safe_mode` 0 · `rtu.blocked_sources` 0 |
| 안전 모드 | `rtu.safe_mode` 1 → "safe mode is on" 발화 |
| 출발지 2개 차단 | `rtu.blocked_sources` 2 → "blocked sources present" 발화 |
| 정상으로 복귀 | 해소 |

**시험하지 못한 것**
- 실제 RTU 장치(ESP32) · 실제 관제 서버 · 실제 트래픽 규모.

## 알아 둘 점 (시험하며 고친 것)
- **수위를 모를 때 (2026-12-22 수정·검증):** 예전에는 게이트웨이가 수위를 모를 때(서버에 수위 사건이 없을 때) `rtu_level_cm` 을 **0.0** 으로 내보내 "수위 고갈(≤ LL)" 경보가 오경보로 켜졌다. 이제 `modbus/gateway.py` 의 `publish()` 가 서버 상태의 `known` 이 False 이면 수위를 0 이 아닌 **모름(NaN)** 으로 내보낸다 (`test_gateway.py` 에 시험 추가, 40개 통과).
  템플릿은 NaN 을 버리고(정규식 전처리 + `DISCARD_VALUE`), 넘침 · 고갈 경보에 `nodata(...)=0` 조건을 붙였다. 수위 값이 `{$RTU.LEVEL.NODATA}` 동안 없으면 **"수위 미확인" 경보(Warning)** 가 켜진다. 홈랩 게이트웨이(수위 사건 없음)로 확인: 고갈 경보 해소, "수위 미확인" 경보 발화.
  **남은 점:** 값이 계속 버려지는 동안 Zabbix 화면에서 항목이 "지원 안 됨 (Preprocessing failed … NaN)" 으로 보인다. 경보 평가에는 영향이 없었지만(고갈·넘침 경보 정상, 미확인 경보 발화) 화면 표시는 거슬린다.
  **복구 확인 (2026-12-23, 홈랩):** 사이드카 컨테이너의 RTU 스텁을 끄고(`rtu_level_cm NaN`) 호스트의 `{$RTU.LEVEL.NODATA}` 를 1m 으로 줄여 발화→해제 한 주기를 재 보았다. 스텁을 끈 지 약 51초 뒤 "water level unknown" 이 발화했고, 스텁을 다시 띄운 뒤 약 30초 만에 해제됐으며 항목은 다시 120(cm)을 받았다. 이 시험에서 항목 상태는 계속 정상(state 0)이었고 "지원 안 됨" 표시는 보지 못했다(위 화면 표시는 호스트·설정에 따라 다를 수 있다). 시험은 총 4회 했고(수동 1회 + 캡처 스크립트 3회) 발화는 스텁 중지 후 39~56초, 해제는 재기동 후 24~32초였다(화면 갱신 주기에 따라 달라진다). 기본값 5m 으로는 재지 않았다.
  증거: [`evidence/recovery_cycle.log`](evidence/recovery_cycle.log) (초 단위 상태) · 화면 [정상](evidence/1_before.png) → [발화](evidence/2_fired.png) → [해제](evidence/3_cleared.png) · [GIF](evidence/recovery_cycle.gif) · 재현 스크립트 [`evidence/recovery_cycle.py`](evidence/recovery_cycle.py) (`ZBX_PW=<관리자 비밀번호> python recovery_cycle.py <출력폴더>`). 캡처의 Problems 표에 같은 경보가 여러 번 보이는 것은 이 시험을 여러 번 돌린 기록이다. 영상은 화면 녹화가 아니라 10초 간격 캡처를 묶은 GIF 다. 또한 수위 지표가 없는 `rtu-gateway-real` 호스트는 이 템플릿의 수위 항목이 계속 "지원 안 됨"이고 "수위 미확인" 이 상시 발화 상태다(수위를 내지 않는 호스트에 이 템플릿을 붙여서 그런 것 같다).
- Zabbix 의 Prometheus 패턴은 `sum()` 을 받지 않고, 시계열이 여러 개 매칭되면 값을 못 뽑는다. 거부 사유별 · 함수 코드별 카운터는 JavaScript 전처리로 합산한다.
- 실제 사이드카는 거부가 처음 일어나기 전에는 `rtu_modbus_denied_total` 시계열 자체를 내보내지 않는다. JavaScript 합산은 이때 0 을 돌려주므로, 첫 거부가 0 → N 증가로 잡힌다. (초기 버전은 Prometheus 패턴이라 이 구간에서 항목이 '지원 안 됨'이 돼 첫 거부를 놓쳤다.)
- 마스터 항목은 이력 보관을 1시간으로 둔다. `history: 0` 이면 `nodata()` 경보가 켜지지 않는 것을 실측으로 확인했다.
- 거부 카운터 경보는 "최근 5분 안에 값이 늘었는가"(`last - min(5m) > 0`)로 만들었다. Prometheus 의 `increase(...[5m])` 와 비슷하지만 같지는 않다.
