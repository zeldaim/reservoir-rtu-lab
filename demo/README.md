# 통합 관제 앱 1.2.0 - 다른 PC 에서 명령 하나로

버전은 `VERSION`, 바뀐 것은 `CHANGELOG.md`.

무인 배수지 RTU 보안 관제의 **통합 관제 앱**(관제 · 점검 · 보고서 · 대시보드)과, 화면에 데이터를 넣어 주는 **가상 OT 테스트베드 · 지표 수집**을 한 번에 띄운다.
장치 · 공정은 시뮬레이션이다 - 실제 시설 · 실제 장치가 아니다. 단, 정수장 수질(pH · 탁도 · 잔류염소)의 '평소 값'은 **실제 정수장 기록**(성남정수장, 한국수자원공사 공공데이터 2026-11-22 ~ 11-30, 194시간)을 재생한다.

## 1. 준비 (처음 한 번)
- **Docker Desktop** (Windows · macOS) 또는 Docker Engine 28 이상 + compose 플러그인 (Linux)
- 디스크 약 3GB, 메모리 4GB 이상 여유
- 처음 실행 때 이미지를 받고 만들기 위해 인터넷이 필요하다 (그다음부터는 없어도 된다)

## 2. 켜기 · 끄기
| | Windows | 그 밖 |
|---|---|---|
| 켜기 | `start.cmd` 더블클릭 | `cd demo && docker compose up -d --build` |
| 켜기 - 개인 계정 · 섀도 모드까지 (1.1.1) | `start_accounts.cmd` 더블클릭 | 아래 3-1 |
| 끄기 | `stop.cmd` | `docker compose down` |
| 데이터까지 지우기 | `stop.cmd all` | `docker compose down -v` |

처음은 이미지 빌드로 5~10분, 다음부터는 1분 안쪽.

## 3. 보는 법
1. 브라우저 **http://127.0.0.1:8090/console/** → 운전원 토큰 **`demo-operator`**
2. 왼쪽 메뉴

| 메뉴 | 볼 것 |
|---|---|
| 관제 · 개요 | 사이트 장치 상태(RTU · 정수장 장치 수신 시각), 오늘의 점검 상태 띠 |
| 관제 · 사건 | 테스트베드에서 탐지가 생기면 여기 쌓인다 → 눌러서 확인 · 담당 · **판정 골라 종결** |
| 관제 · 규칙별 오탐률 | 종결할 때 고른 판정이 규칙별 오탐률로 모인다 |
| 점검 · 점검 항목 | 매일 도는 점검 30개 항목 (예시 보고서 폴더 `sample-reports/`) |
| 점검 · 보고서 | 자동 일일 보고서 · 종합 보고서 - 근거 칩, 검증에서 버린 문장 |
| 대시보드 · Grafana | 처음 한 번 Grafana 로그인 **admin / change-me-lab-only** (그 뒤 세 대시보드 모두) |
| 대시보드 · 현장 화면 | SCADA HMI(테스트베드 RTU 를 사이드카 너머로 읽음) · 정수장 공정 HMI · 필드버스 |

3. 사건을 만들어 보기 (선택): 관제 서버에 장치 인증 없이 요청하면 '장치 인증 거부' 탐지가 생긴다
   ```
   curl -X POST http://127.0.0.1:8090/api/v1/sites/site-t/events -H "Authorization: Bearer guess" -d "{}"
   ```
   필드버스 화면의 공격 단추(재전송 · 위조 …)를 누르면 Grafana '필드버스 실시간' 의 경보 · MAC 거부가 움직인다.
4. 실제 수질 위에서 공격해 보기 (선택): 훔친 정수장 장치 키로 pH 7.30 을 보낸다 - 먹는물 기준(5.8~8.5) 안이라 기준 경보는 안 울리지만
   성남정수장의 평소 값(7.65~8.01)에서 벗어나 1분 안에 '공정 기준선 이탈' 사건이 생긴다
   ```
   python attack_plant_spoof.py
   ```

### 화면 (2026-12-17, 왼쪽 메뉴 순서)
이 데모를 그대로 찍은 것. 그림을 누르면 크게 보인다.

| | | |
|---|---|---|
| **관제 · 개요**<br><img src="../제출/부가_통합관제앱/img/console_app_overview.png" width="280"> | **관제 · 사건 (필터: 전체)**<br><img src="../제출/부가_통합관제앱/img/console_app_cases.png" width="280"> | **관제 · 규칙별 오탐률**<br><img src="../제출/부가_통합관제앱/img/console_app_rules.png" width="280"> |
| **점검 항목**<br><img src="../제출/부가_통합관제앱/img/console_app_checks.png" width="280"> | **보고서**<br><img src="../제출/부가_통합관제앱/img/console_app_report.png" width="280"> | **Grafana 정수장 보안 관제**<br><img src="../제출/부가_통합관제앱/img/console_app_grafana_plant.png" width="280"> |
| **Grafana 배수지 RTU 상태**<br><img src="../제출/부가_통합관제앱/img/console_app_grafana_reservoir.png" width="280"> | **Grafana 필드버스 실시간 (공격 중)**<br><img src="../제출/부가_통합관제앱/img/console_app_grafana_fieldbus.png" width="280"> | **Prometheus 경보**<br><img src="../제출/부가_통합관제앱/img/console_app_prom_alerts.png" width="280"> |
| **SCADA HMI (배수지)**<br><img src="../제출/부가_통합관제앱/img/console_app_scada.png" width="280"> | **정수장 공정 HMI (실제 수질)**<br><img src="../제출/부가_통합관제앱/img/console_app_plant_hmi.png" width="280"> | **필드버스 HMI (공격 중)**<br><img src="../제출/부가_통합관제앱/img/console_app_fieldbus_hmi.png" width="280"> |

## 3-1. 실제 연결 준비 기능 (1.1.0 · 등록 QR 1.1.1)
실제 관제에 붙이는 단계와 측정은 `docs/실제연결_단계.md`. 데모에서 켜 보는 법:

**가장 쉬운 길: `start_accounts.cmd` 더블클릭** (Windows)
- 처음 한 번 이 PC 에서 계정 `kim`(운전원) · `lee`(조회 전용)를 새로 만들어 비밀번호를 화면과 `accounts-login.txt` 에 보여 주고, 섀도 모드를 켠 채 시작한다
- 로그인 화면에 계정 · 비밀번호만 넣고 6자리 칸은 비운 채 로그인 → **인증 앱 등록 QR** → Google Authenticator 로 찍고 6자리를 넣어 다시 로그인
- 그 밖의 OS: `docker compose build api && docker run --rm --user "$(id -u)" -v "$PWD:/out" rtu-api:demo python -m app.accounts demo-env /out/accounts.env && docker compose --env-file accounts.env up -d`
- 계정은 그 PC 데모 전용이다. 새로 만들려면 `accounts.env` 를 지우고 다시 실행

**직접 만들기 · 개인 계정 · 2단계 인증 · 역할** (`start.cmd` 는 기본으로 토큰 로그인만)
1. 계정 만들기: `cd server && python -m app.accounts new kim operator site-t` (조회 전용은 `viewer`)
   → 처음 비밀번호 · 인증 앱 등록 주소(otpauth://) · `DEMO_ACCOUNTS=...` 한 줄이 나온다
2. 그 한 줄을 `demo/.env` 에 넣고 `docker compose up -d api` → 로그인 화면에 계정 · 비밀번호만 넣고 로그인 → **인증 앱 등록 QR** 이 뜬다 (1.1.1)
   → 휴대폰 Google Authenticator 로 찍고, 나온 6자리를 넣어 다시 로그인. 다음부터는 계정 · 비밀번호 · 6자리
3. 조회 전용 계정은 사건 종결 · 차단 해제를 못 한다(“조회 전용 계정이라 바꿀 수 없습니다”). 5번 틀리면 15분 잠긴다.

**섀도 모드** - `demo/.env` 에 `SHADOW_MODE=1` → `docker compose up -d api`. 탐지 · 사건은 그대로 생기고, 차단 · 안전 모드 · 알림은 하지 않는다(대응 기록에 `SHADOW` 로 '했을 대응'만).

**읽기 전용 어댑터 · 섀도 측정** (파이썬 3.11+, numpy)
```
python adapter/historian_csv.py --source demo/data/kwater_seongnam.csv --map adapter/site_map.example.json --dry-run --limit 5
python adapter/shadow_eval.py --source demo/data/kwater_seongnam.csv --map adapter/site_map.example.json
```

## 4. 무엇이 떠 있나
| 서비스 | 역할 | 주소 |
|---|---|---|
| api + nginx | 관제 서버 · 통합 관제 앱 | 127.0.0.1:8090 |
| router · rtu · sidecar · hmi | OT/IT/공격망 + 방화벽 라우터(nftables · IDS) + RTU 에뮬레이터 + Modbus 사이드카 + SCADA 화면 | 127.0.0.1:8095 |
| plant-emu · plant-hmi | 정수장 에뮬레이터(지표 + 실제 수질 기준선 모니터) · 정수장 공정 화면 | 127.0.0.1:8110 |
| fieldbus | 가상 CAN 필드버스 화면 | 127.0.0.1:8097 |
| plant-sim | 시험용 정수장 장치 - 성남정수장 실제 수질을 PLANT_TEL 로 30초마다 (실제로는 ESP32 펌웨어 `PLANT_SOURCE=replay` 가 같은 표를 보냄) | - |
| mqtt · plant-bridge · mqtt-exporter | 정수장 값 · 탐지 → MQTT(plant/#, 비밀번호 + ACL) → 스마트그리드 쪽 구독자 → 지표 | - |
| det-exporter · prometheus · grafana | 지표 수집 · 대시보드 | 127.0.0.1:9090 · 3000 |

모든 포트는 이 PC(127.0.0.1)에서만 열린다.

## 5. 원격으로 잠깐 보여 주기 (선택)
`powershell -ExecutionPolicy Bypass -File tunnel.ps1` → 공개 주소와 **그때만 쓰는 무작위 로그인 토큰**이 나온다.
열 때마다 로그인 토큰 · 내부 토큰 · 장치 비밀을 전부 새로 만든다(기본값은 공개된 데모 값이라 그대로 열면 누구나 들어온다).
원격에서는 관제 · 점검 · 보고서 메뉴만 된다 - 대시보드 플러그인은 127.0.0.1 주소라 안 뜬다(화면에 안내가 나온다).
다 보면 `tunnel.ps1 -Stop`.

## 6. 알려 둔 한계
- 정수장 모니터는 실제 수질 '기준선'(그 시설의 평소 값) 모드다. 센서 사이 물리 관계 모드는 실제 값과 모델이 안 맞아 같이 못 쓴다.
- 기준선 모니터는 켜진 뒤 120초 동안 보고하지 않는다(공정이 자리 잡는 동안의 오탐 방지).
- MQTT 는 데모 관리망 안에서만 쓰므로 TLS 없이 비밀번호 + ACL 만 건다 - TLS 까지 건 판은 `smartgrid/` 실습.
- 실제 수질 표는 194시간이라 약 97분마다 처음부터 다시 재생한다.
- 필드버스 '경보' 패널은 공격 단추를 누르기 전에는 비어 있는 것이 정상이다.
- 예시 보고서(`sample-reports/`)는 2026-12-01 ~ 12-16 실제 일일 보고서의 JSON 사본이다(점검 시점의 값).
- `testbed/` 를 같이 띄우지 않는다 - 같은 서브넷을 쓴다.
- Docker Engine 27 이하에서는 망 옵션(trusted_host_interfaces)을 몰라 SCADA → RTU 통신이 끊길 수 있다.
