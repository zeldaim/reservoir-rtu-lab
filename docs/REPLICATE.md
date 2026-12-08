# 재현 방법

모든 값은 시뮬레이터(Wokwi)와 가짜 장치로 만든 것이고 실제 시설이 아니다. 아래는 PC 에서 직접 확인하는 순서다.

## 1. 시험 전체를 한 번에 (가장 빠름)

```
pip install -r requirements-dev.txt
python tools/run_all_tests.py            # 묶음별 통과 수와 합계
python tools/run_all_tests.py plant ml   # 일부만
```

- 필요한 패키지가 없으면 그 묶음은 실패가 아니라 `SKIP` 으로 나온다 (이유를 같이 보여 준다).
- 이 레포 작성 PC(Windows)는 `scikit-learn` 이 막혀 있어서 `ml` 은 Docker 로, `server` 는 서버 이미지 안에서 돌렸다 (아래 3).
- GitHub Actions(`.github/workflows/ci.yml`)에서 실제로 돌려 **382개 통과 · 건너뜀 없음**을 확인했다 (2026-12-01, `requirements-dev.lock` 을 `--require-hashes` 로 새로 설치, `--strict` = 건너뛴 묶음이 있으면 실패).

## 2. 묶음별 시험 수 (2026-12-01, GitHub Actions 실측)

| 묶음 | 시험 수 | 무엇을 시험하나 |
|---|---|---|
| `firmware/rtu_py/tests` | 117 | 장치 판단 로직 · 서명이 서버 `verify()` 통과 · 펌웨어 업데이트 · 안전성 · 펌프 가드 · 정수장 센서 |
| `server/tests` | 84 | 서버 API · 권한(BOLA) · 탐지 규칙 · 대응 플레이북 |
| `modbus` | 61 | 게이트웨이 · 보안 사이드카(역할 · 값 범위 · 분당 횟수) · 허니팟 · SCADA 화면 |
| `plant` | 45 | 정수장 공정 모델 · 센서 조작 · 관계 탐지 · 관제 모니터 |
| `ml` | 13 | ML 평가 (이 중 1개는 `pymodbus` 가 있어야 돈다) |
| `network` | 9 | 구역 분리 정책 |
| `testbed` | 19 | Virtual OT 테스트베드 규칙 |
| `supply-chain` · `smartgrid` | 4 + 14 | 공급망 · 스마트그리드 브리지 · MQTT 비밀번호 파일 |
| `calling` (`tools/test_calling_programs.py`) | 3 | 다른 프로그램 부르기 규칙: SQL 조립 · 셸 · eval · 명령줄 비밀값 (문서 3.46) |
| `kernel` (`tools/kernel`) · `locks` (`tools/test_check_locks.py`) | 5 + 3 | 커널 KEV 판정 · Falco 경보 대조 (3.49) · requirements 와 잠금 파일 일치 (3.51) |
| `reports` (`reports/test_reports.py`) | 5 | 일일 · 종합 보고서: 상태 규칙 · LLM 문장 검증 · 규칙 기반 대체 (3.52) |
| 합계 | 382 | |

## 3. 이 PC 에서 쓴 우회 (sklearn · fastapi 가 없을 때)

```
# 서버 시험: 서버 이미지 안에서
cd server && docker compose build api
docker run --rm -v "$PWD:/srv" -w /srv --entrypoint python rtu-api -m pytest tests -q

# ML 시험: 도구 이미지에서 (pytest 설치 후)
docker run --rm -v "$PWD:/w" -w /w --entrypoint sh api-defense-lab/tools:0.1 -c "pip install -q pytest && python -m pytest ml -q"
```

## 4. 서버 · 장치 · 정수장을 직접 띄워 보기

서버: `python server/tools/provision.py` (비밀값 생성, git 에 안 올라감) → `cd server && docker compose up -d --build` → `curl http://127.0.0.1:8090/healthz`.

정수장 (센서 값이 서버를 거쳐 화면에 반영되는 사슬):
```
python plant/plant_emulator.py --port 5030 --scale 20 --rtu-url http://127.0.0.1:8090 --rtu-site site-a --monitor
python plant/plant_hmi.py --modbus-port 5030 --port 8110      # 브라우저로 http://127.0.0.1:8110
python server/tools/fake_device.py --scenario plant_ph_spoof  # pH 만 속인 사건 (Wokwi 없이)
```
`--monitor` 는 환경변수 `PLANT_MON_ID` · `PLANT_MON_TOKEN` · `PLANT_MON_SECRET`(서버 `DEVICES` 에 등록한 별도 신원)이 필요하다. 운전원 토큰은 `RTU_OPERATOR_TOKEN`.

장치: Wokwi 에서 `firmware/rtu`(C++) 또는 `firmware/rtu_py`(MicroPython) — 자세한 순서는 `firmware/rtu_py/README.md`. **현재 Wokwi → 서버 전송이 확인된 것은 C++ 쪽**이고, MicroPython 쪽은 TLS 메모리 한계로 확인하지 못했다 (개발 문서 3.38).

## 6. 실제 공공데이터(K-water 정수장 수질)로 재생 · 평가

데이터는 레포에 없다 (원본 저장소가 비공개). aquaflow-pipeline 이 모은 ORC 에서 CSV 를 만든다 (Docker, `plant/export_kwater_csv.py` 맨 위 명령). 그다음:
```
python plant/real_eval.py --data <CSV>          # 앞 70% 학습 · 뒤 30% 평가, 규칙 · 기준선 · 관계 비교 표와 민감도
python plant/plant_emulator.py ... --replay <CSV> --replay-plant 성남정수장 --monitor-real      # 실제 값 재생 + 기준선 모니터 (PLANT_MON_* 환경변수 필요)
python server/tools/fake_device.py --scenario plant_ph_subtle    # 규정 범위 안의 pH 위조 (7.3)
```
`--replay` 에서는 모델용 `--monitor`(관계 탐지)를 같이 쓸 수 없다 (재생값과 모델의 다른 센서가 맞지 않아 항상 울린다).

## 5. Grafana 대시보드

```
python plant/plant_emulator.py ... --metrics-port 9103       # 위 4 의 에뮬레이터에 옵션만 추가
docker compose -f monitoring/docker-compose.yml up -d        # Prometheus :9090 · Grafana :3000 (127.0.0.1 만)
```
브라우저로 `http://127.0.0.1:3000` 에 로그인하면 **"RTU · 정수장 보안 관제" 대시보드가 바로 첫 화면**이다. 로그인은 `admin` / 환경변수 `GRAFANA_PASSWORD`(기본값은 시험용). 사이드카 패널은 사이드카를 `--metrics-port 9102` 로 띄워야 채워진다. 끝나면 `docker compose -f monitoring/docker-compose.yml down`.

서버 탐지 · 대응 패널은 서버 기록을 읽는 exporter 가 필요하다:
```
RTU_OPERATOR_TOKEN=<운전원 토큰> python server/tools/detections_exporter.py --metrics-port 9105
```

![Grafana 대시보드](img/grafana_dashboard.png)

## 7. 도커 테스트베드 - 장애 · 공격 시나리오 · 증거 · 반복 측정 · Wazuh (2026-12-08)

```
python testbed/scenarios/run_scenarios.py                      # 새로 띄워 17단계 (약 2분) → docs/data/testbed_scenarios.json
                                                               #   + 시나리오 S1~S6 증거 docs/data/evidence/S*.json · S*.pcap · timeline.md
python testbed/scenarios/measure.py --rounds 5 --soak 120      # 라운드마다 새로 띄움 (약 20분) → docs/data/measure_summary.md
docker compose -f testbed/docker-compose.yml down -v           # 끝나면 꼭 내린다
```
증거 확인: `sha256sum docs/data/evidence/S1.pcap` 이 `S1.json` 의 `pcap.sha256` 과 같아야 한다.

실제 Wazuh 매니저로 룰 확인 (도커 이미지 약 3GB, 매니저가 뜨는 데 약 1분 30초):
```
docker exec otlab-router-1 cat /var/log/ot-ids/events.json > ids.json      # 테스트베드가 떠 있을 때
docker exec otlab-server-1 cat /tmp/detections.json > det.json
WAZUH_IMG=zensoc/wazuh-manager:4.14.10 python tools/wazuh_logtest.py ids.json det.json
```
기대: `불일치 없음`. 12-08 에 쓴 실제 로그는 `wazuh/samples/testbed_real_*_2026-12-08.json` 에 있다 (그 파일을 인자로 줘도 된다).
절차 · 복구는 `docs/런북_장애_공격.md`, 숫자 해석은 개발 문서 3.58.
