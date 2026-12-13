# smartgrid — 스마트그리드 데이터 수집 스택 (Flask · MongoDB · MQTT)

수업에서 만든 스마트그리드 인프라의 소스. **깃에 올린 적이 없고 Docker Hub 이미지 안에만 남아 있던 것**을 꺼내서 정리했다.

## 출처
- 이미지: `siuj/smartgrid-flask:v1` (Docker Hub, 2025-11-09)
- 다이제스트: `sha256:99130a94b1e8e3721a8269f49eaacad7764fc897bf070bf53e7cbc261cdb9ae0`
- 꺼낸 방법: 컨테이너를 만들기만 하고(실행하지 않음) `/app` 의 파일을 복사. 가상환경(`.venv`)은 소스가 아니라서 뺐다.
- `app.py` · `Dockerfile` · `requirements.txt` 는 이미지 안의 원본 그대로다 (수정하지 않음).
- `docker-compose.yml` · `mosquitto.conf` 는 **내가 재구성한 것**이다. 원본 compose 는 찾지 못했다 (이미지에 없음).
  `app.py` 가 쓰는 호스트 이름(`mongo` · `mqtt`)에 맞췄다.

## 하는 일
| 경로 | 동작 |
|---|---|
| `POST /publish` | 받은 JSON 에 시각을 붙여 MongoDB(`smartgrid.logs`)에 저장하고, MQTT 토픽 `grid/data` 로 보낸다. MQTT 가 실패해도 저장은 유지하고 응답에 `mqtt: failed` 로 알린다. |
| `GET /logs` | 최근 50건을 시각 역순으로 돌려준다. |

## 실행 (재구성한 compose)
```
cd smartgrid
docker compose up -d
curl -X POST -H "Content-Type: application/json" -d '{"meter":"m1","kw":12.3}' http://127.0.0.1:5000/publish
curl http://127.0.0.1:5000/logs
docker compose down -v
```
2026-11-29 에 위 순서로 확인했다: 저장 `saved_to_mongo: true` · `mqtt: ok` · `/logs` 로 읽힘.
(`mqtt: ok` 는 발행 호출이 오류 없이 끝났다는 뜻이다. 구독자가 메시지를 실제로 받는지는 따로 확인하지 않았다.)
포트는 `127.0.0.1` 에만 연다 — 아래처럼 인증이 없는 서비스라서 망에 열지 않는다.

## 보안 관점에서 보이는 점 (코드를 읽고 적은 것 · 아직 공격으로 확인하지는 않음)
- **인증 없음:** `/publish` 와 `/logs` 모두 누구나 호출할 수 있다. 계량값을 위조해서 넣거나(FDI) 저장된 값을 읽을 수 있다.
- **입력 검증 없음:** 받은 JSON 을 키와 값 구분 없이 그대로 저장하고 다시 MQTT 로 내보낸다. 형식 · 범위 · 크기 제한이 없다.
- **MongoDB · MQTT 인증 없음:** 이 compose 는 원본처럼 인증 없이 띄운다 (`allow_anonymous true`).
- **오류 응답이 항상 200:** 실패해도 `status: error` 를 200 으로 돌려줘서 상태 코드로는 실패를 알 수 없다. 오류 문자열(`str(e)`)이 그대로 응답에 나간다.
- 이 약점들은 `reservoir-rtu-lab` 의 서버가 이미 다룬 것(서명 · 일련번호 · 사이트별 권한 · 허용 목록)과 대비해서 설명할 수 있다.

## RTU 브리지 (`bridge.py`)
RTU 관제 서버의 수위 · 밸브 · 발전 · 양수 상태를 이 스택으로 보낸다. 서버 쪽 설명은 `docs/archive/개발문서_초안.md` 3.14.
```
OPERATOR_TOKEN=<RTU 서버 운전원 토큰> python smartgrid/bridge.py --once          # 한 번 보내고 끝
OPERATOR_TOKEN=<...> python smartgrid/bridge.py --interval 5                      # 5초마다
```
- 읽기만 한다 (RTU 서버로 되돌려 쓰지 않음). 상태를 모르면 보내지 않는다.
- 2026-11-29 확인: 브리지 → Flask → MongoDB 저장, **MQTT 구독자(`mosquitto_sub -t grid/data`)가 같은 내용을 수신**.
- 같은 주소에 `source: rtu-bridge` 를 사칭해서 직접 POST 하면 그대로 저장된다 (이 PC 의 127.0.0.1 에서만 시험).
- 시험: `cd smartgrid && python -m pytest test_bridge.py test_plant_bridge.py`

## 정수장 데이터 MQTT 내보내기 · MQTT 보안 시연 (`plant_bridge.py` · `mqtt_security_demo.py`)
정수장 센서 값과 탐지를 `plant/sensors` · `plant/alerts` 로 발행하고(`grid/data` 와 분리), 인증 + ACL 을 건 브로커 설정(`mosquitto_secure.conf` · `mosquitto_acl`)으로 위조 발행이 막히는 것을 구독자 쪽에서 확인한다. 설명과 한계는 `docs/archive/개발문서_초안.md` 3.42.
```
OPERATOR_TOKEN=<...> MQTT_USER=rtu_bridge MQTT_PASSWORD=<...> python smartgrid/plant_bridge.py --once --mqtt-port 1883
python smartgrid/mqtt_security_demo.py        # Docker 필요: 인증 없는 브로커에서 뚫리고, 인증 + ACL 에서 막히는 것을 구독자가 받았는지로 확인
```
- 원본 Flask 는 수정하지 않아 익명 `grid/data` 쓰기를 허용한다 → 그 위조는 여전히 통한다.
- **TLS 포트 + 포트별 정책** (`mosquitto_tls.conf` · `mosquitto_acl_anon` · `mosquitto_acl_tls`, 인증서는 `mqtt_pki.py --out <레포 밖 폴더>`): 인증이 필요한 일은 TLS 8883 에서만. `python smartgrid/mqtt_security_demo.py` 의 단계 C 가 확인한다.
- `mqtt_pki.py` 는 비밀번호를 명령줄로 넘기지 않는다: 평문 `user:pw` 파일을 `mosquitto_passwd -U` 로 그 자리에서 해시하고, 해시가 안 되면 평문을 지운다 (문서 3.46, 시험 `test_mqtt_pki.py`).
- **Grafana 에서 보기** (`mqtt_exporter.py`): MQTT 로 받은 값을 Prometheus 지표로 내보낸다. `MQTT_USER=grid_viewer MQTT_PASSWORD=... python smartgrid/mqtt_exporter.py --port 8883 --ca <ca.pem>` → `monitoring/` 의 대시보드 패널 3개. 시험: `test_mqtt_exporter.py`.
