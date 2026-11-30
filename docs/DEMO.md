# Demonstration — 정상 운전 → 공격 → 탐지 → 차단 → 안전 모드 → 복구 (약 13분)

한 이야기로 이어지는 라이브 시연 대본. 기존 `시연영상_대본.md`(제출 영상 9:30, 장면별 분리 촬영)와 달리 **한 번에 이어서** 보여 주는 구성이다.
시연 대상은 Virtual OT 테스트베드(한 PC 의 Docker)이고 실제 시설이 아니다.

> **리허설 상태 (2026-11-30, 실제로 실행해서 확인):** 1~4막(기본 구성)과 5~6막(사이드카 구성)의 명령을 이 문서의 순서대로 돌려 모두 대본과 같은 결과가 나왔다. 구성 교체(`down -v` + 사이드카 `up -d --build`)는 약 11초(내리기 8초 + 올리기 3초, 이미지 빌드 캐시가 있을 때)이고, 컨테이너가 준비되기까지 20초쯤 더 기다려야 한다. 한 번씩 돌린 결과이며 반복 측정이 아니다.
>
> **셸 주의:** Git Bash 에서 `docker exec ... /repo/...` 를 쓰면 `/repo` 가 Windows 경로로 바뀌어 실패한다. `export MSYS_NO_PATHCONV=1` 을 먼저 하거나 PowerShell 을 쓴다. 각 막은 **시작 전에 테스트베드를 새로 올려야** 한다 (탐지 기록이 남아 있으면 1막이 비어 보이지 않는다).

## 녹화본 (터미널 장면)

실제로 실행한 출력을 그대로 기록한 재생 파일이다 (2026-11-30, 한 번씩 돌린 결과). 브라우저에서 열면 재생된다.
- [`docs/demo/demo_acts1-4.html`](demo/demo_acts1-4.html) — 1~4막 (96초)
- [`docs/demo/demo_acts5-6.html`](demo/demo_acts5-6.html) — 5~6막 (54초)
- 같은 이름의 `.cast` 는 asciicast v2 원본이다. 명령 입력의 타자 효과는 연출이고 재생 때 긴 대기는 1.5초로 줄였다. 출력과 지연은 실제 값이다.

## 시간표

| 막 | 내용 | 시간 | 누적 |
|---|---|---|---|
| 0 | 사전 점검 (시연 시간에 포함 안 함) | — | — |
| 1 | 정상 운전 | 2:00 | 2:00 |
| 2 | 공격 ① 정찰 → 탐지 → 차단 | 2:00 | 4:00 |
| 3 | 공격 ② 방화벽 오설정 + 무인증 쓰기 → 탐지 → 차단 → 안전 모드 | 3:00 | 7:00 |
| 4 | 복구 (운전원) | 1:30 | 8:30 |
| 5 | 같은 공격을 사이드카가 막는 모습 | 2:30 | 11:00 |
| 6 | 정직한 한계: 우회되는 경우 | 1:30 | 12:30 |
| | 여유 (질문 · 지연) | 0:30~2:30 | 13~15 |

## 0. 사전 점검

화면 배치: 왼쪽 브라우저 SCADA 화면 `http://127.0.0.1:8095`, 오른쪽 위 터미널(공격자), 오른쪽 아래 터미널(서버 기록). 알림 끄기.

```
docker compose -f testbed/docker-compose.yml up -d --build        # 처음엔 이미지 빌드로 수 분
```

서버 기록 확인용 (오른쪽 아래, 시험용 토큰·사이트이며 실제 값이 아니다):
```
curl -s -H "Authorization: Bearer op-lab" "http://127.0.0.1:8001/api/v1/sites/site-t/detections?minutes=60"
curl -s -H "Authorization: Bearer op-lab" "http://127.0.0.1:8001/api/v1/sites/site-t/responses?minutes=60"
```

체크: SCADA 화면에 수위가 보인다 · 탐지 목록이 비어 있다 · 사이드카 구성(5막)용 이미지가 이미 빌드돼 있다 · 토큰·비밀값 파일을 화면에 열지 않는다.

## 1막. 정상 운전 (2:00)

- 화면: SCADA 화면(수위 · 밸브 · 펌프 · 상태), `docs/img/topology.png`.
- 말: "공격망, IT, OT 세 구역입니다. 방화벽은 기본 거부이고 SCADA 에서 RTU 로 가는 길 하나, RTU 에서 서버로 가는 길 하나만 열려 있습니다. 지금은 정상 운전이라 탐지 기록이 비어 있습니다."
- 보여 줄 것: 서버 기록 명령 → 빈 목록. 화면의 수위가 움직이고 경보가 없다.
- 요점: "정상일 때 아무것도 안 울리는 것이 먼저 확인할 것입니다." 정상 SCADA 읽기 80건 오탐 0, 단 이 정상 트래픽에서만(검증 보고서 §6).

## 2막. 공격 ① 정찰 (2:00)

- 명령 (공격자 컨테이너):
  ```
  docker exec otlab-attacker-1 python /repo/testbed/scenarios/attack.py scan 192.168.10.10
  ```
- 결과: nmap 이 열린 포트를 하나도 못 찾는다(방화벽 기본 거부). 서버 기록 명령을 다시 실행하면 `PORT_SCAN`, 공격자 IP `192.168.30.10` 이 방화벽 차단 목록에 올라간다.
- 말: "공격자가 OT 서비스를 찾으려 스캔했지만 열린 포트가 없고, 네트워크 센서가 스캔을 알아채 출발지를 차단했습니다."
- 실측 근거: 탐지 0.3초 · 차단 결정 0.32초(스캔 시작 기준, 테스트베드 1회 실행).
- 다음 막 준비: 차단을 풀어야 한다. 복구 절차는 4막과 같다 — 지금은 **풀지 말고 4막에서 한 번에 푸는 쪽**이 이야기상 자연스럽지만, 3막의 공격을 위해 필요하면 먼저 해제한다(아래 4막 명령).

## 3막. 공격 ② 방화벽 오설정 + 무인증 쓰기 (3:00)

설정: "누군가 방화벽을 잘못 열었다"는 상황을 만든다.

```
docker exec otlab-router-1 python /repo/testbed/router/fw.py expose 192.168.30.10
docker exec otlab-attacker-1 python /repo/testbed/scenarios/attack.py read 192.168.10.10          # 정찰: 수위 · 설정값 읽힘
docker exec otlab-attacker-1 python /repo/testbed/scenarios/attack.py write-reg 192.168.10.10 0 250   # 수위 상한 설정값 조작
```

- 결과: RTU 가 **쓰기를 수락한다**(이 단계의 RTU 는 의도적으로 인증이 없다). 설정값이 바뀐다.
- 이어서 서버 기록: `MODBUS_UNAUTH_WRITE` 탐지 → 응답 `BLOCK_SOURCE 192.168.30.10` + `SAFE_MODE site`. SCADA 화면이 방어 동작 상태(안전 모드)로 바뀌고, 설정값은 기본값으로 복원된다. 공격자는 더는 접속하지 못한다(`attack.py connect 192.168.10.10 502` → `reachable: false`).
- 말: "Modbus 에는 로그인이 없어서 닿기만 하면 설정값을 쓸 수 있습니다. 쓰기가 한 번 통과했고, 센서가 그것을 보고 서버가 탐지해 출발지를 차단하고 안전 모드로 돌렸습니다. 안전 모드 동안은 SCADA 의 정상 쓰기도 막힙니다. 안전한 쪽으로 실패하는 설계입니다."
- 실측 근거 (테스트베드 1회): 탐지 0.34초 · 방화벽 차단 0.71초 · 안전 모드 1.28초(공격 명령 시작 기준, 컨테이너 exec 시간이 섞여 실제보다 큼). 반복 측정은 검증 보고서 §2 (차단 중앙값 약 0.27초).

## 4막. 복구 (1:30)

운전원이 판단하고 해제한다. 자동으로 풀리지 않는다(안전 모드는 15분 TTL).

```
curl -s -X DELETE -H "Authorization: Bearer op-lab" "http://127.0.0.1:8001/api/v1/sites/site-t/blocklist/192.168.30.10"
curl -s -X DELETE -H "Authorization: Bearer op-lab" "http://127.0.0.1:8001/api/v1/sites/site-t/safe_mode"
docker exec otlab-router-1 python /repo/testbed/router/fw.py unexpose 192.168.30.10
```

- 결과: SCADA 화면이 정상으로 돌아온다. 설정값은 기본값(170 · 50). 공격자는 다시 방화벽 기본 거부 상태.
- 말: "차단과 안전 모드를 풀고 잘못 열린 방화벽도 닫았습니다. 해제는 사람이 합니다. 자동 해제는 오탐 한 번으로 설비가 다시 노출될 수 있어서 쓰지 않았습니다."
- 확인할 것: 해제 후 화면이 정상 · 방화벽 차단 목록 비어 있음(`docker exec otlab-router-1 nft list set inet fw blocked`).

## 5막. 같은 공격을 사이드카가 막는다 (2:30)

구성을 교체한다 (약 11초 + 준비 대기 20초, 위 리허설 상태 참고).

```
docker compose -f testbed/docker-compose.yml down -v --remove-orphans
docker compose -f testbed/docker-compose.yml -f testbed/docker-compose.sidecar.yml up -d --build
python testbed/scenarios/run_sidecar.py --no-fresh        # 약 20초, SC1~SC6 이 차례로 출력
```

- 보여 줄 줄: SC2(방화벽 기본), SC3(SCADA 는 밸브만 쓸 수 있다), **SC4(방화벽이 잘못 열려도 쓰기는 정책이 거부하고 RTU 는 변하지 않는다)**. 화면의 "보안 사이드카" 카드에 거부 이유(`fc`, `addr`)가 올라간다.
- 직접 해 보이려면: 방화벽을 열고 사이드카 포트로 같은 쓰기를 쏜다.
  ```
  docker exec otlab-router-1 python /repo/testbed/router/fw.py expose 192.168.30.10
  docker exec -e MODBUS_PORT=5021 otlab-attacker-1 python /repo/testbed/scenarios/attack.py write-coil 192.168.10.11 2 1
  ```
  → `ok: false`. (3막과 같은 공격이 이번에는 거부된다.)
  `fw.py expose` 는 사이드카 구성에서도 동작하는 것을 확인했다. 수동 모드 코일 쓰기와 설정값 쓰기는 모두 `IllegalFunction` 으로 거부되고 읽기만 된다. 거부된 쓰기는 서버 탐지로 올라오지 않는다(탐지 0건) — 거부 이유는 사이드카 `/metrics` 와 화면 카드에 쌓인다.
- 말: "RTU 는 그대로 두고 앞에 프록시를 세웠습니다. 같은 오설정, 같은 공격인데 이번에는 RTU 에 닿기 전에 정책이 거부했습니다."
- **시간이 모자라거나 교체가 느리면:** 구성 교체를 건너뛰고 이미 저장된 결과(`docs/data/testbed_sidecar.json`)와 화면 캡처(`docs/img/scada3_defense.png`)를 보여 준다. 그 경우 "미리 실행해 둔 결과"라고 말한다.

## 6막. 정직한 한계 (1:30)

SC6: 방화벽이 RTU 를 직접 열면 사이드카를 건너뛴다.

- 화면: `run_sidecar.py` 의 SC6 줄(`수동모드_코일: [false, false, true]`) → 배너가 방어 동작으로 바뀌고 `MODBUS_UNAUTH_WRITE` 탐지. SC6 는 5막의 `run_sidecar.py` 가 마지막에 이미 실행한다(순서를 SC6 마지막에 둔 이유: 우회 쓰기가 안전 모드를 켜서 뒤의 정상 쓰기를 막기 때문). 직접 보이려면 라우터의 `exposed_direct` 집합에 공격자를 넣고(`fw.py` 는 이 집합을 다루지 않아 `docker exec otlab-router-1 nft add element inet fw exposed_direct '{ 192.168.30.10 }'` 를 쓴다, 실행 확인함) `attack.py write-coil 192.168.10.10 2 1` 을 쏜다. 쓰기가 수락(`WriteCoilResponse(2) => True`)되고 서버가 `MODBUS_UNAUTH_WRITE` 를 탐지해 출발지 차단 + 안전 모드로 대응하는 것까지 확인했다.
- 정수장 판: PL6 에서 석회 과투입으로 정수 pH 8.87 경보(`docs/data/testbed_plant.json`).
- 말: "사이드카는 RTU 로 가는 **유일한 경로일 때만** 보호합니다. 직접 열어 주면 우회되고, 이때는 서버의 탐지가 뒤늦게 막습니다. 허용된 출발지의 명령 변조나 정상 운전원을 흉내 내는 공격은 요청 통계로는 구분하지 못합니다. 이 한계를 검증 보고서 7장에 모두 적었습니다."
- 마무리 한 줄: 막은 것 · 못 막은 것 · 다음 개선(장치 구간 위조의 탐지 기록, mTLS 실적용, 독립 센서 교차 확인).

## 선택: 정수장 센서 위조 (+2:00, 시간이 남을 때만)

```
python server/tools/fake_device.py --scenario plant_normal       # 정상: 탐지 없음
python server/tools/fake_device.py --scenario plant_ph_spoof     # pH 만 5.7 로 속임 → R2_mixph_to_treatedph, 안전 모드 + 알림
```
운전원 토큰으로 `detections` · `responses` 조회, 끝나면 `DELETE .../safe_mode`. 이 시연은 4막 구성이 아니라 서버 + 정수장 에뮬레이터가 필요하다(`docs/REPLICATE.md` 4). 시나리오 상세는 `시연영상_대본.md` 선택 장면 C.

## 질문 대비

| 예상 질문 | 답 |
|---|---|
| 실제 설비에서 검증했나 | 아니다. 시뮬레이터 · 한 PC 의 Docker 이고 실제 설비 동역학이 아니다 (검증 보고서 §8) |
| 차단이 0.3초면 충분한가 | 대부분 폴링 대기이고 루프백 값이다. 운영 폴링 1초면 최대 약 1초가 더 걸린다 |
| 오탐은 | 정상 읽기 80건 0, 정수장 0.12%, 실데이터 0.05%. 그러나 정상 트래픽이 한정돼 있다 |
| 왜 ML 이 중심이 아닌가 | 요청 통계만으로는 규칙을 못 이겨서. 규칙이 못 보는 센서 위조 · 설정값 조작에서만 보완한다 |
| 가장 큰 빈틈은 | 사이드카 우회(직접 개방), 장치 구간 위조가 탐지로 기록되지 않는 것 |

## 시연 뒤 정리

```
docker compose -f testbed/docker-compose.yml -f testbed/docker-compose.sidecar.yml down -v --remove-orphans
```
화면 녹화 시 `.env` · `secrets.h` 를 열지 않는다.
