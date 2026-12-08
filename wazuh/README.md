# Wazuh 룰 (자동 생성)

`rules/catalog.json`(탐지 룰의 단일 목록)에서 `tools/gen_wazuh_rules.py` 가 만든다. **손으로 고치지 않는다** — 탐지 코드를 바꾸면 카탈로그를, 카탈로그를 바꾸면 이 파일을 다시 만든다.

```
python tools/gen_wazuh_rules.py            # wazuh/rules/rtu_rules.xml · wazuh/samples/rtu_samples.jsonl 다시 만들기
python tools/gen_wazuh_rules.py --check    # 저장소 파일이 카탈로그와 같은지 (다르면 종료 코드 1)
cd server && python -m pytest tests/test_rule_catalog.py
```

## 무엇이 들어 있나
| 파일 | 내용 |
|---|---|
| `rules/rtu_rules.xml` | 서버 탐지 16개(`rtu-server` 로그, 룰 번호 100100~) + 네트워크 센서 3개(`ot-ids` 로그) |
| `samples/rtu_samples.jsonl` | 룰마다 로그 한 줄과 기대하는 룰 번호 (`wazuh-logtest` 용) |

## 로그 원본 (둘 다 JSON 한 줄)
- **서버 탐지**: 환경변수 `DETECTION_LOG=/var/log/rtu/detections.json` 을 주면 서버가 탐지를 저장할 때마다 한 줄 덧붙인다(`server/app/store.py`). 안 주면 아무것도 안 쓴다.
- **네트워크 센서**: `testbed/router/ids.py` 가 `EVENT_LOG`(기본 `/var/log/ot-ids/events.json`)에 쓴다.

## Wazuh 에 붙이는 방법 (에이전트가 로그 파일이 있는 호스트에서)
1. 에이전트 `ossec.conf` 에 로그 파일을 읽게 한다.
```xml
<localfile>
  <log_format>json</log_format>
  <location>/var/log/rtu/detections.json</location>
</localfile>
<localfile>
  <log_format>json</log_format>
  <location>/var/log/ot-ids/events.json</location>
</localfile>
```
2. 매니저의 `/var/ossec/etc/rules/` 에 `rtu_rules.xml` 을 복사하고 `systemctl restart wazuh-manager`.
3. 확인: 매니저에서 `/var/ossec/bin/wazuh-logtest` 를 실행하고 `samples/rtu_samples.jsonl` 의 `log` 값을 한 줄씩 붙여 넣어 룰 번호(`expect_rule`)가 나오는지 본다.

## 룰 필드 비교 (2026-12-04 수정)
Wazuh `<field>` 의 기본 비교는 대소문자를 구분하지 않고 앞뒤도 고정하지 않는다(실제 매니저에서 `port_scan` · `PORT_SCAN ` 가 PORT_SCAN 룰에 맞는 것을 확인). 그래서 생성기가 모든 필드를 `type="pcre2"` · `(?-i)^값$` 로 출력한다(대소문자 구분 + 전체 일치). 값에 정규식 특수문자가 있으면 생성이 실패한다. 음성 대조: `python tools/wazuh_negative.py` (정상 트래픽 · 근접 값에서 알럿이 0 인지, 양성 대조 1줄 포함). 수정은 Wazuh 4.14.10 에서만 확인했다.

## 확인한 것과 못 한 것 (숨기지 않는다)
- **한 것**: 생성된 XML 이 올바른 형식이고 룰 번호가 겹치지 않는다. 서버가 **실제로 쓰는** 로그 줄(카탈로그의 16종 모두)과 센서 샘플이 자기 룰 하나에만 맞는다 — 이 확인은 Wazuh 가 아니라 `decoded_as=json` + `field` 일치를 파이썬으로 흉내 낸 것이다(`server/tests/test_rule_catalog.py`). 카탈로그가 코드와 어긋나면 시험이 실패한다.
- **2026-12-03 추가 확인**: 실제 Wazuh 4.9.2 매니저(Docker, `wazuh/wazuh-manager`)에서 `wazuh-logtest` 로 샘플 25개를 모두 돌려 기대한 룰 번호와 일치(재현: `python tools/wazuh_logtest.py`). **수집까지 확인(2026-12-03, `python tools/wazuh_collect.py`)**: 매니저 컨테이너가 `localfile`(json)로 로그 파일을 읽어 `alerts.json` 에 알럿을 만든다 - 서버 코드(`Store.add_detection`)가 실제로 쓴 로그 16줄 → 알럿 16개(종류별 1개), 합성 샘플 25줄 → 알럿 25개(룰 번호 일치). **서버 컨테이너 e2e(`python tools/wazuh_e2e.py`)**: HTTP 요청 20개로 카탈로그 16종을 전부 일으켜 서버가 쓴 로그 19줄이 알럿 19개로, 종류별 올바른 룰(RTU-001~016)로 나왔다. 한계: 별도 에이전트에서 매니저로 보내는 구간이 아니라 매니저 안의 수집이고, indexer · dashboard 는 없으며, 룰과 로그가 둘 다 같은 카탈로그에서 나와 서로 어긋난 필드를 못 알아챈다. 알림 전달(Slack)은 아직 안 함.
- **2026-12-08 추가 확인 (실제 로그)**: 도커 테스트베드가 시나리오 17단계를 돌며 **실제로 쓴** 센서 로그 22줄(`/var/log/ot-ids/events.json`)과 서버 탐지 로그 18줄(`DETECTION_LOG`)을 Wazuh 4.14.10 매니저의 `wazuh-logtest` 에 넣어 합성 샘플 39개와 함께 79개 모두 기대한 룰 번호와 일치 (`WAZUH_IMG=zensoc/wazuh-manager:4.14.10 python tools/wazuh_logtest.py <로그 파일들>`). 12-08 에 더한 룰 14개(서버 RTU-017~023 · 센서 NET_POLL · MB_RATE · MB_RESP_SLOW · MB_NO_RESP · PROC_BALANCE · PROC_MODEL · MB_BAD)가 모두 실제 로그로 확인됐다. 로그 원본: `samples/testbed_real_*_2026-12-08.json`. 기대 번호는 룰 파일에서 찾으므로 '로그 쪽 필드 이름 · 값이 룰과 어긋나는' 경우를 이번에는 잡을 수 있다. 여전히 에이전트 → 매니저 전송 · indexer · 알림은 아니다.
- **못 한 것**: 룰 레벨(6~12)은 대응 강도에 맞춘 내 판단이지 검증된 기준이 아니다. 네트워크 센서 로그는 컨테이너 안 경로라 에이전트와 같은 호스트로 옮겨야 읽힌다. 알림을 Slack 으로 보내는 부분(`wazuh-slack-alertbot`)과의 연결은 하지 않았다.
