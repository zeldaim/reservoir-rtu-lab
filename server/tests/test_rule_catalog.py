"""룰 카탈로그 일관성 + 생성된 Wazuh 룰이 실제 로그 줄에 맞는지.

카탈로그(rules/catalog.json)는 '룰이 어디에 몇 개 있나'의 단일 목록이다. 코드가 바뀌었는데 목록이 그대로면 여기서 실패한다.
Wazuh 룰은 카탈로그에서 생성하므로(tools/gen_wazuh_rules.py), 저장소의 생성 결과가 낡았어도 실패한다.

한계: 실제 Wazuh(wazuh-logtest)로는 확인하지 못했다. 아래 matches() 는 룰의 decoded_as=json + field 일치만 흉내 낸다.
"""
import json
import os
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

os.environ["RTU_AUTOSTART"] = "0"
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "server"))
sys.path.insert(0, str(ROOT / "tools"))

import gen_wazuh_rules as gen  # noqa: E402
from app import respond  # noqa: E402
from app.store import Store  # noqa: E402

CATALOG = json.loads((ROOT / "rules" / "catalog.json").read_text(encoding="utf-8"))
RULES = CATALOG["rules"]
SERVER_SRC = {p.name: p.read_text(encoding="utf-8") for p in (ROOT / "server" / "app").glob("*.py")}
ALL_SERVER_SRC = "\n".join(SERVER_SRC.values())


def test_ids_and_kinds_are_unique():
    assert len({r["id"] for r in RULES}) == len(RULES)
    assert len({r["kind"] for r in RULES}) == len(RULES)
    assert all(re.fullmatch(r"RTU-\d{3}", r["id"]) for r in RULES)


def test_every_catalog_kind_exists_in_the_server_code():
    for r in RULES:
        src = (ROOT / r["emitted_in"]).read_text(encoding="utf-8")
        assert f'"{r["kind"]}"' in src, f'{r["kind"]} 가 {r["emitted_in"]} 에 없다 - 카탈로그가 낡았다'


def test_every_kind_the_server_emits_is_in_the_catalog():
    """코드에 새 탐지를 추가하고 카탈로그를 안 고치면 실패한다."""
    emitted = set(re.findall(r'"kind":\s*"([A-Z_]+)"', ALL_SERVER_SRC))
    emitted |= set(re.findall(r'else "([A-Z_]+)"', ALL_SERVER_SRC))              # BOLA_LEAK / CROSS_SITE_DENIED 삼항
    emitted |= set(re.findall(r'_read_alerts\([^\n]*"MB_[A-Z]+",\s*"([A-Z_]+)"', ALL_SERVER_SRC))   # MODBUS_RECON / FLOOD
    emitted |= set(re.findall(r'_det\("([A-Z_]+)"', ALL_SERVER_SRC))                  # agent_tempo.py (12-16 에 빠져 있던 것)
    assert emitted - {r["kind"] for r in RULES} == set(), "카탈로그에 없는 탐지 종류가 코드에 있다"
    assert {r["kind"] for r in RULES} - emitted == set(), "코드에 없는 탐지 종류가 카탈로그에 있다"


def test_catalog_response_matches_respond_plan():
    """카탈로그의 '대응'이 respond.plan() 의 실제 결과와 같다 (문서와 동작이 갈라지지 않게)."""
    for r in RULES:
        acts = [a["action"] for a in respond.plan({"kind": r["kind"], "src_ip": "203.0.113.5", "count": 1})]
        assert sorted(acts) == sorted(r["response"]), f'{r["kind"]}: 카탈로그 {r["response"]} ↔ 코드 {acts}'


def test_sensor_events_exist_in_the_network_sensor():
    kinds = {r["kind"] for r in RULES}
    for s in CATALOG["sensor_events"]:
        src = (ROOT / s["emitted_in"]).read_text(encoding="utf-8")
        assert f'"{s["type"]}"' in src, f'센서가 {s["type"]} 를 보고하지 않는다'
        assert s["maps_to"] is None or s["maps_to"] in kinds        # null = 센서 전용 경보 (필드버스 CAN-IDS)


def test_input_event_types_are_known_to_the_code():
    """카탈로그가 적은 입력 사건 종류가 서버 코드에 실제로 등장한다 (HTTP 는 사건이 아니라 요청이라 제외)."""
    for r in RULES:
        for t in r["input"]:
            if t != "HTTP":
                assert f'"{t}"' in ALL_SERVER_SRC or t in ALL_SERVER_SRC, f'{r["kind"]} 입력 {t} 를 코드에서 못 찾음'


def test_generated_files_are_up_to_date():
    xml, samples = gen.build(CATALOG)
    assert (ROOT / "wazuh" / "rules" / "rtu_rules.xml").read_text(encoding="utf-8") == xml
    assert (ROOT / "wazuh" / "samples" / "rtu_samples.jsonl").read_text(encoding="utf-8") == samples


# ── Wazuh 룰이 로그 줄에 맞는지 (decoded_as json + field 일치) ─────────────────────────
def wazuh_rules():
    root = ET.fromstring((ROOT / "wazuh" / "rules" / "rtu_rules.xml").read_text(encoding="utf-8"))
    out = []
    for rule in root.iter("rule"):
        fields = {f.get("name"): (f.text or "") for f in rule.findall("field")}
        out.append({"id": int(rule.get("id")), "level": int(rule.get("level")), "fields": fields,
                    "decoder": rule.findtext("decoded_as")})
    return out


def matches(rule: dict, log: dict) -> bool:
    """실제 Wazuh 의 pcre2 필드 비교를 흉내 낸다: 값은 정규식이고 (?-i) 는 '대소문자 구분'이라 파이썬 기본(구분함)과 같다.
    예전에는 == 로 비교해서 실제 매니저보다 엄격했고, 그 때문에 소문자 · 뒤 공백이 룰에 맞는 것을 못 잡았다 (고도화 기록 9번)."""
    return rule["decoder"] == "json" and all(re.search(v.replace("(?-i)", ""), str(log.get(k))) for k, v in rule["fields"].items())


def test_xml_is_well_formed_with_unique_ids_in_the_custom_range():
    rules = wazuh_rules()
    ids = [r["id"] for r in rules]
    assert len(ids) == len(set(ids)) == len(RULES) + len(CATALOG["sensor_events"])
    assert all(100000 <= i <= 120000 for i in ids)                       # Wazuh 사용자 정의 룰 번호 범위
    assert all(1 <= r["level"] <= 15 for r in rules)


def test_each_sample_matches_exactly_its_own_rule():
    rules = wazuh_rules()
    for line in (ROOT / "wazuh" / "samples" / "rtu_samples.jsonl").read_text(encoding="utf-8").splitlines():
        s = json.loads(line)
        hit = [r["id"] for r in rules if matches(r, s["log"])]
        assert hit == [s["expect_rule"]], f'{s["log"]} → {hit}, 기대 {s["expect_rule"]}'


def test_real_server_detection_log_lines_match_the_generated_rules(tmp_path, monkeypatch):
    """합성 샘플이 아니라 Store 가 실제로 쓰는 로그 줄이 (카탈로그의 모든 종류에서) 자기 룰 하나에만 맞는다."""
    log = tmp_path / "det.json"
    monkeypatch.setenv("DETECTION_LOG", str(log))
    store = Store(tmp_path / "t.db")
    for r in RULES:
        assert store.add_detection("site-a", {"kind": r["kind"], "window": "w", "detail": "d", "src_ip": "10.0.0.9"}, 0)
    rules = wazuh_rules()
    lines = [json.loads(x) for x in log.read_text(encoding="utf-8").splitlines()]
    assert len(lines) == len(RULES)
    for r, line in zip(RULES, lines):
        hit = [w for w in rules if matches(w, line)]
        assert len(hit) == 1 and hit[0]["fields"]["kind"] == f'(?-i)^{r["kind"]}$'
        assert hit[0]["level"] == r["wazuh_level"]


def test_near_miss_values_match_no_rule():
    """실제 매니저에서 발견(2026-12-04): 기본 <field> 비교는 대소문자 무시 · 부분 일치라 'port_scan' · 'PORT_SCAN ' 가 맞았다.
    생성기가 pcre2 (?-i)^값$ 로 못 박은 뒤에는 어떤 룰에도 안 맞아야 한다."""
    rules = wazuh_rules()
    for r in RULES:
        k = r["kind"]
        for bad in (k.lower(), k + " ", " " + k, "X" + k, k + "_X"):
            assert not any(matches(w, {"source": "rtu-server", "kind": bad}) for w in rules), f"{bad!r} 가 맞았다"
    assert not any(matches(w, {"source": "rtu-server-evil", "kind": RULES[0]["kind"]}) for w in rules)    # 출처도 부분 일치 금지
    assert not any(matches(w, {"source": "RTU-SERVER", "kind": RULES[0]["kind"]}) for w in rules)


def test_unknown_kind_matches_no_rule():
    assert not any(matches(r, {"source": "rtu-server", "kind": "SOMETHING_NEW"}) for r in wazuh_rules())
    assert not any(matches(r, {"source": "other", "kind": "PORT_SCAN"}) for r in wazuh_rules())     # 다른 출처는 안 맞는다


def _rule_id_for(xml: str, value: str) -> int:
    m = re.search(r'<rule id="(\d+)"[^>]*>(?:(?!</rule>).)*\^' + value + r'\$', xml, re.S)
    return int(m.group(1))


def test_sensor_rule_ids_do_not_shift_when_server_rules_are_added():
    """센서 룰 번호는 고정 구간에서 시작한다 - 서버 룰을 더해도 기존 Wazuh 룰 번호가 밀리지 않는다 (2026-12-08 회귀)."""
    xml, _ = gen.build(CATALOG)
    assert _rule_id_for(xml, "NET_SCAN") == 100126
    more = {**CATALOG, "rules": CATALOG["rules"] + [{**CATALOG["rules"][0], "kind": f"X{i}"} for i in range(3)]}
    assert _rule_id_for(gen.build(more)[0], "NET_SCAN") == 100126
    too_many = {**CATALOG, "rules": CATALOG["rules"] + [{**CATALOG["rules"][0], "kind": f"X{i}"} for i in range(7)]}
    try:
        gen.build(too_many)
    except AssertionError:
        return
    raise AssertionError("서버 룰이 센서 번호 구간과 겹치는데 생성이 통과했다")


def test_explicit_wazuh_ids_keep_existing_numbers():
    """wazuh_id 를 준 룰(12-16 에이전트 룰)은 그 번호를 쓰고, 기존 서버 · 센서 룰 번호는 그대로다."""
    xml, _ = gen.build(CATALOG)
    assert _rule_id_for(xml, "SLOW_BRUTEFORCE") == 100100 and _rule_id_for(xml, "NET_SCAN") == 100126
    assert [_rule_id_for(xml, k) for k in ("AGENT_FAST_RETRY", "CREDENTIAL_SPRAY", "NEW_CREDENTIAL_FAST_USE", "MACHINE_TEMPO")] == [100150, 100151, 100152, 100153]
    clash = {**CATALOG, "rules": CATALOG["rules"] + [{**CATALOG["rules"][0], "kind": "X", "wazuh_id": 100126}]}
    try:
        gen.build(clash)
    except AssertionError:
        return
    raise AssertionError("센서 룰 번호와 겹치는 wazuh_id 가 통과했다")
