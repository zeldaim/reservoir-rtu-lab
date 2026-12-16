#!/usr/bin/env python3
"""룰 카탈로그(rules/catalog.json)에서 Wazuh 룰과 시험용 샘플 로그를 만든다.

  python tools/gen_wazuh_rules.py            wazuh/rules/rtu_rules.xml · wazuh/samples/rtu_samples.jsonl 쓰기
  python tools/gen_wazuh_rules.py --check    저장소 파일이 카탈로그에서 만든 것과 같은지 확인 (다르면 종료 코드 1, CI 용)

룰은 손으로 쓰지 않고 카탈로그에서 만든다(gen_prom_rules.py · gen_nuclei.py 와 같은 방식) - 탐지 코드를 고치면
카탈로그가, 카탈로그를 고치면 Wazuh 룰이 같이 바뀌고, 어긋나면 시험(server/tests/test_rule_catalog.py)이 실패한다.

로그 원본(둘 다 JSON 한 줄, Wazuh 기본 json 디코더가 읽는다):
  서버 탐지  : {"ts":..,"source":"rtu-server","site_id":..,"kind":"PORT_SCAN",...}   DETECTION_LOG 환경변수로 켠다 (store.py)
  네트워크 센서: {"ts":..,"source":"ot-ids","type":"NET_SCAN","detail":..}            testbed/router/ids.py 의 EVENT_LOG

한계: 실제 Wazuh 매니저에서 wazuh-logtest 로 확인하지 못했다. 시험은 '필드 일치' 규칙을 파이썬으로 흉내 내서
(server/tests/test_rule_catalog.py) 생성된 룰이 실제 서버 로그 줄과 샘플에 맞는지만 확인한다.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from xml.sax.saxutils import escape

ROOT = Path(__file__).resolve().parents[1]
CATALOG = ROOT / "rules" / "catalog.json"
OUT_XML = ROOT / "wazuh" / "rules" / "rtu_rules.xml"
OUT_SAMPLES = ROOT / "wazuh" / "samples" / "rtu_samples.jsonl"
SAMPLE_TS = 1700000000.0


def field(name: str, value: str) -> str:
    """Wazuh 의 <field> 기본 비교는 대소문자를 구분하지 않고 앞뒤도 고정하지 않는다(실제 매니저에서 확인: kind='port_scan' ·
    'PORT_SCAN ' 가 PORT_SCAN 룰에 맞았다, 고도화 기록 9번). 그래서 pcre2 로 대소문자 구분 + 전체 일치로 못 박는다."""
    if not re.fullmatch(r"[A-Za-z0-9_-]+", value):
        raise ValueError(f"정규식 특수문자가 들어 있어 그대로 쓸 수 없다: {value!r}")
    return f'    <field name="{name}" type="pcre2">(?-i)^{value}$</field>'


def build(catalog: dict) -> tuple[str, str]:
    """(룰 XML, 샘플 JSONL) 을 돌려준다. 같은 입력이면 항상 같은 출력이다."""
    base = int(catalog["wazuh_id_base"])
    rules = catalog["rules"]
    sensors = catalog["sensor_events"]
    xml = ['<!-- 자동 생성: python tools/gen_wazuh_rules.py (원본 rules/catalog.json). 손으로 고치지 않는다. -->',
           '<group name="rtu,ot,">']
    samples: list[dict] = []
    seq = [r for r in rules if "wazuh_id" not in r]                 # 번호를 따로 안 정한 룰만 base 부터 차례로
    ids = {id(r): (int(r["wazuh_id"]) if "wazuh_id" in r else base + seq.index(r)) for r in rules}
    for r in rules:
        rid = ids[id(r)]
        xml += [f'  <rule id="{rid}" level="{r["wazuh_level"]}">',
                '    <decoded_as>json</decoded_as>',
                field("source", "rtu-server"),
                field("kind", r["kind"]),
                f'    <description>{escape(r["id"])} {escape(r["title"])} ({escape(r["kind"])})</description>',
                '    <group>rtu_server,</group>',
                '  </rule>']
        samples.append({"expect_rule": rid, "log": {"ts": SAMPLE_TS, "source": "rtu-server", "site_id": "site-a",
                                                      "kind": r["kind"], "window": "sample", "detail": "sample"}})
    # 센서 룰 번호는 고정 (catalog 의 wazuh_sensor_id_base). 예전에는 '서버 룰 수 + 10' 이라 서버 룰을 추가하면
    # 기존 센서 룰 번호가 전부 밀렸다 - Wazuh 쪽 알림 · 대시보드가 번호로 참조하면 깨진다 (2026-12-08 수정)
    sensor_base = int(catalog.get("wazuh_sensor_id_base", base + len(rules) + 10))
    assert base + len(seq) <= sensor_base, f"서버 룰 {len(seq)}개가 센서 룰 번호 {sensor_base} 와 겹친다 - 새 룰에 wazuh_id 를 줄 것"
    sensor_ids = set(range(sensor_base, sensor_base + len(sensors)))
    assert len(set(ids.values())) == len(rules) and not sensor_ids & set(ids.values()), "wazuh_id 가 다른 룰 번호와 겹친다"
    assert all(100100 <= v <= 100199 for v in ids.values()), "우리 룰 번호 구간(100100~100199) 밖"
    for j, s in enumerate(sensors):
        rid = sensor_base + j
        xml += [f'  <rule id="{rid}" level="{s["wazuh_level"]}">',
                '    <decoded_as>json</decoded_as>',
                field("source", s.get("source", "ot-ids")),
                field("type", s["type"]),
                f'    <description>{"RTU 네트워크 센서: " if s.get("source", "ot-ids") == "ot-ids" else ""}{escape(s["description"])} ({escape(s["type"])}){" " + s["attack_ics"] if s.get("attack_ics") else ""}</description>',
                '    <group>rtu_sensor,</group>',
                '  </rule>']
        samples.append({"expect_rule": rid, "log": {"ts": SAMPLE_TS, "source": s.get("source", "ot-ids"), "type": s["type"],
                                                      "detail": "sample"}})
    xml.append('</group>')
    return "\n".join(xml) + "\n", "".join(json.dumps(x, ensure_ascii=False) + "\n" for x in samples)


def main(argv: list[str]) -> int:
    catalog = json.loads(CATALOG.read_text(encoding="utf-8"))
    xml, samples = build(catalog)
    if "--check" in argv:
        same = (OUT_XML.exists() and OUT_XML.read_text(encoding="utf-8") == xml
                and OUT_SAMPLES.exists() and OUT_SAMPLES.read_text(encoding="utf-8") == samples)
        print("OK: wazuh/ 가 카탈로그와 같다" if same else "DIFF: wazuh/ 가 카탈로그와 다르다 - tools/gen_wazuh_rules.py 를 다시 실행하라")
        return 0 if same else 1
    OUT_XML.parent.mkdir(parents=True, exist_ok=True)
    OUT_SAMPLES.parent.mkdir(parents=True, exist_ok=True)
    OUT_XML.write_text(xml, encoding="utf-8", newline="\n")
    OUT_SAMPLES.write_text(samples, encoding="utf-8", newline="\n")
    print(f"룰 {len(catalog['rules'])}개 + 센서 {len(catalog['sensor_events'])}개 -> {OUT_XML.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
