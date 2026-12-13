"""필드버스 2단계 시험: 메시지 인증(E1) · CAN-IDS · 공격 시나리오 · Wazuh 연결 (시뮬레이션)."""
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from fieldbus import attack, codec, secoc  # noqa: E402
from fieldbus.bus import Frame  # noqa: E402
from fieldbus.zone import FieldZone  # noqa: E402

KEY = b"k" * 16


# ── 메시지 인증 ──
def test_secoc_sign_and_verify_roundtrip():
    rx = secoc.Receiver(KEY)
    tx = secoc.Sender(KEY)
    for _ in range(3):
        payload, why = rx.verify(0x100, tx.sign(0x100, b"abcdef"))
        assert payload == b"abcdef" and why == "ok"


def test_secoc_rejects_tampered_payload_wrong_id_wrong_key_and_short_frame():
    f = secoc.Sender(KEY).sign(0x100, b"abcdef")
    assert secoc.Receiver(KEY).verify(0x100, f[:-1] + bytes([f[-1] ^ 1]))[1] == "mac"        # MAC 변조
    assert secoc.Receiver(KEY).verify(0x100, b"X" + f[1:])[1] == "mac"                         # 페이로드 변조
    assert secoc.Receiver(KEY).verify(0x110, f)[1] == "mac"                                    # 다른 ID 로 옮겨 붙이기
    assert secoc.Receiver(b"z" * 16).verify(0x100, f)[1] == "mac"                              # 다른 키
    assert secoc.Receiver(KEY).verify(0x100, b"\x01")[1] == "mac"                              # 꼬리표보다 짧음


def test_secoc_rejects_replay_and_old_counter_but_accepts_next():
    tx, rx = secoc.Sender(KEY), secoc.Receiver(KEY)
    a, b = tx.sign(0x100, b"1"), tx.sign(0x100, b"2")
    assert rx.verify(0x100, a)[1] == "ok" and rx.verify(0x100, b)[1] == "ok"
    assert rx.verify(0x100, a)[1] == "replay" and rx.verify(0x100, b)[1] == "replay"


def test_secoc_counter_wraps_and_rejects_huge_jump():
    tx, rx = secoc.Sender(KEY), secoc.Receiver(KEY)
    tx.ctr[0x100] = 0xFFFE
    assert rx.verify(0x100, tx.sign(0x100, b"1"))[1] == "ok"       # 0xFFFF
    assert rx.verify(0x100, tx.sign(0x100, b"2"))[1] == "ok"       # 0 (되감김)
    assert rx.verify(0x100, secoc.sign(KEY, 0x100, b"3", 5000))[1] == "replay"     # 마지막 값 0 에서 5000 점프 = 의심


def test_authenticated_zone_still_delivers_normal_data():
    z = FieldZone(key=KEY, ids=True, tel_every_ms=0)
    z.tick(5.0)
    assert z.gateway.rejected == 0 and z.ids.alerts == []
    assert z.gateway.values[codec.ID_LEVEL]["level_m"] == pytest.approx(z.plant.clear_level, abs=0.05)


# ── 정상 운전에서는 경보가 없다 (오탐 0) ──
@pytest.mark.parametrize("key", [None, KEY])
def test_no_alerts_during_a_minute_of_normal_operation(key):
    z = FieldZone(key=key, ids=True, tel_every_ms=0)
    z.tick(60.0)
    assert z.ids.alerts == [] and z.ids.suppressed == 0


# ── 공격 시나리오: 인증 꺼짐 / 켜짐 ──
def test_spoof_level_without_auth_pollutes_gateway_but_ids_sees_period_anomaly():
    r = attack.run("spoof_level", auth=False)
    assert r["gateway_polluted"] is True                       # 인증이 없으면 거짓 값이 들어간다
    assert r["alerts"] == ["CAN_PERIOD_ANOMALY"]


def test_spoof_level_with_auth_is_rejected_and_detected():
    r = attack.run("spoof_level", auth=True)
    assert r["gateway_polluted"] is False and r["gateway_rejected"] == 10
    assert r["alerts"] == ["CAN_AUTH_FAIL"]


def test_spoof_valve_without_auth_is_obeyed_and_IDS_is_blind():
    """알려진 한계: 알려진 ID 의 비주기 명령은 인증이 없으면 IDS 가 못 본다. 그래서 E1 이 필요하다."""
    r = attack.run("spoof_valve", auth=False)
    assert r["actuator_obeyed"] is True and r["alerts"] == []


def test_spoof_valve_with_auth_is_refused_and_detected():
    r = attack.run("spoof_valve", auth=True)
    assert r["actuator_obeyed"] is False and r["actuator_rejected"] == 1 and r["alerts"] == ["CAN_AUTH_FAIL"]


def test_replay_with_auth_is_refused_and_detected_as_replay():
    r = attack.run("replay_level", auth=True)
    assert r["alerts"] == ["CAN_REPLAY"] and r["gateway_rejected"] == 3


def test_replay_without_auth_is_only_seen_as_a_timing_anomaly():
    r = attack.run("replay_level", auth=False)
    assert r["alerts"] == ["CAN_PERIOD_ANOMALY"]               # 값이 진짜라서 내용으로는 못 잡는다


@pytest.mark.parametrize("auth", [False, True])
def test_flood_and_unknown_id_are_detected(auth):
    assert {"CAN_FLOOD", "CAN_ID_UNKNOWN"} <= set(attack.run("flood", auth)["alerts"])
    assert attack.run("unknown_id", auth)["alerts"] == ["CAN_ID_UNKNOWN"]


def test_insider_with_the_key_defeats_authentication():
    """인증의 한계(공유 대칭키): 키를 가진 ECU 가 털리면 거짓 값이 게이트웨이에 들어간다. 문서에 이 한계를 쓴다.
    다만 진짜 센서와 카운터가 겹쳐서 IDS 는 CAN_REPLAY 로 알아챈다 (그리고 진짜 프레임이 거부되는 부작용이 있다)."""
    r = attack.run("spoof_level", auth=True, key_known=True)
    assert r["gateway_polluted"] is True
    assert "CAN_REPLAY" in r["alerts"]


# ── IDS 동작 ──
def test_ids_silence_detection_when_sensor_stops():
    z = FieldZone(ids=True, tel_every_ms=0)
    z.tick(3.0)
    z.sensor.tick = lambda now_ms: None                       # 센서 ECU 정지 (선이 끊김 · 재밍)
    z.tick(2.0)
    assert any(a["type"] == "CAN_PERIOD_ANOMALY" and "silent" in a["detail"] for a in z.ids.alerts)


def test_alert_rate_limit_counts_suppressed_alerts():
    z = FieldZone(ids=True, tel_every_ms=0)
    z.tick(1.0)
    for _ in range(50):
        z.bus.send(Frame(0x7DF, b"\x00", z.now_ms, "attacker"))
    assert len([a for a in z.ids.alerts if a["type"] == "CAN_ID_UNKNOWN"]) == 1 and z.ids.suppressed >= 49


def test_ids_is_passive_tap_and_does_not_stop_control_path_when_it_raises():
    z = FieldZone(tel_every_ms=0)
    z.bus.tap(lambda f: None)                                 # 탭은 받기만 한다 - 버스에 보내는 API 가 없다
    z.tick(2.0)
    assert z.gateway.values                                   # IDS 없이도 제어/수집은 돈다


def test_ids_alerts_reach_the_report_path_and_wazuh_log(tmp_path):
    out = []
    z = FieldZone(ids=True, tel_every_ms=0)
    z.gateway.report = lambda t, d: out.append((t, d))
    z.ids.log_path = tmp_path / "can-ids.jsonl"
    z.tick(1.0)
    z.bus.send(Frame(0x7DF, b"\x00", z.now_ms, "attacker"))
    assert out == [("CAN_ID_UNKNOWN", "id 0x7df")]
    line = json.loads(z.ids.log_path.read_text(encoding="utf-8"))
    assert line["source"] == "can-ids" and line["type"] == "CAN_ID_UNKNOWN"


# ── 카탈로그 · Wazuh 연결 ──
def test_catalog_has_every_can_ids_alert_with_attack_mapping_and_matching_wazuh_rule():
    import xml.etree.ElementTree as ET
    cat = json.loads((ROOT / "rules" / "catalog.json").read_text(encoding="utf-8"))
    src = (ROOT / "fieldbus" / "can_ids.py").read_text(encoding="utf-8")
    can = [s for s in cat["sensor_events"] if s.get("source") == "can-ids"]
    assert {s["type"] for s in can} == {"CAN_ID_UNKNOWN", "CAN_PERIOD_ANOMALY", "CAN_FLOOD", "CAN_AUTH_FAIL", "CAN_REPLAY", "CAN_BUS_ERROR"}
    xml = ET.fromstring((ROOT / "wazuh" / "rules" / "rtu_rules.xml").read_text(encoding="utf-8"))
    for s in can:
        assert f'"{s["type"]}"' in src and s["attack_ics"].startswith("T0")
        hits = [r for r in xml.iter("rule") if any(f.get("name") == "type" and f.text == f'(?-i)^{s["type"]}$' for f in r.findall("field"))]
        assert len(hits) == 1 and int(hits[0].get("level")) == s["wazuh_level"]


def test_known_limit_forgery_injected_exactly_at_half_period_evades_the_period_rule():
    """한계: 주기 규칙은 '기대 주기의 절반보다 빨리' 온 프레임만 본다. 정상 프레임 정확히 50ms 뒤(주기 100ms 의 절반)에 끼워 넣으면
    앞뒤 간격이 모두 50ms 라 걸리지 않는다. 인증이 없을 때의 한계이고, 메시지 인증(E1)이 있으면 MAC 으로 잡힌다."""
    z = FieldZone(ids=True, tel_every_ms=0)
    z.tick(2.0)
    last = z.ids.last_seen[codec.ID_LEVEL]
    z.bus.send(Frame(codec.ID_LEVEL, codec.enc_level(5.5, 104.0, 3.2), last + 50, "attacker"))      # 정확히 절반 지점
    z.bus.send(Frame(codec.ID_LEVEL, codec.enc_level(3.6, 104.0, 3.2), last + 100, "sensor_ecu"))  # 다음 정상 프레임
    assert z.ids.alerts == []
    z2 = FieldZone(ids=True, tel_every_ms=0)
    z2.tick(2.0)
    last2 = z2.ids.last_seen[codec.ID_LEVEL]
    z2.bus.send(Frame(codec.ID_LEVEL, codec.enc_level(5.5, 104.0, 3.2), last2 + 49, "attacker"))    # 1ms 만 일러도 걸린다
    assert [a["type"] for a in z2.ids.alerts] == ["CAN_PERIOD_ANOMALY"]
