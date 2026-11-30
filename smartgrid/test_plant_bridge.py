import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from plant_bridge import ALERT_TOPIC, SENSOR_TOPIC, new_alerts, run_once, sensors_payload  # noqa: E402

NOW = 1_800_000_000.0


def ev(detail, ago, typ="PLANT_TEL"):
    return {"type": typ, "detail": detail, "received_at": NOW - ago}


def test_sensor_payload_uses_the_latest_tel_and_marks_untrusted_values_null():
    p = sensors_payload("site-a", [ev("ph=6.00 ntu=0.100 cl=0.50", 90), ev("ph=7.20 ntu=0.400 cl=-", 10), ev("x", 1, "FAIL")], NOW)
    assert p == {"source": "plant-bridge", "site": "site-a", "ph": 7.2, "ntu": 0.4, "cl": None, "age_s": 10.0}


def test_no_tel_means_nothing_is_published_not_zeros():
    assert sensors_payload("site-a", [ev("bad", 1, "FAIL")], NOW) is None
    sent = []
    assert run_once(lambda: [], lambda: [], lambda t, p: sent.append((t, p)), "site-a", set(), NOW) == [] and sent == []


def test_only_plant_detections_are_sent_and_only_once():
    dets = [{"kind": "PLANT_RELATION_BREAK", "created_at": 5.0, "detail": "R2 z=-9"},
            {"kind": "SLOW_BRUTEFORCE", "created_at": 6.0, "detail": "x"}]
    seen: set = set()
    first = new_alerts("site-a", dets, seen)
    assert [a["kind"] for a in first] == ["PLANT_RELATION_BREAK"] and first[0]["ts"] == 5.0
    assert new_alerts("site-a", dets, seen) == []                       # 같은 탐지는 다시 보내지 않는다
    dets.append({"kind": "PLANT_SENSOR_TAMPER", "created_at": 9.0, "detail": "y"})
    assert [a["kind"] for a in new_alerts("site-a", dets, seen)] == ["PLANT_SENSOR_TAMPER"]


def test_run_once_publishes_sensors_to_the_plant_topics_not_grid_data():
    sent = []
    out = run_once(lambda: [ev("ph=7.20 ntu=0.400 cl=0.80", 3)], lambda: [{"kind": "PLANT_RELATION_BREAK", "created_at": 1.0, "detail": "d"}],
                   lambda t, p: sent.append(t), "site-a", set(), NOW)
    assert sent == [SENSOR_TOPIC, ALERT_TOPIC] == [t for t, _ in out]
    assert all(t.startswith("plant/") for t in sent)                    # 전력 계량(grid/data)과 섞이지 않는다
