"""정수장 센서 탐지 규칙과 대응 플레이북 (3.39)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import plant_detect, respond  # noqa: E402

NOW = 1_800_000_000.0


def ev(t, d, ago):
    return {"type": t, "detail": d, "device_t": 0, "received_at": NOW - ago}


def test_single_sensor_glitch_is_not_tamper():
    assert plant_detect.sensor_tamper([ev("PSENS_ERR", "ph raw 4095 open/short", 30)], NOW) == []


def test_repeated_sensor_faults_become_a_detection_with_counts():
    out = plant_detect.sensor_tamper([ev("PSENS_ERR", "cl raw 0 open/short", 60), ev("PLANT_JMP", "ph 0.68->4.01", 30), ev("LEVEL_JUMP", "x", 20)], NOW)
    assert len(out) == 1 and out[0]["kind"] == "PLANT_SENSOR_TAMPER"
    assert (out[0]["count"], out[0]["psens_err"], out[0]["plant_jmp"]) == (2, 1, 1) and "ph 0.68->4.01" in out[0]["detail"]


def test_old_faults_outside_window_are_ignored():
    old = [ev("PSENS_ERR", "a", 3600), ev("PLANT_JMP", "b", 3500)]
    assert plant_detect.sensor_tamper(old, NOW) == []


def test_relation_break_event_becomes_detection_and_expires():
    out = plant_detect.relation_break([ev("PLANT_REL", "R2_mixph_to_treatedph z=+5.1", 10)], NOW)
    assert len(out) == 1 and out[0]["kind"] == "PLANT_RELATION_BREAK" and "R2" in out[0]["detail"]
    assert plant_detect.relation_break([ev("PLANT_REL", "R2", 3600)], NOW) == []


def test_playbook_relation_break_enters_safe_mode_and_notifies():
    acts = respond.plan({"kind": "PLANT_RELATION_BREAK", "detail": "R2 z=+5"})
    assert [a["action"] for a in acts] == ["SAFE_MODE", "NOTIFY"] and acts[0]["ttl"] == respond.SAFE_TTL_S


def test_playbook_sensor_tamper_only_notifies_because_it_may_be_a_fault():
    acts = respond.plan({"kind": "PLANT_SENSOR_TAMPER", "detail": "x"})
    assert [a["action"] for a in acts] == ["NOTIFY"]


def test_baseline_deviation_event_becomes_a_detection_and_expires():
    out = plant_detect.baseline_deviation([ev("PLANT_BASE", "pH 기준선 z=-7.1", 10)], NOW)
    assert len(out) == 1 and out[0]["kind"] == "PLANT_BASELINE_DEVIATION" and "평소 범위" in out[0]["detail"]
    assert plant_detect.baseline_deviation([ev("PLANT_BASE", "x", 3600)], NOW) == []


def test_playbook_baseline_deviation_enters_safe_mode_and_notifies():
    acts = respond.plan({"kind": "PLANT_BASELINE_DEVIATION", "detail": "pH 기준선 z=-7"})
    assert [a["action"] for a in acts] == ["SAFE_MODE", "NOTIFY"]

