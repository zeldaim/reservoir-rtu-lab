import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from detections_exporter import RECENT, render  # noqa: E402


def det(i, kind="PLANT_BASELINE_DEVIATION", detail="pH 기준선 z=-8.6"):
    return {"created_at": 1000.0 + i, "kind": kind, "detail": detail}


def test_counts_by_kind_and_recent_rows_use_creation_time_as_value():
    text = render([det(1), det(2), det(3, "PLANT_SENSOR_TAMPER", "x")], [{"created_at": 5.0, "action": "SAFE_MODE", "target": "site", "detail": "d"}])
    assert 'rtu_detections_24h{kind="PLANT_BASELINE_DEVIATION"} 2' in text and 'rtu_detections_24h{kind="PLANT_SENSOR_TAMPER"} 1' in text
    assert 'rtu_detection_recent{kind="PLANT_SENSOR_TAMPER",detail="x"} 1003.0' in text
    assert 'rtu_response_recent{action="SAFE_MODE",target="site",detail="d"} 5.0' in text and "rtu_exporter_ok 1" in text


def test_only_the_latest_rows_are_exported():
    text = render([det(i, detail=f"d{i}") for i in range(RECENT + 5)], [])
    assert text.count("rtu_detection_recent{") == RECENT and 'detail="d0"' not in text and f'detail="d{RECENT + 4}"' in text


def test_labels_are_escaped_and_truncated_so_the_text_format_stays_valid():
    text = render([det(1, detail='quote " and \ back\nline ' + "x" * 300)], [])
    line = [ln for ln in text.splitlines() if ln.startswith("rtu_detection_recent{")][0]
    assert '\\"' in line and "\n" not in line.split("} ")[0] and len(line) < 260


def test_unreadable_server_is_reported_as_not_ok():
    assert "rtu_exporter_ok 0" in render([], [], ok=False)
