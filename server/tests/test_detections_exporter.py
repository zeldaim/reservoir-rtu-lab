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


def ev(t, typ, detail):
    return {"received_at": t, "type": typ, "detail": detail, "device_id": "rtu-001"}


def test_reservoir_state_comes_from_the_last_signed_device_events():
    # 받은 순서대로: 급수(L50) → 경보(190cm) → 배수(L173). 수위 · 밸브 · 펌프는 마지막 값
    evs = [ev(30.0, "CONTROL", "L173 valve open pump off"), ev(10.0, "CONTROL", "L50 valve shut pump on"),
           ev(20.0, "ALARM", "HH 190cm overflow risk"), ev(25.0, "LOCKOUT", "#1 30s")]
    text = render([], [], True, evs)
    for line in ("rtu_device_state_known 1", "rtu_level_cm 173", "rtu_level_reported_at 30.0", "rtu_valve_open 1", "rtu_pump_on 0",
                 "rtu_device_last_event_time 30.0", 'rtu_device_events_24h{type="CONTROL"} 2', 'rtu_device_event_recent{type="LOCKOUT",detail="#1 30s"} 25.0'):
        assert line in text, line


def test_level_from_a_jump_or_alarm_updates_level_but_not_valve_and_pump():
    text = render([], [], True, [ev(1.0, "CONTROL", "L50 valve shut pump on"), ev(2.0, "LEVEL_JUMP", "99->111cm 61cm/s")])
    assert "rtu_level_cm 111" in text and "rtu_valve_open 0" in text and "rtu_pump_on 1" in text


def test_periodic_level_report_updates_level_valve_and_pump():
    """LEVEL_TEL(30초 주기, 12-10): 제어가 바뀌지 않아도 수위가 갱신돼야 관제 수위가 낡지 않는다."""
    text = render([], [], True, [ev(1.0, "CONTROL", "L170 valve open pump off"), ev(31.0, "LEVEL_TEL", "L109 valve open pump off")])
    assert "rtu_level_cm 109" in text and "rtu_level_reported_at 31.0" in text and "rtu_valve_open 1" in text


def test_no_level_known_until_the_device_reports_one():
    text = render([], [], True, [ev(1.0, "FAIL", "1/5 in 60s")])
    assert "rtu_device_state_known 0" in text and "rtu_level_cm" not in text
    assert "rtu_device_state_known" not in render([], [])          # 사건을 안 넘기면(옛 호출) 배수지 지표는 없다


def test_unreadable_server_is_reported_as_not_ok():
    assert "rtu_exporter_ok 0" in render([], [], ok=False)
