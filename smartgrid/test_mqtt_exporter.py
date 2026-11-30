import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from mqtt_exporter import State  # noqa: E402


def msg(d):
    return json.dumps(d).encode()


def test_sensor_values_and_age_and_null_is_left_out():
    s = State()
    s.on_message("plant/sensors", msg({"ph": 7.2, "ntu": 0.4, "cl": None}), now=100.0)
    text = s.render(now=107.5)
    assert 'plant_mqtt_sensor{name="ph"} 7.2' in text and 'plant_mqtt_sensor{name="ntu"} 0.4' in text
    assert 'name="cl"' not in text                                       # 믿을 수 없는 값은 0 으로 채우지 않고 뺀다
    assert "plant_mqtt_sensor_age_seconds 7.5" in text


def test_no_message_means_age_is_nan_not_zero():
    assert "plant_mqtt_sensor_age_seconds NaN" in State().render()


def test_alerts_are_counted_by_kind_and_garbage_is_ignored():
    s = State()
    s.on_message("plant/alerts", msg({"kind": "PLANT_RELATION_BREAK"}))
    s.on_message("plant/alerts", msg({"kind": "PLANT_RELATION_BREAK"}))
    s.on_message("plant/alerts", b"not json")
    s.on_message("plant/alerts", msg([1, 2]))
    text = s.render()
    assert 'plant_mqtt_alerts_total{kind="PLANT_RELATION_BREAK"} 2' in text
    assert 'plant_mqtt_messages_total{topic="plant/alerts"} 2' in text
