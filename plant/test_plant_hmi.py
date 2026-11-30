"""정수장 SCADA 화면 시험 - 경보 평가, /state 구성, 읽기 실패에도 화면이 죽지 않는지."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from plant import regmap  # noqa: E402
from plant.plant_emulator import PlantEmulator  # noqa: E402
from plant.plant_hmi import PAGE, build_state, evaluate_alarms  # noqa: E402


def test_normal_values_raise_no_alarm():
    em = PlantEmulator()
    em.advance(1500)
    st = build_state(lambda: em.ir)
    assert st["state"] == "ok" and st["alarms"] == [] and st["sim"] is True


def test_ph_and_override_alarm_after_lime_overdose():
    em = PlantEmulator()
    if em.store is not None:                                          # pymodbus 가 있으면 저장소가, 없으면 hr 목록이 진짜 레지스터다
        em.store.setValues(3, 3, [6000])
    else:
        em.hr[3] = 6000
    em.advance(1500)
    st = build_state(lambda: em.ir)
    tags = {a["tag"]: a["level"] for a in st["alarms"]}
    assert st["state"] == "alarm" and tags["AIT-802"] == "alarm" and tags["DOSING"] == "warn"
    assert st["alarms"][0]["level"] == "alarm"                      # 경보가 경고보다 앞


def test_turbidity_thresholds_warn_then_alarm():
    base = {"AIT-801": 0.3}
    assert evaluate_alarms(base, 0) == []
    assert evaluate_alarms({"AIT-801": 0.6}, 0)[0]["level"] == "warn"
    assert evaluate_alarms({"AIT-801": 1.2}, 0)[0]["level"] == "alarm"


def test_chlorine_low_and_high_both_alarm():
    assert evaluate_alarms({"AIT-803": 0.05}, 0)[0]["level"] == "alarm"
    assert evaluate_alarms({"AIT-803": 4.5}, 0)[0]["level"] == "alarm"
    assert evaluate_alarms({"AIT-803": 0.25}, 0)[0]["level"] == "warn"


def test_read_failure_keeps_the_screen_alive():
    def boom():
        raise OSError("접속 못 함")
    st = build_state(boom)
    assert st["tags"] is None and st["state"] == "offline" and "Modbus" in st["errors"][0]


def test_page_is_simulation_labelled_and_read_only():
    assert "SIMULATION" in PAGE and "시뮬레이션" in PAGE
    assert "<input" not in PAGE and "<button" not in PAGE            # 쓰기 기능 없음
    assert "http://" not in PAGE.replace("http://www.w3.org/2000/svg", "")   # 외부 주소 없음 (폐쇄망)


def test_every_register_tag_has_a_place_on_the_screen():
    missing = [t for t, *_ in regmap.INPUTS if f"'{t}'" not in PAGE]
    assert missing == []                                              # 센서 19개 모두 공정도 태그 박스에 있다
