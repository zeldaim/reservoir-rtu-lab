"""정수장 관제 모니터 시험 (3.39): 관계가 깨질 때만 보고하고, 쿨다운 안에서는 한 번만 보고한다."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from plant import monitor, regmap  # noqa: E402
from plant.plant_emulator import PlantEmulator  # noqa: E402

_DET = None


def det():
    global _DET
    if _DET is None:
        _DET = monitor.build()
    return _DET


def run(spoof_ph=None, ticks=30, cooldown=60.0, warmup=0.0):
    posted, now = [], [0.0]
    d, thr = det()
    mon = monitor.PlantMonitor(posted.append, d, thr, cooldown_s=cooldown, clock=lambda: now[0], warmup_s=warmup)
    em = PlantEmulator(seed=3)
    em.advance(1800)
    em.on_tick = mon.observe
    for i in range(ticks):
        if spoof_ph is not None and i == 5:
            cur = regmap.decode_inputs(em.ir)
            em.set_external({"AIT-802": cur["AIT-802"] - spoof_ph})      # RTU 의 pH 센서만 속여진 것처럼
        em.advance(10)
        now[0] += 10.0
    return posted


def test_warmup_holds_reports_then_lets_them_through():
    assert run(spoof_ph=1.5, warmup=10_000.0) == []                       # 켜진 직후(자리 잡는 중)에는 깨져도 보고 안 함
    assert run(spoof_ph=1.5, warmup=150.0) != []                          # 그 뒤에는 그대로 보고


def test_quiet_when_sensors_agree():
    assert run() == []


def test_reports_when_one_sensor_is_spoofed_and_names_the_relation():
    posted = run(spoof_ph=1.5)
    assert posted and posted[0]["type"] == "PLANT_REL" and "R2" in posted[0]["detail"] and len(posted[0]["detail"]) <= 31


def test_cooldown_limits_report_rate():
    assert len(run(spoof_ph=1.5, ticks=30, cooldown=1e9)) == 1


def test_metrics_text_exposes_sensor_values_and_monitor_score():
    em = PlantEmulator(seed=1)
    em.advance(900)
    em.set_external({"AIT-802": 6.4})
    em.advance(2)
    d, thr = det()
    mon = monitor.PlantMonitor(lambda e: None, d, thr)
    text = em.metrics_text(mon)
    assert 'plant_sensor_value{tag="AIT-802",desc="정수 pH",unit="pH"} 6.4' in text
    assert 'plant_sensor_from_rtu{tag="AIT-802"} 1' in text and 'plant_sensor_from_rtu{tag="AIT-801"} 0' in text
    assert "plant_monitor_score " in text and "plant_monitor_reports_total 0" in text
