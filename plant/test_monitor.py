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


def run(spoof_ph=None, ticks=30, cooldown=60.0):
    posted, now = [], [0.0]
    d, thr = det()
    mon = monitor.PlantMonitor(posted.append, d, thr, cooldown_s=cooldown, clock=lambda: now[0])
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


def test_quiet_when_sensors_agree():
    assert run() == []


def test_reports_when_one_sensor_is_spoofed_and_names_the_relation():
    posted = run(spoof_ph=1.5)
    assert posted and posted[0]["type"] == "PLANT_REL" and "R2" in posted[0]["detail"] and len(posted[0]["detail"]) <= 31


def test_cooldown_limits_report_rate():
    assert len(run(spoof_ph=1.5, ticks=30, cooldown=1e9)) == 1
