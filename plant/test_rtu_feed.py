"""RTU(ESP32) 센서 값 -> 정수장 에뮬레이터 연결 시험 (3.37)."""
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from plant import regmap, rtu_feed  # noqa: E402
from plant.plant_emulator import PlantEmulator  # noqa: E402
from plant.test_detect import _fit  # noqa: E402


def test_parse_tel_maps_tags_and_skips_dash():
    assert rtu_feed.parse_tel("ph=7.20 ntu=0.400 cl=0.80") == {"AIT-802": 7.2, "AIT-801": 0.4, "AIT-803": 0.8}
    assert rtu_feed.parse_tel("ph=- ntu=0.400 cl=-") == {"AIT-801": 0.4}
    assert rtu_feed.parse_tel("garbage") == {}


def test_latest_uses_newest_and_drops_stale():
    ev = [{"type": "PLANT_TEL", "received_at": 100, "detail": "ph=6.00 ntu=0.100 cl=0.50"},
          {"type": "PLANT_TEL", "received_at": 130, "detail": "ph=7.10 ntu=0.300 cl=0.70"},
          {"type": "ALARM", "received_at": 140, "detail": "x"}]
    assert rtu_feed.latest(ev, 150)["AIT-802"] == 7.1
    assert rtu_feed.latest(ev, 130 + rtu_feed.STALE_S + 1) == {}       # 낡은 값은 쓰지 않는다


def test_emulator_reports_rtu_values_for_three_tags_only():
    em = PlantEmulator()
    em.advance(900)
    sim = regmap.decode_inputs(em.ir)
    rtu_feed.sync(em, [{"type": "PLANT_TEL", "received_at": time.time(), "detail": "ph=6.50 ntu=0.250 cl=1.10"}], time.time())
    em.advance(2)
    d = regmap.decode_inputs(em.ir)
    assert (d["AIT-802"], d["AIT-801"], d["AIT-803"]) == (6.5, 0.25, 1.1)
    assert abs(d["AIT-301"] - sim["AIT-301"]) < 0.3                       # 나머지 태그는 공정 모델 그대로
    rtu_feed.sync(em, [], time.time())                                    # RTU 가 끊기면 시뮬레이션으로 복귀
    em.advance(2)
    assert abs(regmap.decode_inputs(em.ir)["AIT-802"] - sim["AIT-802"]) < 0.3


def test_turning_one_pot_breaks_physical_relation_and_detector_flags_it():
    det, thr = _fit()
    em = PlantEmulator(seed=3)
    em.advance(1800)

    def score():
        return max(abs(v) for v in det.z(regmap.decode_inputs(em.ir)).values())
    em.advance(5)
    assert score() < thr                                                  # 가변저항이 시뮬레이션과 같은 값이면 조용
    d = regmap.decode_inputs(em.ir)
    rtu_feed.sync(em, [{"type": "PLANT_TEL", "received_at": time.time(), "detail": "ph=%.2f ntu=%.3f cl=%.2f" % (d["AIT-802"] - 1.5, d["AIT-801"], d["AIT-803"])}], time.time())
    em.advance(5)
    assert score() > thr                                                  # pH 만 1.5 돌리면 R2(정수 pH ~ 혼화 후 pH) 가 깨진다
