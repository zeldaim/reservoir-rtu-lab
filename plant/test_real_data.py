"""실제 공공데이터 모드 시험 (3.44). 데이터는 시험 안에서 합성으로 만든다 (실제 데이터는 레포에 없다)."""
import datetime as dt
import random
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from plant import monitor, real_data, regmap  # noqa: E402
from plant.plant_emulator import PlantEmulator  # noqa: E402
from plant.real_detect import BaselineDetector, CrossPlantCheck, CrossTagDetector, RuleDetector, basin_of, region_of  # noqa: E402


def make_csv(path, hours=200, plant="가상정수장", seed=1, missing_at=()):
    rng = random.Random(seed)
    t0 = dt.datetime(2026, 11, 22, 1)
    lines = ["ts,plant_name,plant_code,use_kind,ph,turbidity_ntu,chlorine_mgl,flags"]
    for i in range(hours):
        ph, tu, cl = 7.9 + rng.gauss(0, 0.05), 0.05 + rng.gauss(0, 0.004), 0.85 + rng.gauss(0, 0.04)
        ph_s = "" if i in missing_at else f"{ph:.4f}"                    # 결측 행은 버려져야 한다
        lines.append(f"{(t0 + dt.timedelta(hours=i)).isoformat()},{plant},1,생활정수,{ph_s},{tu:.4f},{cl:.4f},")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def test_load_drops_missing_rows_and_sorts(tmp_path):
    s = real_data.load(make_csv(tmp_path / "d.csv", hours=50, missing_at={3, 4}))[("가상정수장", "생활정수")]
    assert len(s) == 48 and s.ts == sorted(s.ts)                       # 결측은 0 으로 채우지 않고 버린다


def test_replay_interpolates_within_the_hour_and_loops(tmp_path):
    s = real_data.load(make_csv(tmp_path / "d.csv", hours=20))[("가상정수장", "생활정수")]
    r = real_data.Replay(s, start_frac=0.5, sim_s_per_hour=100.0)
    a, b = s.vals[10], s.vals[11]
    mid = r.at(50.0)["AIT-802"]
    assert min(a[0], b[0]) - 1e-9 <= mid <= max(a[0], b[0]) + 1e-9 and abs(mid - (a[0] + b[0]) / 2) < 1e-9
    assert r.at(0.0)["AIT-802"] == s.vals[10][0]
    assert r.at(100.0 * 9)["AIT-802"] == r.at(0.0)["AIT-802"]            # 끝(남은 10시간 = 9 구간)에 닿으면 처음으로


def test_baseline_catches_an_in_range_spoof_that_the_rule_misses_and_stays_quiet_on_normal(tmp_path):
    s = real_data.load(make_csv(tmp_path / "d.csv", hours=240, seed=7))[("가상정수장", "생활정수")]
    train, test = s.rows(0, 168), s.rows(168)
    base, rule = BaselineDetector().fit(train), RuleDetector().fit(train)
    assert (base.scores(test) > 6.0).mean() < 0.02                       # 정상 구간은 거의 안 울린다
    spoof = [dict(r, **{"AIT-802": r["AIT-802"] - 0.5}) for r in test]   # pH 7.9 -> 7.4 : 규정(5.8~8.5) 안
    assert (base.scores(spoof) > 6.0).all() and not rule.scores(spoof).any()


def test_sigma_floor_prevents_alarms_from_quantisation_noise():
    flat = [{"AIT-802": 7.9, "AIT-801": 0.05, "AIT-803": 0.85} for _ in range(100)]    # 값이 거의 고정 (σ=0)
    d = BaselineDetector().fit(flat)
    nudged = dict(flat[0], **{"AIT-801": 0.06})                          # 탁도 0.01 NTU 차이 (분해능 수준)
    assert d.scores([nudged])[0] < 6.0
    assert d.explain(dict(flat[0], **{"AIT-802": 7.3})).startswith("pH 기준선")


def test_cross_tag_detector_runs_but_is_only_a_comparison(tmp_path):
    s = real_data.load(make_csv(tmp_path / "d.csv", hours=240))[("가상정수장", "생활정수")]
    assert CrossTagDetector().fit(s.rows(0, 168)).scores(s.rows(168)).shape == (72,)


def test_emulator_layers_model_then_replay_then_rtu(tmp_path):
    s = real_data.load(make_csv(tmp_path / "d.csv", hours=60))[("가상정수장", "생활정수")]
    em = PlantEmulator(seed=2)
    em.replay = real_data.Replay(s, 0.5, 120.0)
    em.advance(5)
    d = regmap.decode_inputs(em.ir)
    assert abs(d["AIT-802"] - 7.9) < 0.3 and abs(d["AIT-801"] - 0.05) < 0.02    # 모델이 아니라 재생값 (모델 탁도는 0.4 근처)
    em.set_external({"AIT-802": 6.1})                                         # ESP32 가 잰 값이 재생값 위에 덮어쓴다
    em.advance(2)
    d2 = regmap.decode_inputs(em.ir)
    assert d2["AIT-802"] == 6.1 and abs(d2["AIT-801"] - 0.05) < 0.02


def test_monitor_posts_plant_base_events_with_the_baseline_detector(tmp_path):
    s = real_data.load(make_csv(tmp_path / "d.csv", hours=200))[("가상정수장", "생활정수")]
    det, thr = monitor.build_real(s, 0.7)
    posted = []
    mon = monitor.PlantMonitor(posted.append, det, thr, cooldown_s=1e9, event_type="PLANT_BASE")
    em = PlantEmulator(seed=3)
    em.replay = real_data.Replay(s, 0.7, 120.0)
    em.advance(5)
    em.on_tick = mon.observe
    for _ in range(10):                                                     # 틱마다 한 번 관측 (윈도우 6)
        em.advance(10)
    assert posted == []                                                     # 정상 재생에서는 보고 없음
    em.set_external({"AIT-802": 7.2})                                       # 규정 안이지만 이 시설 평소(7.9)와 다름
    for _ in range(10):
        em.advance(10)
    assert len(posted) == 1 and posted[0]["type"] == "PLANT_BASE" and posted[0]["detail"].startswith("pH 기준선") and len(posted[0]["detail"]) <= 31


def test_metrics_report_value_source_and_replay_plant(tmp_path):
    s = real_data.load(make_csv(tmp_path / "d.csv", hours=60))[("가상정수장", "생활정수")]
    em = PlantEmulator(seed=2)
    assert 'plant_sensor_source{tag="AIT-802"} 0' in em.metrics_text() and "plant_replay_info" not in em.metrics_text()
    em.replay = real_data.Replay(s, 0.5, 120.0)
    em.advance(3)
    t = em.metrics_text()
    assert 'plant_sensor_source{tag="AIT-802"} 1' in t and 'plant_sensor_source{tag="AIT-301"} 0' in t       # 재생은 세 태그만
    assert 'plant_replay_info{plant="가상정수장",use_kind="생활정수"} 1' in t
    em.set_external({"AIT-802": 6.5})
    em.advance(2)
    assert 'plant_sensor_source{tag="AIT-802"} 2' in em.metrics_text()                                       # ESP32 값이 재생값보다 우선


# ── 시설 간 교차 확인 (2026-12-07) ──

def _z(T, **cols):
    """(T, 3) z 배열. cols 로 pH/탁도/염소 열을 상수로 채운다."""
    import numpy as np
    z = np.zeros((T, 3))
    for i, name in enumerate(("ph", "tu", "cl")):
        if name in cols:
            z[:, i] = cols[name]
    return z


def test_cross_plant_marks_a_shared_same_direction_move_as_common_not_individual():
    import numpy as np
    chk = CrossPlantCheck(k=6, h=3, m=2)
    me = _z(5, ph=-10)
    assert (chk.classify(me, np.array([_z(5, ph=-4), _z(5, ph=-5)])) == CrossPlantCheck.COMMON).all()
    assert (chk.classify(me, np.array([_z(5, ph=-4), _z(5, ph=0)])) == CrossPlantCheck.INDIVIDUAL).all()      # 이웃 1곳뿐 (m=2)
    assert (chk.classify(me, np.array([_z(5, ph=+4), _z(5, ph=+5)])) == CrossPlantCheck.INDIVIDUAL).all()     # 반대 방향은 공통 원인이 아니다
    assert (chk.classify(me, np.array([_z(5, tu=-9), _z(5, tu=-9)])) == CrossPlantCheck.INDIVIDUAL).all()     # 다른 센서가 움직인 것도 아니다
    assert (chk.classify(_z(5, ph=-2), np.array([_z(5, ph=-9), _z(5, ph=-9)])) == CrossPlantCheck.NORMAL).all()


def test_cross_plant_never_hides_an_alarm_and_handles_missing_peers():
    import numpy as np
    chk = CrossPlantCheck(k=6, h=3, m=2)
    me = _z(4, ph=-10)
    assert (chk.classify(me, np.empty((0, 0, 3))) == CrossPlantCheck.INDIVIDUAL).all()                         # 이웃 없음 = 기준선 그대로
    gap = _z(4, ph=-5); gap[:2] = np.nan                                                                       # 이웃 값이 없는 시각은 세지 않는다
    lab = chk.classify(me, np.array([gap, _z(4, ph=-5)]))
    assert list(lab) == [1, 1, 2, 2]
    both = _z(4, ph=-10, cl=-10)
    peers = np.array([_z(4, ph=-5), _z(4, ph=-5)])                                                             # pH 는 공통, 염소는 이 시설만
    assert (chk.classify(both, peers) == CrossPlantCheck.INDIVIDUAL).all()                                    # 개별 이상이 이긴다
    assert (chk.classify(_z(4, ph=-10), peers) > 0).all()                                                     # 등급만 바뀌고 경보는 사라지지 않는다


def test_region_is_the_first_two_digits_of_the_plant_code_and_load_keeps_it(tmp_path):
    assert region_of("4146512316") == "41" and region_of("") == "" and region_of("4") == ""
    s = real_data.load(make_csv(tmp_path / "d.csv", hours=10))[("가상정수장", "생활정수")]
    assert s.code == "1"


def test_basin_follows_the_kwater_list_and_unknown_plants_get_no_neighbours():
    assert basin_of("수지정수장") == basin_of("충주정수장") == "한강"           # 같은 수계라도 취수원은 다르다 (대권역 구분)
    assert basin_of("아산 정수장(생활)") == "금강" and basin_of("구미정수장") == "낙동강" and basin_of("별량정수장") == "영산강"
    assert basin_of("가상정수장") == ""                                        # 목록에 없으면 이웃 없음 = 기준선 그대로


def _region_csv(path, plants, hours=240, shift_from=None, shift=0.0, seed=3):
    """같은 지역(코드 앞 2자리 41) 시설 여러 곳. shift_from 시각부터 지정 시설들의 pH 를 shift 만큼 옮긴다 (공통 원수 변화 흉내)."""
    rng = random.Random(seed)
    t0 = dt.datetime(2026, 11, 22, 1)
    lines = ["ts,plant_name,plant_code,use_kind,ph,turbidity_ntu,chlorine_mgl,flags"]
    for n, (name, moves) in enumerate(plants):
        for i in range(hours):
            ph = 7.5 + rng.gauss(0, 0.03) + (shift if moves and shift_from is not None and i >= shift_from else 0.0)
            lines.append(f"{(t0 + dt.timedelta(hours=i)).isoformat()},{name},41{n:08d},생활정수,{ph:.4f},{0.05 + rng.gauss(0, 0.004):.4f},{0.8 + rng.gauss(0, 0.03):.4f},")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def test_evaluate_cross_turns_a_regional_drift_into_common_and_still_sees_coordinated_spoofs(tmp_path):
    from plant.real_eval import evaluate_cross
    plants = [("가", True), ("나", True), ("다", True), ("라", False)]
    sm = real_data.load(_region_csv(tmp_path / "r.csv", plants, shift_from=190, shift=-0.4))
    r = evaluate_cross(sm, min_hours=100, group="region")              # 합성 시설은 수계 목록에 없어 시도 코드로 묶는다
    assert r["plants"] == 4 and r["with_peers"] == 4
    assert r["normal"]["baseline_alarm"]["worst"] > 0.2                       # 기준선만 보면 공통 변화로 크게 울린다
    assert r["normal"]["individual"]["worst"] < r["normal"]["baseline_alarm"]["worst"]
    assert r["normal"]["common"]["mean"] > 0
    # 알려진 약점: 지역 전체가 실제로 움직이는 동안 같은 방향으로 한 곳을 속이면 그것도 공통 변화로 분류된다 (개별 이상 0)
    assert r["single"]["pH -1.0"] < 0.5 and r["coordinated"]["visible"]["pH -1.0"] == 1.0

    calm = evaluate_cross(real_data.load(_region_csv(tmp_path / "c.csv", plants)), min_hours=100, group="region")
    assert evaluate_cross(real_data.load(_region_csv(tmp_path / "c.csv", plants)), min_hours=100)["with_peers"] == 0   # 기본(수계)이면 이웃 없음
    assert calm["normal"]["individual"]["worst"] < 0.02
    assert calm["single"]["pH -1.0"] == 1.0                                    # 평온할 때 한 곳만 속이면 개별 이상
    assert calm["coordinated"]["individual"]["pH -1.0"] == 0.0                 # 이웃까지 같이 속이면 개별 이상으로는 못 잡는다 (알려진 약점)
    assert calm["coordinated"]["visible"]["pH -1.0"] == 1.0                    # 그래도 공통 변화로는 보인다
