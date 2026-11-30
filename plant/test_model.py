"""정수장 공정 모델 시험 - 값이 그럴듯한 범위에 있고, 약품 투입 -> 수질 인과가 맞는지 본다 (정량 보정이 아니라 정성적 관계)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from plant.model import DESIGN_M3H, Plant  # noqa: E402


def run(p, seconds, **kw):
    for _ in range(int(seconds)):
        p.step(1.0, **kw)
    return p


def test_normal_operation_reaches_plausible_steady_state():
    p = run(Plant(), 1800)
    s = p.sensors(noise=False)
    assert 0.0 < s["AIT-801"] < 0.5                      # 여과수 탁도 (NTU)
    assert 6.9 < s["AIT-802"] < 7.5                      # 정수 pH
    assert 0.6 < s["AIT-803"] < 1.0                      # 잔류염소 mg/L (목표 0.8)
    assert abs(s["FT-101"] - DESIGN_M3H) < 25 or p.pump_a_run is False
    assert 2.5 < s["PIT-1001"] < 4.0


def test_feed_forward_keeps_treated_turbidity_low_when_raw_turbidity_rises():
    p = run(Plant(), 900, raw_turb=18.0)
    p = run(p, 1500, raw_turb=80.0)                      # 비가 와서 원수 탁도가 4배 이상
    assert p.sensors(noise=False)["AIT-801"] < 1.0       # 피드포워드가 응집제를 늘려서 처리수는 기준(1 NTU) 안
    assert p.alum > 20.0                                 # 실제로 응집제를 더 넣었다


def test_stopping_alum_dosing_makes_treated_turbidity_rise():
    """인과: 응집제 투입이 끊기면 침전이 안 돼서 처리수 탁도가 오른다 (센서 값이 조작의 결과를 반영한다)."""
    p = run(Plant(), 900)
    base = p.sensors(noise=False)["AIT-801"]
    p.sp.alum_override = 0.0
    p = run(p, 900, raw_turb=40.0)
    assert p.sensors(noise=False)["AIT-801"] > 5 * base and p.sensors(noise=False)["AIT-801"] > 1.0


def test_overdosing_lime_pushes_ph_up_oldsmar_style():
    """올즈마 사건 같은 과투입: 알칼리를 크게 넣으면 pH 가 기준(8.5)을 넘는다."""
    p = run(Plant(), 900)
    p.sp.lime_override = 60.0
    p = run(p, 900)
    assert p.sensors(noise=False)["AIT-802"] > 8.5


def test_chlorine_residual_follows_dose():
    p = run(Plant(), 900)
    p.sp.cl_override = 0.5                               # 수요(약 1 mg/L)보다 적게 넣으면 잔류가 0 근처
    low = run(p, 600).sensors(noise=False)["AIT-803"]
    p.sp.cl_override = 4.0
    high = run(p, 900).sensors(noise=False)["AIT-803"]
    assert low < 0.2 and high > 2.0


def test_sand_filter_backwash_resets_differential_pressure():
    p = Plant()
    p.sand_dp = 1.49
    run(p, 600, raw_turb=200.0)                          # 탁한 물이 오래 들어오면 금방 막힌다
    assert p.backwashes >= 1 and p.sand_dp < 1.0


def test_tank_level_mass_balance():
    p = run(Plant(), 600, demand_m3h=DESIGN_M3H)
    before = p.clear_level
    p.pump_a_run = True
    for _ in range(300):
        p.step(1.0, demand_m3h=DESIGN_M3H * 0.5)         # 송수 수요가 절반이면 정수지 수위가 오른다
    assert p.clear_level > before


def test_sensor_noise_is_small_and_deterministic_for_a_seed():
    a, b = Plant(), Plant()
    for _ in range(10):
        a.step(), b.step()
    assert a.sensors() == b.sensors()
    s, clean = a.sensors(), a.sensors(noise=False)
    assert abs(s["AIT-802"] - clean["AIT-802"]) < 0.1


def test_nineteen_tags_with_engineering_units():
    s = Plant().sensors()
    assert len(s) == 19 and all(isinstance(v, float) for v in s.values())
