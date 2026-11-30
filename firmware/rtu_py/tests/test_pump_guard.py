"""펌프 보호 가드와 센서 필터 (3.35). 가드는 켜는 쪽만 막고, 안전 사유(과열 · 위조 · 넘침)로 끄는 것은 절대 늦추지 않는다."""
import logic
from test_logic import Rec
from test_safety import make_cfg

LOW = 160      # 거리 160cm -> 수위 40cm (LEVEL_LOW=50 아래: 펌프 켬)
MID = 100      # 수위 100cm (히스테리시스 구간: 지금 상태 유지)
HIGH = 20      # 수위 180cm (LEVEL_HIGH=170 위: 펌프 끔)


def mk(**over):
    fx = Rec()
    return logic.Process(fx, make_cfg(SENSOR_LATCH=False, **over)), fx


def guards(fx):
    return [d for t, d in fx.events if t == "PUMP_GUARD"]


def test_defaults_do_not_change_behavior():
    p, fx = mk()
    p.step(LOW, 25, 0)
    assert fx.pump_state is True
    p.step(HIGH, 25, 200)
    assert fx.pump_state is False and guards(fx) == []


def test_min_on_holds_pump_but_not_for_safety():
    p, fx = mk(PUMP_MIN_ON_MS=5000)
    p.step(LOW, 25, 0)
    p.step(HIGH, 25, 200)                 # 제어는 끄라고 하지만 최소 가동 시간 전
    assert fx.pump_state is True and len(guards(fx)) == 1
    p.step(HIGH, 25, 5200)
    assert fx.pump_state is False
    p2, fx2 = mk(PUMP_MIN_ON_MS=5000)
    p2.step(LOW, 25, 0)
    p2.step(MID, 80, 200)                 # 모터 과열 -> 인터록은 가드를 무시한다
    assert fx2.pump_state is False


def test_overflow_level_stops_pump_despite_min_on():
    p, fx = mk(PUMP_MIN_ON_MS=60000)
    p.step(LOW, 25, 0)
    p.step(5, 25, 200)                    # 수위 195 >= HH(190)
    assert fx.pump_state is False


def test_min_off_blocks_restart():
    p, fx = mk(PUMP_MIN_OFF_MS=3000)
    p.step(LOW, 25, 0)
    p.step(HIGH, 25, 200)
    assert fx.pump_state is False
    p.step(LOW, 25, 400)                  # 바로 다시 켜려 한다
    assert fx.pump_state is False and "rest" in guards(fx)[-1]
    p.step(LOW, 25, 3300)
    assert fx.pump_state is True


def test_max_run_forces_rest():
    p, fx = mk(PUMP_MAX_RUN_MS=2000, PUMP_MIN_OFF_MS=1000)
    p.step(LOW, 25, 0)
    for t in range(200, 2000, 200):       # 수위가 계속 낮게 읽힌다
        p.step(LOW, 25, t)
    assert fx.pump_state is True
    p.step(LOW, 25, 2000)
    assert fx.pump_state is False and guards(fx)[-1].startswith("max run")
    p.step(LOW, 25, 3100)
    assert fx.pump_state is True


def test_starts_per_hour_limit():
    p, fx = mk(PUMP_MAX_STARTS_PER_H=2)
    t = 0
    for _ in range(2):
        p.step(LOW, 25, t); p.step(HIGH, 25, t + 200); t += 400
    p.step(LOW, 25, t)
    assert fx.pump_state is False and "starts" in guards(fx)[-1]
    p.step(LOW, 25, 3600000 + 100)        # 첫 시작이 1시간을 넘겼다
    assert fx.pump_state is True


def test_dry_run_stops_pump_without_latch():
    p, fx = mk(PUMP_DRY_MS=2000)
    p.step(LOW, 25, 0)
    for t in range(200, 2400, 200):       # 펌프가 도는데 수위가 그대로
        p.step(LOW, 25, t)
    assert fx.pump_state is False and "dry" in guards(fx)[-1]
    assert p.suspect is None              # 위조 의심 래치가 아니다


def test_median_filter_removes_single_echo_spike():
    p, fx = mk(LEVEL_MEDIAN_N=3)
    for t, d in enumerate([100, 100, 100]):
        p.step(d, 25, t * 200)
    p.step(2, 25, 600)                    # 튀는 에코 하나 (수위 198 로 읽힘)
    assert p.level_now == 100 and "ALARM" not in fx.types()
    q, fx2 = mk()                         # 필터가 없으면 같은 입력이 경보
    for t, d in enumerate([100, 100, 100, 2]):
        q.step(d, 25, t * 200)
    assert "ALARM" in fx2.types()


def test_alarm_needs_n_consecutive_samples():
    p, fx = mk(ALARM_CONFIRM_N=3)
    p.step(5, 25, 0); p.step(5, 25, 200)
    assert "ALARM" not in fx.types()
    p.step(100, 25, 400)                  # 연속이 끊기면 처음부터
    p.step(5, 25, 600); p.step(5, 25, 800)
    assert "ALARM" not in fx.types()
    p.step(5, 25, 1000)
    assert fx.types().count("ALARM") == 1
