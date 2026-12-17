"""정수장 센서 3종 (3.36): ADC 원시값 -> 공학값, 단선 · 단락 · 불가능한 변화 · 기준 초과 판정, 레지스터 배율."""
import sys

import pytest

import config
import logic
from test_logic import Rec
from test_safety import make_cfg

NORMAL = (2106, 328, 655)        # pH 7.2 · 0.40 NTU · 0.80 mg/L


def mk(**over):
    fx = Rec()
    return logic.PlantSensors(fx, make_cfg(**over)), fx


def run(ps, raws, n, t0=0, dt=1000):
    t = t0
    for _ in range(n):
        ps.step(raws, t)
        t += dt
    return t


def test_conversion_and_regs():
    ps, fx = mk()
    run(ps, NORMAL, 4)
    assert abs(ps.values[0] - 7.2) < 0.01 and abs(ps.values[1] - 0.4) < 0.01 and abs(ps.values[2] - 0.8) < 0.01
    assert ps.regs() == [720, 400, 80] and fx.events == []


@pytest.mark.skipif(not (__import__("pathlib").Path(config.__file__).resolve().parents[2] / "plant" / "regmap.py").is_file(),
                    reason="서버 레지스터 표 plant/regmap.py 없음 (제출용 묶음은 임베디드만) - 저장소 CI 에서 대조")
def test_register_scales_match_server_regmap():
    sys.path.insert(0, str(__import__("pathlib").Path(config.__file__).resolve().parents[2]))
    from plant import regmap
    scale = {t: s for t, _d, _u, s in regmap.INPUTS}
    assert logic.PlantSensors.SCALE == (scale["AIT-802"], scale["AIT-801"], scale["AIT-803"])


def test_open_or_shorted_input_discards_value_once():
    ps, fx = mk()
    run(ps, NORMAL, 4)
    run(ps, (0, 328, 655), 6, t0=4000)               # pH 핀이 끊겨 0V
    assert ps.values[0] is None and ps.regs()[0] == 65535
    assert [d for t, d in fx.events if t == "PSENS_ERR"] == ["ph raw 0 open/short"]   # 한 번만
    run(ps, (2106, 328, 4095), 8, t0=10000)          # pH 회복, 염소 단락
    assert ps.values[0] is not None and ps.values[2] is None


def test_alarm_needs_consecutive_samples_and_logs_once():
    ps, fx = mk(PLANT_AVG_N=1, PLANT_JUMP_PER_S=(99, 99, 99))
    high_ph = int(9.1 / 14 * 4095)
    ps.step((high_ph, 328, 655), 0); ps.step((high_ph, 328, 655), 1000)
    assert "PLANT_ALM" not in fx.types()
    ps.step(NORMAL, 2000)                            # 끊기면 처음부터
    run(ps, (high_ph, 328, 655), 5, t0=3000)
    assert fx.types().count("PLANT_ALM") == 1 and ps.alarm[0] == "high"
    run(ps, NORMAL, 2, t0=9000)
    assert ps.alarm[0] is None


def test_impossible_rate_of_change_is_flagged():
    ps, fx = mk(PLANT_AVG_N=1)
    run(ps, NORMAL, 3)
    ps.step((3500, 328, 655), 3000)                  # pH 7.2 -> 12.0 을 1초에
    assert fx.types().count("PLANT_JMP") == 1


def test_averaging_smooths_a_single_adc_spike():
    ps, fx = mk(PLANT_AVG_N=4)
    run(ps, NORMAL, 4)
    ps.step((2400, 328, 655), 4000)                  # 한 번 튄 값은 평균에 1/4 만 반영
    assert abs(ps.values[0] - 7.2) < 0.3 and "PLANT_JMP" not in fx.types()


def test_stuck_input_is_off_by_default_and_flagged_when_on():
    ps, fx = mk()
    run(ps, NORMAL, 100)
    assert fx.events == []
    ps2, fx2 = mk(PLANT_STUCK_MS=5000)
    run(ps2, NORMAL, 8)
    assert "PSENS_ERR" in fx2.types() and ps2.values[0] is None


def test_plant_task_runs_in_device_loop_and_console_command():
    import asyncio
    import main
    from test_main_smoke import Cfg, FakeHal, run, types

    class C(Cfg):
        PLANT_MS = 50
        PLANT_AVG_N = 1
        PLANT_CONFIRM_N = 2
    hal, out = FakeHal(), []
    rtu = main.Rtu(hal, cfg=C, out=out.append)

    async def scn():
        await asyncio.sleep(0.2)
        hal.plant = (4095, 328, 655)                    # pH 핀 단락
        await asyncio.sleep(0.2)
        hal.console_buf = "plant\n"
    run(rtu, scn, 0.4)
    assert "PSENS_ERR" in types(rtu)
    assert any(line.startswith("PLANT ph=nan") and "65535" in line for line in out)


def test_telemetry_line_fits_event_detail_and_marks_bad_sensor():
    ps, _ = mk()
    assert ps.telemetry() is None
    run(ps, NORMAL, 4)
    assert ps.telemetry() == "ph=7.20 ntu=0.400 cl=0.80" and len(ps.telemetry()) <= logic.MAX_DETAIL
    run(ps, (0, 328, 655), 6, t0=4000)
    assert ps.telemetry().startswith("ph=- ")


def test_plant_task_sends_telemetry_event():
    import asyncio
    import main
    from test_main_smoke import Cfg, FakeHal, run as run_rtu, types

    class C(Cfg):
        PLANT_MS = 50
        PLANT_TEL_MS = 100
    rtu = main.Rtu(FakeHal(), cfg=C, out=lambda *_: None)

    async def scn():
        await asyncio.sleep(0.1)
    run_rtu(rtu, scn, 0.6)
    tel = [e for e in rtu.elog.items if e[1] == "PLANT_TEL"]
    assert tel and tel[0][2] == "ph=7.00 ntu=0.366 cl=0.59"     # FakeHal 기본 원시값 (2048, 300, 480)


# ── 실제 정수장 수질 재생 (PLANT_SOURCE = "replay", 2026-12-17) ──
def test_replay_turns_real_rows_back_into_the_same_values():
    import kwater_table
    cfg = make_cfg(PLANT_AVG_N=1, PLANT_REPLAY_ROW_MS=30000)
    rp = logic.PlantReplay(kwater_table.ROWS, cfg)
    ps, fx = mk(PLANT_AVG_N=1)
    for k in (0, 1, 50, len(kwater_table.ROWS) - 1):
        ps.step(rp.raws(k * 30000), k * 30000)
        ph, ntu, cl = kwater_table.ROWS[k]
        assert abs(ps.values[0] - ph / 100) < 0.005 and abs(ps.values[1] - ntu / 1000) < 0.002 and abs(ps.values[2] - cl / 100) < 0.005
    assert fx.events == []                                   # 실제 평소 값은 단선 · 경보 · 불가능한 변화로 잡히지 않는다
    assert rp.row(len(kwater_table.ROWS) * 30000) == kwater_table.ROWS[0]     # 끝나면 처음부터


def test_replay_whole_table_raises_no_sensor_event():
    """194시간 전부 1초씩 흘려도 PSENS_ERR · PLANT_JMP · PLANT_ALM 이 하나도 안 나온다 (실제 값이 오탐을 만들지 않는다)."""
    import kwater_table
    cfg = make_cfg(PLANT_REPLAY_ROW_MS=5000)
    rp = logic.PlantReplay(kwater_table.ROWS, cfg)
    ps, fx = mk()
    for t in range(0, len(kwater_table.ROWS) * 5000, 1000):
        ps.step(rp.raws(t), t)
    assert fx.events == []


def test_plant_task_sends_real_values_in_replay_mode():
    import asyncio
    import kwater_table
    import main
    from test_main_smoke import Cfg, FakeHal, run as run_rtu

    class C(Cfg):
        PLANT_MS = 50
        PLANT_TEL_MS = 100
        PLANT_SOURCE = "replay"
        PLANT_REPLAY_ROW_MS = 10 ** 9                       # 시험 동안 첫 행만
    rtu = main.Rtu(FakeHal(), cfg=C, out=lambda *_: None)

    async def scn():
        await asyncio.sleep(0.1)
    run_rtu(rtu, scn, 0.6)
    tel = [e[2] for e in rtu.elog.items if e[1] == "PLANT_TEL"]
    ph, ntu, cl = kwater_table.ROWS[0]
    assert tel and tel[0] == "ph=%.2f ntu=%.3f cl=%.2f" % (ph / 100, ntu / 1000, cl / 100)    # 가변저항(FakeHal) 값이 아니라 실제 값
