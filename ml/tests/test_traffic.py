"""Modbus 트래픽 ML 시험 - 합성 데이터만 쓴다."""
import numpy as np

from traffic import evaluate, sim
from traffic.features import FEATURE_NAMES, window_features

FI = {n: i for i, n in enumerate(FEATURE_NAMES)}


def feats(reqs):
    return window_features(sim.as_array(reqs))


def test_empty_window_is_zero_vector():
    assert not window_features(np.empty((0, 5))).any()


def test_polling_is_regular_and_in_map():
    f = feats(sim._poll_stream(np.random.default_rng(0), 2.0, 0.0, [(4, 0, 3)]))
    assert f[FI["frac_write"]] == 0 and f[FI["frac_oob"]] == 0
    assert f[FI["iat_cv"]] < 0.05 and abs(f[FI["iat_mean"]] - 2.0) < 0.1       # 흔들림 0 이면 간격이 일정


def test_sweep_reaches_out_of_map_addresses_and_errors():
    f = feats(sim.recon_sweep(np.random.default_rng(1)))
    assert f[FI["frac_oob"]] > 0.9 and f[FI["frac_exc"]] > 0.9 and f[FI["n_addr"]] > 50


def test_write_and_odd_fc_show_up_as_non_read():
    rng = np.random.default_rng(2)
    assert feats(sim.slow_write(rng))[FI["frac_write"]] > 0
    assert feats(sim.odd_fc(rng))[FI["n_fc"]] >= 2


def test_normal_clients_never_touch_out_of_map_addresses_or_writes():
    rng = np.random.default_rng(3)
    X = np.array([feats(sim.normal_window(rng)) for _ in range(200)])
    assert X[:, FI["frac_write"]].max() == 0 and X[:, FI["frac_oob"]].max() == 0


def test_eval_runs_and_matches_documented_structure():
    res = evaluate.run_eval(seed=0, n_clients=60, per_client=4, n_attack=40)
    assert set(res["detection"]) == set(sim.ATTACKS) and set(res["false_alarm"]) == set(evaluate.METHODS)
    assert res["detection"]["slow_write"]["rule_write"] == 1.0                   # 기존 쓰기 규칙은 쓰기를 항상 잡는다
    assert res["detection"]["recon_sweep"]["rule_addr"] == 1.0
    assert res["false_alarm"]["rule_write"] == 0.0 and res["false_alarm"]["rule_addr"] == 0.0
    assert res["detection"]["irregular_valid_read"]["rule_all"] == 0.0           # 흉내 낸 공격은 규칙으로 못 잡는다 (한계)


def test_other_models_structure_and_unseen_gap():
    from traffic import models
    res = models.run(seed=0)                                   # 전체 규모 (작게 줄이면 결과가 불안정하다)
    cols = models.UNSUP + models.SUP
    assert set(res["false_alarm"]) == set(cols)
    for n in sim.ATTACKS:
        assert set(res["detection"][n]) == set(cols) == set(res["detection_seen"][n])
    mean = lambda k, c: float(np.mean([res[k][n][c] for n in sim.ATTACKS]))
    # 지도 학습의 한계: 본 공격은 잘 잡고(평균 높음), 그 유형을 빼면 크게 떨어진다. 비지도는 처음 보는 공격도 잡는다.
    assert mean("detection_seen", "rforest") - mean("detection", "rforest") > 0.3
    assert mean("detection", "autoencoder") > 0.6


def test_live_discovery_finds_the_register_map_and_gateway_records_reads():
    from traffic import live
    gw, port, loop = live.start_gateway()
    try:
        d = live.discover("127.0.0.1", port)
        assert d["map_size"] == 8 and d["valid"][4] == list(range(8))           # 스캔이 지도(주소 0~7)를 찾는다
        live.replay("127.0.0.1", port, "127.1.0.1", [(0, 4, 0, 3, 0), (0.05, 4, 20, 1, 0)])
        mine = [r for r in gw.requests if r[1] == "127.1.0.1"]
        assert [(r[2], r[3], r[5]) for r in mine] == [(4, 0, 0), (4, 20, 1)]    # 읽기도 기록되고, 지도 밖 주소는 예외로 표시된다
    finally:
        loop.call_soon_threadsafe(lambda: __import__("asyncio").ensure_future(gw.server.shutdown()))


def test_personas_normal_stay_in_map_and_read_only():
    """페르소나 정상은 지도 안 주소(0..7) · 읽기 함수만 쓴다 - 규칙이 이걸 공격으로 보면 안 된다."""
    import numpy as np
    from traffic import personas, sim
    wins, meta = personas.make_normal_personas(np.random.default_rng(1), 60, 3)
    assert {m[0] for m in meta} == set(personas.PERSONAS)
    for w in wins:
        for t, fc, addr, qty, exc in w:
            assert 0 <= t < sim.WINDOW_S and fc in sim.READ_FCS and 0 <= addr < sim.MAP_SIZE and exc == 0

def test_seed_spread_brackets_each_seed():
    rs = [evaluate.run_eval(seed=s, n_clients=60, per_client=4, n_attack=40) for s in (0, 1)]
    sp = evaluate.spread(rs)
    for m in evaluate.METHODS:
        v = sp["false_alarm"][m]
        assert v["min"] == min(r["false_alarm"][m] for r in rs) <= v["mean"] <= v["max"] == max(r["false_alarm"][m] for r in rs)
