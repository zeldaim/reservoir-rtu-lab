"""ML 평가 코드 시험 - 합성 데이터만 쓴다 (실제 K-water 데이터는 비공개라 시험에도 쓰지 않는다)."""
import sys
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import attacks
import evaluate
import features as F


def synthetic_tanks(n=24, length=168, seed=1):
    """하루 주기 + 약한 잡음이 있는 가짜 탱크 n 개 (정규화 전 단위 m 로 취급)."""
    rng = np.random.default_rng(seed)
    t = np.arange(length)
    return {f"t{i}": 3 + 0.5 * np.sin(2 * np.pi * t / 24 + rng.uniform(0, 6)) + rng.normal(0, 0.02, length) for i in range(n)}


def test_windows_with_ends_shape_and_alignment():
    z = np.arange(100, dtype=float)
    X, ends = F.windows_with_ends(z)
    assert X.shape == (100 - (F.LAG + F.W - 1), len(F.SEASONAL_NAMES))
    assert ends[0] == F.LAG + F.W - 1 and ends[-1] == 99
    # 직선(기울기 1) 시계열: 평균 변화 1, 어제와의 차이는 항상 24
    i = F.FEATURE_NAMES.index("mean_abs_d")
    assert np.allclose(X[:, i], 1.0)
    assert np.allclose(X[:, F.SEASONAL_NAMES.index("res24_mean")], F.LAG)


def test_freeze_window_has_full_zero_fraction_and_normal_does_not():
    z = np.sin(np.linspace(0, 20, 120))
    frozen, mask = attacks.freeze(z, 60, dur=20)
    assert mask.sum() == 20 and np.all(frozen[60:80] == z[60])
    X, ends = F.windows_with_ends(frozen)
    fz = X[:, F.FEATURE_NAMES.index("frac_zero")]
    assert fz[ends == 79][0] == 1.0 or fz[ends == 79][0] > 0.9      # 멈춘 구간만 담긴 윈도우
    assert fz[ends == 40][0] == 0.0                                   # 정상 구간


def test_attacks_change_values_as_documented():
    z = np.zeros(100)
    j, _ = attacks.jump(z, 50, mag=0.4, dur=10)
    assert np.all(j[50:60] == 0.4) and np.all(j[:50] == 0) and np.all(j[60:] == 0)
    d, m = attacks.drift(z, 50, mag=0.2, dur=10)
    assert d[50] == 0 and np.isclose(d[59], 0.2) and np.all(d[60:] == 0.2) and m[50:].all()   # 오프셋이 자라고 유지된다
    n, _ = attacks.noise(z, 50, sigma=0.1, dur=10, rng=np.random.default_rng(0))
    assert n[50:60].std() > 0 and np.all(n[:50] == 0)


def test_seed_spread_brackets_every_seed_and_keeps_seed_zero_as_is():
    tanks = synthetic_tanks()
    rs = [evaluate.run_eval(tanks, seed=s, folds=3, n_estimators=20) for s in (0, 1)]
    sp = evaluate.spread(rs)
    assert sp["seeds"] == [0, 1]
    for m in evaluate.METHODS:
        v = sp["false_alarm"][m]
        assert v["min"] <= v["mean"] <= v["max"]
        assert v["min"] == min(r["false_alarm"][m]["window_rate"] for r in rs) and v["max"] == max(r["false_alarm"][m]["window_rate"] for r in rs)
    d = sp["detection"]["freeze"]["rule_freeze"]
    assert d["min"] <= rs[0]["detection"]["freeze"]["rule_freeze"] <= d["max"]


def test_run_eval_on_synthetic_data_is_sane():
    res = evaluate.run_eval(synthetic_tanks(), seed=0, folds=3, n_estimators=30)
    assert res["tanks"] == 24 and res["normal_windows_tested"] > 0
    for m, v in res["false_alarm"].items():
        assert 0 <= v["window_rate"] <= 1
    assert res["detection"]["freeze"]["rule_freeze"] == 1.0           # 멈춤 규칙은 합성 데이터에서도 완벽
    assert res["detection"]["jump 0.8"]["rule_season"] > res["false_alarm"]["rule_season"]["window_rate"]   # 큰 조작은 우연보다 더 잡는다
    assert set(res["detection"]) == {n for n, _, _ in attacks.CONFIGS}


def test_process_seed_spread_brackets_each_seed():
    from process import evaluate as pe
    def run(ev, ch, fa):
        return {"false_alarm": {"rule": fa}, "detection": {"leak": {"rule": {"event_rate": ev, "chance_event_rate": ch}}}}
    sp = pe.seed_spread([run(0.9, 0.1, 0.01), run(0.5, 0.0, 0.03), run(None, None, 0.02)], ["rule"])
    assert sp["detection"]["leak"]["rule"] == [0.0, 0.8]        # None 은 0 으로 (평균 계산과 같게)
    assert sp["false_alarm"]["rule"] == [0.01, 0.03]
