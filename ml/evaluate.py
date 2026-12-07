#!/usr/bin/env python3
"""IsolationForest 수위 이상 탐지 평가 - 실제 K-water 정상 데이터 + 합성 조작 주입, 규칙과 같은 데이터로 비교.

  python ml/evaluate.py <aquaflow-data 폴더> [--out ml/results/metrics.json] [--save-model ml/models/level_if.joblib]

평가 방법 (탱크 단위 5-겹 교차검증 - 학습에 안 쓴 탱크에서만 평가해서 "처음 보는 탱크에서도 되는가"를 본다):
  1. 탱크를 5묶음으로 나눈다. 한 묶음을 시험용으로 빼고, 나머지 탱크를 학습용(75%)과 기준선 보정용(25%)으로 나눈다.
  2. 학습용 탱크의 정상 윈도우로 IsolationForest 를 학습한다 (비지도: 정상만 보고 "평소와 다름"을 배운다).
  3. 보정용 탱크의 정상 점수에서 경보 기준(임계값)을 정한다: 정상 윈도우의 99.9% 가 넘지 않는 값.
  4. 시험용 탱크에서 (a) 정상 윈도우가 얼마나 오탐되는지 (b) 조작을 주입했을 때 얼마나 잡는지를 잰다.
  5. 같은 데이터로 단순 규칙(변화량 임계값 · 센서 멈춤)도 잰다 -> ML 이 규칙보다 나은지 정직하게 비교.
조작은 합성이다(실제 데이터에는 라벨된 공격이 없다). "탐지" = 조작이 시작된 뒤 윈도우 길이(W) 안에 경보가 한 번이라도 울림.

--seeds N (2026-12-07 추가): 탱크를 나누는 방법(시드)을 N 가지로 바꿔 다시 재고 평균 · 최소 · 최대를 같이 남긴다.
경보 기준이 보정용 탱크 20여 개의 99.9% 분위 = **상위 몇 개 윈도우**로 정해져서, 어느 탱크가 보정에 들어가느냐에 결과가 크게 흔들린다.
8일 데이터에서 시드 0 의 ML 멈춤 탐지 20% 는 시드 10개 중 최대였고 나머지는 0~7% 였다 (문서 3.16). 한 번 나눈 결과만 보고하면 안 된다.
"""
import argparse
import json
import sys
from pathlib import Path

import numpy as np
from sklearn.ensemble import IsolationForest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import attacks
import data
import features as F

Q_STRICT, Q_LOOSE = 0.999, 0.99        # 정상 윈도우 중 이 비율을 넘지 않게 임계값을 정한다
FREEZE_FRAC = 0.5                      # 규칙: 윈도우의 절반 이상이 "변화 없음"이면 센서 멈춤
REPS = 8                               # 탱크 · 조작 종류마다 무작위 시작 위치를 이만큼 시험한다


def scores(clf, X):
    return -clf.score_samples(X)       # 클수록 이상 (IsolationForest 의 score_samples 는 클수록 정상이라 부호를 바꾼다)


NB = len(F.FEATURE_NAMES)              # 앞 9개 = 수위만 보는 특징, 뒤 3개 = "어제 같은 시각" 잔차 특징
METHODS = ["ml_level", "ml_seasonal", "rule_rate", "rule_freeze", "rule_season", "rule_any"]


def run_eval(series, seed=0, folds=5, n_estimators=200):
    """series: {키: 수위 배열(원 단위)}. -> 집계 지표 dict.
    방법: ml_level = 수위만 보는 IsolationForest / ml_seasonal = 거기에 어제 같은 시각 잔차 특징을 더한 것 /
          rule_rate = 변화량이 정상 최대를 넘으면 / rule_freeze = 센서 멈춤 / rule_season = 어제와의 차이가 정상 최대를 넘으면 /
          rule_any = rate 또는 freeze (이전 비교 기준)."""
    rng = np.random.default_rng(seed)
    keys = sorted(series)
    zs = {}
    for k in keys:
        c, s = data.tank_norm(series[k])
        zs[k] = F.normalize(series[k], c, s)
    parts = np.array_split(rng.permutation(len(keys)), folds)
    acc = {"normal_windows": 0, "fp": {m: 0 for m in METHODS}, "attack": {n: {"n": 0, **{m: 0 for m in METHODS}} for n, _, _ in attacks.CONFIGS}}
    mi = {"rate": F.FEATURE_NAMES.index("max_abs_d"), "frz": F.FEATURE_NAMES.index("frac_zero"), "res": NB + 2}

    for fi in range(folds):
        test_keys = [keys[i] for i in parts[fi]]
        train_keys = [keys[i] for j in range(folds) if j != fi for i in parts[j]]
        n_fit = max(1, int(len(train_keys) * 0.75))
        fit_keys, cal_keys = train_keys[:n_fit], train_keys[n_fit:] or train_keys[:1]
        Xfit = np.vstack([F.windows_with_ends(zs[k])[0] for k in fit_keys])
        Xcal = np.vstack([F.windows_with_ends(zs[k])[0] for k in cal_keys])
        clf_l = IsolationForest(n_estimators=n_estimators, max_samples=256, random_state=seed).fit(Xfit[:, :NB])
        clf_s = IsolationForest(n_estimators=n_estimators, max_samples=256, random_state=seed).fit(Xfit)
        thr_l = np.quantile(scores(clf_l, Xcal[:, :NB]), Q_STRICT)
        thr_s = np.quantile(scores(clf_s, Xcal), Q_STRICT)
        thr_rate = np.quantile(Xcal[:, mi["rate"]], Q_STRICT)
        thr_res = np.quantile(Xcal[:, mi["res"]], Q_STRICT)

        def alarms(X):
            rate, frz, res = X[:, mi["rate"]] > thr_rate, X[:, mi["frz"]] >= FREEZE_FRAC, X[:, mi["res"]] > thr_res
            return {"ml_level": scores(clf_l, X[:, :NB]) > thr_l, "ml_seasonal": scores(clf_s, X) > thr_s,
                    "rule_rate": rate, "rule_freeze": frz, "rule_season": res, "rule_any": rate | frz}

        for k in test_keys:                                   # (a) 정상 윈도우 오탐
            X, _ = F.windows_with_ends(zs[k])
            a = alarms(X)
            acc["normal_windows"] += len(X)
            for m in METHODS:
                acc["fp"][m] += int(a[m].sum())
        for k in test_keys:                                   # (b) 조작 주입: 조작 시작 직후 W 샘플 안에 끝나는 윈도우 중 경보가 있으면 "탐지"
            z = zs[k]
            for name, fn, kw in attacks.CONFIGS:
                for _ in range(REPS):
                    i0 = int(rng.integers(F.LAG + F.W, len(z) - F.W))
                    zz, _mask = fn(z, i0, rng=rng, **kw)
                    X, ends = F.windows_with_ends(zz)
                    a = alarms(X)
                    sel = (ends >= i0) & (ends < i0 + F.W)
                    acc["attack"][name]["n"] += 1
                    for m in METHODS:
                        acc["attack"][name][m] += int(a[m][sel].any())

    nw = acc["normal_windows"]
    res = {"tanks": len(keys), "normal_windows_tested": nw, "window_samples": F.W, "season_lag": F.LAG, "folds": folds, "seed": seed,
           "features": F.SEASONAL_NAMES, "false_alarm": {}, "detection": {}}
    for m, v in acc["fp"].items():
        res["false_alarm"][m] = {"window_rate": v / nw, "alarms_per_tank_day": v / nw * 24}
    for name, d in acc["attack"].items():
        res["detection"][name] = {m: d[m] / d["n"] for m in METHODS} | {"n": d["n"]}
    return res


def spread(results):
    """시드별 run_eval 결과 목록 -> {"seeds": [...], "false_alarm": {방법: {mean, min, max}}, "detection": {조작: {방법: {mean, min, max}}}}."""
    def agg(vals):
        return {"mean": float(np.mean(vals)), "min": float(np.min(vals)), "max": float(np.max(vals))}
    out = {"seeds": [r["seed"] for r in results], "false_alarm": {}, "detection": {}}
    for m in METHODS:
        out["false_alarm"][m] = agg([r["false_alarm"][m]["window_rate"] for r in results])
    for name in results[0]["detection"]:
        out["detection"][name] = {m: agg([r["detection"][name][m] for r in results]) for m in METHODS}
    return out


def print_spread(sp):
    print(f"\n시드 {len(sp['seeds'])}개(탱크 나누는 방법) - 평균 [최소~최대]")
    print("  오탐: " + " · ".join(f"{m} {v['mean']*100:.2f}% [{v['min']*100:.2f}~{v['max']*100:.2f}]" for m, v in sp["false_alarm"].items()))
    for name, d in sp["detection"].items():
        print(f"  {name:10s} " + " ".join(f"{m} {v['mean']*100:.0f}%[{v['min']*100:.0f}~{v['max']*100:.0f}]" for m, v in d.items()))


def print_table(res):
    print(f"탱크 {res['tanks']}개 · 시험한 정상 윈도우 {res['normal_windows_tested']:,}개 (W={res['window_samples']}, {res['folds']}-겹)")
    print("\n정상에서의 오탐 (낮을수록 좋음)")
    print(f"  {'방법':12s} {'윈도우 오탐률':>14s} {'탱크당 하루 경보':>16s}")
    for m, v in res["false_alarm"].items():
        print(f"  {m:12s} {v['window_rate']*100:13.2f}% {v['alarms_per_tank_day']:16.2f}")
    print("\n조작 탐지율 (높을수록 좋음)")
    cols = METHODS
    print("  " + f"{'조작':12s}" + "".join(f"{c:>13s}" for c in cols) + f"{'n':>7s}")
    for name, d in res["detection"].items():
        print("  " + f"{name:12s}" + "".join(f"{d[c]*100:12.0f}%" for c in cols) + f"{d['n']:7d}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("root", help="aquaflow-data 폴더 (읽기만 한다)")
    ap.add_argument("--out", default=str(Path(__file__).parent / "results" / "metrics.json"))
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--seeds", type=int, default=1, help="탱크 나누는 방법을 seed, seed+1, … 로 N 번 바꿔 범위를 같이 남긴다")
    a = ap.parse_args()
    series = data.load_series(a.root)
    res = run_eval(series, seed=a.seed)
    print_table(res)
    if a.seeds > 1:
        res["seed_spread"] = spread([res] + [run_eval(series, seed=a.seed + i) for i in range(1, a.seeds)])
        print_spread(res["seed_spread"])
    out = Path(a.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(res, ensure_ascii=False, indent=2), encoding="utf-8")   # 집계 수치만 (원본 데이터 없음)
    print(f"\n집계 결과 저장: {out}")


if __name__ == "__main__":
    main()
