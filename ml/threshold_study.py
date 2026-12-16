#!/usr/bin/env python3
"""경보 기준(문턱)을 정하는 방법 비교 - 3.16 의 결론 "문턱은 탱크별로 정하거나 분위를 낮추고 여러 분할로 평가해야 한다"를 실제로 잰다.

  python ml/threshold_study.py <aquaflow-data 폴더> [--seeds 10] [--out ml/results/threshold_study.json]

evaluate.py 와 같은 탱크 단위 5-겹(학습 · 보정 탱크와 시험 탱크가 다르다)에, 시험 탱크마다 시간으로 반을 나눈다:
  앞 절반 = 설치 직후 적응 기간 (그 탱크의 정상 점수로 탱크별 문턱을 정한다 - 라벨 없이 할 수 있는 일)
  뒤 절반 = 평가 (정상 오탐, 조작 주입은 모두 여기서만)
비교하는 문턱 (점수 = IsolationForest 수위 점수 / 변화량 규칙의 최대 변화량):
  global_999   보정 탱크 정상의 99.9% 분위 (지금 방식)
  global_99    보정 탱크 정상의 99% 분위
  tank_max     시험 탱크 적응 기간 정상의 최대값 (탱크당 적응 윈도우가 약 160개라 99.9% 분위 ≈ 최대)
  tank_99      시험 탱크 적응 기간 정상의 99% 분위
기준으로 문턱이 고정된 센서 멈춤 규칙(rule_freeze)도 같은 뒤 절반에서 잰다.
조작은 합성이다(evaluate.py 와 같은 attacks.CONFIGS). "탐지" = 조작 시작 뒤 W 샘플 안에 끝나는 윈도우 중 경보가 하나라도 있음.
결과는 집계 수치만 저장한다 (원본 데이터 없음).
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
from evaluate import FREEZE_FRAC, NB, REPS, scores

THRESHOLDS = ["global_999", "global_99", "tank_max", "tank_99"]
SCORERS = ["ml", "rate"]                     # ml = IsolationForest(수위 특징 9개), rate = 변화량 규칙(max_abs_d)
COLS = [f"{s}:{t}" for s in SCORERS for t in THRESHOLDS] + ["freeze"]


def _global_thr(v):
    return {"global_999": float(np.quantile(v, 0.999)), "global_99": float(np.quantile(v, 0.99))}


def _tank_thr(v):
    return {"tank_max": float(np.max(v)), "tank_99": float(np.quantile(v, 0.99))}


def run_study(series, seed=0, folds=5, n_estimators=200):
    rng = np.random.default_rng(seed)
    keys = sorted(series)
    zs = {}
    for k in keys:
        c, s = data.tank_norm(series[k])
        zs[k] = F.normalize(series[k], c, s)
    parts = np.array_split(rng.permutation(len(keys)), folds)
    ri = F.FEATURE_NAMES.index("max_abs_d")
    fi_ = F.FEATURE_NAMES.index("frac_zero")
    acc = {"normal": 0, "fp": {c: 0 for c in COLS},
           "attack": {n: {"n": 0, **{c: 0 for c in COLS}} for n, _, _ in attacks.CONFIGS}, "skipped_tanks": 0}

    for f in range(folds):
        test_keys = [keys[i] for i in parts[f]]
        train_keys = [keys[i] for j in range(folds) if j != f for i in parts[j]]
        n_fit = max(1, int(len(train_keys) * 0.75))
        fit_keys, cal_keys = train_keys[:n_fit], train_keys[n_fit:] or train_keys[:1]
        Xfit = np.vstack([F.windows_with_ends(zs[k])[0] for k in fit_keys])
        Xcal = np.vstack([F.windows_with_ends(zs[k])[0] for k in cal_keys])
        clf = IsolationForest(n_estimators=n_estimators, max_samples=256, random_state=seed).fit(Xfit[:, :NB])
        g = {"ml": _global_thr(scores(clf, Xcal[:, :NB])), "rate": _global_thr(Xcal[:, ri])}

        def score(X):
            return {"ml": scores(clf, X[:, :NB]), "rate": X[:, ri]}

        for k in test_keys:
            z = zs[k]
            X, ends = F.windows_with_ends(z)
            mid = len(z) // 2
            early, late = ends < mid, ends >= mid
            if early.sum() < 50 or late.sum() < 50:       # 적응 · 평가 기간이 너무 짧은 탱크는 뺀다 (센다)
                acc["skipped_tanks"] += 1
                continue
            sc = score(X)
            thr = {s: {**g[s], **_tank_thr(sc[s][early])} for s in SCORERS}

            def alarms(Xw, scw):
                out = {f"{s}:{t}": scw[s] > thr[s][t] for s in SCORERS for t in THRESHOLDS}
                out["freeze"] = Xw[:, fi_] >= FREEZE_FRAC
                return out

            a = alarms(X[late], {s: sc[s][late] for s in SCORERS})       # (a) 뒤 절반 정상 오탐
            acc["normal"] += int(late.sum())
            for c in COLS:
                acc["fp"][c] += int(a[c].sum())
            lo = max(mid, F.LAG + F.W)                                   # (b) 조작은 뒤 절반에만 넣는다
            for name, fn, kw in attacks.CONFIGS:
                for _ in range(REPS):
                    i0 = int(rng.integers(lo, len(z) - F.W))
                    zz, _ = fn(z, i0, rng=rng, **kw)
                    Xa, ea = F.windows_with_ends(zz)
                    sel = (ea >= i0) & (ea < i0 + F.W)
                    aa = alarms(Xa[sel], score(Xa[sel])) if sel.any() else None
                    acc["attack"][name]["n"] += 1
                    for c in COLS:
                        acc["attack"][name][c] += int(aa is not None and aa[c].any())

    n = acc["normal"]
    return {"seed": seed, "tanks": len(keys), "skipped_tanks": acc["skipped_tanks"], "normal_windows_tested": n,
            "false_alarm": {c: acc["fp"][c] / n for c in COLS},
            "detection": {name: {c: d[c] / d["n"] for c in COLS} | {"n": d["n"]} for name, d in acc["attack"].items()}}


def spread(results):
    def agg(v):
        return {"mean": float(np.mean(v)), "min": float(np.min(v)), "max": float(np.max(v))}
    return {"seeds": [r["seed"] for r in results],
            "false_alarm": {c: agg([r["false_alarm"][c] for r in results]) for c in COLS},
            "detection": {name: {c: agg([r["detection"][name][c] for r in results]) for c in COLS} for name in results[0]["detection"]}}


def print_spread(sp, first):
    print(f"탱크 {first['tanks']}개 (적응 · 평가 기간이 짧아 뺀 탱크 {first['skipped_tanks']}개) · 시드 {len(sp['seeds'])}개 · 평균 [최소~최대]")
    print(f"\n{'':10s}" + "".join(f"{c:>18s}" for c in COLS))
    fa = sp["false_alarm"]
    print(f"{'오탐':10s}" + "".join(f"{fa[c]['mean']*100:7.2f}%[{fa[c]['min']*100:.1f}~{fa[c]['max']*100:.1f}]".rjust(18) for c in COLS))
    for name, d in sp["detection"].items():
        print(f"{name:10s}" + "".join(f"{d[c]['mean']*100:5.0f}%[{d[c]['min']*100:.0f}~{d[c]['max']*100:.0f}]".rjust(18) for c in COLS))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("root", help="aquaflow-data 폴더 (읽기만 한다)")
    ap.add_argument("--seeds", type=int, default=10)
    ap.add_argument("--out", default=str(Path(__file__).parent / "results" / "threshold_study.json"))
    a = ap.parse_args()
    series = data.load_series(a.root)
    results = [run_study(series, seed=s) for s in range(a.seeds)]
    sp = spread(results)
    print_spread(sp, results[0])
    out = Path(a.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"method": __doc__.split("\n\n")[1], "seed_spread": sp, "per_seed": results}, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"\n집계 결과 저장: {out}")


if __name__ == "__main__":
    main()
