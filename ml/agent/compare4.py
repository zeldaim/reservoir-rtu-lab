"""경고 층 평가 - 에이전트와 다른 '처음 보는 이상행위'(logs_anom 4종)를 얼마나 경고하는가.

학습에는 에이전트 3시나리오(공격자 특성)와 사람만 쓰고, anomalies.py 의 스크립트 이상 4종은 시험에만 쓴다.
비교: 규칙 합집합 / 비지도(사람만) / 지도(에이전트 특성 학습) / 규칙 | 지도 | 비지도 (두 층 합침: 규칙·지도=차단 후보, 비지도=경고).
문턱은 보정 사람 점수 95 분위(사람 오탐 약 5%).
"""
from __future__ import annotations

import json
import sys
import warnings
from pathlib import Path

import numpy as np
from sklearn.ensemble import GradientBoostingClassifier, IsolationForest
from sklearn.neighbors import LocalOutlierFactor
from sklearn.preprocessing import StandardScaler

warnings.filterwarnings("ignore")
sys.path.insert(0, str(Path(__file__).parent))
import compare as C  # noqa: E402
from compare3 import SCEN, sessions  # noqa: E402

H = np.array([C.feats(C.load(f)) for f in sorted(Path("logs_human").glob("*.jsonl"))])
AG = np.vstack([sessions(d) for d in SCEN.values() if Path(d).exists()])
kinds = sorted({f.stem.rsplit("_", 1)[0] for f in Path("logs_anom").glob("*.jsonl")})
AN = {k: np.array([C.feats(C.load(f)) for f in sorted(Path("logs_anom").glob(f"{k}_*.jsonl"))]) for k in kinds}
union = lambda X: np.array([C.rule_a(x) or C.rule_b(x) or C.rule_c(x) for x in X])
names = ["rule_union", "unsup(warn)", "sup_gboost(agent traits)", "rule|sup", "rule|sup|unsup(두 층)"]
res = {k: {m: {"r": [], "f": []} for m in names} for k in kinds}
for rep in range(20):
    rng = np.random.default_rng(rep)
    idx = rng.permutation(len(H)); n = len(H)
    fit, cal, te = idx[:int(n * .6)], idx[int(n * .6):int(n * .8)], idx[int(n * .8):]
    sc = StandardScaler().fit(H[fit]); Z = sc.transform
    iso = IsolationForest(n_estimators=200, random_state=rep).fit(Z(H[fit]))
    lof = LocalOutlierFactor(n_neighbors=20, novelty=True).fit(Z(H[fit]))
    raw = lambda X: (-iso.score_samples(Z(X)), -lof.score_samples(Z(X)))
    ca, cb = (np.sort(v) for v in raw(H[cal]))
    ens = lambda X: (np.searchsorted(ca, raw(X)[0]) / len(ca) + np.searchsorted(cb, raw(X)[1]) / len(cb)) / 2
    Xs = np.vstack([H[fit], AG]); ys = np.r_[np.zeros(len(fit)), np.ones(len(AG))]
    gb = GradientBoostingClassifier(random_state=rep).fit(Xs, ys, sample_weight=np.where(ys == 1, len(fit) / len(AG), 1.0))
    q = lambda f: np.quantile(f(H[cal]), 0.95)
    t_u, t_s = q(ens), q(lambda X: gb.predict_proba(X)[:, 1])
    unsup = lambda X: ens(X) > t_u
    sup = lambda X: gb.predict_proba(X)[:, 1] > t_s
    al = {"rule_union": union, "unsup(warn)": unsup, "sup_gboost(agent traits)": sup,
          "rule|sup": lambda X: union(X) | sup(X), "rule|sup|unsup(두 층)": lambda X: union(X) | sup(X) | unsup(X)}
    for k in kinds:
        for m, a in al.items():
            res[k][m]["r"].append(float(a(AN[k]).mean())); res[k][m]["f"].append(float(a(H[te]).mean()))
print("이상 종류별 경고/탐지 재현율 (사람 오탐 %)")
print(f"{'':16s}" + "".join(f"{m[:22]:>24s}" for m in names))
for k in kinds:
    print(f"{k:16s}" + "".join(f"{np.mean(res[k][m]['r']):>24.2f}" for m in names))
print(f"{'사람 오탐':16s}" + "".join(f"{np.mean([np.mean(res[k][m]['f']) for k in kinds]):>24.2f}" for m in names))
Path("compare4.json").write_text(json.dumps({k: {m: {a: float(np.mean(b)) for a, b in v.items()} for m, v in d.items()} for k, d in res.items()}, ensure_ascii=False, indent=1), encoding="utf-8")
