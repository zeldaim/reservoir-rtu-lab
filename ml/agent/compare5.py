"""모델 간 일반화 - 한 모델의 에이전트로 학습한 탐지기가 처음 보는 다른 모델의 에이전트를 가려내는가.

모델(에이전트): qwen7b(logs, logs_spec, logs_token) + logs_m_<태그> 의 추가 모델들. 시나리오 s1~s3 을 모두 합쳐 모델 단위로 본다.
방식: (1) 규칙 합집합 (2) 사람만 학습한 이상탐지 (3) 공격자 특성 학습(그래디언트 부스팅) - 학습은 **다른 모델들의 에이전트 + 사람**, 시험은 **빠진 모델** (leave-one-model-out).
문턱은 보정 사람 점수 95 분위(사람 오탐 약 5%). 사람 세션 200 은 logs_human.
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


def feats_dir(paths):
    out = []
    for f in paths:
        rows = C.load(f)
        if len(rows) >= 8:
            out.append(C.feats(rows))
    return np.array(out)


models = {"qwen7b": feats_dir([f for d in ("logs", "logs_spec", "logs_token") for f in sorted(Path(d).glob("run*.jsonl"))])}
for d in sorted(Path(".").glob("logs_m_*")):
    models[d.name[len("logs_m_"):]] = feats_dir(sorted(d.glob("*/run*.jsonl")))
models = {k: v for k, v in models.items() if len(v)}
H = np.array([C.feats(C.load(f)) for f in sorted(Path("logs_human").glob("*.jsonl"))])
print("모델별 세션 수:", {k: len(v) for k, v in models.items()}, " 사람:", len(H))
union = lambda X: np.array([C.rule_a(x) or C.rule_b(x) or C.rule_c(x) for x in X])
out = {}
for held in models:
    train = [v for k, v in models.items() if k != held]
    TA = np.vstack(train) if train else None
    res = {m: {"r": [], "f": []} for m in ["rule_union", "unsup", "sup_gboost", "rule|sup"]}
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
        al = {"rule_union": union, "unsup": (lambda t: lambda X: ens(X) > t)(np.quantile(ens(H[cal]), 0.95))}
        if TA is not None:
            Xs = np.vstack([H[fit], TA]); ys = np.r_[np.zeros(len(fit)), np.ones(len(TA))]
            gb = GradientBoostingClassifier(random_state=rep).fit(Xs, ys, sample_weight=np.where(ys == 1, len(fit) / len(TA), 1.0))
            t = np.quantile(gb.predict_proba(H[cal])[:, 1], 0.95)
            al["sup_gboost"] = lambda X: gb.predict_proba(X)[:, 1] > t
            al["rule|sup"] = lambda X: union(X) | al["sup_gboost"](X)
        for m, a in al.items():
            res[m]["r"].append(float(a(models[held]).mean())); res[m]["f"].append(float(a(H[te]).mean()))
    out[held] = {m: {"recall": float(np.mean(v["r"])), "human_fpr": float(np.mean(v["f"]))} for m, v in res.items() if v["r"]}
    print(f"\n[{held} 를 빼고 학습 → 이 모델의 에이전트로 시험]  (재현율 / 사람 오탐)")
    for m, r in out[held].items():
        print(f"  {m:12s} {r['recall']:.2f} / {r['human_fpr']:.2f}")
Path("compare5.json").write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
