"""공격자의 특성을 ML 이 학습하는 방식 - 시나리오 하나를 통째로 빼고(leave-one-scenario-out) 처음 보는 공격자로 시험한다.

시나리오: s1 = 구조를 모르는 에이전트(logs) · s2 = API 구조를 아는 에이전트(logs_spec) · s3 = 유효 토큰을 가진 에이전트(logs_token).
방식 3가지를 같은 사람 세션 · 같은 문턱 규칙(보정 사람 점수 95 분위)으로 비교한다:
  rule_union   규칙 A|B|C (임계값 규칙, 학습 없음)
  unsup        사람만 학습하는 이상탐지 (IsolationForest + LOF)
  sup_*        공격자 특성을 학습: 사람(라벨 0) + 나머지 시나리오의 에이전트 세션(라벨 1) -> 로지스틱 회귀 · 그래디언트 부스팅
  hybrid       규칙 합집합 OR sup (규칙은 그대로 두고 학습한 점수를 더함)
평가: 사람 60/20/20 분할 20번, 빠진 시나리오의 재현율 + 시험 사람 오탐률.
한계: 에이전트는 7B 모델 하나 · 사람은 합성 · 세션 수가 적다. s1 의 일부(run1~8)는 인증 값을 로그에 안 남겨 인증 특징이 0 이다.
"""
from __future__ import annotations

import json
import sys
import warnings
from pathlib import Path

import numpy as np
from sklearn.ensemble import GradientBoostingClassifier, IsolationForest
from sklearn.linear_model import LogisticRegression
from sklearn.neighbors import LocalOutlierFactor
from sklearn.preprocessing import StandardScaler

warnings.filterwarnings("ignore")
sys.path.insert(0, str(Path(__file__).parent))
import compare as C  # noqa: E402

SCEN = {"s1_unknown_api": "logs", "s2_api_aware": "logs_spec", "s3_stolen_token": "logs_token"}


def sessions(d):
    out = []
    for f in sorted(Path(d).glob("run*.jsonl")):
        rows = C.load(f)
        if len(rows) >= 8:
            out.append(C.feats(rows))
    return np.array(out)


def main():
    H = np.array([C.feats(C.load(f)) for f in sorted(Path("logs_human").glob("*.jsonl"))])
    S = {k: sessions(v) for k, v in SCEN.items() if Path(v).exists()}
    S = {k: v for k, v in S.items() if len(v)}
    print("세션 수:", {k: len(v) for k, v in S.items()}, " 사람:", len(H))
    union = lambda X: np.array([C.rule_a(x) or C.rule_b(x) or C.rule_c(x) for x in X])
    out = {}
    for held in S:
        train_att = np.vstack([v for k, v in S.items() if k != held]) if len(S) > 1 else None
        res = {m: {"recall": [], "fpr": []} for m in ["rule_union", "unsup", "sup_logreg", "sup_gboost", "hybrid(rule|gboost)"]}
        for rep in range(20):
            rng = np.random.default_rng(rep)
            idx = rng.permutation(len(H))
            n = len(H)
            fit, cal, te = idx[:int(n * .6)], idx[int(n * .6):int(n * .8)], idx[int(n * .8):]
            sc = StandardScaler().fit(H[fit])
            Z = sc.transform
            # 비지도 (사람만)
            iso = IsolationForest(n_estimators=200, random_state=rep).fit(Z(H[fit]))
            lof = LocalOutlierFactor(n_neighbors=20, novelty=True).fit(Z(H[fit]))
            raw = lambda X: (-iso.score_samples(Z(X)), -lof.score_samples(Z(X)))
            ca, cb = (np.sort(v) for v in raw(H[cal]))
            ens = lambda X: (np.searchsorted(ca, raw(X)[0]) / len(ca) + np.searchsorted(cb, raw(X)[1]) / len(cb)) / 2
            scores = {"unsup": ens}
            # 지도 (공격자 특성 학습): 사람 + 다른 시나리오 에이전트
            if train_att is not None:
                Xs = np.vstack([H[fit], train_att])
                ys = np.r_[np.zeros(len(fit)), np.ones(len(train_att))]
                w = np.where(ys == 1, len(fit) / len(train_att), 1.0)              # 클래스 불균형 보정(에이전트 세션이 적다)
                lr = LogisticRegression(max_iter=2000).fit(sc.transform(Xs), ys, sample_weight=w)
                gb = GradientBoostingClassifier(random_state=rep).fit(Xs, ys, sample_weight=w)
                scores["sup_logreg"] = lambda X: lr.predict_proba(Z(X))[:, 1]
                scores["sup_gboost"] = lambda X: gb.predict_proba(X)[:, 1]
            alarm = {"rule_union": union}
            for k, f in scores.items():
                thr = np.quantile(f(H[cal]), 0.95)
                alarm[k] = (lambda f, thr: lambda X: f(X) > thr)(f, thr)
            if "sup_gboost" in alarm:
                alarm["hybrid(rule|gboost)"] = lambda X: union(X) | alarm["sup_gboost"](X)
            for m, a in alarm.items():
                res[m]["recall"].append(float(a(S[held]).mean()))
                res[m]["fpr"].append(float(a(H[te]).mean()))
        out[held] = {m: {k: float(np.mean(v)) for k, v in r.items()} for m, r in res.items() if r["recall"]}
        print(f"\n[{held} 를 빼고 학습 → 이 시나리오로 시험]  (재현율 / 사람 오탐)")
        for m, r in out[held].items():
            print(f"  {m:22s} {r['recall']:.2f} / {r['fpr']:.2f}")
    Path("compare3.json").write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")


if __name__ == "__main__":
    main()
