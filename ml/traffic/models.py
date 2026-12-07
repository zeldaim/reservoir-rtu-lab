#!/usr/bin/env python3
"""다른 모델로도 해 본다 - 비지도(정상만 학습) 2종 + 지도(공격 예시도 학습) 3종, 같은 합성 트래픽 · 같은 경보 기준.

  cd ml && python -m traffic.models

비지도: OneClassSVM(정상 영역을 감싸는 경계) · 오토인코더(MLP 가 정상을 복원하게 학습, 복원 오차가 크면 이상).
지도 : 로지스틱 회귀 · 랜덤 포레스트 · 그래디언트 부스팅 - 정상 + 공격 윈도우에 라벨을 주고 학습한다.
  지도 모델은 "본 적 있는 공격"이면 당연히 잘 잡는다. 문제는 처음 보는 공격이므로 **공격 유형을 하나씩 빼고 학습**(leave-one-attack-out)해서
  빠진 유형을 얼마나 잡는지 본다. 이것이 실사용에서의 상황이다 (내일의 공격은 오늘 학습 데이터에 없다).
경보 기준은 모두 보정용 정상 점수의 99% (정상 오탐 약 1% 목표). 합성 데이터라는 한계는 evaluate.py 와 같다.
"""
from __future__ import annotations

import argparse
import json
import sys
import warnings
from pathlib import Path

import numpy as np
from sklearn.ensemble import GradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.neural_network import MLPRegressor
from sklearn.preprocessing import StandardScaler
from sklearn.svm import OneClassSVM

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from traffic import sim
from traffic.evaluate import FI, Q_ALERT, make_attacks, make_normal

UNSUP = ["ocsvm", "autoencoder"]
SUP = ["logreg", "rforest", "gboost"]


def prep(X):
    return np.log1p(np.abs(X))                      # 개수 · 간격은 꼬리가 길어 로그로 눌러 준다


class Unsup:
    def __init__(self, kind, seed):
        self.kind, self.seed = kind, seed

    def fit(self, Xfit):
        self.sc = StandardScaler().fit(prep(Xfit))
        Z = self.sc.transform(prep(Xfit))
        if self.kind == "ocsvm":
            self.m = OneClassSVM(nu=0.05, gamma="scale").fit(Z)
        else:                                       # 병목(3개)을 지나 복원하는 작은 신경망
            self.m = MLPRegressor(hidden_layer_sizes=(8, 3, 8), max_iter=600, random_state=self.seed).fit(Z, Z)
        return self

    def score(self, X):                             # 클수록 이상
        Z = self.sc.transform(prep(X))
        return -self.m.score_samples(Z) if self.kind == "ocsvm" else ((self.m.predict(Z) - Z) ** 2).mean(axis=1)


def make_sup(kind, seed):
    return {"logreg": LogisticRegression(max_iter=2000, class_weight="balanced"),
            "rforest": RandomForestClassifier(n_estimators=200, random_state=seed, class_weight="balanced"),
            "gboost": GradientBoostingClassifier(random_state=seed)}[kind]


def run(seed=0, n_clients=240, per_client=6, n_attack=300):
    rng = np.random.default_rng(seed)
    X, cid = make_normal(rng, n_clients, per_client)
    parts = np.array_split(rng.permutation(n_clients), 5)
    pick = lambda ids: X[np.isin(cid, np.concatenate(ids))]
    Xfit, Xcal, Xte = pick(parts[:3]), pick(parts[3:4]), pick(parts[4:])
    atk_train = make_attacks(rng, n_attack // 2)              # 지도 학습용 공격 예시
    atk_test = make_attacks(rng, n_attack)                    # 시험용 공격 (학습과 다른 표본)
    names = list(sim.ATTACKS)
    res = {"seed": seed, "synthetic": True, "false_alarm": {}, "detection": {n: {} for n in names}, "detection_seen": {n: {} for n in names}}

    for kind in UNSUP:
        m = Unsup(kind, seed).fit(Xfit)
        thr = np.quantile(m.score(Xcal), Q_ALERT)
        res["false_alarm"][kind] = float((m.score(Xte) > thr).mean())
        for n in names:
            d = float((m.score(atk_test[n]) > thr).mean())
            res["detection"][n][kind] = res["detection_seen"][n][kind] = d      # 비지도는 공격을 본 적이 없으므로 둘이 같다

    sc = StandardScaler().fit(prep(Xfit))
    z = lambda A: sc.transform(prep(A))
    for kind in SUP:
        for held in [None] + names:                           # None = 모든 공격을 학습에 포함 (본 적 있는 공격)
            use = [n for n in names if n != held]
            Xa = np.vstack([atk_train[n] for n in use])
            Xtr = np.vstack([Xfit, Xa])
            y = np.r_[np.zeros(len(Xfit)), np.ones(len(Xa))]
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                clf = make_sup(kind, seed).fit(z(Xtr), y)
            p = lambda A: clf.predict_proba(z(A))[:, 1]
            thr = np.quantile(p(Xcal), Q_ALERT)
            if held is None:
                res["false_alarm"][kind] = float((p(Xte) > thr).mean())
                for n in names:
                    res["detection_seen"][n][kind] = float((p(atk_test[n]) > thr).mean())
            else:
                res["detection"][held][kind] = float((p(atk_test[held]) > thr).mean())   # 빠진 유형 = 처음 보는 공격
    return res


def print_table(res):
    cols = UNSUP + SUP
    print("정상 오탐률 (낮을수록 좋음)")
    print("  " + "  ".join(f"{c}={res['false_alarm'][c]*100:.1f}%" for c in cols))
    for key, title in [("detection_seen", "탐지율 - 학습에 포함된 공격 (지도 모델에게 유리한 조건)"),
                       ("detection", "탐지율 - 처음 보는 공격 (그 유형을 학습에서 뺌) = 실사용 조건")]:
        print(f"\n{title}")
        print("  " + f"{'공격':22s}" + "".join(f"{c:>13s}" for c in cols))
        for n, d in res[key].items():
            print("  " + f"{n:22s}" + "".join(f"{d[c]*100:12.0f}%" for c in cols))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(Path(__file__).resolve().parents[1] / "results" / "traffic_models.json"))
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--seeds", type=int, default=1, help="시드 N 개로 평균 · 최소 · 최대(처음 보는 공격 기준)를 같이 남긴다 (문서 3.18 정정)")
    a = ap.parse_args()
    res = run(a.seed)
    print_table(res)
    if a.seeds > 1:
        from traffic.evaluate import spread
        res["seed_spread"] = sp = spread([res] + [run(a.seed + i) for i in range(1, a.seeds)])
        for name, d in sp["detection"].items():
            print(f"  {name:22s} " + " ".join(f"{m} {v['mean']*100:.0f}%[{v['min']*100:.0f}~{v['max']*100:.0f}]" for m, v in d.items()))
    Path(a.out).write_text(json.dumps(res, ensure_ascii=False, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
