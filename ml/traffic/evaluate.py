#!/usr/bin/env python3
"""Modbus 트래픽 이상 탐지 평가 - IsolationForest · 앙상블 vs 규칙, 같은 합성 트래픽으로 정직하게 비교.

  python ml/traffic/evaluate.py [--out ml/results/traffic_metrics.json]      (ml 폴더에서: python -m traffic.evaluate)

방법:
  1. 정상 윈도우(클라이언트 N개 x 여러 구간)를 만들고 클라이언트 단위로 학습 / 보정 / 시험으로 나눈다 (같은 클라이언트가 둘에 걸치지 않는다).
  2. 비지도 학습: 정상 윈도우만 보고 IsolationForest 와 LOF(novelty) 를 학습한다. 공격 윈도우는 학습에 쓰지 않는다.
  3. 경보 기준 = 보정용 정상 점수의 99% 가 넘지 않는 값 (정상 오탐률을 약 1% 로 맞춘다).
  4. 앙상블 = 두 모델 점수를 보정 정상 분포 위의 백분위로 바꿔 평균 (서로 다른 눈으로 보는 모델을 합친다).
  5. 규칙 = (a) 쓰기 규칙: 읽기 밖 함수가 있으면 경보 - 이 프로젝트 서버에 이미 있는 탐지(modbus_detect.py)
           (b) 주소 규칙: 지도 밖 주소를 읽으면 경보  (c) 속도 규칙: 요청 수가 정상 최대(보정 정상의 99.9%)를 넘으면 경보
           (d) 규칙 전체 = a | b | c
  6. 시험 정상 윈도우의 오탐률과 공격 유형별 탐지율을 보고한다.
이 데이터는 합성이다 (sim.py 참고). 결과는 "가정 아래의 비교"이지 현장 성능이 아니다.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.neighbors import LocalOutlierFactor
from sklearn.preprocessing import StandardScaler

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from traffic import sim
from traffic.features import FEATURE_NAMES, window_features

FI = {n: i for i, n in enumerate(FEATURE_NAMES)}
METHODS = ["ml_iforest", "ml_lof", "ml_ensemble", "rule_write", "rule_addr", "rule_rate", "rule_all", "rule_all+ensemble"]
Q_ALERT = 0.99


def make_normal(rng, n_clients, per_client):
    """-> (특징 행렬, 클라이언트 번호). 같은 클라이언트의 윈도우는 같은 번호."""
    X, cid = [], []
    for c in range(n_clients):
        for _ in range(per_client):
            X.append(window_features(sim.as_array(sim.normal_window(rng))))
            cid.append(c)
    return np.array(X), np.array(cid)


def make_attacks(rng, n):
    return {name: np.array([window_features(sim.as_array(fn(rng))) for _ in range(n)]) for name, fn in sim.ATTACKS.items()}


class Detector:
    """정상 특징 행렬로 학습 + 보정해서 경보를 내는 객체 (평가와 같은 코드를 실사용에도 쓸 수 있게 분리)."""

    def __init__(self, seed=0):
        self.seed = seed

    def fit(self, Xfit, Xcal):
        self.sc = StandardScaler().fit(np.log1p(np.abs(Xfit)))
        t = lambda X: self.sc.transform(np.log1p(np.abs(X)))      # 개수 · 간격은 꼬리가 길어서 로그로 눌러 준다
        self.t = t
        self.iso = IsolationForest(n_estimators=200, random_state=self.seed).fit(t(Xfit))
        self.lof = LocalOutlierFactor(n_neighbors=20, novelty=True).fit(t(Xfit))
        s_iso, s_lof = self._raw(Xcal)
        self.cal_iso, self.cal_lof = np.sort(s_iso), np.sort(s_lof)
        self.thr_iso, self.thr_lof = np.quantile(s_iso, Q_ALERT), np.quantile(s_lof, Q_ALERT)
        self.thr_ens = np.quantile(self._ens(s_iso, s_lof), Q_ALERT)
        self.thr_n = np.quantile(Xcal[:, FI["n_req"]], 0.999)
        return self

    def _raw(self, X):
        Z = self.t(X)
        return -self.iso.score_samples(Z), -self.lof.score_samples(Z)      # 클수록 이상

    def _ens(self, s_iso, s_lof):
        pct = lambda cal, s: np.searchsorted(cal, s) / len(cal)              # 보정 정상 점수 안에서의 백분위
        return (pct(self.cal_iso, s_iso) + pct(self.cal_lof, s_lof)) / 2

    def alarms(self, X):
        s_iso, s_lof = self._raw(X)
        ens = self._ens(s_iso, s_lof)
        w = X[:, FI["frac_write"]] > 0
        ad = X[:, FI["frac_oob"]] > 0
        rt = X[:, FI["n_req"]] > self.thr_n
        allr = w | ad | rt
        e = ens > self.thr_ens
        return {"ml_iforest": s_iso > self.thr_iso, "ml_lof": s_lof > self.thr_lof, "ml_ensemble": e,
                "rule_write": w, "rule_addr": ad, "rule_rate": rt, "rule_all": allr, "rule_all+ensemble": allr | e}


def run_eval(seed=0, n_clients=240, per_client=6, n_attack=300):
    rng = np.random.default_rng(seed)
    X, cid = make_normal(rng, n_clients, per_client)
    order = rng.permutation(n_clients)
    parts = np.array_split(order, 5)                      # 3/5 학습 · 1/5 보정 · 1/5 시험 (클라이언트 단위)
    pick = lambda ids: X[np.isin(cid, np.concatenate(ids))]
    Xfit, Xcal, Xte = pick(parts[:3]), pick(parts[3:4]), pick(parts[4:])
    det = Detector(seed).fit(Xfit, Xcal)
    fa = {m: float(a.mean()) for m, a in det.alarms(Xte).items()}
    atk = make_attacks(rng, n_attack)
    de = {name: {m: float(a.mean()) for m, a in det.alarms(Xa).items()} | {"n": len(Xa)} for name, Xa in atk.items()}
    return {"seed": seed, "synthetic": True, "normal_test_windows": len(Xte), "window_s": sim.WINDOW_S, "features": FEATURE_NAMES,
            "alert_quantile": Q_ALERT, "false_alarm": fa, "detection": de}


def spread(results):
    """시드별 run_eval 결과 -> 평균 · 최소 · 최대 (2026-12-07). 보정 정상이 288개 안팎이라 99.9% 속도 문턱이 사실상 최대값 하나로
    정해져 시드마다 크게 흔들린다 - 시드 0 한 번의 결과만 쓰면 안 된다 (문서 3.18 정정)."""
    agg = lambda v: {"mean": float(np.mean(v)), "min": float(np.min(v)), "max": float(np.max(v))}
    ms = list(results[0]["false_alarm"])
    return {"seeds": [r["seed"] for r in results],
            "false_alarm": {m: agg([r["false_alarm"][m] for r in results]) for m in ms},
            "detection": {a: {m: agg([r["detection"][a][m] for r in results]) for m in ms} for a in results[0]["detection"]}}


def print_table(res):
    print(f"정상 시험 윈도우 {res['normal_test_windows']}개 · 윈도우 {res['window_s']:.0f}초 · 합성 트래픽")
    print("\n정상 오탐률 (낮을수록 좋음)")
    for m, v in res["false_alarm"].items():
        print(f"  {m:20s} {v*100:6.1f}%")
    print("\n공격 탐지율 (높을수록 좋음)")
    print("  " + f"{'공격':22s}" + "".join(f"{m:>18s}" for m in METHODS))
    for name, d in res["detection"].items():
        print("  " + f"{name:22s}" + "".join(f"{d[m]*100:17.0f}%" for m in METHODS))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(Path(__file__).resolve().parents[1] / "results" / "traffic_metrics.json"))
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--seeds", type=int, default=1, help="시드를 seed, seed+1, … 로 N 번 바꿔 평균 · 최소 · 최대를 같이 남긴다")
    a = ap.parse_args()
    res = run_eval(a.seed)
    print_table(res)
    if a.seeds > 1:
        res["seed_spread"] = sp = spread([res] + [run_eval(a.seed + i) for i in range(1, a.seeds)])
        print(f"\n시드 {a.seeds}개 - 평균 [최소~최대]")
        for name, d in sp["detection"].items():
            print(f"  {name:22s} 규칙 전체 {d['rule_all']['mean']*100:.0f}% [{d['rule_all']['min']*100:.0f}~{d['rule_all']['max']*100:.0f}] · "
                  f"규칙+앙상블 {d['rule_all+ensemble']['mean']*100:.0f}% [{d['rule_all+ensemble']['min']*100:.0f}~{d['rule_all+ensemble']['max']*100:.0f}]")
    out = Path(a.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(res, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"\n결과 저장: {out}")


if __name__ == "__main__":
    main()
