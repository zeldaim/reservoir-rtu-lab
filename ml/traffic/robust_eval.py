"""더 어려운 정상(페르소나)과 처음 보는 공격으로 하는 평가 - 규칙 대비 ML 이 실제로 더하는 것이 있는지 본다.

기존 evaluate.py 와 다른 점 3가지:
  1. 정상이 5개 페르소나(personas.py)다. 공격처럼 보이는 합법 행동(점검 훑기 · 기록계 전체 읽기 · 화면 갱신)이 들어 있다.
  2. 학습 · 보정 · 시험을 **클라이언트 단위**로 나눈다 (이웃 윈도우 누수 방지).
  3. 지도학습 모델은 **공격군 하나를 통째로 빼고** 학습해서 그 공격군을 시험한다 (leave-one-family-out = 처음 보는 공격).
보고하는 것: 시험 정상의 오탐률(페르소나별), 공격군별 재현율, 그리고 **규칙이 놓친 것 중 ML 이 더 잡은 비율**.

  python -m traffic.robust_eval --seeds 3        (ml/ 에서 실행)
한계: 정상 · 공격 모두 합성이다. 이 가정 안에서 "더 낫다"일 뿐 현장 성능이 아니다.
"""
from __future__ import annotations

import argparse
import json
import sys
import warnings
from pathlib import Path

import numpy as np
from sklearn.ensemble import GradientBoostingClassifier, IsolationForest
from sklearn.neighbors import LocalOutlierFactor
from sklearn.preprocessing import StandardScaler

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from traffic import personas, sim
from traffic.features import FEATURE_NAMES, window_features

warnings.filterwarnings("ignore")
FI = {n: i for i, n in enumerate(FEATURE_NAMES)}
EXT_NAMES = ["addr_entropy", "seq_frac", "iat_p10", "iat_p90", "max_gap", "range_cov"]
Q = 0.99


def ext_features(a: np.ndarray) -> np.ndarray:
    """기본 10개 특징에 더하는 6개 - 순서 · 분포를 본다. 요청 한 건 이하면 0 벡터.
    addr_entropy 주소 분포의 엔트로피(훑기=높음, 폴링=낮음) / seq_frac 바로 다음 주소(+1)로 가는 비율(순차 훑기)
    iat_p10 · iat_p90 간격의 하위 · 상위 분위(평균 · 변동계수로는 안 보이는 모양) / max_gap 가장 긴 공백
    range_cov 지도 크기 대비 읽은 서로 다른 주소 비율."""
    if len(a) < 2:
        return np.zeros(len(EXT_NAMES))
    addr = a[:, 2].astype(int)
    _, cnt = np.unique(addr, return_counts=True)
    p = cnt / cnt.sum()
    ent = float(-(p * np.log2(p)).sum())
    seq = float(np.mean(np.diff(addr) == 1))
    d = np.diff(a[:, 0])
    return np.array([ent, seq, np.quantile(d, 0.1), np.quantile(d, 0.9), d.max(), len(np.unique(addr)) / sim.MAP_SIZE])


def feats(reqs):
    a = sim.as_array(reqs)
    return np.concatenate([window_features(a), ext_features(a)])


def tf(X, sc=None):
    Z = np.log1p(np.abs(X))                       # 개수 · 간격은 꼬리가 길어서 로그로 눌러 준다
    return Z if sc is None else sc.transform(Z)


def rule_alarms(X, thr_n):
    return (X[:, FI["frac_write"]] > 0) | (X[:, FI["frac_oob"]] > 0) | (X[:, FI["n_req"]] > thr_n)


def run(seed=0, n_clients=360, per_client=6, n_attack=300, use_ext=True):
    rng = np.random.default_rng(seed)
    wins, meta = personas.make_normal_personas(rng, n_clients, per_client)
    X = np.array([feats(w) for w in wins])
    pers = np.array([m[0] for m in meta])
    cid = np.array([m[1] for m in meta])
    cols = slice(None) if use_ext else slice(0, len(FEATURE_NAMES))
    order = rng.permutation(n_clients)
    p = np.array_split(order, 5)
    pick = lambda ids: np.isin(cid, np.concatenate(ids))
    fit_m, cal_m, te_m = pick(p[:3]), pick(p[3:4]), pick(p[4:])
    atk = {n: np.array([feats(fn(rng)) for _ in range(n_attack)]) for n, fn in sim.ATTACKS.items()}

    # ── 비지도: 정상(페르소나)만으로 학습, 보정 정상에서 오탐률 1% 문턱 ──
    sc = StandardScaler().fit(tf(X[fit_m][:, cols]))
    t = lambda M: tf(M[:, cols], sc)
    iso = IsolationForest(n_estimators=300, random_state=seed).fit(t(X[fit_m]))
    lof = LocalOutlierFactor(n_neighbors=25, novelty=True).fit(t(X[fit_m]))
    sc_iso = lambda M: -iso.score_samples(t(M))
    sc_lof = lambda M: -lof.score_samples(t(M))
    cal_iso, cal_lof = np.sort(sc_iso(X[cal_m])), np.sort(sc_lof(X[cal_m]))
    pct = lambda cal, s: np.searchsorted(cal, s) / len(cal)
    ens = lambda M: (pct(cal_iso, sc_iso(M)) + pct(cal_lof, sc_lof(M))) / 2
    thr_e = np.quantile(ens(X[cal_m]), Q)
    thr_n = np.quantile(X[cal_m][:, FI["n_req"]], 0.999)
    ml_alarm = lambda M: ens(M) > thr_e
    rl_alarm = lambda M: rule_alarms(M, thr_n)

    # ── 지도: 공격군 하나 빼고 학습 (leave-one-family-out), 정상은 페르소나 학습 몫 ──
    def sup_alarm_for(held):
        Xa = np.vstack([A for n, A in atk.items() if n != held])
        Xs = np.vstack([X[fit_m][:, cols], Xa[:, cols]])
        ys = np.r_[np.zeros(fit_m.sum()), np.ones(len(Xa))]
        gb = GradientBoostingClassifier(random_state=seed).fit(tf(Xs), ys)
        thr = np.quantile(gb.predict_proba(tf(X[cal_m][:, cols]))[:, 1], Q)
        return lambda M: gb.predict_proba(tf(M[:, cols]))[:, 1] > thr

    out = {"seed": seed, "ext_features": use_ext, "false_alarm": {}, "false_alarm_by_persona": {}, "detection": {}}
    sup_for = {n: sup_alarm_for(n) for n in atk}
    Xte = X[te_m]
    fa = {"rule": rl_alarm(Xte), "ml_unsup": ml_alarm(Xte), "rule+ml": rl_alarm(Xte) | ml_alarm(Xte)}
    out["false_alarm"] = {k: float(v.mean()) for k, v in fa.items()}
    out["false_alarm_by_persona"] = {pn: {k: float(v[pers[te_m] == pn].mean()) for k, v in fa.items()} for pn in personas.PERSONAS}
    for n, A in atk.items():
        r, m, s = rl_alarm(A), ml_alarm(A), sup_for[n](A)           # s: 이 공격군을 학습에서 뺀 지도 모델
        out["detection"][n] = {"rule": float(r.mean()), "ml_unsup": float(m.mean()), "ml_sup_unseen": float(s.mean()),
                               "rule+ml": float((r | m).mean()),
                               "ml_adds_over_rule": float((m & ~r).mean()), "sup_adds_over_rule": float((s & ~r).mean())}
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seeds", type=int, default=10)   # 3 → 10 (2026-12-07): 3시드 평균은 운 좋은 시드에 끌려갔다 (문서 3.27 정정)
    ap.add_argument("--out", default=str(Path(__file__).resolve().parents[1] / "results" / "robust_metrics.json"))
    ap.add_argument("--no-ext", action="store_true", help="확장 특징 없이(기본 10개만) - 특징 효과 분리용")
    a = ap.parse_args()
    runs = [run(s, use_ext=not a.no_ext) for s in range(a.seeds)]
    mean = lambda f: float(np.mean([f(r) for r in runs]))
    keys = ["rule", "ml_unsup", "rule+ml"]
    print("시험 정상 오탐률(평균):", {k: round(mean(lambda r: r["false_alarm"][k]), 3) for k in keys})
    print("페르소나별 오탐률 (규칙 | ML)")
    for pn in personas.PERSONAS:
        print(f"  {pn:20s} {mean(lambda r: r['false_alarm_by_persona'][pn]['rule']):.2f} | {mean(lambda r: r['false_alarm_by_persona'][pn]['ml_unsup']):.2f}")
    print(f"{'공격군':20s} 규칙   ML비지도 지도(미학습) 규칙+ML  규칙이 놓친 걸 ML이 추가")
    summ = {}
    for n in sim.ATTACKS:
        g = lambda k: mean(lambda r: r["detection"][n][k])
        summ[n] = {k: g(k) for k in runs[0]["detection"][n]}
        print(f"{n:20s} {g('rule'):.2f}   {g('ml_unsup'):.2f}     {g('ml_sup_unseen'):.2f}        {g('rule+ml'):.2f}      {g('ml_adds_over_rule'):.2f}")
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    lo = lambda f: float(np.min([f(r) for r in runs]))
    hi = lambda f: float(np.max([f(r) for r in runs]))
    rng_ = {n: {k: [lo(lambda r: r["detection"][n][k]), hi(lambda r: r["detection"][n][k])] for k in runs[0]["detection"][n]} for n in sim.ATTACKS}
    Path(a.out).write_text(json.dumps({"synthetic": True, "seeds": a.seeds, "ext_features": not a.no_ext,
                                       "false_alarm": {k: mean(lambda r: r["false_alarm"][k]) for k in keys},
                                       "false_alarm_range": {k: [lo(lambda r: r["false_alarm"][k]), hi(lambda r: r["false_alarm"][k])] for k in keys},
                                       "detection": summ, "detection_range": rng_},
                                      ensure_ascii=False, indent=1), encoding="utf-8")


if __name__ == "__main__":
    main()
