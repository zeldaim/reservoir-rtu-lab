"""공정 이상탐지 평가 - 정상만 학습, 처음 보는 이상 8종, 장치 기존 방어(규칙)와 비교.

비교하는 탐지기:
  rule         장치 기존 방어 - 수위 HH(190) · LL(20) 경보, 1초 30cm 급변, 모터 70도 이상
  ml_raw       수위 한 변수의 윈도우 특징(raw)으로 IsolationForest + LOF  (3.16 방식)
  ml_proc      공정 관계 특징(proc: 잔차 · 제어 일관성 · 모터 잔차)으로 IsolationForest + LOF
  rule+ml_proc 규칙 또는 ml_proc
문턱: 보정용 정상 윈도우 점수의 99 분위(오탐 약 1%). 정상은 에피소드 단위로 학습 / 보정 / 시험을 나눈다.
보고: 정상 시험 오탐률, 이상 8종의 (윈도우 재현율 · 이벤트 탐지율 = 이상 구간 중 한 번이라도 경보가 났는가 · 첫 경보까지 걸린 시간).

  python -m process.evaluate --seeds 3        (ml/ 에서 실행)
"""
from __future__ import annotations

import argparse
import json
import sys
import warnings
from pathlib import Path

import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.neighbors import LocalOutlierFactor
from sklearn.preprocessing import StandardScaler

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from process import features as F
from process import sim

warnings.filterwarnings("ignore")
Q = 0.99
N_EP, EP_LEN = 24, 21600


class Det:
    """정상 윈도우만으로 학습하는 이상탐지기 (IsolationForest + LOF 의 백분위 평균), 보정 정상으로 문턱을 정한다."""

    def __init__(self, seed):
        self.seed = seed

    def fit(self, Xfit, Xcal):
        self.sc = StandardScaler().fit(Xfit)
        Z = self.sc.transform(Xfit)
        self.iso = IsolationForest(n_estimators=200, random_state=self.seed).fit(Z)
        self.lof = LocalOutlierFactor(n_neighbors=30, novelty=True).fit(Z)
        a, b = self._raw(Xcal)
        self.ca, self.cb = np.sort(a), np.sort(b)
        self.thr = np.quantile(self._ens(a, b), Q)
        return self

    def _raw(self, X):
        Z = self.sc.transform(X)
        return -self.iso.score_samples(Z), -self.lof.score_samples(Z)

    def _ens(self, a, b):
        return (np.searchsorted(self.ca, a) / len(self.ca) + np.searchsorted(self.cb, b) / len(self.cb)) / 2

    def alarm(self, X):
        return self._ens(*self._raw(X)) > self.thr


def rule_alarm(e, w=F.W, stride=F.STRIDE):
    """장치 기존 방어를 윈도우 단위로: 수위 HH/LL, 1초 급변 30cm, 모터 70도 (센서 범위 밖 포함)."""
    l, m = e["level"], e["motor"]
    hit = (l >= 190) | (l <= 20) | (np.r_[0, np.abs(np.diff(l))] > 30) | (m >= 70) | (m < -30)
    return np.array([hit[s:s + w].any() for s in range(0, len(l) - w - 1, stride)])


def run(seed, profile=None):
    rng = np.random.default_rng(seed)
    normal = [sim.simulate(rng, EP_LEN, profile=profile) for _ in range(N_EP)]
    fit_eps, cal_eps, te_eps = normal[:14], normal[14:19], normal[19:]
    phys = F.Physics().fit(fit_eps)                           # 물리 모델은 학습 정상에서만 배운다
    pack = lambda eps: [F.windows(e, phys) for e in eps]
    cat = lambda parts, i: np.vstack([p[i] for p in parts])
    fit_p, cal_p, te_p = pack(fit_eps), pack(cal_eps), pack(te_eps)
    dets = {"ml_raw": (0, Det(seed).fit(cat(fit_p, 0), cat(cal_p, 0))), "ml_proc": (1, Det(seed).fit(cat(fit_p, 1), cat(cal_p, 1)))}
    out = {"seed": seed, "false_alarm": {}, "detection": {}}
    te_rule = np.concatenate([rule_alarm(e) for e in te_eps])
    te_alarm = {"rule": te_rule}
    for k, (i, d) in dets.items():
        te_alarm[k] = d.alarm(cat(te_p, i))
    te_alarm["rule+ml_proc"] = te_alarm["rule"] | te_alarm["ml_proc"]
    out["false_alarm"] = {k: float(v.mean()) for k, v in te_alarm.items()}
    for name in sim.ANOMALIES:
        recs = {k: [] for k in ("rule", "ml_raw", "ml_proc", "rule+ml_proc")}
        ev = {k: [] for k in recs}
        delay = {k: [] for k in recs}
        chance = {k: [] for k in recs}
        for _ in range(10):                                   # 에피소드 10개마다 이상 한 번
            e = sim.simulate(rng, EP_LEN, anomaly=name, profile=profile)
            n0 = sim.simulate(rng, EP_LEN, profile=profile)                    # 대조: 같은 구간인데 이상이 없는 정상 에피소드
            n0["truth"] = np.zeros(EP_LEN, bool)
            n0["truth"][e["t0"]:e["t0"] + e["dur"]] = True
            pair = []
            for ep in (e, n0):
                Xr, Xp, frac = F.windows(ep, phys)
                al = {"rule": rule_alarm(ep), "ml_raw": dets["ml_raw"][1].alarm(Xr), "ml_proc": dets["ml_proc"][1].alarm(Xp)}
                al["rule+ml_proc"] = al["rule"] | al["ml_proc"]
                pair.append((al, frac))
            (al, frac), (al0, frac0) = pair
            pos = frac >= 0.5
            first_idx = np.argmax(frac > 0)
            for k, a in al.items():
                recs[k].append(a[pos].mean())
                ev[k].append(float(a[pos].any()))              # 이상이 절반 넘게 진행된 윈도우 중 경보가 한 번이라도
                chance[k].append(float(al0[k][pos].any()))     # 같은 윈도우에서 정상이 우연히 경보를 낸 비율 (이걸 빼고 읽는다)
                hit = np.where(a & (np.arange(len(a)) >= first_idx))[0]
                if a[pos].any() and len(hit):
                    delay[k].append(float((hit[0] - first_idx) * F.STRIDE))
        out["detection"][name] = {k: {"window_recall": float(np.mean(recs[k])), "event_rate": float(np.mean(ev[k])),
                                       "delay_s": float(np.mean(delay[k])) if delay[k] else None, "chance_event_rate": float(np.mean(chance[k]))} for k in recs}
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seeds", type=int, default=3)
    ap.add_argument("--real-profile", default=None, help="real_profile.json (실제 K-water 하루 수요 모양). 주면 합성 사인파 대신 이 모양을 쓴다")
    ap.add_argument("--out", default=str(Path(__file__).resolve().parents[1] / "results" / "process_metrics.json"))
    a = ap.parse_args()
    profile = json.loads(Path(a.real_profile).read_text(encoding="utf-8"))["hourly_demand"] if a.real_profile else None
    runs = [run(s, profile) for s in range(a.seeds)]
    ms = ["rule", "ml_raw", "ml_proc", "rule+ml_proc"]
    mean = lambda f: float(np.mean([f(r) for r in runs]))
    print("정상 시험 윈도우 오탐률:", {k: round(mean(lambda r: r["false_alarm"][k]), 3) for k in ms})
    print(f"{'이상':16s}" + "".join(f"{m:>14s}" for m in ms) + "   (우연 보정 이벤트 탐지율 / 윈도우 재현율)")
    summ = {}
    for n in sim.ANOMALIES:
        row = {m: {k: mean(lambda r: r["detection"][n][m][k] or 0) for k in ("window_recall", "event_rate", "delay_s", "chance_event_rate")} for m in ms}
        summ[n] = row
        print(f"{n:16s}" + "".join(f"{row[m]['event_rate'] - row[m]['chance_event_rate']:>+7.2f}/{row[m]['window_recall']:<6.2f}" for m in ms))
    spread = seed_spread(runs, ms)
    if a.seeds > 1:
        print("시드별 범위 (우연 보정 이벤트 탐지율 최소~최대):")
        for n, row in spread["detection"].items():
            print(f"  {n:16s}" + "".join(f"  {m} {row[m][0]:+.2f}~{row[m][1]:+.2f}" for m in ms))
        print("  오탐 " + "  ".join(f"{m} {v[0]:.3f}~{v[1]:.3f}" for m, v in spread["false_alarm"].items()))
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps({"synthetic": True, "seeds": a.seeds, "false_alarm": {m: mean(lambda r: r["false_alarm"][m]) for m in ms},
                                       "detection": summ, "seed_spread": spread}, ensure_ascii=False, indent=1), encoding="utf-8")


def seed_spread(runs, ms):
    """시드마다 다른 결과의 [최소, 최대]. 평균만 보면 시드 3개짜리 운(3.16 · 3.18 · 3.27)을 못 알아본다."""
    def rng(vals):
        return [float(min(vals)), float(max(vals))]
    det = {n: {m: rng([(r["detection"][n][m]["event_rate"] or 0) - (r["detection"][n][m]["chance_event_rate"] or 0) for r in runs])
               for m in ms} for n in runs[0]["detection"]}
    return {"false_alarm": {m: rng([r["false_alarm"][m] for r in runs]) for m in ms}, "detection": det}


if __name__ == "__main__":
    main()
