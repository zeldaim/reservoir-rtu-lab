#!/usr/bin/env python3
"""실제 공공데이터(K-water 정수장 수질)에서 센서 위조 탐지를 평가한다 (3.44).

  python plant/real_eval.py --data D:/practice/kwater_real/kwater_quality.csv      (docs/REPLICATE.md 6 에서 CSV 를 만든다)

방법: 시설(생활정수, 150시간 이상)마다 앞 70% 로 기준선을 배우고 **뒤 30% 로만** 평가한다.
  - 오탐: 뒤 30% 의 실제(정상) 값이 몇 % 울리나. 시설별로 본 뒤 평균 · 최악.
  - 탐지: 뒤 30% 구간에 위조를 주입한다 (센서 하나에 편향). 위조 시작 뒤 3시간 안에 한 번이라도 울리면 탐지.
  - 비교: 고정 임계값 규칙 · 시설별 기준선 · 센서 간 관계. 문턱은 훈련 구간 점수의 분위수가 아니라 고정 k(기본 6σ)로 둔다 (실제 오탐률로 평가하려고).
위조는 일부러 **규정 범위 안**의 크기로 잡았다 (임계값 규칙이 못 보는 영역). 위조 크기는 가정이다 - 민감도를 같이 출력한다.
한계: 시간 단위 · 짧은 기간(11-22~12-07, 약 15일)의 데이터 · 실제 공격 데이터가 아니라 **주입한 위조**다. 센서 두 개를 같이 속이는 경우는 평가하지 않았다.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from plant import real_data  # noqa: E402
from plant.real_data import TAGS  # noqa: E402
from plant.real_detect import BaselineDetector, CrossPlantCheck, CrossTagDetector, RuleDetector, basin_of, region_of  # noqa: E402

ATTACKS = {                                   # (이름, 태그 번호, 바꾸는 방법) - 모두 규정 범위 안
    "pH -0.3": (0, lambda v: v - 0.3), "pH -0.5": (0, lambda v: v - 0.5), "pH -1.0": (0, lambda v: v - 1.0), "pH +0.5": (0, lambda v: v + 0.5),
    "탁도 +0.1": (1, lambda v: v + 0.1), "탁도 +0.3": (1, lambda v: v + 0.3),
    "염소 -0.3": (2, lambda v: v - 0.3), "염소 -0.5": (2, lambda v: v - 0.5),
}
HOURS_TO_DETECT = 3


def evaluate(series_map, k: float = 6.0, floor_scale: float = 1.0, min_hours: int = 150):
    from plant import real_detect
    floor = {t: f * floor_scale for t, f in real_detect.SIGMA_FLOOR.items()}
    res = {"k": k, "floor_scale": floor_scale, "plants": 0, "fpr": {}, "tpr": {}}
    fp = {"규칙": [], "기준선": [], "관계": []}
    hit = {m: {a: [] for a in ATTACKS} for m in fp}
    for (name, kind), s in sorted(series_map.items()):
        if kind != "생활정수" or len(s) < min_hours:
            continue
        cut = int(len(s) * 0.7)
        train, test = s.rows(0, cut), s.rows(cut)
        det = {"규칙": RuleDetector().fit(train), "기준선": BaselineDetector(floor).fit(train), "관계": CrossTagDetector().fit(train)}
        res["plants"] += 1
        for m, d in det.items():
            fp[m].append(float((d.scores(test) > (0.5 if m == "규칙" else k)).mean()))
            for a, (ti, fn) in ATTACKS.items():
                att = [dict(r) for r in test]
                start = len(att) // 3
                for r in att[start:]:
                    r[TAGS[ti]] = fn(r[TAGS[ti]])
                sc = d.scores(att) > (0.5 if m == "규칙" else k)
                hit[m][a].append(bool(sc[start:start + HOURS_TO_DETECT].any()))
    for m in fp:
        res["fpr"][m] = {"mean": round(float(np.mean(fp[m])), 4), "worst": round(float(np.max(fp[m])), 4)}
        res["tpr"][m] = {a: round(float(np.mean(v)), 3) for a, v in hit[m].items()}
    return res


def evaluate_cross(series_map, k: float = 6.0, h: float = 3.0, m: int = 2, min_hours: int = 150, group: str = "basin"):
    """시설 간 교차 확인 평가 (CrossPlantCheck). 시설별 기준선(evaluate 와 같은 학습 · 같은 문턱 k)의 경보를 개별 이상 · 공통 변화로 나눈다.

    시각을 모든 시설이 같은 한 시간 격자에 맞추고(없는 시각은 NaN), 이웃 = 같은 수계(group="basin", basin_of - K-water 수계 구분)
    또는 같은 시도(group="region", region_of - 처음 쓴 대용)의 다른 생활정수 시설.
      - 정상 구간: 개별 이상 비율(= 시설별 경보로 남는 오탐), 공통 변화 비율(= 지역 알림으로 바뀐 것)
      - 단독 위조: 대상 시설만 속임 (evaluate 와 같은 위조 · 같은 시작점 · 3시간 안)
      - 동시 위조: 대상과 이웃 **전부**를 같은 시각부터 같은 크기로 속임 - 공통 변화로 바뀌어 개별 이상으로는 안 잡히는지,
        그래도 '보이는지'(개별 또는 공통) 를 본다
    """
    plants = {n: s for (n, kind), s in series_map.items() if kind == "생활정수" and len(s) >= min_hours}
    names = sorted(plants)
    hours = sorted({ts for s in plants.values() for ts in s.ts})
    at = {ts: i for i, ts in enumerate(hours)}
    X = np.full((len(names), len(hours), 3), np.nan)
    Z = np.full_like(X, np.nan)
    det, cut = {}, {}
    for i, n in enumerate(names):
        s = plants[n]
        for ts, v in zip(s.ts, s.vals):
            X[i, at[ts]] = v
        c = int(len(s) * 0.7)
        det[i] = BaselineDetector().fit(s.rows(0, c))
        cut[i] = at[s.ts[c]]
        mu = np.array([det[i].mu[tg] for tg in TAGS]); sd = np.array([det[i].sigma[tg] for tg in TAGS])
        Z[i] = (X[i] - mu) / sd
    region = {i: (basin_of(n) if group == "basin" else region_of(plants[n].code)) for i, n in enumerate(names)}
    chk = CrossPlantCheck(k=k, h=h, m=m)
    res = {"group": group, "k": k, "h": h, "m": m, "plants": len(names), "with_peers": 0, "normal": {}, "single": {}, "coordinated": {}}
    indiv, common, base = [], [], []
    single = {a: [] for a in ATTACKS}
    co_ind, co_vis = {a: [] for a in ATTACKS}, {a: [] for a in ATTACKS}

    def zrow(i, ti, fn, lo):                                     # i 시설의 z 를 lo 시각부터 위조한 값으로
        z = Z[i].copy()
        z[lo:, ti] = (fn(X[i, lo:, ti]) - det[i].mu[TAGS[ti]]) / det[i].sigma[TAGS[ti]]
        return z

    for i in range(len(names)):
        peers = [j for j in range(len(names)) if j != i and region[j] and region[j] == region[i]]
        res["with_peers"] += len(peers) >= m
        te = slice(cut[i], len(hours))
        ok = ~np.isnan(Z[i, te, 0])
        lab = chk.classify(Z[i, te], Z[peers, te] if peers else np.empty((0, 0, 3)))
        indiv.append(float((lab[ok] == 1).mean())); common.append(float((lab[ok] == 2).mean()))
        base.append(float((lab[ok] > 0).mean()))
        valid = np.where(ok)[0]
        st = valid[len(valid) // 3]
        win = valid[(valid >= st)][:HOURS_TO_DETECT]                # 위조 시작부터 값이 있는 3시간
        lo = cut[i] + st
        for a, (ti, fn) in ATTACKS.items():
            zs = zrow(i, ti, fn, lo)[te]
            single[a].append(bool((chk.classify(zs, Z[peers, te] if peers else np.empty((0, 0, 3)))[win] == 1).any()))
            zp = np.array([zrow(j, ti, fn, lo)[te] for j in peers]) if peers else np.empty((0, 0, 3))
            lab2 = chk.classify(zs, zp)[win]
            co_ind[a].append(bool((lab2 == 1).any())); co_vis[a].append(bool((lab2 > 0).any()))
    r4 = lambda v: round(float(v), 4)
    res["normal"] = {"baseline_alarm": {"mean": r4(np.mean(base)), "worst": r4(np.max(base))},
                     "individual": {"mean": r4(np.mean(indiv)), "worst": r4(np.max(indiv)), "worst_plant": names[int(np.argmax(indiv))],
                                    "plants_over_5pct": int(sum(v > 0.05 for v in indiv))},
                     "common": {"mean": r4(np.mean(common)), "worst": r4(np.max(common))}}
    res["single"] = {a: round(float(np.mean(v)), 3) for a, v in single.items()}
    res["coordinated"] = {"individual": {a: round(float(np.mean(v)), 3) for a, v in co_ind.items()},
                          "visible": {a: round(float(np.mean(v)), 3) for a, v in co_vis.items()}}
    return res


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default=os.environ.get("KWATER_CSV", ""))
    ap.add_argument("--out", default=str(Path(__file__).with_name("real_results.json")))
    a = ap.parse_args()
    if not a.data or not Path(a.data).exists():
        raise SystemExit("--data (또는 KWATER_CSV) 에 수질 CSV 경로가 필요하다 (docs/REPLICATE.md 6)")
    sm = real_data.load(a.data)
    results = {"base": evaluate(sm), "sensitivity": [evaluate(sm, k=k, floor_scale=f) for k, f in ((4.0, 1.0), (8.0, 1.0), (6.0, 0.5), (6.0, 2.0))],
               # 시설 간 교차 확인: 기본값 h=3 · m=2 는 처음 정한 값이다. 나머지는 결과를 본 뒤 돌린 민감도라 기본값으로 바꾸지 않는다
               "cross_plant": evaluate_cross(sm),                                   # 이웃 = K-water 수계 (2026-12-07 부터 기본)
               "cross_plant_region": evaluate_cross(sm, group="region"),             # 처음 쓴 대용(시도) - 비교용으로 남김
               "cross_plant_sensitivity": [evaluate_cross(sm, h=h, m=m) for h, m in ((3.0, 1), (2.0, 2), (4.0, 2))]}
    n = results["base"]["plants"]
    print(f"시설 {n}곳 (생활정수, 앞 70% 학습 · 뒤 30% 평가), 문턱 {results['base']['k']}σ")
    print("오탐률 (정상 시간 중 울린 비율):", {m: v for m, v in results["base"]["fpr"].items()})
    print(f"{'위조':10s} " + " ".join(f"{m:>6s}" for m in results["base"]["fpr"]))
    for att in ATTACKS:
        print(f"{att:10s} " + " ".join(f"{results['base']['tpr'][m][att]:6.0%}" for m in results["base"]["fpr"]))
    cp = results["cross_plant"]
    print(f"시설 간 교차 확인 (같은 수계 이웃, h={cp['h']}σ · m={cp['m']}곳, 이웃이 m곳 이상인 시설 {cp['with_peers']}/{cp['plants']}):")
    print("  정상 구간:", cp["normal"])
    print("  단독 위조 (개별 이상으로 잡힘):", cp["single"])
    print("  동시 위조 - 개별 이상:", cp["coordinated"]["individual"])
    print("  동시 위조 - 보이기는 함(개별 또는 공통):", cp["coordinated"]["visible"])
    Path(a.out).write_text(json.dumps(results, ensure_ascii=False, indent=1), encoding="utf-8")
    print("저장:", a.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
