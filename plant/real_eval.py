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
from plant.real_detect import BaselineDetector, CrossTagDetector, RuleDetector  # noqa: E402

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


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default=os.environ.get("KWATER_CSV", ""))
    ap.add_argument("--out", default=str(Path(__file__).with_name("real_results.json")))
    a = ap.parse_args()
    if not a.data or not Path(a.data).exists():
        raise SystemExit("--data (또는 KWATER_CSV) 에 수질 CSV 경로가 필요하다 (docs/REPLICATE.md 6)")
    sm = real_data.load(a.data)
    results = {"base": evaluate(sm), "sensitivity": [evaluate(sm, k=k, floor_scale=f) for k, f in ((4.0, 1.0), (8.0, 1.0), (6.0, 0.5), (6.0, 2.0))]}
    n = results["base"]["plants"]
    print(f"시설 {n}곳 (생활정수, 앞 70% 학습 · 뒤 30% 평가), 문턱 {results['base']['k']}σ")
    print("오탐률 (정상 시간 중 울린 비율):", {m: v for m, v in results["base"]["fpr"].items()})
    print(f"{'위조':10s} " + " ".join(f"{m:>6s}" for m in results["base"]["fpr"]))
    for att in ATTACKS:
        print(f"{att:10s} " + " ".join(f"{results['base']['tpr'][m][att]:6.0%}" for m in results["base"]["fpr"]))
    Path(a.out).write_text(json.dumps(results, ensure_ascii=False, indent=1), encoding="utf-8")
    print("저장:", a.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
