"""실제 K-water 수위 데이터(aquaflow-data)에서 공정 시뮬레이터의 '느린 성분'을 뽑는다 -> real_profile.json.

뽑는 것:
  hourly_demand   하루 24시간의 상대 수요 모양 (탱크별 운전 범위로 정규화한 시간당 순변화를 시각별로 평균해 평균 1 로 맞춘 것)
  rate_quantiles  정규화 시간당 |변화| 분포의 분위수 (시뮬레이터 정상의 느린 변화가 이 범위 안에 드는지 검증하는 기준)
한계: 실제 데이터는 **1시간 간격**이라 시뮬레이터가 다루는 1초 단위 동특성(밸브 · 펌프 사이클)은 검증하지 못한다.
여기서 맞추는 것은 하루 수요 주기와 시간 규모의 느린 변화뿐이다. 기간이 8일이라 주간 · 계절 변동은 모른다.

  python real_profile.py --lake <aquaflow-data>/data/lake --out process/real_profile.json
"""
import argparse
import json
from collections import defaultdict
from pathlib import Path

import numpy as np
import pyarrow as pa
import pyarrow.orc as orc


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--lake", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    files = sorted(Path(a.lake, "curated_level").glob("date=*/part-0.orc"))
    rows = pa.concat_tables([orc.read_table(str(f)) for f in files]).to_pylist()
    series = defaultdict(dict)
    for r in rows:
        if r["level_m"] is not None and r["ts"] is not None:
            series[(r["facility_code"], r["tag"])][r["ts"]] = float(r["level_m"])
    by_hour = defaultdict(list)
    rates = []
    used = 0
    for pts in series.values():
        ts = sorted(pts)
        v = np.array([pts[t] for t in ts])
        rng = np.quantile(v, 0.99) - np.quantile(v, 0.01)
        if len(v) < 24 or rng < 0.05:                       # 거의 변하지 않는 탱크는 정규화가 불안정해서 뺀다
            continue
        used += 1
        for t0, t1 in zip(ts, ts[1:]):
            h = (t1 - t0).total_seconds() / 3600
            if 0 < h <= 1.5:
                d = (pts[t1] - pts[t0]) / rng / h             # 운전 범위 대비 시간당 변화 (부호 있음: 오르면 +, 내리면 -)
                by_hour[t0.hour].append(d)
                rates.append(abs(d))
    # 수요 = 내려가는 속도(음의 순변화). 시각별 평균을 내서 평균 1 로 맞춘다 (모양만 쓴다).
    mean_net = np.array([np.mean(by_hour[h]) if by_hour[h] else 0.0 for h in range(24)])
    demand = -mean_net
    demand = demand - demand.min() + 0.2 * (demand.max() - demand.min() + 1e-9)       # 음수 수요 방지: 최소를 평균 대비 작은 양수로 올린다
    demand = demand / demand.mean()
    out = {"source": "K-water 정수지 · 배수지 수위 (aquaflow-data curated_level)", "period": [str(min(r["ts"] for r in rows)), str(max(r["ts"] for r in rows))],
           "tanks_used": used, "samples": len(rates), "interval": "1h", "hourly_demand": [round(float(x), 3) for x in demand],
           "rate_quantiles": {str(q): round(float(np.quantile(rates, q)), 4) for q in (0.5, 0.9, 0.99)},
           "caveat": f"1시간 간격 데이터라 1초 단위 동특성은 검증하지 못한다. {(max(r['ts'] for r in rows) - min(r['ts'] for r in rows)).total_seconds() / 86400:.0f}일치라 계절 변동은 모른다."}
    Path(a.out).write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps({k: out[k] for k in ("period", "tanks_used", "samples", "rate_quantiles")}, ensure_ascii=False))
    print("hourly_demand", out["hourly_demand"])


if __name__ == "__main__":
    main()
