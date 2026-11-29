# data.py - K-water 실제 수위 데이터(aquaflow-data, 비공개 저장소)를 탱크별 시계열로 읽는다.
#
# 이 저장소에는 데이터를 올리지 않는다 (비공개 데이터). 경로는 인자로 받고, 읽기만 한다.
# 형식: data/lake/curated_level/date=YYYY-MM-DD/part-0.orc 에 시간별 수위(m)가 탱크마다 한 행씩 있다.
import glob
import os

import numpy as np

BASE_SAMPLES = 96      # 탱크 정규화 기준(중앙값 · 운전범위)을 처음 이 샘플 수(= 4일)에서 구한다
MIN_SCALE_M = 0.05     # 운전범위가 이보다 작은 탱크는 이 값으로 하한 (거의 안 변하는 탱크가 정규화에서 폭주하지 않게)


def _read_orc(root):
    import tzdata                                           # Windows 에서 ORC 가 시간대 데이터베이스를 찾게 한다
    os.environ["TZDIR"] = os.path.join(os.path.dirname(tzdata.__file__), "zoneinfo")
    import pyarrow as pa
    import pyarrow.orc as orc
    files = sorted(glob.glob(os.path.join(root, "data", "lake", "curated_level", "date=*", "part-0.orc")))
    if not files:
        raise SystemExit(f"수위 파일이 없다: {root}")
    return pa.concat_tables([orc.read_table(f) for f in files]).to_pandas()


def load_series(root):
    """-> {탱크 키: 시간별 수위(m) 배열}. 1시간 간격 격자로 맞추고, 짧은 결측(2시간 이하)은 선형 보간하고,
    남은 결측은 앞 · 뒤 값으로 채운다 (윈도우가 끊기지 않게). 키는 '시설코드/태그'."""
    import pandas as pd
    df = _read_orc(root)
    df["key"] = df["facility_code"].astype(str) + "/" + df["tag"].astype(str)
    out = {}
    for key, g in df.sort_values("ts").drop_duplicates(["key", "ts"]).groupby("key"):
        s = g.set_index("ts")["level_m"].astype(float)
        s = s.reindex(pd.date_range(s.index.min(), s.index.max(), freq="h"))
        s = s.interpolate(limit=2).ffill().bfill()
        if len(s) >= 48 and s.notna().all():
            out[key] = s.to_numpy()
    return out


def tank_norm(x):
    """탱크 하나의 정규화 기준 (중앙값, 운전범위) - 처음 BASE_SAMPLES 샘플에서 구한다 (과거 기록으로 정하는 상황을 흉내)."""
    base = np.asarray(x[:BASE_SAMPLES], dtype=float)
    scale = float(np.percentile(base, 99) - np.percentile(base, 1))
    return float(np.median(base)), max(scale, MIN_SCALE_M)
