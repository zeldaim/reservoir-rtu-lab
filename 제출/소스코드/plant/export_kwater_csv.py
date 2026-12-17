#!/usr/bin/env python3
"""aquaflow-pipeline 이 모은 수질 ORC 를 real_data.py 가 읽는 CSV 로 바꾼다 (3.44). pyarrow 가 필요해서 Docker 에서 돌린다.

  docker run --rm -v "<aquaflow-data 경로>:/d:ro" -v "<출력 폴더>:/out" -v "<이 레포>/plant:/s:ro" python:3.12-slim \
      sh -c "pip install -q pyarrow==18.1.0 && python /s/export_kwater_csv.py /d/data/lake/curated /out/kwater_quality.csv"

데이터는 레포에 넣지 않는다 (원본 저장소가 비공개로 관리하고 있어서). 출력 CSV 는 레포 밖에 둔다.
"""
import csv
import glob
import sys

import pyarrow.orc as orc

src, dst = sys.argv[1], sys.argv[2]
rows = []
for f in sorted(glob.glob(f"{src}/date=*/part-0.orc")):
    rows += orc.ORCFile(f).read().to_pylist()
with open(dst, "w", newline="", encoding="utf-8") as fo:
    w = csv.writer(fo)
    w.writerow(["ts", "plant_name", "plant_code", "use_kind", "ph", "turbidity_ntu", "chlorine_mgl", "flags"])
    for r in rows:
        w.writerow([r["ts"].isoformat(), r["plant_name"], r["plant_code"], r["use_kind"], r["ph"], r["turbidity_ntu"], r["chlorine_mgl"], r["flags"]])
print(f"{len(rows)}행 -> {dst}")
