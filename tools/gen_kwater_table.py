#!/usr/bin/env python3
"""실제 정수장 수질(K-water 공공데이터)을 펌웨어 · 데모가 '평소 값'으로 재생할 표로 만든다 (2026-12-17).

  python tools/gen_kwater_table.py --csv D:/practice/kwater_real/kwater_quality.csv     # 다시 만들기
  python tools/gen_kwater_table.py --check                                              # 세 파일이 서로 같은가 (CI)

만드는 것 (한 시설 · 한 용도, 시간순):
  firmware/rtu_py/kwater_table.py   MicroPython 펌웨어 (PLANT_SOURCE = "replay")
  firmware/rtu/kwater_table.h       C++ 펌웨어 (PLANT_SOURCE_REPLAY 1)
  demo/data/kwater_seongnam.csv     데모 정수장 에뮬레이터의 기준선 (--replay · --monitor-real)

값은 정수로 둔다 (pH ×100 · 탁도 ×1000 · 염소 ×100) - 펌웨어 레지스터 배율과 같다 (logic.PlantSensors.SCALE).
출처: 한국수자원공사 정수장 수질 정보 (공공데이터포털 data.go.kr), aquaflow-pipeline 이 매시간 모은 것을 CSV 로 내보낸 것.
"""
from __future__ import annotations

import argparse
import ast
import csv
import io
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PY = ROOT / "firmware" / "rtu_py" / "kwater_table.py"
H = ROOT / "firmware" / "rtu" / "kwater_table.h"
CSV_OUT = ROOT / "demo" / "data" / "kwater_seongnam.csv"
PLANT, USE = "성남정수장", "생활정수"
SOURCE = "한국수자원공사 정수장 수질 정보 (공공데이터포털 data.go.kr) - aquaflow-pipeline 수집"
COLS = ["ts", "plant_name", "plant_code", "use_kind", "ph", "turbidity_ntu", "chlorine_mgl", "flags"]


def load(path: Path) -> list[dict]:
    rows = [r for r in csv.DictReader(open(path, encoding="utf-8")) if r["plant_name"] == PLANT and r["use_kind"] == USE]
    rows = [r for r in rows if r["ph"] and r["turbidity_ntu"] and r["chlorine_mgl"]]
    rows.sort(key=lambda r: r["ts"])
    if not rows:
        raise SystemExit(f"{PLANT} {USE} 행이 없다: {path}")
    return rows


def ints(r: dict) -> tuple[int, int, int]:
    return round(float(r["ph"]) * 100), round(float(r["turbidity_ntu"]) * 1000), round(float(r["chlorine_mgl"]) * 100)


def render(rows: list[dict]) -> tuple[str, str, str]:
    t = [ints(r) for r in rows]
    head = f"{PLANT} {USE} {len(t)}시간 ({rows[0]['ts']} ~ {rows[-1]['ts']}). 출처: {SOURCE}"
    py = ['"""자동 생성: python tools/gen_kwater_table.py (손으로 고치지 않는다).',
          f"{head}",
          '한 행 = 한 시간의 (pH ×100, 탁도 NTU ×1000, 잔류염소 mg/L ×100). config.PLANT_SOURCE = "replay" 일 때 평소 값으로 재생한다.',
          '"""', f'PLANT = "{PLANT}"', f"START = \"{rows[0]['ts']}\"", "ROWS = ("]
    py += [f"    ({a}, {b}, {c})," for a, b, c in t] + [")", ""]
    h = ["// 자동 생성: python tools/gen_kwater_table.py (손으로 고치지 않는다).", f"// {head}",
         "// 한 행 = 한 시간의 {pH x100, 탁도 NTU x1000, 잔류염소 mg/L x100}. PLANT_SOURCE_REPLAY 1 일 때 평소 값으로 재생한다.",
         "#pragma once", "#include <stdint.h>", f"const int KWATER_ROWS = {len(t)};", "const int16_t KWATER_TABLE[][3] = {"]
    h += [f"  {{{a}, {b}, {c}}}," for a, b, c in t] + ["};", ""]
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=COLS, lineterminator="\n")
    w.writeheader()
    for r in rows:
        w.writerow({k: r.get(k, "") for k in COLS})
    return "\n".join(py), "\n".join(h), buf.getvalue()


def parse_h(text: str) -> list[tuple[int, int, int]]:
    out = []
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("{") and s.endswith("},"):
            out.append(tuple(int(x) for x in s[1:-2].split(",")))
    return out


def check() -> int:
    tree = ast.parse(PY.read_text(encoding="utf-8"))                     # 실행하지 않고 값만 읽는다 (호출 검사기 CWE-94)
    node = next(n.value for n in tree.body if isinstance(n, ast.Assign) and getattr(n.targets[0], "id", "") == "ROWS")
    py_rows = list(ast.literal_eval(node))
    h_rows = parse_h(H.read_text(encoding="utf-8"))
    csv_rows = [ints(r) for r in csv.DictReader(open(CSV_OUT, encoding="utf-8"))]
    ok = py_rows == h_rows == csv_rows and len(py_rows) > 0
    print(("OK" if ok else "다름") + f": 펌웨어 표 {len(py_rows)} · C 헤더 {len(h_rows)} · 데모 CSV {len(csv_rows)} 행")
    return 0 if ok else 1


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--csv", help="K-water 수질 CSV (plant/export_kwater_csv.py 가 만든 형식)")
    ap.add_argument("--check", action="store_true")
    a = ap.parse_args()
    if a.check:
        return check()
    if not a.csv:
        ap.error("--csv 또는 --check")
    py, h, c = render(load(Path(a.csv)))
    CSV_OUT.parent.mkdir(parents=True, exist_ok=True)
    for p, text in ((PY, py), (H, h), (CSV_OUT, c)):
        p.write_text(text, encoding="utf-8", newline="\n")
        print("생성:", p.relative_to(ROOT))
    return check()


if __name__ == "__main__":
    sys.exit(main())
