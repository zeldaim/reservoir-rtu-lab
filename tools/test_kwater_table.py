"""실제 정수장 수질 재생 표 (2026-12-17): 파이썬 펌웨어 · C++ 펌웨어 · 데모 CSV 가 같은 값이고, 재생 간격도 같다."""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import gen_kwater_table as g  # noqa: E402


def test_three_copies_have_the_same_rows():
    assert g.check() == 0


def test_python_and_cpp_replay_interval_match():
    cfg = (ROOT / "firmware" / "rtu_py" / "config.py").read_text(encoding="utf-8")
    ino = (ROOT / "firmware" / "rtu" / "rtu.ino").read_text(encoding="utf-8")
    py_ms = int(re.search(r"^PLANT_REPLAY_ROW_MS = (\d+)", cfg, re.M).group(1))
    c_ms = int(re.search(r"PLANT_REPLAY_ROW_MS = (\d+);", ino).group(1))
    assert py_ms == c_ms
    assert re.search(r'^PLANT_SOURCE = "pot"', cfg, re.M) and "#define PLANT_SOURCE_REPLAY 0" in ino     # 기본은 둘 다 가변저항


def test_table_stays_inside_sensor_ranges_and_off_the_adc_rails():
    """표 값을 ADC 로 되돌렸을 때 단선 · 단락 판정(레일 15 이하 · 4080 이상)에 걸리지 않는다 - 걸리면 실제 값이 센서 고장으로 보인다."""
    import ast
    rows = ast.literal_eval(next(n.value for n in ast.parse(g.PY.read_text(encoding="utf-8")).body
                                 if isinstance(n, ast.Assign) and n.targets[0].id == "ROWS"))
    hi, scale = (14.0, 5.0, 5.0), (100, 1000, 100)
    for r in rows:
        for i in range(3):
            raw = round(r[i] / scale[i] * 4095 / hi[i])
            assert 15 < raw < 4080, (r, i, raw)
