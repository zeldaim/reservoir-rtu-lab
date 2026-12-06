"""실제 공공데이터(K-water 정수장 수질, 시간 단위) 읽기 · 재생 (3.44).

데이터: 한국수자원공사 실시간 수도정보 수질(시간) - 정수장별 pH · 탁도(NTU) · 잔류염소(mg/L). 공공데이터포털 (aquaflow-pipeline 이 수집).
이 레포에는 **데이터를 넣지 않는다** (원본 저장소가 비공개로 관리하고 있어서). 아래 CSV 는 직접 만든다:
  D:/aquaflow-data 의 data/lake/curated/date=*/part-0.orc 를 pyarrow 로 읽어 열 ts · plant_name · plant_code · use_kind · ph · turbidity_ntu ·
  chlorine_mgl · flags 로 저장 (docs/REPLICATE.md 6). 경로는 환경변수 KWATER_CSV 또는 --data 로 준다.

한계: 시간 단위라 한 시간 안의 변화는 보간한 값이다 (실제 측정이 아니다). 약품 투입량 · 유량 같은 공정 변수는 공개 데이터에 없다.
"""
from __future__ import annotations

import csv
import datetime as dt
from dataclasses import dataclass
from pathlib import Path

TAGS = ("AIT-802", "AIT-801", "AIT-803")                   # pH · 탁도 · 잔류염소 (plant/regmap.py 의 태그)
COLS = ("ph", "turbidity_ntu", "chlorine_mgl")


@dataclass
class Series:
    plant: str
    use_kind: str
    ts: list[dt.datetime]
    vals: list[tuple[float, float, float]]                  # (pH, 탁도, 염소) 시간순, 결측 없음
    code: str = ""                                          # 시설 코드 (앞 2자리 = 시도, 시설 간 교차 확인에 씀)

    def __len__(self) -> int:
        return len(self.ts)

    def rows(self, lo: int = 0, hi: int | None = None) -> list[dict]:
        return [dict(zip(TAGS, v)) for v in self.vals[lo:hi]]


def load(path: str | Path) -> dict[tuple[str, str], Series]:
    """CSV -> {(정수장, 용도): Series}. 세 값이 모두 있는 행만 쓰고 시간 순으로 정렬한다."""
    raw: dict[tuple[str, str], list[tuple[dt.datetime, tuple[float, float, float]]]] = {}
    codes: dict[tuple[str, str], str] = {}
    with open(path, encoding="utf-8", newline="") as f:
        for r in csv.DictReader(f):
            try:
                v = tuple(float(r[c]) for c in COLS)
                t = dt.datetime.fromisoformat(r["ts"])
            except (ValueError, KeyError, TypeError):
                continue                                    # 결측 · 형식 오류는 버린다 (0 으로 채우지 않는다)
            key = (r["plant_name"], r.get("use_kind", ""))
            raw.setdefault(key, []).append((t, v))
            codes.setdefault(key, (r.get("plant_code") or "").strip())
    out = {}
    for k, items in raw.items():
        items.sort(key=lambda x: x[0])
        out[k] = Series(k[0], k[1], [t for t, _ in items], [v for _, v in items], codes.get(k, ""))
    return out


class Replay:
    """시리즈를 시간에 맞춰 재생한다. at(초) -> {태그: 값}. 한 시간 안은 선형 보간, 끝에 닿으면 처음으로 돌아간다."""

    def __init__(self, series: Series, start_frac: float = 0.0, sim_s_per_hour: float = 3600.0):
        self.s, self.sim_s_per_hour = series, sim_s_per_hour
        self.start = int(len(series) * start_frac)

    def at(self, sim_seconds: float) -> dict[str, float]:
        n = len(self.s) - self.start
        pos = (sim_seconds / self.sim_s_per_hour) % max(n - 1, 1)
        i = int(pos)
        f = pos - i
        a, b = self.s.vals[self.start + i], self.s.vals[min(self.start + i + 1, len(self.s) - 1)]
        return {t: a[k] + (b[k] - a[k]) * f for k, t in enumerate(TAGS)}
