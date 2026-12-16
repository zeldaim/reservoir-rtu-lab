"""실제 연결 2단계 - 섀도 모드 측정 (docs/실제연결_단계.md).

경보를 내지 않고 규칙만 돌려 "평소 운전 시간 중 몇 %에서 울렸을까"를 잰다. 입력은 어댑터와 같은 현장 반출 CSV · 매핑 파일이다.

  BASELINE   이 시설의 평소 값에서 6σ 넘게 벗어남 (plant/real_detect.BaselineDetector - 서버 PLANT_BASELINE_DEVIATION 의 근거)
  REGULATORY 수질 기준 밖 (pH 5.8~8.5 · 탁도 0.5 NTU 초과 · 염소 0.1~4.0)
  HMI_WARN   정수장 화면(plant/plant_hmi.LIMITS)의 일반 경고선 - 시설 차이를 모르는 고정값
  SITE_WARN  이 시설의 앞 구간으로 다시 잡은 경고선 (평균 ± max(6σ, 분해능)) - 고정 경고선을 현장별로 바꾸면 어떻게 되는가

**운전원 판정이 없으므로 여기서 재는 것은 '평소 구간 경고율'이다 (오탐률의 위쪽 한계).** 진짜 오탐률은 서버를 SHADOW_MODE=1 로 두고
운전원이 사건을 판정한 뒤 /api/v1/console/rule_quality 로 본다. 평가 구간에 실제 이상이 섞여 있으면 그만큼 경고율이 오탐률보다 크다.
"""
from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from adapter.historian_csv import FIELDS, load_map, rows  # noqa: E402
from plant.plant_hmi import LIMITS  # noqa: E402
from plant.real_detect import SIGMA_FLOOR, BaselineDetector, RuleDetector  # noqa: E402

THR = 6.0


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return (0.0, 1.0)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


def hmi_warn(d: dict, limits: dict) -> bool:
    for tag, (wl, _al, wh, _ah) in limits.items():
        v = d.get(tag)
        if v is None:
            continue
        if wh is not None and v >= wh or wl is not None and v <= wl:
            return True
    return False


def site_limits(train: list[dict]) -> dict:
    """앞 구간의 평균 ± max(6σ, 분해능 6배) 를 경고선으로. 경보선(규정)은 그대로 둔다."""
    det = BaselineDetector().fit(train)
    out = {}
    for tag in FIELDS.values():
        w = THR * max(det.sigma[tag], SIGMA_FLOOR[tag])
        out[tag] = (round(det.mu[tag] - w, 4), None, round(det.mu[tag] + w, 4), None)
    return out


def evaluate(series: list[dict], train_frac: float = 0.7) -> dict:
    n_train = int(len(series) * train_frac)
    train, test = series[:n_train], series[n_train:]
    if len(train) < 24 or not test:
        raise SystemExit(f"행이 부족하다 (앞 {len(train)} · 평가 {len(test)})")
    base = BaselineDetector().fit(train)
    sl = site_limits(train)
    hmi = {t: LIMITS[t] for t in FIELDS.values()}
    rules = {
        "BASELINE": [float(s) > THR for s in base.scores(test)],
        "REGULATORY": [bool(s) for s in RuleDetector().scores(test)],
        "HMI_WARN": [hmi_warn(d, hmi) for d in test],
        "SITE_WARN": [hmi_warn(d, sl) for d in test],
    }
    out = {"train_hours": len(train), "eval_hours": len(test), "site_warn_limits": {t: [sl[t][0], sl[t][2]] for t in sl},
           "hmi_warn_limits": {t: [hmi[t][0], hmi[t][2]] for t in hmi}, "rules": {}}
    for name, hits in rules.items():
        k = sum(hits)
        lo, hi = wilson(k, len(hits))
        out["rules"][name] = {"alert_hours": k, "rate": round(k / len(hits), 4), "ci95": [round(lo, 4), round(hi, 4)]}
    # 고정 규칙은 배울 게 없으므로 전체 구간으로도 잰다 (평가 구간만으로는 짧아 구간이 넓다)
    whole = {"REGULATORY": [bool(s) for s in RuleDetector().scores(series)], "HMI_WARN": [hmi_warn(d, hmi) for d in series]}
    out["all_hours"] = len(series)
    for name, hits in whole.items():
        k = sum(hits)
        lo, hi = wilson(k, len(hits))
        out["rules"][name]["all"] = {"alert_hours": k, "rate": round(k / len(hits), 4), "ci95": [round(lo, 4), round(hi, 4)]}
    return out


def markdown(site: str, r: dict) -> str:
    lines = [f"# 섀도 모드 측정 - {site}", "",
             f"기준을 배운 구간 {r['train_hours']}시간, 평가 구간 {r['eval_hours']}시간. 경보는 내지 않았다. "
             "운전원 판정이 없으므로 아래 값은 **평소 구간 경고율**(오탐률의 위쪽 한계)이다.", "",
             "| 규칙 | 평가 구간 울린 시간 | 경고율 | 95% 구간 | 전체 구간(" + str(r["all_hours"]) + "시간) 경고율 |",
             "|---|---:|---:|---|---|"]
    for name, v in r["rules"].items():
        a = v.get("all")
        whole = f"{a['alert_hours']}시간 {a['rate']:.1%} ({a['ci95'][0]:.1%} ~ {a['ci95'][1]:.1%})" if a else "- (앞 구간으로 배우는 규칙)"
        lines.append(f"| {name} | {v['alert_hours']} | {v['rate']:.1%} | {v['ci95'][0]:.1%} ~ {v['ci95'][1]:.1%} | {whole} |")
    lines += ["", "| 태그 | 화면 고정 경고선 (하한 ~ 상한) | 이 시설 경고선 (평균 ± 6σ) |", "|---|---|---|"]
    for t, (lo, hi) in r["site_warn_limits"].items():
        h = r["hmi_warn_limits"][t]
        lines.append(f"| {t} | {h[0]} ~ {h[1]} | {lo} ~ {hi} |")
    return "\n".join(lines) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="섀도 모드 측정: 경보 없이 규칙별 평소 구간 경고율")
    ap.add_argument("--source", required=True)
    ap.add_argument("--map", required=True)
    ap.add_argument("--train-frac", type=float, default=0.7)
    ap.add_argument("--out", help="결과 JSON 경로 (같은 이름 .md 도 쓴다)")
    a = ap.parse_args(argv)
    m = load_map(a.map)
    series = [{FIELDS[k]: v[k] for k in FIELDS} for _, v in rows(a.source, m) if all(k in v for k in FIELDS)]
    r = evaluate(series, a.train_frac)
    md = markdown(m["site"], r)
    if a.out:
        Path(a.out).write_text(json.dumps(r, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        Path(a.out).with_suffix(".md").write_text(md, encoding="utf-8")
    print(md)
    return 0


if __name__ == "__main__":
    sys.exit(main())
