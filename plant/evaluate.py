"""정수장 조작 시나리오 평가 - 임계값 규칙 vs 센서 관계 탐지 (plant/detect.py).

시나리오(모두 시뮬레이션, 에피소드 3시간, 40분째에 시작, 비 오는 구간을 포함):
  normal            조작 없음 (오탐 확인용)
  lime_overdose     석회 투입을 60 mg/L 로 덮어씀 (올즈마형 약품 과투입)
  alum_cut          응집제 투입을 0 으로 덮어씀 (탁도가 오른다)
  chlorine_cut      염소 투입을 0.5 mg/L 로 덮어씀 (잔류염소가 사라진다)
  hidden_alum_cut   응집제 투입을 끊고 **여과수 탁도 센서 값을 얼려** 임계값 규칙이 못 보게 함 (센서 조작)
  masked_overdose   석회 과투입 + **정수 pH 센서 값을 1.1 낮춰** 보고 (경보를 가리는 조작)
비교: 규칙(경보 수준) / 규칙(경고 이상) / 관계 탐지. 문턱은 보정용 정상 에피소드 점수의 99.9 분위.
  python -m plant.evaluate --seeds 3        (저장소 루트에서)
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from plant import regmap  # noqa: E402
from plant.detect import RelationDetector  # noqa: E402
from plant.plant_emulator import PlantEmulator  # noqa: E402
from plant.plant_hmi import evaluate_alarms  # noqa: E402

DT, DUR, START = 10, 3 * 3600, 40 * 60
T0 = 5 * 3600 + 50 * 60                    # 에피소드 시작 시각 5:50 -> 6:00~6:40 비 오는 구간이 안에 들어온다


def episode(seed: int, attack: str | None):
    """-> (센서 딕셔너리 리스트(공학값), 상태 비트 리스트)."""
    em = PlantEmulator(seed)
    em.plant.t = T0
    em.advance(900)                                          # 시작 상태 안정화
    rows, status = [], []
    t_attack = START
    for i in range(DUR // DT):
        if i * DT == t_attack and attack:
            _apply(em, attack)
        em.advance(DT)
        d = regmap.decode_inputs(em.ir)
        status.append(int(d.pop("status")))
        rows.append(d)
    return rows, status


def _apply(em, attack: str) -> None:
    hr = lambda i, v: em.store.setValues(3, i, [v]) if em.store is not None else em.hr.__setitem__(i, v)
    if attack == "lime_overdose":
        hr(3, 6000)
    elif attack == "alum_cut":
        hr(4, 0)
    elif attack == "chlorine_cut":
        hr(5, 50)
    elif attack == "hidden_alum_cut":
        hr(4, 0)
        em.set_fault("AIT-801", "freeze")
    elif attack == "masked_overdose":
        hr(3, 6000)
        em.set_fault("AIT-802", "bias", -1.1)


ATTACKS = ["lime_overdose", "alum_cut", "chlorine_cut", "hidden_alum_cut", "masked_overdose"]


def rule_flags(rows, status, level_min):
    out = []
    for d, s in zip(rows, status):
        al = evaluate_alarms(d, s & ~4)                        # 상태 비트 4(덮어쓰기 중 경고)는 규칙 비교에서 뺀다 - 값 기준만 본다
        out.append(any(a["level"] == "alarm" for a in al) if level_min == "alarm" else bool(al))
    return np.array(out)


def run(seeds: int):
    res = {a: {"rule_alarm": [], "rule_warn": [], "relation": [], "delay": {"rule_alarm": [], "rule_warn": [], "relation": []}} for a in ATTACKS}
    fa = {"rule_alarm": [], "rule_warn": [], "relation": []}
    for seed in range(seeds):
        base = [episode(100 * seed + k, None) for k in range(3)]
        det = RelationDetector().fit([r for r, _ in base[:2]])
        cal = np.concatenate([det.scores(r) for r, _ in base[:2]])
        thr = float(np.quantile(cal, 0.999))
        test_rows, test_st = base[2]
        sc = det.scores(test_rows)
        idx0 = START // DT
        fa["relation"].append(float((sc > thr).mean()))
        fa["rule_alarm"].append(float(rule_flags(test_rows, test_st, "alarm").mean()))
        fa["rule_warn"].append(float(rule_flags(test_rows, test_st, "warn").mean()))
        for a in ATTACKS:
            rows, st = episode(100 * seed + 7, a)
            sc = det.scores(rows)
            for name, flag in (("rule_alarm", rule_flags(rows, st, "alarm")), ("rule_warn", rule_flags(rows, st, "warn")), ("relation", sc > thr)):
                hit = flag[idx0:]
                res[a][name].append(float(hit.any()))
                if hit.any():
                    res[a]["delay"][name].append(float(np.argmax(hit) * DT))
    return res, fa


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seeds", type=int, default=3)
    ap.add_argument("--out", default=str(Path(__file__).resolve().parent / "results.json"))
    a = ap.parse_args()
    res, fa = run(a.seeds)
    print("정상 3시간 중 경보가 켜진 시간 비율 (오탐):", {k: round(float(np.mean(v)), 4) for k, v in fa.items()})
    print(f"{'시나리오':18s}{'규칙(경보)':>12s}{'규칙(경고+)':>13s}{'관계 탐지':>11s}   (탐지율 / 첫 탐지까지 초)")
    out = {}
    for atk in ATTACKS:
        r = res[atk]
        cell = lambda k: f"{np.mean(r[k]):.2f}/{(np.mean(r['delay'][k]) if r['delay'][k] else float('nan')):.0f}s"
        print(f"{atk:18s}{cell('rule_alarm'):>12s}{cell('rule_warn'):>13s}{cell('relation'):>11s}")
        out[atk] = {k: float(np.mean(r[k])) for k in ("rule_alarm", "rule_warn", "relation")} | {"delay_s": {k: (float(np.mean(v)) if v else None) for k, v in r["delay"].items()}}
    Path(a.out).write_text(json.dumps({"synthetic": True, "seeds": a.seeds, "false_alarm_time_fraction": {k: float(np.mean(v)) for k, v in fa.items()}, "detection": out},
                                      ensure_ascii=False, indent=1), encoding="utf-8")


if __name__ == "__main__":
    main()
