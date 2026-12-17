"""센서 조작 주입과 관계 탐지 시험."""
import sys
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from plant import regmap  # noqa: E402
from plant.detect import RelationDetector  # noqa: E402
from plant.evaluate import DT, START, episode  # noqa: E402
from plant.plant_emulator import PlantEmulator  # noqa: E402
from plant.plant_hmi import evaluate_alarms  # noqa: E402


def test_freeze_fault_keeps_reported_value_while_process_moves():
    em = PlantEmulator()
    em.advance(900)
    em.set_fault("AIT-801", "freeze")
    em.advance(30)
    frozen = regmap.decode_inputs(em.ir)["AIT-801"]
    em.store.setValues(3, 4, [0]) if em.store is not None else em.hr.__setitem__(4, 0)      # 응집제 끊기 -> 실제 탁도는 오른다
    em.advance(1200)
    assert regmap.decode_inputs(em.ir)["AIT-801"] == frozen
    assert em.plant.filtered_turb > 1.8 * frozen                                         # 실제 탁도는 눈에 띄게 올랐다


def test_bias_fault_shifts_reported_value_only():
    em = PlantEmulator()
    em.advance(900)
    true = em.plant.treated_ph
    em.set_fault("AIT-802", "bias", -1.1)
    em.advance(5)
    assert abs(regmap.decode_inputs(em.ir)["AIT-802"] - (true - 1.1)) < 0.2
    assert abs(em.plant.treated_ph - true) < 0.1


def _fit():
    base = [episode(k, None) for k in range(2)]
    det = RelationDetector().fit([r for r, _ in base])
    thr = float(np.quantile(np.concatenate([det.scores(r) for r, _ in base]), 0.999))
    return det, thr


def test_relation_detector_is_quiet_on_normal_and_catches_the_hidden_sensor_spoof():
    det, thr = _fit()
    normal, _ = episode(9, None)
    assert (det.scores(normal) > thr).mean() < 0.02                                      # 정상 비 오는 구간을 포함해도 거의 조용
    rows, st = episode(7, "hidden_alum_cut")
    flags = det.scores(rows) > thr
    i0 = START // DT
    assert flags[i0:].any() and np.argmax(flags[i0:]) * DT <= 120                         # 2분 안에 탐지
    # 같은 순간 임계값 규칙(경보 수준)은 한 번도 울리지 않는다: 탁도 센서 값이 얼려 있어서
    assert not any(a["level"] == "alarm" for d, s in zip(rows, st) for a in evaluate_alarms(d, s & ~4) if a["tag"] == "AIT-801")


def test_explain_names_the_broken_relation():
    det, _ = _fit()
    rows, _ = episode(7, "masked_overdose")
    worst = max(rows[START // DT:][:20], key=lambda d: max(abs(v) for v in det.z(d).values()))
    assert "R" in det.explain(worst)
