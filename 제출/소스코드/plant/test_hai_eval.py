"""hai_eval 의 채점 · 탐지기 부분 (HAI 데이터 없이 작은 가짜 시계열로)."""
import sys
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from plant import hai_eval as h  # noqa: E402


def test_event_scoring_counts_detection_delay_and_false_alarms():
    lab = np.zeros(1000, bool)
    lab[100:150] = True                        # 공격 1
    lab[500:520] = True                        # 공격 2 (놓침)
    alarm = np.zeros(1000, bool)
    alarm[110:130] = True                      # 공격 1 을 10초 뒤 잡음
    alarm[800:805] = True                      # 오탐 묶음 1
    alarm[850:852] = True                      # 50초 뒤 = 같은 묶음 (MERGE_S 60)
    r = h.evaluate(alarm, lab, [1000])
    assert (r["attacks"], r["detected"], r["delay_median_s"], r["false_alarms"]) == (2, 1, 10, 1)


def test_alarm_shortly_after_attack_end_counts_as_detection_not_false_alarm():
    lab = np.zeros(500, bool)
    lab[100:120] = True
    alarm = np.zeros(500, bool)
    alarm[150] = True                          # 끝나고 30초 뒤 (GRACE_S 60 안)
    r = h.evaluate(alarm, lab, [500])
    assert r["detected"] == 1 and r["false_alarms"] == 0


def test_relation_detector_flags_a_broken_relation_that_stays_in_range():
    rng = np.random.default_rng(0)
    a = rng.uniform(0, 10, 3000)
    X = np.column_stack([a, 2 * a + rng.normal(0, 0.05, 3000), rng.normal(0, 1, 3000)]).astype(np.float32)
    rel, base = h.Relation().fit(X[:2000]), h.Baseline().fit(X[:2000])
    Y = X[2000:].copy()
    Y[500:600, 1] = 2 * (10 - Y[500:600, 0])   # 범위(0~20) 안에서 관계만 깨짐
    s_rel, s_base = rel.score(Y), base.score(Y)
    thr_rel, thr_base = rel.score(X[:2000]).max(), base.score(X[:2000]).max()
    assert (s_rel[510:600] > thr_rel).mean() > 0.8           # 관계 탐지는 잡고
    assert (s_base[510:600] > thr_base).mean() < 0.2          # 값 범위만 보는 기준선은 거의 못 잡는다
