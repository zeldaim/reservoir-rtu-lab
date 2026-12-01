"""공개 ICS 보안 데이터셋 HAI 21.03 으로 이 프로젝트의 탐지 방식을 다시 평가한다 (문서 3.48).

왜: 이 레포의 탐지 결과는 내가 만든 공정 모델 + 내가 넣은 위조로 쟀다 (출제자 = 수험자). HAI 는 국내 연구기관
(ETRI 부설연구소)이 실제 제어기(DCS · PLC)가 붙은 테스트베드에서 공격을 넣고 라벨을 단 데이터라, 남이 만든 공정 · 남이 넣은 공격으로 잴 수 있다.
P3(Water Treatment: 수위 · 밸브 · 펌프 · 유량)는 이 프로젝트의 배수지와 구조가 같다.

비교하는 탐지기 3개 (모두 이 레포의 방식을 그대로 옮김):
  rule      고정 범위 규칙 - 정상 학습 데이터의 최소 · 최대를 벗어나면 경보 (임계값 규칙)
  baseline  태그별 평소 값 기준선 - |z| 의 짧은 이동평균, 태그 중 최대 (plant/real_detect.py 방식)
  relation  관계 탐지 - 태그마다 정상에서 상관이 가장 큰 다른 태그 k 개로 최소제곱, 잔차 |z| 이동평균, 최대 (plant/detect.py 방식).
            이 레포는 관계 4개를 물리 지식으로 골랐지만 HAI 태그는 그 지식이 없어 '상관으로 자동 선택'으로 바꿨다 - 같은 방법, 다른 관계 선택.

공정하게 재기 위한 규칙:
  - 문턱값은 학습 데이터 마지막 20%(검증, 공격 없음)에서만 정한다. 시험 라벨은 채점에만 쓴다.
  - 운영점 2개: 'val_max'(검증에서 경보 0 이 되는 가장 낮은 문턱) · 'val_q999'(검증 점수 99.9 분위).
  - 사건 단위: 공격 구간 안 ~ 끝난 뒤 GRACE_S 초 안에 경보가 한 번이라도 나면 탐지. 오탐 = 공격 구간(+GRACE) 과 겹치지 않는 경보 묶음(간격 MERGE_S 초 이내는 하나).

  python plant/hai_eval.py --data D:/practice/hai/repo/hai-21.03 [--scope all|P3]

데이터는 레포에 넣지 않는다 (github.com/icsdataset/hai, 인용 요청 있음 - 문서 3.48 참고).
"""
from __future__ import annotations

import argparse
import csv
import gzip
import json
from pathlib import Path

import numpy as np

TRAIN = ["train1", "train2", "train3"]
TEST = ["test1", "test2", "test3", "test4", "test5"]
LABELS = ["attack", "attack_P1", "attack_P2", "attack_P3"]
WINDOW = 10          # 초 - 이동평균 (순간 잡음에 덜 흔들리게, detect.py 의 window 와 같은 생각)
K_REL = 3            # 관계마다 설명 변수 수
GRACE_S = 60         # 공격이 끝난 뒤 이 안에 울려도 탐지로 친다
MERGE_S = 60         # 이 간격 안의 경보는 한 묶음
VAL_FRAC = 0.2


def load(data: Path, name: str, cache: Path) -> tuple[list[str], np.ndarray, dict[str, np.ndarray]]:
    """(태그 이름, 값 [시간 x 태그] float32, 라벨 dict). 처음 한 번 .npz 로 캐시."""
    c = cache / f"{name}.npz"
    if c.exists():
        z = np.load(c, allow_pickle=False)
        return list(z["tags"]), z["X"], {k: z[k] for k in LABELS}
    with gzip.open(data / f"{name}.csv.gz", "rt", newline="") as fh:
        r = csv.reader(fh)
        head = next(r)
        tag_idx = [i for i, h in enumerate(head) if h != "time" and h not in LABELS]
        lab_idx = {k: head.index(k) for k in LABELS}
        X, L = [], {k: [] for k in LABELS}
        for row in r:
            X.append([float(row[i]) for i in tag_idx])
            for k, i in lab_idx.items():
                L[k].append(row[i] == "1")
    tags = [head[i] for i in tag_idx]
    X = np.asarray(X, dtype=np.float32)
    L = {k: np.asarray(v, dtype=bool) for k, v in L.items()}
    cache.mkdir(parents=True, exist_ok=True)
    np.savez(c, tags=np.array(tags), X=X, **L)
    return tags, X, L


def movavg(a: np.ndarray, w: int) -> np.ndarray:
    """열마다 뒤쪽 w 개 이동평균 (앞 w-1 개는 있는 만큼)."""
    cs = np.cumsum(np.vstack([np.zeros((1, a.shape[1]), a.dtype), a]), axis=0, dtype=np.float64)
    n = np.arange(1, len(a) + 1)
    lo = np.maximum(n - w, 0)
    return ((cs[n] - cs[lo]) / (n - lo)[:, None]).astype(np.float32)


class Rule:
    name = "rule"

    def fit(self, X):
        self.lo, self.hi = X.min(0), X.max(0)
        return self

    def score(self, X):
        """범위를 벗어난 정도 (범위 폭으로 나눔). 0 이면 범위 안. 규칙이라 문턱은 0 초과로 고정."""
        span = np.maximum(self.hi - self.lo, 1e-6)
        out = np.maximum(self.lo - X, 0) + np.maximum(X - self.hi, 0)
        return (out / span).max(1)


class Baseline:
    name = "baseline"

    def fit(self, X):
        self.mu, self.sd = X.mean(0), np.maximum(X.std(0), 1e-3)
        return self

    def score(self, X):
        return movavg(np.abs((X - self.mu) / self.sd), WINDOW).max(1)


class Relation:
    name = "relation"

    def fit(self, X):
        sd = X.std(0)
        self.live = np.where(sd > 1e-6)[0]                        # 학습 중 변하지 않는 태그(설정값 등)는 관계를 못 배운다
        Z = (X[:, self.live] - X[:, self.live].mean(0)) / sd[self.live]
        C = np.abs(np.corrcoef(Z, rowvar=False))
        np.fill_diagonal(C, 0)
        self.rel = []
        for j, y in enumerate(self.live):
            xs = self.live[np.argsort(-C[j])[:K_REL]]
            A = np.column_stack([X[:, xs], np.ones(len(X))])
            coef, *_ = np.linalg.lstsq(A, X[:, y], rcond=None)
            sig = float(np.std(X[:, y] - A @ coef)) + 1e-6
            self.rel.append((y, xs, coef, sig))
        return self

    def residual_z(self, X):
        R = np.empty((len(X), len(self.rel)), np.float32)
        for j, (y, xs, coef, sig) in enumerate(self.rel):
            R[:, j] = np.abs(X[:, y] - (np.column_stack([X[:, xs], np.ones(len(X))]) @ coef)) / sig
        return R

    def score(self, X):
        return movavg(self.residual_z(X), WINDOW).max(1)

    def top(self, X, t, tags):
        """시점 t 에서 가장 크게 깨진 관계 (근거)."""
        r = movavg(self.residual_z(X[max(0, t - WINDOW):t + 1]), WINDOW)[-1]
        j = int(np.argmax(r))
        y, xs, _, _ = self.rel[j]
        return f"{tags[y]} ~ {', '.join(tags[x] for x in xs)} z={r[j]:.1f}"


def segments(mask: np.ndarray) -> list[tuple[int, int]]:
    d = np.diff(np.concatenate([[0], mask.astype(np.int8), [0]]))
    return list(zip(np.where(d == 1)[0], np.where(d == -1)[0]))


def evaluate(alarm: np.ndarray, label: np.ndarray, sizes: list[int]) -> dict:
    """파일 경계를 넘지 않게 파일마다 따로 세고 합친다."""
    det, delays, n_att, fa, normal_s = 0, [], 0, 0, 0
    tp = int((alarm & label).sum())
    off = 0
    for n in sizes:
        a, l = alarm[off:off + n], label[off:off + n]
        off += n
        atk = segments(l)
        n_att += len(atk)
        near = l.copy()
        for s, e in atk:
            near[s:min(n, e + GRACE_S)] = True
            hit = np.where(a[s:min(n, e + GRACE_S)])[0]
            if len(hit):
                det += 1
                delays.append(int(hit[0]))
        normal_s += int((~near).sum())
        # 경보 묶음 (MERGE_S 안 간격은 하나) 중 공격 근처와 안 겹치는 것 = 오탐
        runs = segments(a)
        merged = []
        for s, e in runs:
            if merged and s - merged[-1][1] <= MERGE_S:
                merged[-1][1] = e
            else:
                merged.append([s, e])
        fa += sum(1 for s, e in merged if not near[s:e].any())
    return {"attacks": n_att, "detected": det, "recall_event": round(det / max(n_att, 1), 3),
            "delay_median_s": int(np.median(delays)) if delays else None,
            "false_alarms": fa, "false_alarms_per_day": round(fa / max(normal_s / 86400, 1e-9), 2),
            "precision_point": round(tp / max(int(alarm.sum()), 1), 3), "recall_point": round(tp / max(int(label.sum()), 1), 3)}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", required=True)
    ap.add_argument("--cache", default=None)
    ap.add_argument("--scope", choices=["all", "P3"], default="all")
    ap.add_argument("--out", default=None)
    a = ap.parse_args()
    data = Path(a.data)
    cache = Path(a.cache) if a.cache else data.parent / "cache-21.03"

    tr = [load(data, f, cache) for f in TRAIN]
    te = [load(data, f, cache) for f in TEST]
    tags = tr[0][0]
    cols = [i for i, t in enumerate(tags) if a.scope == "all" or t.startswith("P3_")]
    lab_key = "attack" if a.scope == "all" else "attack_P3"
    sel = [tags[i] for i in cols]

    Xtr = np.vstack([x[:, cols] for _, x, _ in tr])
    cut = int(len(Xtr) * (1 - VAL_FRAC))
    Xfit, Xval = Xtr[:cut], Xtr[cut:]
    Xte = np.vstack([x[:, cols] for _, x, _ in te])
    yte = np.concatenate([l[lab_key] for _, _, l in te])
    sizes = [len(x) for _, x, _ in te]

    result = {"dataset": "HAI 21.03", "scope": a.scope, "label": lab_key, "tags": len(sel),
              "train_s": cut, "val_s": len(Xval), "test_s": len(Xte), "window_s": WINDOW, "k_rel": K_REL,
              "grace_s": GRACE_S, "merge_s": MERGE_S, "detectors": {}}
    for det in (Rule(), Baseline(), Relation()):
        det.fit(Xfit)
        sv, st = det.score(Xval), det.score(Xte)
        points = {"fixed_rule": 0.0} if det.name == "rule" else {"val_max": float(sv.max()), "val_q999": float(np.quantile(sv, 0.999))}
        rows = {}
        for pname, thr in points.items():
            r = evaluate(st > thr, yte, sizes)
            r["threshold"] = round(thr, 4)
            r["val_alarm_s"] = int((sv > thr).sum())
            rows[pname] = r
        result["detectors"][det.name] = rows
        if det.name == "relation":                      # 탐지한 공격마다 근거 예시 (처음 3개)
            ex, off = [], 0
            alarm = st > points["val_max"]
            for n in sizes:
                for s, e in segments(yte[off:off + n]):
                    hit = np.where(alarm[off + s:off + min(n, e + GRACE_S)])[0]
                    if len(hit) and len(ex) < 3:
                        ex.append(det.top(Xte, off + s + int(hit[0]), sel))
                off += n
            result["relation_examples"] = ex
    js = json.dumps(result, ensure_ascii=False, indent=2)
    print(js)
    if a.out:
        Path(a.out).write_text(js, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
