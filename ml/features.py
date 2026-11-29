# features.py - 수위 시계열을 이상 탐지 모델이 먹을 "윈도우 특징"으로 바꾼다.
#
# 입력은 탱크마다 운전 범위로 정규화한 수위(z): z = (수위 - 중앙값) / 운전범위(p99 - p1).
# 정규화하는 이유: 탱크마다 크기가 달라서(실제 데이터에서 운전 범위가 0.65~2.4m) 그냥 m 단위로 비교하면
# 큰 탱크의 정상 변화가 작은 탱크의 이상처럼 보인다. 정규화하면 "자기 평소 범위 대비 얼마나 변했나"가 된다.
#
# 윈도우 W 개 샘플(기본 12) 을 한 덩어리로 보고 아래 특징을 뽑는다 (모델은 이 숫자만 본다).
import numpy as np

W = 12                 # 윈도우 길이 (샘플 수). 실제 데이터는 1시간 간격이라 12시간, 데모 장치는 5초 간격이라 60초
ZERO_EPS = 1e-4        # 정규화 변화가 이보다 작으면 "변화 없음"으로 센다

LAG = 24             # "어제 같은 시각" = 24 샘플 전 (실제 데이터는 1시간 간격). 수요 패턴이 하루 주기라는 가정

FEATURE_NAMES = ["mean_abs_d", "std_d", "max_abs_d", "net_change", "frac_zero", "autocorr_d", "mean_abs_d2", "level_pos", "slope"]


def make_windows(z, w=W):
    """1차원 시계열 z 에서 겹치는 윈도우를 모두 만든다 -> (윈도우 수, w). NaN 이 하나라도 들어간 윈도우는 뺀다."""
    z = np.asarray(z, dtype=float)
    if len(z) < w:
        return np.empty((0, w))
    win = np.lib.stride_tricks.sliding_window_view(z, w)
    return win[~np.isnan(win).any(axis=1)]


def window_features(win):
    """(n, w) 윈도우 -> (n, 특징 수). 각 특징이 잡으려는 것:
    mean_abs_d / max_abs_d   평균 / 최대 변화량 (급변 · 잡음)
    std_d                    변화량의 흔들림
    net_change               윈도우 처음~끝의 순변화 (drift 가 쌓이는 방향)
    frac_zero                변화 없는 비율 (센서 멈춤)
    autocorr_d               연속한 변화의 방향 일관성 (정상 충전 · 배수는 한 방향이 이어진다)
    mean_abs_d2              변화의 변화(가속) 크기 (톱니 · 잡음)
    level_pos                윈도우 마지막 수위(정규화) - 범위 밖으로 나갔는지
    slope                    직선 기울기
    """
    d = np.diff(win, axis=1)                       # 인접 샘플 사이 변화
    absd = np.abs(d)
    d2 = np.diff(d, axis=1)
    a = d[:, :-1] - d[:, :-1].mean(axis=1, keepdims=True)
    b = d[:, 1:] - d[:, 1:].mean(axis=1, keepdims=True)
    autocorr = (a * b).sum(axis=1) / (np.sqrt((a * a).sum(axis=1) * (b * b).sum(axis=1)) + 1e-9)
    x = np.arange(win.shape[1]) - (win.shape[1] - 1) / 2
    slope = (win * x).sum(axis=1) / (x * x).sum()
    return np.column_stack([
        absd.mean(axis=1), d.std(axis=1), absd.max(axis=1), win[:, -1] - win[:, 0],
        (absd < ZERO_EPS).mean(axis=1), autocorr, np.abs(d2).mean(axis=1), win[:, -1], slope,
    ])


def normalize(level, center, scale):
    """수위(m 또는 cm) -> 탱크별 정규화. scale 이 너무 작으면(거의 안 변하는 탱크) 하한을 둔다."""
    return (np.asarray(level, dtype=float) - center) / max(scale, 1e-6)


SEASONAL_NAMES = FEATURE_NAMES + ["res24_mean", "res24_last", "res24_maxabs"]


def windows_with_ends(z, w=W, lag=LAG):
    """윈도우 특징 + "어제 같은 시각과의 차이"(잔차) 특징. -> (특징 행렬 (n, 12), 각 윈도우가 끝나는 샘플 위치 (n,)).

    잔차 res24 = 지금 수위 - 24 샘플 전 수위. 하루 주기가 있는 탱크는 정상이면 이 값이 작다.
    잔차 윈도우의 평균(res24_mean) · 마지막 값(res24_last) · 최대 절댓값(res24_maxabs)을 추가 특징으로 쓴다.
    lag + w - 1 번째 샘플부터 윈도우를 만들 수 있다 (그 앞은 어제 값이 없다)."""
    z = np.asarray(z, dtype=float)
    n, first = len(z), lag + w - 1
    if n <= first:
        return np.empty((0, len(SEASONAL_NAMES))), np.empty(0, int)
    win = np.lib.stride_tricks.sliding_window_view(z, w)
    ends = np.arange(w - 1, n)
    keep = ends >= first
    win, ends = win[keep], ends[keep]
    r = z[lag:] - z[:-lag]
    rw = np.lib.stride_tricks.sliding_window_view(r, w)[ends - lag - w + 1]
    extra = np.column_stack([rw.mean(axis=1), rw[:, -1], np.abs(rw).max(axis=1)])
    return np.column_stack([window_features(win), extra]), ends
