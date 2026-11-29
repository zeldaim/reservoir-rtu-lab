"""요청 윈도우(출발지 하나의 60초) -> 특징 벡터. 모델은 이 숫자만 본다.

특징 (이름은 FEATURE_NAMES 순서):
  n_req        요청 수                       (폭주)
  frac_write   읽기 밖 함수(fc 1~4 아님) 비율 (쓰기 · 진단)
  n_fc         서로 다른 함수 코드 수          (도구가 여러 함수를 시험)
  n_addr       서로 다른 주소 수              (주소 훑기)
  max_addr     가장 큰 주소                   (지도 밖으로 나감)
  frac_oob     지도 밖(>=8) 주소 요청 비율     (존재하지 않는 곳을 찌름)
  iat_mean     요청 사이 평균 간격(초)         (속도)
  iat_cv       간격의 변동계수(표준편차/평균)  (기계 폴링은 규칙적, 사람 · 도구는 불규칙)
  frac_exc     예외 응답 비율                 (없는 것을 찌르면 오류가 난다)
  qty_mean     요청 개수 평균
"""
from __future__ import annotations

import numpy as np

from .sim import MAP_SIZE, READ_FCS

FEATURE_NAMES = ["n_req", "frac_write", "n_fc", "n_addr", "max_addr", "frac_oob", "iat_mean", "iat_cv", "frac_exc", "qty_mean"]


def window_features(a: np.ndarray, map_size: int = MAP_SIZE) -> np.ndarray:
    """a: (n, 5) [t, fc, addr, qty, exc] 시간순. 요청이 없으면 0 벡터. map_size = 존재하는 주소 수 (스캔 발견값을 넘길 수 있다)."""
    n = len(a)
    if n == 0:
        return np.zeros(len(FEATURE_NAMES))
    fc, addr, qty, exc = a[:, 1], a[:, 2], a[:, 3], a[:, 4]
    if n >= 2:
        d = np.diff(a[:, 0])
        iat_mean = float(d.mean())
        iat_cv = float(d.std() / iat_mean) if iat_mean > 1e-9 else 0.0
    else:
        iat_mean, iat_cv = 60.0, 0.0                       # 한 건뿐: 간격 정보 없음 (윈도우 길이로 둔다)
    return np.array([n, np.mean(~np.isin(fc, READ_FCS)), len(np.unique(fc)), len(np.unique(addr)), addr.max(),
                     np.mean(addr >= map_size), iat_mean, iat_cv, exc.mean(), qty.mean()], dtype=float)
