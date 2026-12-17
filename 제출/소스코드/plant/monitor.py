"""정수장 관제 모니터 (3.39) - 센서 사이의 물리 관계를 실시간으로 보고, 깨지면 서버에 사건(PLANT_REL)으로 보고한다. 시뮬레이션이다.

운전 화면(plant_hmi.py)은 값을 보여 준다. 이 모니터는 "그 값들이 서로 말이 되는가"를 본다 (plant/detect.py 의 RelationDetector).
센서 하나를 속이면(예: 가변저항으로 pH 만 돌림) 임계값 안이어도 관계가 깨져서 잡힌다.
서버는 PLANT_REL 을 PLANT_RELATION_BREAK 탐지로 올리고 대응(플레이북)을 실행한다 (server/app/plant_detect.py · respond.py).

이 모니터는 RTU(rtu-a1)와 **다른 신원**(plant-mon)으로 보고한다. 같은 신원이면 서버의 일련번호 검사(재전송 방지)가 둘을 섞어
진짜 RTU 의 다음 전송을 거부할 수 있다. 신원은 환경변수 PLANT_MON_ID · PLANT_MON_TOKEN · PLANT_MON_SECRET (서버 DEVICES 에도 등록).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
import urllib.request
from collections import deque

import numpy as np

from plant import regmap
from plant.detect import RelationDetector
from plant.evaluate import episode


def build(normal_seeds=(0, 1), quantile: float = 0.999) -> tuple[RelationDetector, float]:
    """정상 운전 기록으로 관계를 배우고, 문턱은 정상 점수의 높은 분위로 정한다 (오탐 약속)."""
    base = [episode(k, None) for k in normal_seeds]
    det = RelationDetector().fit([r for r, _ in base])
    thr = float(np.quantile(np.concatenate([det.scores(r) for r, _ in base]), quantile))
    return det, thr


def build_real(series, train_frac: float = 0.7):
    """실제 공공데이터 시설 하나의 앞 train_frac 로 평소 값(기준선)을 배운다 (plant/real_detect.py). 문턱은 6σ 고정."""
    from plant.real_detect import BaselineDetector
    return BaselineDetector().fit(series.rows(0, int(len(series) * train_frac))), 6.0


class PlantMonitor:
    def __init__(self, post, detector: RelationDetector, threshold: float, window: int = 6, cooldown_s: float = 60.0, clock=time.time,
                 event_type: str = "PLANT_REL", warmup_s: float = 0.0):
        self.post, self.det, self.thr, self.window, self.cooldown_s, self.clock = post, detector, threshold, window, cooldown_s, clock
        # 켜진 직후 공정이 초기 상태에서 자리 잡는 동안은 보고하지 않는다 - 데모를 켤 때마다 관계 깨짐 오탐 1건(점수 9.7)이 남았다 (12-17)
        self.quiet_until = clock() + warmup_s
        self.event_type = event_type
        self.recent: deque = deque(maxlen=window)
        self.last_post = -1e12
        self.last_score = 0.0
        self.reports = 0

    def observe(self, ir: list[int]) -> bool:
        """입력 레지스터 한 벌을 받는다. 관계가 깨진 상태면 (쿨다운이 지났을 때) 서버에 보고하고 True."""
        d = regmap.decode_inputs(ir)
        d.pop("status", None)
        self.recent.append(d)
        if len(self.recent) < self.window:
            return False
        rows = list(self.recent)
        self.last_score = float(self.det.scores(rows, window=self.window)[-1])
        now = self.clock()
        if self.last_score <= self.thr or now - self.last_post < self.cooldown_s or now < self.quiet_until:
            return False
        self.last_post = now
        self.reports += 1
        self.post({"type": self.event_type, "detail": self.det.explain(rows[-1])[:31]})
        return True


def make_poster(server: str, site: str, dev_id: str, token: str, secret: str):
    def post(ev: dict) -> None:
        body = json.dumps({"events": [{"t": 0, **ev}]}).encode()
        ts, seq = int(time.time()), int(time.time() * 1000)
        sig = hmac.new(secret.encode(), f"{ts}\n{seq}\n".encode() + body, hashlib.sha256).hexdigest()
        req = urllib.request.Request(f"{server.rstrip('/')}/api/v1/sites/{site}/events", data=body, method="POST", headers={
            "Authorization": f"Bearer {token}", "X-Timestamp": str(ts), "X-Seq": str(seq), "X-Signature": sig,
            "Content-Type": "application/json", "User-Agent": f"{dev_id}/1"})
        urllib.request.urlopen(req, timeout=10).read()
    return post


def poster_from_env(server: str, site: str):
    dev, tok, sec = (os.environ.get(k, "") for k in ("PLANT_MON_ID", "PLANT_MON_TOKEN", "PLANT_MON_SECRET"))
    if not (dev and tok and sec):
        raise SystemExit("PLANT_MON_ID · PLANT_MON_TOKEN · PLANT_MON_SECRET 환경변수가 필요하다 (서버 DEVICES 에 등록한 plant-mon 신원)")
    return make_poster(server, site, dev, tok, sec)
