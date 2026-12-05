"""워커 사이에서 공유해야 하는 상태 — 장치별 마지막 일련번호 · 출발지별 레이트 리밋 기록.

예전에는 프로세스 메모리(dict)라서 uvicorn 워커를 1개로 고정해야 했다 (문서 3.47). 워커가 둘이면
① 같은 요청을 두 워커에 나눠 보내면 각자 "처음 본 번호"라 둘 다 통과(재전송 방어 무력화)
② 레이트 리밋이 워커마다 따로 세어져 실제 한도가 워커 수만큼 늘어난다.

MemoryState  - 기본값. 프로세스 하나일 때(시험 · 로컬). 같은 계약을 지킨다.
RedisState   - 여러 워커 · 여러 서비스가 같이 본다. 번호 갱신은 Lua 한 번(원자적)이라 검사와 갱신 사이에 틈이 없다.
"""
from __future__ import annotations

import threading
import uuid
from typing import Protocol

from . import ratelimit


class SharedState(Protocol):
    def last_seq(self, device_id: str) -> int: ...
    def claim_seq(self, device_id: str, seq: int) -> bool: ...        # 현재보다 크면 올리고 True (원자적)
    def rollback_seq(self, device_id: str, seq: int, prev: int) -> None: ...  # 저장 실패 시 seq 를 prev 로 되돌림
    def rate_hit(self, ip: str, now: float) -> bool: ...              # 거부해야 하면 True


class SeqView:
    """security.verify 가 기대하는 .get(device_id, default) 모양으로 보여 준다 (검사만, 갱신은 claim_seq)."""

    def __init__(self, state: SharedState):
        self._s = state

    def get(self, device_id: str, default: int = 0) -> int:
        return self._s.last_seq(device_id) or default


class MemoryState:
    def __init__(self, seqs: dict[str, int] | None = None):
        self._seq = dict(seqs or {})
        self._hits: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def last_seq(self, device_id):
        return self._seq.get(device_id, 0)

    def claim_seq(self, device_id, seq):
        with self._lock:
            if seq <= self._seq.get(device_id, 0):
                return False
            self._seq[device_id] = seq
            return True

    def rollback_seq(self, device_id, seq, prev):
        with self._lock:
            if self._seq.get(device_id, 0) == seq:
                self._seq[device_id] = prev

    def rate_hit(self, ip, now):
        with self._lock:
            return ratelimit.hit(self._hits, ip, now)


# KEYS[1]=seq 해시, ARGV: 장치 · 새 번호.  현재보다 크면 갱신하고 1, 아니면 0
_CLAIM = """
local cur = tonumber(redis.call('HGET', KEYS[1], ARGV[1]) or '0')
if tonumber(ARGV[2]) > cur then redis.call('HSET', KEYS[1], ARGV[1], ARGV[2]); return 1 end
return 0
"""
# 저장 실패 되돌리기: 아직 내가 올린 번호 그대로일 때만 prev 로 (그 사이 다른 요청이 더 올렸으면 건드리지 않는다)
_ROLLBACK = """
if tonumber(redis.call('HGET', KEYS[1], ARGV[1]) or '0') == tonumber(ARGV[2]) then
  redis.call('HSET', KEYS[1], ARGV[1], ARGV[3]); return 1 end
return 0
"""
# 슬라이딩 창: 창 밖 기록 삭제 → 이번 요청 추가 → 개수. (창 밖 = now - 창 이하, ratelimit.hit 과 같은 경계)
_RATE = """
redis.call('ZREMRANGEBYSCORE', KEYS[1], 0, tonumber(ARGV[1]) - tonumber(ARGV[2]))
redis.call('ZADD', KEYS[1], ARGV[1], ARGV[3])
redis.call('PEXPIRE', KEYS[1], math.ceil(tonumber(ARGV[2]) * 1000))
return redis.call('ZCARD', KEYS[1])
"""


class RedisState:
    def __init__(self, url: str, prefix: str = "rtu", client=None):
        import redis                                    # Redis 를 안 쓰는 환경(시험 · 로컬)에서는 import 도 안 한다
        self.r = client or redis.Redis.from_url(url, decode_responses=True, socket_timeout=2)
        self._seq_key, self._rate_prefix = f"{prefix}:seq", f"{prefix}:rate:"
        self._claim = self.r.register_script(_CLAIM)
        self._rollback = self.r.register_script(_ROLLBACK)
        self._rate = self.r.register_script(_RATE)

    def seed(self, seqs: dict[str, int]) -> None:
        """시작할 때 DB 의 마지막 번호로 채운다 (Redis 가 비워졌어도 DB 가 기준). 이미 더 큰 값이 있으면 유지."""
        for dev, seq in seqs.items():
            self._claim(keys=[self._seq_key], args=[dev, seq])

    def last_seq(self, device_id):
        return int(self.r.hget(self._seq_key, device_id) or 0)

    def claim_seq(self, device_id, seq):
        return self._claim(keys=[self._seq_key], args=[device_id, seq]) == 1

    def rollback_seq(self, device_id, seq, prev):
        self._rollback(keys=[self._seq_key], args=[device_id, seq, prev])

    def rate_hit(self, ip, now):
        n = self._rate(keys=[self._rate_prefix + ip], args=[now, ratelimit.WINDOW_S, uuid.uuid4().hex])
        return int(n) > ratelimit.MAX_HITS
