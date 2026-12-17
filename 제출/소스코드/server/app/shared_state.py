"""워커 사이에서 공유해야 하는 상태 — 장치별 마지막 일련번호 · 출발지별 레이트 리밋 기록.

예전에는 프로세스 메모리(dict)라서 uvicorn 워커를 1개로 고정해야 했다 (문서 3.47). 워커가 둘이면
① 같은 요청을 두 워커에 나눠 보내면 각자 "처음 본 번호"라 둘 다 통과(재전송 방어 무력화)
② 레이트 리밋이 워커마다 따로 세어져 실제 한도가 워커 수만큼 늘어난다.

MemoryState  - 기본값. 프로세스 하나일 때(시험 · 로컬). 같은 계약을 지킨다.
RedisState   - 여러 워커 · 여러 서비스가 같이 본다. 번호 갱신은 Lua 한 번(원자적)이라 검사와 갱신 사이에 틈이 없다.
"""
from __future__ import annotations

import threading
import time
import uuid
from typing import Protocol

from . import ratelimit


class SharedState(Protocol):
    def last_seq(self, device_id: str) -> int: ...
    def claim_seq(self, device_id: str, seq: int) -> bool: ...        # 현재보다 크면 올리고 True (원자적)
    def rollback_seq(self, device_id: str, seq: int, prev: int) -> None: ...  # 저장 실패 시 seq 를 prev 로 되돌림
    def rate_hit(self, ip: str, now: float) -> bool: ...              # 거부해야 하면 True
    # 관제 화면 로그인 세션 (키 = 세션 ID 의 해시, 값 = 짧은 문자열). 만료는 저장하는 쪽이 정한다.
    def session_put(self, key: str, value: str, ttl_s: int) -> None: ...
    def session_get(self, key: str) -> str | None: ...
    def session_del(self, key: str) -> None: ...
    # 없을 때만 넣고 True, 이미 있으면 False - 검사와 표시를 한 번에 (2단계 인증 코드 재사용 막기, 동시 로그인 두 개가 같은 코드로 통과 못 하게)
    def session_claim(self, key: str, ttl_s: int) -> bool: ...
    # 실패 횟수 세기 (계정별 잠금). 창 안의 새 값을 돌려준다
    def fail_incr(self, key: str, ttl_s: int) -> int: ...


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

    def session_put(self, key, value, ttl_s):
        with self._lock:
            now = time.time()
            self._sess = {k: v for k, v in getattr(self, "_sess", {}).items() if v[1] > now}   # 만료된 것 정리
            self._sess[key] = (value, now + ttl_s)

    def session_get(self, key):
        v = getattr(self, "_sess", {}).get(key)
        return v[0] if v and v[1] > time.time() else None

    def session_del(self, key):
        with self._lock:
            getattr(self, "_sess", {}).pop(key, None)

    def session_claim(self, key, ttl_s):
        with self._lock:
            now = time.time()
            sess = self.__dict__.setdefault("_sess", {})
            v = sess.get(key)
            if v and v[1] > now:
                return False
            sess[key] = ("1", now + ttl_s)
            return True

    def fail_incr(self, key, ttl_s):
        with self._lock:
            now = time.time()
            sess = self.__dict__.setdefault("_sess", {})
            v = sess.get(key)
            n = (int(v[0]) if v and v[1] > now else 0) + 1
            sess[key] = (str(n), v[1] if v and v[1] > now else now + ttl_s)   # 창은 첫 실패부터 (계속 실패해도 늘지 않음)
            return n


# KEYS[1]=seq 해시 · KEYS[2]=채움 표시, ARGV: 장치 · 새 번호.  현재보다 크면 갱신하고 1, 아니면 0.
# 채움 표시가 없으면(Redis 가 비워졌다 = 재시작) -1 : 값을 믿을 수 없으니 부른 쪽이 DB 로 다시 채운 뒤 재시도한다.
_CLAIM = """
if redis.call('EXISTS', KEYS[2]) == 0 then return -1 end
local cur = tonumber(redis.call('HGET', KEYS[1], ARGV[1]) or '0')
if tonumber(ARGV[2]) > cur then redis.call('HSET', KEYS[1], ARGV[1], ARGV[2]); return 1 end
return 0
"""
# 채우기: 장치별로 더 큰 값만 올리고 '채움 표시'를 남긴다 - 한 번에(원자적)라서 반쯤 채워진 상태가 보이지 않는다
_SEED = """
for i = 1, #ARGV, 2 do
  local cur = tonumber(redis.call('HGET', KEYS[1], ARGV[i]) or '0')
  if tonumber(ARGV[i + 1]) > cur then redis.call('HSET', KEYS[1], ARGV[i], ARGV[i + 1]) end
end
redis.call('SET', KEYS[2], 1)
return 1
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
        self._seq_key, self._rate_prefix, self._seeded_key = f"{prefix}:seq", f"{prefix}:rate:", f"{prefix}:seq:seeded"
        self._sess_prefix = f"{prefix}:sess:"
        self.source = None            # () -> {장치: 마지막 번호}. 보통 DB(device_seq). Redis 가 비워지면 여기서 다시 채운다
        self._claim = self.r.register_script(_CLAIM)
        self._rollback = self.r.register_script(_ROLLBACK)
        self._seed = self.r.register_script(_SEED)
        self._rate = self.r.register_script(_RATE)

    def seed(self, seqs: dict[str, int] | None = None) -> None:
        """DB 의 마지막 번호로 채우고 '채움 표시'를 남긴다 (DB 가 기준). 이미 더 큰 값이 있으면 유지.
        시작할 때, 그리고 Redis 가 비워진 것을 알아챘을 때 부른다."""
        if seqs is None:
            seqs = self.source() if self.source else {}
        args = [x for dev, seq in seqs.items() for x in (dev, seq)]
        self._seed(keys=[self._seq_key, self._seeded_key], args=args)

    def _ensure_seeded(self) -> None:
        if not self.r.exists(self._seeded_key):
            self.seed()

    def last_seq(self, device_id):
        self._ensure_seeded()
        return int(self.r.hget(self._seq_key, device_id) or 0)

    def claim_seq(self, device_id, seq):
        res = self._claim(keys=[self._seq_key, self._seeded_key], args=[device_id, seq])
        if res == -1:                                   # Redis 가 비워졌다 → DB 로 다시 채운 뒤 한 번 더
            self.seed()
            res = self._claim(keys=[self._seq_key, self._seeded_key], args=[device_id, seq])
        return res == 1

    def rollback_seq(self, device_id, seq, prev):
        self._rollback(keys=[self._seq_key], args=[device_id, seq, prev])

    def rate_hit(self, ip, now):
        n = self._rate(keys=[self._rate_prefix + ip], args=[now, ratelimit.WINDOW_S, uuid.uuid4().hex])
        return int(n) > ratelimit.MAX_HITS

    def session_put(self, key, value, ttl_s):
        self.r.set(self._sess_prefix + key, value, ex=int(ttl_s))

    def session_get(self, key):
        return self.r.get(self._sess_prefix + key)

    def session_del(self, key):
        self.r.delete(self._sess_prefix + key)

    def session_claim(self, key, ttl_s):
        return bool(self.r.set(self._sess_prefix + key, "1", nx=True, ex=int(ttl_s)))

    def fail_incr(self, key, ttl_s):
        k = self._sess_prefix + key
        n = self.r.incr(k)
        if int(n) == 1:
            self.r.expire(k, int(ttl_s))
        return int(n)
