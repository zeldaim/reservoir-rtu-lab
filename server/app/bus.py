"""서비스 사이 메시지 버스 — Redis Streams + 소비자 그룹.

ingest → [events] → detection → [detections] → response → [alerts] → alert

소비자 그룹이라 같은 서비스를 여러 개 띄워도 메시지 하나는 그중 하나만 처리한다.
처리를 끝내면 ack. 소비자가 죽어서 ack 못 한 메시지는 일정 시간 뒤 다른 소비자가 가져간다(재처리).
계속 실패하는 메시지(독약 메시지)는 MAX_DELIVERIES 번 시도한 뒤 `<스트림>:dead` 로 옮기고 ack 한다 - 무한 반복 방지.

MemoryBus 는 시험 · 단일 프로세스용(같은 계약, 소비자 1개). 한계: 재처리 · 독약 격리는 RedisBus 만 한다.
"""
from __future__ import annotations

import json

MAX_DELIVERIES = 5
CLAIM_IDLE_MS = 30_000
MAXLEN = 100_000          # 스트림이 무한히 커지지 않게 (대략 값)


class MemoryBus:
    def __init__(self):
        self._streams: dict[str, list[tuple[str, dict]]] = {}
        self._pos: dict[tuple[str, str], int] = {}
        self._n = 0

    def publish(self, stream: str, payload: dict) -> str:
        self._n += 1
        mid = f"{self._n}-0"
        self._streams.setdefault(stream, []).append((mid, json.loads(json.dumps(payload))))
        return mid

    def read(self, stream: str, group: str, consumer: str, count: int = 10, block_ms: int = 0):
        pos = self._pos.get((stream, group), 0)
        msgs = self._streams.get(stream, [])[pos:pos + count]
        self._pos[(stream, group)] = pos + len(msgs)
        return msgs

    def ack(self, stream: str, group: str, mid: str) -> None:
        pass

    def length(self, stream: str) -> int:
        return len(self._streams.get(stream, []))


class RedisBus:
    def __init__(self, url: str, prefix: str = "rtu", client=None):
        import redis
        self.r = client or redis.Redis.from_url(url, decode_responses=True, socket_timeout=None)
        self.prefix = prefix
        self._groups: set[tuple[str, str]] = set()

    def _k(self, stream: str) -> str:
        return f"{self.prefix}:stream:{stream}"

    def _ensure(self, stream: str, group: str) -> None:
        if (stream, group) in self._groups:
            return
        try:
            self.r.xgroup_create(self._k(stream), group, id="0", mkstream=True)
        except Exception as e:                       # 이미 있으면 정상 (BUSYGROUP)
            if "BUSYGROUP" not in str(e):
                raise
        self._groups.add((stream, group))

    def publish(self, stream: str, payload: dict) -> str:
        return self.r.xadd(self._k(stream), {"d": json.dumps(payload, ensure_ascii=False)}, maxlen=MAXLEN, approximate=True)

    def read(self, stream: str, group: str, consumer: str, count: int = 10, block_ms: int = 0):
        """(id, payload) 목록. 먼저 오래 방치된(다른 소비자가 죽어서 남긴) 메시지를 가져오고, 없으면 새 메시지."""
        self._ensure(stream, group)
        key = self._k(stream)
        out = []
        claimed = self.r.xautoclaim(key, group, consumer, min_idle_time=CLAIM_IDLE_MS, start_id="0-0", count=count)[1]
        for mid, fields in claimed:
            if not fields:                            # 스트림에서 이미 지워진 항목
                self.r.xack(key, group, mid)
                continue
            info = self.r.xpending_range(key, group, min=mid, max=mid, count=1)
            if info and info[0]["times_delivered"] > MAX_DELIVERIES:        # 독약 메시지 → 격리
                self.r.xadd(self._k(stream + ":dead"), {"d": fields["d"], "from": mid})
                self.r.xack(key, group, mid)
                continue
            out.append((mid, json.loads(fields["d"])))
        if len(out) < count:
            res = self.r.xreadgroup(group, consumer, {key: ">"}, count=count - len(out), block=block_ms or None)
            for _, items in res or []:
                out += [(mid, json.loads(f["d"])) for mid, f in items]
        return out

    def ack(self, stream: str, group: str, mid: str) -> None:
        self.r.xack(self._k(stream), group, mid)

    def length(self, stream: str) -> int:
        return self.r.xlen(self._k(stream))
