"""RTOS 태스크 구조 모델 (E5): 센서 · 통신 · 탐지 태스크를 고정 우선순위 선점형 스케줄러로 **가상 시간에서** 돌려 응답 시간을 잰다.

**이것은 FreeRTOS 가 아니고 실시간 증거도 아니다.** 호스트(Windows/리눅스)의 OS 스케줄러가 끼면 지연 · 우선순위 역전 측정이 의미가 없으므로,
시간을 시뮬레이션 안의 가상 시계로 두고 "스케줄링 논리"만 시험한다: 우선순위가 높은 태스크가 먼저 도는가, 분석식(응답 시간 분석)과 시뮬레이션이 같은가,
뮤텍스에서 우선순위 역전이 생기고 우선순위 상속이 이를 줄이는가. 실제 MCU 의 인터럽트 지연 · 문맥 전환 비용 · 캐시는 반영하지 않았다.
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field


@dataclass
class Task:
    name: str
    period: int                  # ms
    wcet: int                    # ms (최악 실행 시간)
    prio: int                    # 클수록 높다
    lock_at: int | None = None   # 실행 시작 후 이만큼 지나서 공유 자원(뮤텍스)을 잡는다
    lock_len: int = 0            # 잡고 있는 실행 시간
    offset: int = 0              # 첫 작업이 풀리는 시각 (ms)
    # 상태
    remaining: int = 0
    release_t: int = 0
    cs_left: int = 0
    done_cs: bool = False
    responses: list = field(default_factory=list)
    misses: int = 0


def simulate(tasks: list[Task], horizon: int, inheritance: bool = True) -> dict:
    """1ms 단위 고정 우선순위 선점형. 뮤텍스 하나(공유 자원). 주기 = 마감. 반환: 태스크별 최악 응답 시간 · 마감 위반 수."""
    holder: Task | None = None
    for t in range(horizon):
        for k in tasks:
            if t >= k.offset and (t - k.offset) % k.period == 0:
                if k.remaining > 0:                      # 이전 작업이 아직 안 끝났다 = 마감 위반
                    k.misses += 1
                    k.remaining = 0
                    if holder is k:
                        holder = None
                k.remaining, k.release_t, k.done_cs = k.wcet, t, False
        ready = [k for k in tasks if k.remaining > 0]
        if not ready:
            continue

        def eff(k: Task) -> int:
            if inheritance and holder is k:              # 우선순위 상속: 자원을 가진 태스크는 기다리는 가장 높은 우선순위로 올라간다
                waiting = [w.prio for w in ready if w is not k and _wants_lock(w)]
                return max([k.prio] + waiting)
            return k.prio

        def _wants_lock(k: Task) -> bool:
            return k.lock_at is not None and not k.done_cs and (k.wcet - k.remaining) >= k.lock_at

        runnable = [k for k in ready if not (_wants_lock(k) and holder is not None and holder is not k)]    # 잠금을 못 얻는 태스크는 막힌다
        if not runnable:
            continue
        cur = max(runnable, key=eff)
        if _wants_lock(cur) and holder is None:
            holder, cur.cs_left = cur, cur.lock_len
        cur.remaining -= 1
        if holder is cur:
            cur.cs_left -= 1
            if cur.cs_left <= 0:
                holder, cur.done_cs = None, True
        if cur.remaining == 0:
            cur.responses.append(t + 1 - cur.release_t)
            if holder is cur:
                holder = None
    return {k.name: {"worst_response": max(k.responses, default=0), "jobs": len(k.responses), "misses": k.misses} for k in tasks}


def response_time_analysis(tasks: list[Task]) -> dict:
    """독립 태스크(자원 없음)의 고정 우선순위 응답 시간 분석: R = C + sum(ceil(R/Tj) * Cj) (더 높은 우선순위 j). 마감 = 주기. 수렴 못 하면 None."""
    out = {}
    for k in tasks:
        hp = [j for j in tasks if j.prio > k.prio]
        r = k.wcet
        for _ in range(1000):
            nxt = k.wcet + sum(math.ceil(r / j.period) * j.wcet for j in hp)
            if nxt == r:
                break
            r = nxt
            if r > k.period:
                r = None
                break
        out[k.name] = r
    return out


def default_tasks() -> list[Task]:
    """ECU 의 태스크 분리 (주기 · 실행 시간 · 우선순위는 시험용 가정값이다): 안전 > 센서 > 통신 > 탐지."""
    return [Task("safety", 20, 2, 4), Task("sensor", 100, 8, 3), Task("comm", 200, 20, 2), Task("ids", 500, 60, 1)]
