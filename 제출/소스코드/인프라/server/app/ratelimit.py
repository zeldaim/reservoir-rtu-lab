"""요청 폭주 보호 (서버 자체에 대한 DoS 완화) — 레드팀 관점에서 본 지금 설계의 빈틈.

`main.py` 의 /events 는 본문 크기(MAX_BODY) · 사건 수(MAX_EVENTS)는 막지만, 인증(HMAC) 검증 자체는
요청마다 비용이 든다. 토큰·서명이 전부 틀린 요청을 짧은 시간에 아주 많이 보내도 **인증 전에는 아무 것도 막지
않아서** 공격자가 서버의 검증 비용을 계속 쓰게 할 수 있었다 (알려지지 않았던 빈틈 — Metasploit 같은 외부 도구 없이도
`for` 문 하나면 재현된다).

막는 법: 같은 출발지(X-Client-IP, nginx 가 붙인다)가 짧은 창에 너무 많이 두드리면 **서명 검사도 하기 전에** 바로
거부한다. 순수 함수로 짜서 시험하기 쉽다 — 상태(dict)는 호출하는 쪽(app.state)이 들고 있는다.

한계: 출발지 IP 기준이라 Modbus 쪽과 같은 한계를 그대로 물려받는다 (IP 는 바뀔 수 있다 — test_gateway.py 의
스푸핑 시험 참고). 그래도 "툴 하나로 계속 같은 IP 에서 때리는" 가장 싼 공격은 막는다.
"""
from __future__ import annotations

WINDOW_S = 10.0
MAX_HITS = 30     # 10초에 30번 넘게 때리면 이후는 서명 검사(비용) 전에 바로 거부


def hit(hits: dict[str, list[float]], ip: str, now: float, window_s: float = WINDOW_S, max_hits: int = MAX_HITS) -> bool:
    """요청 한 건을 기록하고, 이번 요청을 거부해야 하면 True 를 돌려준다. 창 밖 기록은 지운다 (메모리 누수 방지)."""
    bucket = [t for t in hits.get(ip, []) if now - t < window_s]
    bucket.append(now)
    hits[ip] = bucket
    return len(bucket) > max_hits
