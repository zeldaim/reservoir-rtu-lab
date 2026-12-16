"""AI 에이전트 속도의 공격 탐지 - FBI PSA 2026-12-05(IC3 PSA261205)가 든 신호를 HTTP 요청 기록에서 찾는다.

PSA 가 든 신호: 결정이 빠르다 · 실패한 요청을 곧바로 다시 보낸다 · 새로 얻은 자격 증명을 곧바로 쓴다 · 인증 시스템에 대한 비밀번호 뿌리기.
사람(운전원)은 401 을 보고 몇 초 안에 다시 시도하지 못하고, 장치는 30초 주기로 보낸다. 에이전트는 수백 ms 안에 다음 요청을 낸다.

  AGENT_FAST_RETRY        한 출발지가 실패 응답 뒤 FAST_RETRY_S 안에 다시 보낸 횟수가 60초에 FAST_RETRY_N 번 이상
  CREDENTIAL_SPRAY        한 출발지가 SPRAY_WINDOW_S 안에 서로 다른 토큰 SPRAY_N 개 이상으로 실패
  NEW_CREDENTIAL_FAST_USE 한 출발지가 실패 NEWCRED_FAILS 번 이상 뒤, 마지막 실패에서 NEWCRED_GAP_S 안에 그 출발지에서 처음 보는 토큰으로 성공
                          (사람이 토큰을 세 번 잘못 넣고 네 번째에 맞게 넣는 것과 가르는 것은 속도다 - 사람은 다시 입력하는 데 몇 초가 걸린다)
                          그리고 실패한 토큰이 NEWCRED_DISTINCT 종류 이상 (만료된 토큰 하나를 되풀이하다 새 토큰을 붙여 넣는 사람은 제외 - 12-16 재생 실험)
  MACHINE_TEMPO           한 출발지의 최근 60초 요청이 TEMPO_N 개 이상이고 간격 중앙값 < TEMPO_MEDIAN_S, 변동계수 < TEMPO_CV

규칙이다(ML 아님): 왜 잡혔는지 숫자로 말할 수 있다. 기준값은 PSA 의 정성적 설명과 이 레포의 정상 트래픽(장치 30초 주기 ·
운전원 화면 · 지표 수집기 15초)에서 고른 가정값이고, 실제 ARTEX 트래픽으로 맞춘 값이 아니다.
토큰은 원문을 저장하지 않고 SHA-256 앞 12자리(지문)만 쓴다. 상태는 프로세스 메모리 - 분리 모드에서 파드가 여럿이면 파드마다 따로 센다(한계).
"""
from __future__ import annotations

import hashlib
import statistics
from collections import OrderedDict, deque

HORIZON_S = 300.0            # 출발지마다 이만큼만 기억한다
MAX_SOURCES = 10_000         # 기억하는 출발지 수 상한 (넘으면 가장 오래 안 본 것부터 버린다)
MAX_OBS = 500                # 출발지마다 기억하는 요청 수 상한

FAST_RETRY_S, FAST_RETRY_N = 1.0, 5
SPRAY_WINDOW_S, SPRAY_N = 300.0, 5
NEWCRED_FAILS, NEWCRED_WINDOW_S, NEWCRED_GAP_S, NEWCRED_DISTINCT = 3, 300.0, 2.0, 2
TEMPO_WINDOW_S, TEMPO_N, TEMPO_MEDIAN_S, TEMPO_CV = 60.0, 20, 1.0, 0.2


def token_fp(auth_header: str | None) -> str | None:
    """Authorization: Bearer <토큰> → 지문 12자리. 토큰이 없으면 None."""
    if not auth_header or not auth_header.startswith("Bearer "):
        return None
    tok = auth_header[7:].strip()
    return hashlib.sha256(tok.encode()).hexdigest()[:12] if tok else None


class AgentTempo:
    def __init__(self):
        self._src: OrderedDict[str, deque] = OrderedDict()     # ip → deque[(t, ok, fp)]
        self._ok_fps: dict[str, set] = {}                      # ip → 그 출발지에서 성공한 토큰 지문

    def observe(self, ip: str, t: float, ok: bool, fp: str | None) -> list[dict]:
        """요청 하나를 기록하고, 이 요청으로 새로 성립한 탐지 목록을 돌려준다 (중복 제거는 저장소가 한다)."""
        q = self._src.pop(ip, None) or deque(maxlen=MAX_OBS)
        self._src[ip] = q
        while len(self._src) > MAX_SOURCES:
            old, _ = self._src.popitem(last=False)
            self._ok_fps.pop(old, None)
        while q and t - q[0][0] > HORIZON_S:
            q.popleft()
        prev = list(q)
        q.append((t, ok, fp))
        out = []

        # ① 실패 뒤 빠른 재시도
        recent = [o for o in q if t - o[0] <= 60.0]
        fast = sum(1 for a, b in zip(recent, recent[1:]) if not a[1] and b[0] - a[0] <= FAST_RETRY_S)
        if fast >= FAST_RETRY_N:
            out.append(_det("AGENT_FAST_RETRY", ip, f"실패 뒤 {FAST_RETRY_S:g}초 안 재시도 {fast}회 / 60초 (기준 {FAST_RETRY_N})",
                            fast_retries=fast))

        # ② 토큰 뿌리기
        failed_fps = {o[2] for o in q if not o[1] and o[2] and t - o[0] <= SPRAY_WINDOW_S}
        if len(failed_fps) >= SPRAY_N:
            out.append(_det("CREDENTIAL_SPRAY", ip, f"서로 다른 토큰 {len(failed_fps)}개로 실패 / {SPRAY_WINDOW_S:g}초 (기준 {SPRAY_N})",
                            distinct_tokens=len(failed_fps)))

        # ③ 실패를 거듭한 출발지가 처음 보는 토큰으로 곧바로 성공
        seen_ok = self._ok_fps.setdefault(ip, set())
        if ok and fp and fp not in seen_ok:
            fails = [o for o in prev if not o[1] and t - o[0] <= NEWCRED_WINDOW_S]
            gap = t - fails[-1][0] if fails else None
            if len(fails) >= NEWCRED_FAILS and gap <= NEWCRED_GAP_S and len({o[2] for o in fails}) >= NEWCRED_DISTINCT:
                fails = len(fails)
                out.append(_det("NEW_CREDENTIAL_FAST_USE", ip,
                                f"실패 {fails}회 뒤 처음 보는 토큰(지문 {fp})으로 성공, 마지막 실패와 {gap:.2f}초",
                                fails_before=fails, token_fp=fp))
        if ok and fp:
            seen_ok.add(fp)

        # ④ 기계 박자 - 많고, 빠르고, 고르다
        ts = [o[0] for o in q if t - o[0] <= TEMPO_WINDOW_S]
        if len(ts) >= TEMPO_N:
            gaps = [b - a for a, b in zip(ts, ts[1:])]
            med, mean = statistics.median(gaps), statistics.fmean(gaps)
            cv = statistics.pstdev(gaps) / mean if mean > 0 else 0.0
            if med < TEMPO_MEDIAN_S and cv < TEMPO_CV:
                out.append(_det("MACHINE_TEMPO", ip, f"60초 요청 {len(ts)}개 · 간격 중앙값 {med*1000:.0f}ms · 변동계수 {cv:.2f}",
                                requests=len(ts), median_gap_ms=round(med * 1000), cv=round(cv, 3)))
        return out


def _det(kind: str, ip: str, why: str, **extra) -> dict:
    # window = 종류만 (출발지는 detail 에만) - 출발지를 바꿔 가며 보내도 저장소 기록이 사이트 · 종류마다 한 번으로 묶인다
    return {"kind": kind, "window": kind, "src_ip": ip, "detail": f"{why} · 출발지 {ip}", **extra}
