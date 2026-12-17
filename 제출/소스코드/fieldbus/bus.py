"""가상 CAN 버스 - 메모리 안에서 프레임을 모든 노드에 배달한다 (Windows 와 CI 가 같은 코드로 돈다).

노드 = send(frame) 로 보내고 on_frame(frame) 으로 받는 객체. tap 은 수신 전용 (IDS 가 제어 경로 밖에서 엿보는 자리).
시간은 호출자가 넣는다(now_ms) - 시험에서 마음대로 돌릴 수 있다. 중재 · 비트 타이밍은 없다.

오류 격리(fault confinement, ISO 11898-1 을 줄인 것): jam() 으로 '이 프레임의 비트를 깨는 장치'를 붙이면
  보낼 때마다 오류 프레임이 나고 보낸 노드의 송신 오류 카운터(TEC)가 +8, 성공하면 -1. CAN 은 실패하면 바로 다시 보내므로(자동 재전송)
  한 번 보내기에서 TEC 가 계속 오른다. TEC >= 256 이면 버스오프 - 그 노드는 recovery_ms 동안 아무것도 못 보낸다(복구 뒤 TEC 0).
  오류 프레임은 탭(IDS)에만 Frame(error=True, 데이터 없음) 으로 보인다 - 실제 버스에서도 오류 플래그는 모든 노드가 본다.
  모델의 단순화: 오류 프레임을 깨진 프레임의 ID 로 표시한다(실제로는 수신기가 어느 ID 를 받던 중이었는지로 추정한다).
  공격자 자신의 TEC(실제 공격에서는 공격자도 오류 수동 상태를 오간다) · 수신 오류 카운터(REC) · 오류 수동 상태의 동작 차이는 넣지 않았다.
  jam 이 없으면 예전과 똑같이 동작한다.
"""
from __future__ import annotations

from dataclasses import dataclass

MAX_DLC = 64                        # CAN FD 프레임 크기까지 (메시지 인증 태그를 실을 자리). 고전 CAN 은 8바이트라 이 모델은 CAN FD 에 가깝다
MAX_ID = 0x7FF                      # 표준 11비트 식별자
TEC_ERROR = 8                       # 송신 오류 한 번에 TEC +8
TEC_ERROR_PASSIVE = 128
TEC_BUS_OFF = 256
RECOVERY_MS = 1000                  # 버스오프 뒤 다시 보내기까지 (규격 최소는 128x11 비트 ≈ 500kbit/s 에서 2.8ms, 실제 ECU 는 소프트웨어 정책으로 더 기다린다 - 가정값)
MAX_RETX = 64                       # 한 번 보내기의 재전송 상한 (규격은 무한 - 버스오프가 먼저 온다)


@dataclass(frozen=True)
class Frame:
    can_id: int
    data: bytes
    t_ms: int = 0
    src: str = "?"                  # 보낸 노드 이름 (시뮬레이션 편의 정보. 실제 CAN 프레임에는 없다 - IDS 는 이 값을 판단에 쓰지 않는다)
    error: bool = False             # 오류 프레임 (탭에만 배달, 데이터 없음)

    def __post_init__(self):
        if not 0 <= self.can_id <= MAX_ID:
            raise ValueError(f"CAN ID 범위 밖: {self.can_id:#x}")
        if len(self.data) > MAX_DLC:
            raise ValueError(f"데이터 길이 {len(self.data)} > {MAX_DLC}")


class VirtualBus:
    def __init__(self, recovery_ms: int = RECOVERY_MS):
        self._nodes: list = []
        self._taps: list = []
        self._jammers: list = []
        self.log: list[Frame] = []
        self.errors: list[Frame] = []
        self.recovery_ms = recovery_ms
        self.tec: dict[str, int] = {}
        self.off_until: dict[str, int] = {}          # 버스오프 중인 노드 -> 다시 보낼 수 있는 시각
        self.bus_off_events: list[tuple[str, int]] = []
        self.dropped: dict[str, int] = {}            # 버스오프 중이라 못 보낸 프레임 수

    def jam(self, matcher) -> None:
        """matcher(frame) -> True 면 그 프레임의 비트를 깬다 (버스에 물린 공격 장치). 시험 · 공격 시나리오 전용."""
        self._jammers.append(matcher)

    def state(self, node: str, now_ms: int) -> str:
        if node in self.off_until and now_ms < self.off_until[node]:
            return "bus_off"
        return "error_passive" if self.tec.get(node, 0) >= TEC_ERROR_PASSIVE else "error_active"

    def attach(self, node) -> None:
        self._nodes.append(node)

    def tap(self, listener) -> None:
        """수신 전용 연결. listener(frame) 만 부른다. 보낼 수 없다."""
        self._taps.append(listener)

    def send(self, frame: Frame) -> bool:
        """보냈으면 True. 버스오프 중이거나 오류로 끝내 못 보냈으면 False."""
        src = frame.src
        if src in self.off_until:
            if frame.t_ms < self.off_until[src]:
                self.dropped[src] = self.dropped.get(src, 0) + 1
                return False
            del self.off_until[src]                  # 복구: 오류 카운터를 비우고 다시 참여
            self.tec[src] = 0
        if self._jammers:
            for _ in range(MAX_RETX):
                if not any(j(frame) for j in self._jammers):
                    break
                self.tec[src] = self.tec.get(src, 0) + TEC_ERROR
                err = Frame(frame.can_id, b"", frame.t_ms, src, error=True)
                self.errors.append(err)
                for t in self._taps:
                    t(err)
                if self.tec[src] >= TEC_BUS_OFF:
                    self.off_until[src] = frame.t_ms + self.recovery_ms
                    self.bus_off_events.append((src, frame.t_ms))
                    return False
            else:
                return False
            if src in self.tec:
                self.tec[src] = max(0, self.tec[src] - 1)
        self.log.append(frame)
        for n in self._nodes:
            if getattr(n, "name", None) != frame.src:      # 자기 프레임은 자기에게 안 돌려준다
                n.on_frame(frame)
        for t in self._taps:
            t(frame)
        return True
