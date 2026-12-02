"""가상 CAN 버스 - 메모리 안에서 프레임을 모든 노드에 배달한다 (Windows 와 CI 가 같은 코드로 돈다).

노드 = send(frame) 로 보내고 on_frame(frame) 으로 받는 객체. tap 은 수신 전용 (IDS 가 제어 경로 밖에서 엿보는 자리).
시간은 호출자가 넣는다(now_ms) - 시험에서 마음대로 돌릴 수 있다. 중재 · 비트 타이밍 · 오류 프레임은 없다.
"""
from __future__ import annotations

from dataclasses import dataclass

MAX_DLC = 64                        # CAN FD 프레임 크기까지 (메시지 인증 태그를 실을 자리). 고전 CAN 은 8바이트라 이 모델은 CAN FD 에 가깝다
MAX_ID = 0x7FF                      # 표준 11비트 식별자


@dataclass(frozen=True)
class Frame:
    can_id: int
    data: bytes
    t_ms: int = 0
    src: str = "?"                  # 보낸 노드 이름 (시뮬레이션 편의 정보. 실제 CAN 프레임에는 없다 - IDS 는 이 값을 판단에 쓰지 않는다)

    def __post_init__(self):
        if not 0 <= self.can_id <= MAX_ID:
            raise ValueError(f"CAN ID 범위 밖: {self.can_id:#x}")
        if len(self.data) > MAX_DLC:
            raise ValueError(f"데이터 길이 {len(self.data)} > {MAX_DLC}")


class VirtualBus:
    def __init__(self):
        self._nodes: list = []
        self._taps: list = []
        self.log: list[Frame] = []

    def attach(self, node) -> None:
        self._nodes.append(node)

    def tap(self, listener) -> None:
        """수신 전용 연결. listener(frame) 만 부른다. 보낼 수 없다."""
        self._taps.append(listener)

    def send(self, frame: Frame) -> None:
        self.log.append(frame)
        for n in self._nodes:
            if getattr(n, "name", None) != frame.src:      # 자기 프레임은 자기에게 안 돌려준다
                n.on_frame(frame)
        for t in self._taps:
            t(frame)
