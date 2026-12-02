"""액추에이터 ECU - 게이트웨이의 밸브 · 펌프 명령(ID_CMD)을 받아 상태를 갖고, 상태(ID_ACT)를 주기 발행한다.

1단계 범위: 상태를 보관하고 알릴 뿐 plant 모델의 펌프를 직접 바꾸지는 않는다 (안전 로직 · 인터락은 3단계).
"""
from __future__ import annotations

from . import codec, secoc
from .bus import Frame, VirtualBus

PERIOD_MS = 500


class ActuatorECU:
    name = "actuator_ecu"

    def __init__(self, bus: VirtualBus, key: bytes | None = None):
        self.bus = bus
        self.rx = secoc.Receiver(key) if key else None
        self.tx = secoc.Sender(key) if key else None
        self.rejected = 0
        self.valve = False
        self.pump = False
        self._next = 0
        bus.attach(self)

    def on_frame(self, frame: Frame) -> None:
        if frame.can_id != codec.ID_CMD:
            return
        data = frame.data
        if self.rx:                                       # 인증이 켜져 있으면 MAC · 카운터가 틀린 명령은 받지 않는다
            data, _why = self.rx.verify(frame.can_id, frame.data)
            if data is None:
                self.rejected += 1
                return
        if len(data) >= 2:
            c = codec.dec_onoff(data)
            self.valve, self.pump = c["valve"], c["pump"]

    def tick(self, now_ms: int) -> None:
        if now_ms >= self._next:
            self._next = now_ms + PERIOD_MS
            d = codec.enc_onoff(self.valve, self.pump)
            self.bus.send(Frame(codec.ID_ACT, self.tx.sign(codec.ID_ACT, d) if self.tx else d, now_ms, self.name))
