"""액추에이터 ECU - 게이트웨이의 밸브 · 펌프 명령(ID_CMD)을 받아 상태를 갖고, 상태(ID_ACT)를 주기 발행한다.

1단계 범위: 상태를 보관하고 알릴 뿐 plant 모델의 펌프를 직접 바꾸지는 않는다 (안전 로직 · 인터락은 3단계).
"""
from __future__ import annotations

from . import codec, keys
from .bus import Frame, VirtualBus

PERIOD_MS = 500


class ActuatorECU:
    name = "actuator_ecu"

    def __init__(self, bus: VirtualBus, key=None, safety=None):
        self.bus = bus
        self.safety = safety                              # SafetyLogic 또는 None(1~2단계 동작 그대로)
        self.pump_allowed = True
        self.valve_allowed = True
        self.rx = keys.receiver(key, self.name)           # key = 공유키 bytes 또는 keys.Keyring (ECU 별 키)
        self.tx = keys.sender(key, self.name)
        self.rejected = 0
        self.valve = False
        self.pump = False
        self._next = 0
        bus.attach(self)

    def _sensor_frame(self, frame: Frame) -> None:
        data = frame.data
        if self.rx:                                       # 안전 로직의 입력도 인증된 프레임만 쓴다 (위조 입력으로 인터락이 속지 않게)
            data, _why = self.rx.verify(frame.can_id, frame.data)
            if data is None:
                return
        if frame.can_id == codec.ID_LEVEL:
            v = codec.dec_level(data)
            self.safety.feed(frame.t_ms, level_m=v["level_m"], pressure_bar=v["pressure_bar"])
        elif frame.can_id == codec.ID_POWER:
            self.safety.feed(frame.t_ms, amps=codec.dec_power(data)["amps"])

    def on_frame(self, frame: Frame) -> None:
        if self.safety and frame.can_id in (codec.ID_LEVEL, codec.ID_POWER):
            self._sensor_frame(frame)
            return
        if frame.can_id != codec.ID_CMD:
            return
        data = frame.data
        if self.rx:                                       # 인증이 켜져 있으면 MAC · 카운터가 틀린 명령은 받지 않는다
            data, _why = self.rx.verify(frame.can_id, frame.data)
            if data is None:
                self.rejected += 1
                return
        if self.safety:
            self.safety.on_command_ok(frame.t_ms)             # 유효한 명령이 왔다 = 와치독 갱신
        if len(data) >= 2:
            c = codec.dec_onoff(data)
            self.valve, self.pump = c["valve"], c["pump"]

    def tick(self, now_ms: int) -> None:
        if self.safety:
            r = self.safety.evaluate(now_ms)
            self.pump_allowed, self.valve_allowed = r["pump_allowed"], r["valve_allowed"]
            if not self.pump_allowed:
                self.pump = False                         # 안전 상태: 명령이 뭐든 펌프는 꺼진다
            if not self.valve_allowed:
                self.valve = False
        if now_ms >= self._next:
            self._next = now_ms + PERIOD_MS
            d = codec.enc_onoff(self.valve, self.pump)
            self.bus.send(Frame(codec.ID_ACT, self.tx.sign(codec.ID_ACT, d) if self.tx else d, now_ms, self.name))
