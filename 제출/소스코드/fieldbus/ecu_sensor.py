"""센서 ECU - 정수장 모델(plant/model.py)의 값을 ADC 로 양자화해 CAN 프레임으로 주기 발행한다 (시뮬레이션)."""
from __future__ import annotations

import random

from . import codec, electrical, keys
from .bus import Frame, VirtualBus

PERIOD_MS = {codec.ID_LEVEL: 100, codec.ID_POWER: 200}       # 정상 발행 주기 (IDS 의 주기 기준)


class SensorECU:
    name = "sensor_ecu"

    def __init__(self, bus: VirtualBus, plant, seed: int = 1, key=None):
        self.bus, self.plant = bus, plant
        self.tx = keys.sender(key, self.name)                 # 키가 있으면 모든 프레임에 카운터 + MAC 을 붙인다 (key = 공유키 bytes 또는 keys.Keyring)
        self.rng = random.Random(seed)
        self._next = {i: 0 for i in PERIOD_MS}
        bus.attach(self)

    def on_frame(self, frame: Frame) -> None:               # 센서 ECU 는 받는 명령이 없다
        pass

    def _wrap(self, can_id: int, data: bytes) -> bytes:
        return self.tx.sign(can_id, data) if self.tx else data

    def tick(self, now_ms: int) -> None:
        s = self.plant.sensors(noise=False)
        from plant.model import DESIGN_M3H
        if now_ms >= self._next[codec.ID_LEVEL]:
            self._next[codec.ID_LEVEL] = now_ms + PERIOD_MS[codec.ID_LEVEL]
            q = electrical.adc_quantize
            data = codec.enc_level(q(s["LT-801"], 0, 6, self.rng, 0.7), q(s["FT-1001"], 0, 150, self.rng, 0.7), q(s["PIT-1001"], 0, 10, self.rng, 0.7))
            self.bus.send(Frame(codec.ID_LEVEL, self._wrap(codec.ID_LEVEL, data), now_ms, self.name))
        if now_ms >= self._next[codec.ID_POWER]:
            self._next[codec.ID_POWER] = now_ms + PERIOD_MS[codec.ID_POWER]
            v, a, w = electrical.pump_power(self.plant.pump_a_run, self.plant.flow, DESIGN_M3H, self.rng)
            self.bus.send(Frame(codec.ID_POWER, self._wrap(codec.ID_POWER, codec.enc_power(v, a, w)), now_ms, self.name))
