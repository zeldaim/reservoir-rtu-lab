"""필드 구역 한 묶음: 정수장 모델 + 가상 버스 + 센서 ECU + 액추에이터 ECU + 게이트웨이. tick 에 시간을 넣어 돌린다."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from plant.model import Plant  # noqa: E402

from .bus import VirtualBus  # noqa: E402
from .ecu_actuator import ActuatorECU  # noqa: E402
from .ecu_sensor import SensorECU  # noqa: E402
from .gateway import FieldGateway  # noqa: E402

STEP_MS = 50                         # 내부 걸음 (가장 빠른 발행 주기 100ms 보다 짧게)


class FieldZone:
    def __init__(self, report=None, tel_every_ms: int = 30000, seed: int = 1, key=None, ids: bool = False, safety: bool = False, power_check: bool = False, bus=None, realtime: bool = False, mass_balance: bool = False):
        self.plant = Plant()
        self.bus = bus if bus is not None else VirtualBus()      # SocketCanBus(fieldbus/bus_socketcan.py) 를 넣으면 실제 CAN 소켓 위에서 돈다
        self.realtime = realtime                                 # True 면 시뮬레이션 시간을 실제 시간에 맞춘다 (밖에서 cansend 로 공격을 넣을 수 있게)
        self.sensor = SensorECU(self.bus, self.plant, seed, key)
        self.safety = None
        if safety:                                          # IDS 와 독립: IDS 없이도 켜진다
            from .safety import SafetyLogic
            self.safety = SafetyLogic(report=lambda t, d: self.gateway.report(t, d))
        self.actuator = ActuatorECU(self.bus, key, self.safety)
        self.gateway = FieldGateway(self.bus, report, tel_every_ms, key, keepalive_ms=1000 if safety else 0)
        self.key = key
        self.ids = None
        if ids:                                              # IDS 는 버스를 엿보는 수동 탭이다 - 제어 경로 밖
            from .can_ids import CanIds
            self.ids = CanIds(self.bus, key=key, report=lambda t, d: self.gateway.report(t, d))
        self.power = None
        if power_check:                                     # 전력 · 부하 이상 (E6): 게이트웨이 쪽 수동 검사
            from .power_check import PowerCheck
            self.power = PowerCheck(self.gateway, lambda: self.actuator.pump_allowed, lambda t, d: self.gateway.report(t, d))
        self.mass = None
        if mass_balance:                                    # 물질수지 (천천히 바꾼 수위 위조): 게이트웨이 쪽 수동 검사
            from .mass_balance import MassBalance
            self.mass = MassBalance(self.gateway, lambda t, d: self.gateway.report(t, d))
        self.now_ms = 0

    def tick(self, dt_s: float) -> None:
        end = self.now_ms + int(dt_s * 1000)
        while self.now_ms < end:
            step = min(end, self.now_ms + STEP_MS) - self.now_ms
            self.now_ms += step
            if self.realtime:
                import time
                time.sleep(step / 1000)
            if hasattr(self.bus, "poll"):
                self.bus.poll(self.now_ms, self.realtime)         # 소켓으로 들어온 외부 프레임 배달
            if self.now_ms % 1000 < STEP_MS:                 # 공정 모델은 1초 해상도
                if self.safety:
                    self.plant.pump_inhibit = not self.actuator.pump_allowed     # 안전 로직이 펌프를 막는다
                self.plant.step(1.0)
            self.sensor.tick(self.now_ms)
            self.actuator.tick(self.now_ms)
            self.gateway.tick(self.now_ms)
            if self.ids:
                self.ids.tick(self.now_ms)
            if self.power:
                self.power.tick(self.now_ms)
