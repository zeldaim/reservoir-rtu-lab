"""ECU 별 키 (S3 한계 줄이기) - 공유 대칭키 하나 대신, CAN ID 마다 '보내는 ECU' 의 키로 MAC 을 단다.

공유키(기존, key=bytes)의 문제: 어느 ECU 든 털리면 모든 ID 를 위조할 수 있다 (센서 ECU 가 밸브 명령도 만든다).
ECU 별 키(key=Keyring): ID 의 주인(OWNER) 만 그 ID 에 서명하는 키를 갖고, 받는 쪽은 자기가 받아야 하는 ID 의 주인 키만 받는다(HOLDS).
  - 센서 ECU 가 털리면: 자기 ID(수위 · 전력) 만 위조할 수 있다. 밸브 · 펌프 명령(게이트웨이 키)은 못 만든다.
  - 게이트웨이 · 액추에이터는 확인을 위해 다른 ECU 의 키를 갖는다 -> 이 둘이 털리면 그 키로 위조할 수 있다 (대칭키의 본질적 한계).
    명령을 공개키 서명으로 바꾸면 없어지지만 서명 64바이트가 CAN FD 프레임(64바이트)에 꼬리표와 함께 들어가지 않는다.
  - IDS 는 모든 ID 를 검증하므로 모든 키를 갖는다 (기존과 같은 한계: IDS 가 털리면 키가 샌다).
키 만들기: ECU 키 = HMAC-SHA256(마스터, "fieldbus-ecu-key:" + ECU 이름) 앞 16바이트. 마스터는 공장 · 키 관리 쪽에만 있고 ECU 에는 파생 키만 넣는다는 가정이다.
  이 모델의 Keyring 객체는 마스터를 들고 있지만, 노드에 건네는 것은 held_by() 의 파생 키뿐이다. 키 회전 · 폐기는 없다.
MAC 계산 · 카운터 검사는 공유 구현(firmware/rtu_py/ecu_secoc.py) 그대로다 - 바뀐 것은 어떤 키를 쓰느냐뿐이다.
"""
from __future__ import annotations

import hashlib
import hmac

from . import codec, secoc

OWNER = {codec.ID_LEVEL: "sensor_ecu", codec.ID_POWER: "sensor_ecu", codec.ID_CMD: "gateway", codec.ID_ACT: "actuator_ecu"}
HOLDS = {                                         # ECU -> 확인용으로 갖는 다른 ECU 의 키 (자기 키는 항상 갖는다)
    "sensor_ecu": set(),                          # 받는 명령이 없다
    "gateway": {"sensor_ecu", "actuator_ecu"},    # 수위 · 전력 · 액추에이터 상태를 받는다
    "actuator_ecu": {"sensor_ecu", "gateway"},    # 안전 로직 입력(센서) + 명령(게이트웨이)
    "ids": {"sensor_ecu", "gateway", "actuator_ecu"},
}


class Keyring:
    def __init__(self, master: bytes):
        self._master = master

    def ecu_key(self, ecu: str) -> bytes:
        return hmac.new(self._master, b"fieldbus-ecu-key:" + ecu.encode(), hashlib.sha256).digest()[:16]

    def held_by(self, ecu: str) -> dict[str, bytes]:
        """그 ECU 에 넣는 키 전부 {주인 ECU: 키}."""
        return {o: self.ecu_key(o) for o in {ecu} | HOLDS.get(ecu, set())}

    def can_sign(self, ecu: str, can_id: int) -> bool:
        """그 ECU 가 털렸을 때 이 ID 의 진짜 MAC 을 만들 수 있는가."""
        return OWNER.get(can_id) in self.held_by(ecu)


class KeyedReceiver:
    """ID 의 주인 키로 검증한다. 그 주인의 키를 갖고 있지 않으면 받지 않는다 ('nokey')."""

    def __init__(self, keys: dict[str, bytes]):
        self._rx = {o: secoc.Receiver(k) for o, k in keys.items()}

    def verify(self, can_id: int, data: bytes):
        rx = self._rx.get(OWNER.get(can_id))
        if rx is None:
            return None, "nokey"
        return rx.verify(can_id, data)


def sender(key, ecu: str):
    """key = None(인증 없음) | bytes(공유키) | Keyring(ECU 별 키)."""
    if key is None:
        return None
    return secoc.Sender(key.ecu_key(ecu) if isinstance(key, Keyring) else key)


def receiver(key, ecu: str):
    if key is None:
        return None
    return KeyedReceiver(key.held_by(ecu)) if isinstance(key, Keyring) else secoc.Receiver(key)


def mac_key(key, can_id: int) -> bytes | None:
    """IDS 용: 이 ID 를 검증할 키."""
    if isinstance(key, Keyring):
        owner = OWNER.get(can_id)
        return key.ecu_key(owner) if owner else None
    return key
