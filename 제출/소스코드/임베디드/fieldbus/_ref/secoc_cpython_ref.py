"""CAN 메시지 인증 (E1, AUTOSAR SecOC 방식을 줄인 것): 프레임 = 페이로드 || 카운터(2B) || MAC(4B, HMAC-SHA256 앞 4바이트).

MAC 은 (CAN ID, 페이로드, 카운터) 를 덮는다. 수신자는 MAC 이 맞고 카운터가 마지막 값보다 커야 받는다 -> 위조와 재전송을 막는다.
한계(문서에도 쓴다): 키는 모든 ECU 가 공유하는 대칭키라서 ECU 한 대가 털리면 위조할 수 있다. 키 배포 · 회전은 구현하지 않았다.
MAC 4바이트는 SecOC 처럼 줄인 값이라 무작위 위조 성공 확률이 2^-32 이다. 카운터가 16비트라 65535 에서 되감긴다(키 갱신 없이는 한계).
"""
from __future__ import annotations

import hashlib
import hmac
import struct

MAC_LEN = 4
TAIL = 2 + MAC_LEN
MAX_JUMP = 1000                       # 한 번에 이만큼보다 큰 카운터 점프는 의심 (재동기화 공격 방지)


def _mac(key: bytes, can_id: int, payload: bytes, counter: int) -> bytes:
    return hmac.new(key, struct.pack(">HH", can_id, counter) + payload, hashlib.sha256).digest()[:MAC_LEN]


def sign(key: bytes, can_id: int, payload: bytes, counter: int) -> bytes:
    counter &= 0xFFFF
    return payload + struct.pack(">H", counter) + _mac(key, can_id, payload, counter)


def split(data: bytes) -> tuple[bytes, int, bytes]:
    """(페이로드, 카운터, MAC). 너무 짧으면 ValueError."""
    if len(data) < TAIL:
        raise ValueError("인증 꼬리표보다 짧다")
    return data[:-TAIL], struct.unpack(">H", data[-TAIL:-MAC_LEN])[0], data[-MAC_LEN:]


def mac_ok(key: bytes, can_id: int, data: bytes) -> bool:
    try:
        payload, ctr, mac = split(data)
    except ValueError:
        return False
    return hmac.compare_digest(mac, _mac(key, can_id, payload, ctr))


class Receiver:
    """ID 마다 마지막으로 받은 카운터를 기억하고 검증한다. verify() -> (payload | None, 사유 'ok'|'mac'|'replay')."""

    def __init__(self, key: bytes):
        self.key = key
        self.last: dict[int, int] = {}

    def verify(self, can_id: int, data: bytes):
        if not mac_ok(self.key, can_id, data):
            return None, "mac"
        payload, ctr, _ = split(data)
        last = self.last.get(can_id)
        if last is not None and not (0 < ((ctr - last) & 0xFFFF) <= MAX_JUMP):
            return None, "replay"
        self.last[can_id] = ctr
        return payload, "ok"


class Sender:
    def __init__(self, key: bytes):
        self.key = key
        self.ctr: dict[int, int] = {}

    def sign(self, can_id: int, payload: bytes) -> bytes:
        c = self.ctr.get(can_id, 0) + 1
        self.ctr[can_id] = c & 0xFFFF
        return sign(self.key, can_id, payload, c)
