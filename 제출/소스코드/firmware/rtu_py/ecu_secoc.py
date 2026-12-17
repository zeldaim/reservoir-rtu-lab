# ecu_secoc.py - CAN 메시지 인증 (E1, AUTOSAR SecOC 를 줄인 것). **PC(CPython)와 장치(MicroPython)가 같은 파일을 쓴다.**
# 프레임 = 페이로드 || 카운터(2B) || MAC(4B, HMAC-SHA256 앞 4바이트). MAC 은 (CAN ID, 페이로드, 카운터)를 덮는다.
# 수신자는 MAC 이 맞고 카운터가 마지막 값보다 커야 받는다 -> 위조와 재전송을 막는다.
#
# MicroPython 제약을 지킨다: hmac · dataclasses · typing · __future__ 를 쓰지 않는다 (HMAC 은 sign.py 의 것을 재사용 - 장치에 hmac 모듈이 없다).
# 한계: 키는 모든 ECU 가 공유하는 대칭키라 ECU 한 대가 털리면 위조할 수 있다. 키 배포 · 회전은 없다. MAC 4바이트는 줄인 값(무작위 위조 2^-32),
#       카운터가 16비트라 65535 에서 되감긴다. 이 파일은 MicroPython 문법으로 컴파일되는 것(mpy-cross)과 알려진 답 시험(ecu_selftest.py)까지만 확인했고,
#       실제 장치(Wokwi MicroPython)에서의 실행은 사용자가 ecu_selftest.py 로 확인해야 한다.
#
# 카운터 동기화 (12-13, 외부 검증 2-5): 기본(require_sync=False)은 '처음 본 값을 믿는다'(TOFU) - 수신기가 재시작한 직후
#   녹음해 둔 유효 프레임 하나가 통과하고, 송신기가 MAX_JUMP 보다 많이 앞서 나가면(긴 단절) 정상 프레임이 계속 replay 로 거부된다.
#   require_sync=True 면: 수신기가 무작위 값(nonce, 8바이트)을 보내고(challenge), 키를 가진 송신기만 그 값에 대한 MAC 과 현재 카운터로
#   답할 수 있다(sync_response). 답을 받기 전에는 그 ID 의 프레임을 받지 않는다(unsynced). MAC 이 맞는데 replay 로 거부되는 일이
#   resync_after 번 이어지면(긴 단절로 의심) 그 ID 를 다시 '동기화 필요'로 돌린다(resync) - 공격자는 새 nonce 에 답할 수 없으니
#   오래된 프레임으로 카운터를 되돌리지 못한다. 이미 동기화된 ID 에 온 동기화 답은 무시한다(되돌리기 방지).
#   nonce 는 부르는 쪽이 장치의 난수기(os.urandom 등)로 만든다. 동기화 MAC 은 b"SYNC" 로 시작해 데이터 프레임 MAC 과 섞이지 않는다.
import binascii
import struct

from sign import hmac_sha256_hex

MAC_LEN = 4
TAIL = 2 + MAC_LEN
MAX_JUMP = 1000                       # 한 번에 이만큼보다 큰 카운터 점프는 의심 (재동기화 공격 방지)
NONCE_LEN = 8
SYNC_TAG = b"SYNC"


def _ct_equal(a, b):
    """상수 시간 비교 (hmac.compare_digest 대용 - MicroPython 에 없다)."""
    if len(a) != len(b):
        return False
    d = 0
    for x, y in zip(a, b):
        d |= x ^ y
    return d == 0


def _mac(key, can_id, payload, counter):
    msg = struct.pack(">HH", can_id, counter) + payload
    return binascii.unhexlify(hmac_sha256_hex(key, msg))[:MAC_LEN]


def _sync_mac(key, can_id, counter, nonce):
    msg = SYNC_TAG + struct.pack(">HH", can_id, counter & 0xFFFF) + nonce
    return binascii.unhexlify(hmac_sha256_hex(key, msg))[:MAC_LEN]


def sync_response(key, can_id, counter, nonce):
    """동기화 답 = 카운터(2B) || MAC(4B, SYNC || ID || 카운터 || nonce)."""
    if len(nonce) != NONCE_LEN:
        raise ValueError("nonce")
    counter &= 0xFFFF
    return struct.pack(">H", counter) + _sync_mac(key, can_id, counter, nonce)


def sign(key, can_id, payload, counter):
    counter &= 0xFFFF
    return payload + struct.pack(">H", counter) + _mac(key, can_id, payload, counter)


def split(data):
    """(페이로드, 카운터, MAC). 너무 짧으면 ValueError."""
    if len(data) < TAIL:
        raise ValueError("too short")
    return data[:-TAIL], struct.unpack(">H", data[-TAIL:-MAC_LEN])[0], data[-MAC_LEN:]


def mac_ok(key, can_id, data):
    try:
        payload, ctr, mac = split(data)
    except ValueError:
        return False
    return _ct_equal(mac, _mac(key, can_id, payload, ctr))


class Receiver:
    """ID 마다 마지막으로 받은 카운터를 기억하고 검증한다. verify() -> (payload | None, 사유 'ok'|'mac'|'replay'|'unsynced'|'resync').
    require_sync=True 면 challenge() · sync() 로 카운터를 맞춘 ID 만 받는다 (머리말 참고)."""

    def __init__(self, key, require_sync=False, resync_after=3):
        self.key = key
        self.last = {}
        self.require_sync = require_sync
        self.resync_after = resync_after
        self.nonce = None
        self.bad_run = {}

    def challenge(self, nonce):
        """수신기가 보낸 nonce 를 기억한다 (이 값에 대한 답만 받는다). 새로 부르면 예전 nonce 의 답은 무효."""
        if len(nonce) != NONCE_LEN:
            raise ValueError("nonce")
        self.nonce = bytes(nonce)

    def sync(self, can_id, resp):
        """동기화 답 확인 -> 'ok' | 'mac' | 'nochallenge' | 'synced'(이미 동기화됨, 무시)."""
        if self.nonce is None:
            return "nochallenge"
        if len(resp) != TAIL:
            return "mac"
        ctr = struct.unpack(">H", resp[:2])[0]
        if not _ct_equal(resp[2:], _sync_mac(self.key, can_id, ctr, self.nonce)):
            return "mac"
        if can_id in self.last:
            return "synced"
        self.last[can_id] = ctr
        self.bad_run[can_id] = 0
        return "ok"

    def verify(self, can_id, data):
        if not mac_ok(self.key, can_id, data):
            return None, "mac"
        payload, ctr, _ = split(data)
        last = self.last.get(can_id)
        if last is None:
            if self.require_sync:
                return None, "unsynced"
        elif not (0 < ((ctr - last) & 0xFFFF) <= MAX_JUMP):
            run = self.bad_run.get(can_id, 0) + 1
            self.bad_run[can_id] = run
            if self.require_sync and run >= self.resync_after:
                del self.last[can_id]                    # 긴 단절로 본다 - 다시 동기화해야 받는다
                self.bad_run[can_id] = 0
                return None, "resync"
            return None, "replay"
        self.last[can_id] = ctr
        self.bad_run[can_id] = 0
        return payload, "ok"


class Sender:
    def __init__(self, key):
        self.key = key
        self.ctr = {}

    def sign(self, can_id, payload):
        c = self.ctr.get(can_id, 0) + 1
        self.ctr[can_id] = c & 0xFFFF
        return sign(self.key, can_id, payload, c)

    def sync_response(self, can_id, nonce):
        """수신기의 challenge 에 답한다: 마지막으로 쓴 카운터를 알린다 (다음 프레임은 그 값 + 1)."""
        return sync_response(self.key, can_id, self.ctr.get(can_id, 0), nonce)
