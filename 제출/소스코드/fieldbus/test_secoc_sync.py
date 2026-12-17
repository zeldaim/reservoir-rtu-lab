"""CAN 메시지 인증의 카운터 동기화 (12-13, 외부 검증 2-5) - 공유 구현 firmware/rtu_py/ecu_secoc.py 를 직접 시험한다.

기본(TOFU)의 두 약점을 '알려진 한계'로 고정하고, require_sync=True 에서 둘 다 막히는지 본다. C 구현(frame_validator.c)과의
동등성은 embedded-security/vectors/malformed_frame.json 의 frame_sync_* · frame_tofu_* 벡터로 따로 확인한다.
"""
import os

from fieldbus import secoc
import ecu_secoc  # fieldbus.secoc 가 펌웨어 경로를 sys.path 에 붙인 뒤라 바로 불러진다

KEY = b"sync-test-key-16"
ID = 0x100


def _sync(rx, tx, can_id=ID):
    nonce = os.urandom(ecu_secoc.NONCE_LEN)
    rx.challenge(nonce)
    return rx.sync(can_id, tx.sync_response(can_id, nonce))


def test_tofu_accepts_recorded_frame_after_restart_known_limit():
    tx = secoc.Sender(KEY)
    recorded = tx.sign(ID, b"old")
    for _ in range(50):
        tx.sign(ID, b"x")
    assert secoc.Receiver(KEY).verify(ID, recorded)[1] == "ok"          # 재시작한 수신기는 예전 프레임을 막지 못한다


def test_sync_mode_rejects_recorded_frame_after_restart():
    tx = secoc.Sender(KEY)
    recorded = tx.sign(ID, b"old")
    for _ in range(50):
        tx.sign(ID, b"x")
    rx = ecu_secoc.Receiver(KEY, require_sync=True)
    assert rx.verify(ID, recorded)[1] == "unsynced"
    assert _sync(rx, tx) == "ok"
    assert rx.verify(ID, recorded)[1] == "replay"
    assert rx.verify(ID, tx.sign(ID, b"new"))[1] == "ok"


def test_tofu_long_gap_rejects_legit_frames_known_limit():
    tx, rx = secoc.Sender(KEY), secoc.Receiver(KEY)
    assert rx.verify(ID, tx.sign(ID, b"a"))[1] == "ok"
    tx.ctr[ID] += 1500                                                  # 1500 프레임을 못 받음
    assert [rx.verify(ID, tx.sign(ID, b"b"))[1] for _ in range(10)] == ["replay"] * 10


def test_sync_mode_recovers_after_long_gap():
    tx = secoc.Sender(KEY)
    rx = ecu_secoc.Receiver(KEY, require_sync=True, resync_after=3)
    assert _sync(rx, tx) == "ok"
    assert rx.verify(ID, tx.sign(ID, b"a"))[1] == "ok"
    tx.ctr[ID] += 1500
    got = [rx.verify(ID, tx.sign(ID, b"b"))[1] for _ in range(4)]
    assert got == ["replay", "replay", "resync", "unsynced"]
    assert _sync(rx, tx) == "ok"
    assert rx.verify(ID, tx.sign(ID, b"c"))[1] == "ok"


def test_attacker_cannot_roll_counter_back_with_old_or_forged_answers():
    tx = secoc.Sender(KEY)
    rx = ecu_secoc.Receiver(KEY, require_sync=True)
    n1 = os.urandom(8)
    rx.challenge(n1)
    old_answer = tx.sync_response(ID, n1)                              # 공격자가 녹음
    assert rx.sync(ID, old_answer) == "ok"
    for _ in range(20):
        assert rx.verify(ID, tx.sign(ID, b"x"))[1] == "ok"
    assert rx.sync(ID, old_answer) == "synced"                         # 이미 맞춘 ID - 되돌리지 않는다
    rx.challenge(os.urandom(8))
    assert rx.sync(ID, old_answer) == "mac"                            # 새 challenge 뒤에는 예전 답의 MAC 부터 안 맞는다
    rx2 = ecu_secoc.Receiver(KEY, require_sync=True)
    rx2.challenge(os.urandom(8))
    assert rx2.sync(ID, old_answer) == "mac"                           # 예전 nonce 의 답은 새 challenge 에 안 맞는다
    assert rx2.sync(ID, ecu_secoc.sync_response(b"wrong-key-16byte", ID, 99, rx2.nonce)) == "mac"
    assert rx2.sync(ID + 1, tx.sync_response(ID, rx2.nonce)) == "mac"   # 다른 ID 로 옮긴 답


def test_sync_answer_mac_is_separated_from_data_frames():
    """동기화 답은 'SYNC' 로 시작하는 다른 메시지의 MAC - 같은 (ID, 카운터) 의 빈 데이터 프레임 MAC 과 달라야 한다."""
    nonce = b"\x00" * 8
    answer = ecu_secoc.sync_response(KEY, ID, 7, nonce)
    frame = ecu_secoc.sign(KEY, ID, b"", 7)
    assert answer[:2] == frame[:2] and answer[2:] != frame[2:]
