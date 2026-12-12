"""패리티 비트가 잡는 것 · 놓치는 것, 그리고 사건 무결성은 왜 HMAC 이 맡는가 (개발문서 제출본 3.11 · 원본 3.64)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "server" / "app"))
from serial_frame import census, flip, frame, receive  # noqa: E402
from security import sign  # noqa: E402  (서버가 장치 사건을 검증하는 바로 그 함수)


def test_frame_layout_8e1():
    # 'A' = 0x41 = 0100 0001 -> LSB 먼저 1,0,0,0,0,0,1,0 / 1 이 2개라 짝수 패리티 0
    assert frame(0x41, "E") == [0, 1, 0, 0, 0, 0, 0, 1, 0, 0, 1]
    assert len(frame(0x41, "N")) == 10 and len(frame(0x41, "E")) == 11


def test_clean_frames_are_received_for_every_byte():
    for p in "NEO":
        assert all(receive(frame(b, p), p) == (b, "ok") for b in range(256))


def test_even_parity_catches_every_single_bit_error():
    c = census(1, "E")
    assert c == {"detected": 256 * 9, "silent": 0, "same": 0}          # 1비트(홀수 개) 오류는 전부 잡는다


def test_even_parity_misses_every_two_bit_error():
    c = census(2, "E")
    assert c["detected"] == 0 and c["silent"] == 256 * 36              # 2비트(짝수 개) 오류는 하나도 못 잡고 다른 글자가 된다


def test_without_parity_every_data_error_is_silent():
    assert census(1, "N") == {"detected": 0, "silent": 256 * 8, "same": 0}


def test_stop_bit_error_is_a_framing_error():
    assert receive(flip(frame(0x41, "E"), [10]), "E")[1] == "framing_error"


def test_hmac_catches_the_two_bit_error_that_parity_misses():
    """서버로 가는 사건에는 HMAC 서명이 붙는다. 패리티가 놓치는 2비트 오류(=다른 글자)도 서명이 맞지 않아 거부된다."""
    secret, body = b"sec-rtu", b'{"type":"OPEN","detail":"pin ok"}'
    good = sign(secret, 1700000000, 7, body)
    i = body.index(b"O")
    two_bit = flip(frame(body[i], "E"), [1, 2])          # 패리티 검사를 통과하는 2비트 오류
    v, st = receive(two_bit, "E")
    assert st == "ok" and v != body[i]                    # UART 는 모른 채 다른 글자로 받는다
    tampered = body[:i] + bytes([v]) + body[i + 1:]
    assert sign(secret, 1700000000, 7, tampered) != good  # 서버 서명 검사는 다르다고 거부한다
