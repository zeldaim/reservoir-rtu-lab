# ecu_selftest.py - 공유 ECU 로직(ecu_secoc.py · ecu_safety.py)의 알려진 답 시험. **장치(Wokwi MicroPython)에서도 PC 에서도 같은 파일이 돈다.**
#
# 왜 있나: PC 에서는 mpy-cross 로 MicroPython 문법 컴파일까지만 확인할 수 있다. 실제 MicroPython 에서 같은 답이 나오는지는 장치에서 돌려 봐야 안다.
# 기대값은 이 파일을 쓴 쪽이 아니라 **파이썬 표준 hmac 모듈과 RFC 4231 시험 벡터**로 따로 계산했다 (독립 기준값).
#
# Wokwi 에서: ESP32 MicroPython 프로젝트에 sign.py · ecu_secoc.py · ecu_safety.py 와 이 파일을 main.py 로 올리고 실행.
# 마지막 줄이 "ECU SELFTEST: N/N PASS" 면 통과. 실패한 항목은 FAIL 줄로 이름이 나온다.
import binascii
import struct

import ecu_safety
import ecu_secoc
from sign import hmac_sha256_hex

KEY = b"selftest-key-16b"
# (CAN ID, 페이로드, 카운터, 기대 프레임 hex)  - hmac 표준 모듈로 계산한 값
FRAMES = (
    (0x100, b"abcdef", 1, "61626364656600013ae8b739"),
    (0x200, b"\x01\x01", 100, "010100646123be54"),
    (0x110, b"\x01\x90\x04\xb0\x2a\xf8", 65535, "019004b02af8ffff34a87b0a"),
)


def run(out=print):
    res = {"ok": 0, "n": 0}

    def check(name, cond):
        res["n"] += 1
        if cond:
            res["ok"] += 1
        else:
            out("FAIL: " + name)

    # ── HMAC (RFC 4231 시험 벡터 1) ──
    check("hmac rfc4231 #1", hmac_sha256_hex(b"\x0b" * 20, b"Hi There") == "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")

    # ── 메시지 인증: 알려진 프레임 ──
    for cid, payload, ctr, want in FRAMES:
        got = binascii.hexlify(ecu_secoc.sign(KEY, cid, payload, ctr)).decode()
        check("secoc frame %x ctr %d" % (cid, ctr), got == want)
        check("secoc mac_ok %x" % cid, ecu_secoc.mac_ok(KEY, cid, binascii.unhexlify(want)))
        check("secoc wrong id %x" % cid, not ecu_secoc.mac_ok(KEY, cid ^ 1, binascii.unhexlify(want)))

    # ── 위조 · 재전송 · 짧은 프레임 · 카운터 되감김 ──
    tx, rx = ecu_secoc.Sender(KEY), ecu_secoc.Receiver(KEY)
    a, b = tx.sign(0x100, b"1"), tx.sign(0x100, b"2")
    check("verify first", rx.verify(0x100, a) == (b"1", "ok"))
    check("verify second", rx.verify(0x100, b) == (b"2", "ok"))
    check("replay old", rx.verify(0x100, a)[1] == "replay")
    check("tampered mac", ecu_secoc.Receiver(KEY).verify(0x100, a[:-1] + bytes([a[-1] ^ 1]))[1] == "mac")
    check("tampered payload", ecu_secoc.Receiver(KEY).verify(0x100, b"X" + a[1:])[1] == "mac")
    check("wrong key", ecu_secoc.Receiver(b"z" * 16).verify(0x100, a)[1] == "mac")
    check("short frame", ecu_secoc.Receiver(KEY).verify(0x100, b"\x01")[1] == "mac")
    tx2, rx2 = ecu_secoc.Sender(KEY), ecu_secoc.Receiver(KEY)
    tx2.ctr[0x100] = 0xFFFE
    check("wrap ffff", rx2.verify(0x100, tx2.sign(0x100, b"1"))[1] == "ok")
    check("wrap to 0", rx2.verify(0x100, tx2.sign(0x100, b"2"))[1] == "ok")
    check("huge jump", rx2.verify(0x100, ecu_secoc.sign(KEY, 0x100, b"3", 5000))[1] == "replay")

    # ── 안전 로직 ──
    ev = []
    s = ecu_safety.SafetyLogic(report=lambda k, d: ev.append((k, d)))

    def healthy(t, level=3.6, press=3.2, amps=10.0):
        s.on_command_ok(t)
        s.feed(t, level_m=level, pressure_bar=press)
        s.feed(t, amps=amps)

    for t in range(0, 2000, 100):
        healthy(t)
    r = s.evaluate(2000)
    check("safety normal", r["pump_allowed"] and r["reasons"] == [] and s.trips == 0)
    healthy(2100, amps=20.0)
    check("overcurrent latch", "OVERCURRENT" in s.evaluate(2100)["reasons"])
    check("overcurrent report", ev == [("SAFETY_TRIP", "OVERCURRENT 20.0A")])
    healthy(2200, amps=20.0)
    check("reset refused while hazard", s.reset() is False)
    for t in range(2300, 3300, 100):
        healthy(t)
    check("latch stays after hazard clears", "OVERCURRENT" in s.evaluate(3300)["reasons"])
    check("reset ok when clear", s.reset() is True and s.evaluate(3300)["pump_allowed"])
    s.estop()
    check("estop stops pump and valve", not s.evaluate(3400)["pump_allowed"] and not s.evaluate(3400)["valve_allowed"])
    check("estop reset refused while pressed", s.reset() is False)
    s.release_estop()
    healthy(3500)
    check("estop reset after release", s.reset() is True)

    s2 = ecu_safety.SafetyLogic()
    for t in range(0, 1000, 100):
        s2.on_command_ok(t)
        s2.feed(t, level_m=3.6, pressure_bar=3.2)
        s2.feed(t, amps=10.0)
    check("watchdog trips", "WATCHDOG" in s2.evaluate(4500)["reasons"])
    s2.feed(1100, level_m=2.0)
    check("sudden level jump invalid", "SENSOR_INVALID" in s2.evaluate(1100)["reasons"])
    check("limits override", ecu_safety.Limits(level_hh_m=4.0).level_hh_m == 4.0)

    out("ECU SELFTEST: %d/%d %s" % (res["ok"], res["n"], "PASS" if res["ok"] == res["n"] else "FAIL"))
    return res["ok"], res["n"]


if __name__ == "__main__":
    run()
