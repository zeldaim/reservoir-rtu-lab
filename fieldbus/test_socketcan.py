"""SocketCAN(vcan0) 위에서 필드버스 시험 - 리눅스 CAN 스택에서만 돈다 (WSL2 · Ubuntu · CI). 시뮬레이션이며 실제 장비 검증이 아니다.

준비: sudo modprobe vcan && sudo ip link add dev vcan0 type vcan && sudo ip link set up vcan0 && pip install python-can
vcan0 이 없으면(Windows 등) 건너뛴다 - 단, 환경변수 REQUIRE_VCAN=1 이면 건너뛰지 않고 실패한다 (CI 는 이걸 켠다: 조용히 빠지는 것을 막는다).
"""
import os
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from fieldbus import codec, secoc  # noqa: E402
from fieldbus.zone import FieldZone  # noqa: E402

CHANNEL = os.environ.get("FIELDBUS_VCAN", "vcan0")
REQUIRE = os.environ.get("REQUIRE_VCAN") == "1"
KEY = b"k" * 16


def _open():
    try:
        import can
        from fieldbus.bus_socketcan import SocketCanBus
        return can, SocketCanBus(CHANNEL)
    except Exception as e:                                  # noqa: BLE001 - 어떤 이유든 소켓을 못 열면
        if REQUIRE:
            pytest.fail(f"REQUIRE_VCAN=1 인데 {CHANNEL} 을 열 수 없다: {e!r}")
        pytest.skip(f"{CHANNEL} 을 열 수 없다 (리눅스 vcan 필요): {e!r}")


@pytest.fixture
def env():
    can, bus = _open()
    probe = can.Bus(interface="socketcan", channel=CHANNEL, fd=True)         # candump 역할: 같은 버스를 엿보는 외부 프로세스 대용
    while probe.recv(0) is not None:                                           # 이전 시험의 잔여 프레임 비우기
        pass
    yield can, bus, probe
    probe.shutdown()
    bus.close()


def _drain(probe):
    out = []
    while (m := probe.recv(0)) is not None:
        out.append(m)
    return out


def test_ecu_frames_appear_on_the_real_socket_with_nominal_ids_and_lengths(env):
    can, bus, probe = env
    z = FieldZone(bus=bus, ids=True, tel_every_ms=0)
    z.tick(2.0)
    got = _drain(probe)
    ids = {m.arbitration_id for m in got}
    assert {codec.ID_LEVEL, codec.ID_POWER, codec.ID_ACT} <= ids
    lv = [m for m in got if m.arbitration_id == codec.ID_LEVEL]
    assert len(lv) >= 19 and all(len(m.data) == 6 for m in lv)                 # 100ms 주기, 페이로드 6바이트
    assert codec.dec_level(bytes(lv[-1].data))["level_m"] == pytest.approx(z.plant.clear_level, abs=0.05)
    assert z.ids.alerts == []


def test_authenticated_frames_carry_counter_and_mac_on_the_wire(env):
    can, bus, probe = env
    z = FieldZone(bus=bus, key=KEY, ids=True, tel_every_ms=0)
    z.tick(2.0)
    lv = [m for m in _drain(probe) if m.arbitration_id == codec.ID_LEVEL]
    assert lv and all(len(m.data) == 6 + secoc.TAIL for m in lv)                # 12바이트 = CAN FD 프레임
    assert all(m.is_fd for m in lv) and all(secoc.mac_ok(KEY, codec.ID_LEVEL, bytes(m.data)) for m in lv)
    assert z.ids.alerts == [] and z.gateway.rejected == 0


def test_external_forged_level_frame_is_detected_without_auth(env):
    can, bus, probe = env
    z = FieldZone(bus=bus, ids=True, tel_every_ms=0)
    z.tick(2.0)
    forged = can.Message(arbitration_id=codec.ID_LEVEL, is_extended_id=False, is_fd=True, data=codec.enc_level(5.5, 104.0, 3.2))
    probe.send(forged)                                                         # 다른 소켓(= 외부 프로세스)에서 주입
    z.tick(0.05)
    assert "CAN_PERIOD_ANOMALY" in {a["type"] for a in z.ids.alerts}


def test_external_forged_frame_is_rejected_and_detected_with_auth(env):
    can, bus, probe = env
    z = FieldZone(bus=bus, key=KEY, ids=True, tel_every_ms=0)
    z.tick(2.0)
    bad = codec.enc_level(5.5, 104.0, 3.2) + b"\x00\x01" + b"\x00" * secoc.MAC_LEN
    probe.send(can.Message(arbitration_id=codec.ID_LEVEL, is_extended_id=False, is_fd=True, data=bad))
    z.tick(0.05)
    assert "CAN_AUTH_FAIL" in {a["type"] for a in z.ids.alerts}
    assert z.gateway.rejected >= 1 and z.gateway.values[codec.ID_LEVEL]["level_m"] == pytest.approx(z.plant.clear_level, abs=0.05)


def test_external_replay_is_detected_with_auth(env):
    can, bus, probe = env
    z = FieldZone(bus=bus, key=KEY, ids=True, tel_every_ms=0)
    z.tick(1.0)
    first = [m for m in _drain(probe) if m.arbitration_id == codec.ID_LEVEL][0]
    z.tick(1.0)
    probe.send(can.Message(arbitration_id=first.arbitration_id, is_extended_id=False, is_fd=True, data=bytes(first.data)))   # 1초 전의 진짜 프레임
    z.tick(0.05)
    assert "CAN_REPLAY" in {a["type"] for a in z.ids.alerts}


def test_unknown_id_flood_and_extended_id_from_outside_are_detected(env):
    can, bus, probe = env
    z = FieldZone(bus=bus, ids=True, tel_every_ms=0)
    z.tick(1.0)
    probe.send(can.Message(arbitration_id=0x7DF, is_extended_id=False, data=b"\x02\x01\x00"))
    z.tick(0.05)
    assert "CAN_ID_UNKNOWN" in {a["type"] for a in z.ids.alerts}
    z.tick(1.2)                                                                                     # 알림 제한(종류당 1초, 시뮬레이션 시간)이 풀리게 한다
    n = len(z.ids.alerts)
    probe.send(can.Message(arbitration_id=0x18DAF110, is_extended_id=True, data=b"\x00"))          # 29비트: 11비트로 잘라 알려진 ID 와 겹치지 않는다
    z.tick(0.05)
    assert bus.ext_folded == 1 and len(z.ids.alerts) == n + 1 and z.ids.alerts[-1]["type"] == "CAN_ID_UNKNOWN"
    z.tick(1.2)
    for _ in range(150):
        probe.send(can.Message(arbitration_id=0x010, is_extended_id=False, data=b"\x00" * 8))
    z.tick(0.05)
    assert "CAN_FLOOD" in {a["type"] for a in z.ids.alerts}


def test_external_forged_command_is_obeyed_without_auth_and_refused_with_auth(env):
    can, bus, probe = env
    z = FieldZone(bus=bus, tel_every_ms=0)
    z.tick(1.0)
    probe.send(can.Message(arbitration_id=codec.ID_CMD, is_extended_id=False, is_fd=True, data=codec.enc_onoff(True, True)))
    z.tick(0.05)
    assert z.actuator.valve and z.actuator.pump                                  # 인증 없음: 외부 위조 명령을 따른다 (알려진 한계)
    _drain(probe)
    z2 = FieldZone(bus=bus, key=KEY, tel_every_ms=0)
    z2.tick(1.0)
    probe.send(can.Message(arbitration_id=codec.ID_CMD, is_extended_id=False, is_fd=True, data=codec.enc_onoff(True, True) + b"\x00\x01" + b"\x00" * secoc.MAC_LEN))
    z2.tick(0.05)
    assert not z2.actuator.valve and z2.actuator.rejected >= 1


def test_realtime_mode_paces_simulation_time_to_wall_clock(env):
    can, bus, probe = env
    z = FieldZone(bus=bus, tel_every_ms=0, realtime=True)
    t0 = time.monotonic()
    z.tick(0.5)
    assert 0.45 <= time.monotonic() - t0 <= 1.5
