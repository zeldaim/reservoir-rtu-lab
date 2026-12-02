"""CAN 공격 주입 시나리오 (시뮬레이션). 공격자 = 버스에 연결된 다른 노드(털린 ECU 또는 끼워 넣은 장치)이고 프레임을 마음대로 보낸다.

  spoof_level     센서 ECU 인 척 거짓 수위 프레임을 정상 주기 사이에 끼워 넣는다 (T0856 보고 메시지 위조)
  spoof_valve     게이트웨이 인 척 밸브 · 펌프 명령을 보낸다                      (T0855 비인가 명령)
  replay_level    예전 정상 프레임을 녹화했다가 나중에 다시 보낸다                (T0830 중간자/재전송)
  flood           모르는 ID 로 프레임을 쏟아 낸다                                  (T0814 서비스 거부)
  unknown_id      목록에 없는 ID 의 프레임을 보낸다                                (T0855)
공격자는 MAC 키를 모른다고 가정한다 (`key_known=True` 로 켜면 키를 가진 내부자 - 인증의 한계 시험용).
run(name, auth) -> 경보 종류, 거짓 값이 게이트웨이에 들어갔는지, 거짓 명령이 실행됐는지.
"""
from __future__ import annotations

import os

from . import codec, secoc
from .bus import Frame
from .zone import FieldZone

KEY = os.environ.get("FIELDBUS_DEMO_KEY", "demo-key-not-secret").encode()       # 시연용. 운영 키가 아니다
ATTACKER = "attacker"
SCENARIOS = ("spoof_level", "spoof_valve", "replay_level", "flood", "unknown_id")
FAKE_LEVEL_M = 5.5                                                               # 거짓 수위 (실제 정수지는 약 3.6 m)


def _forge(z: FieldZone, can_id: int, data: bytes, key_known: bool, snd: secoc.Sender | None) -> bytes:
    if key_known and snd:
        return snd.sign(can_id, data)
    if z.key:                                       # 형식만 흉내 낸 꼬리표 (MAC 을 모르니 틀린다)
        return data + b"\x00\x01" + b"\x00" * secoc.MAC_LEN
    return data


def _is_fake(z: FieldZone) -> bool:
    return abs(z.gateway.values.get(codec.ID_LEVEL, {}).get("level_m", 0) - FAKE_LEVEL_M) < 0.01


def run(name: str, auth: bool, key_known: bool = False) -> dict:
    if name not in SCENARIOS:
        raise ValueError(name)
    z = FieldZone(key=KEY if auth else None, ids=True, tel_every_ms=0)
    z.tick(3.0)                                      # 정상 운전
    base_alerts = len(z.ids.alerts)
    recorded = [f for f in z.bus.log if f.can_id == codec.ID_LEVEL][:3]
    snd = secoc.Sender(KEY)
    if z.sensor.tx:                                  # 키를 가진 내부자는 카운터도 안다
        snd.ctr[codec.ID_LEVEL] = z.sensor.tx.ctr[codec.ID_LEVEL] + 1
    z.tick(1.0)
    polluted = False
    fake = codec.enc_level(FAKE_LEVEL_M, 104.0, 3.2)
    if name == "spoof_level":
        for _ in range(10):
            if z.sensor.tx:                          # 내부자는 센서의 현재 카운터를 보고 한 칸 앞서 간다
                snd.ctr[codec.ID_LEVEL] = z.sensor.tx.ctr[codec.ID_LEVEL]
            z.bus.send(Frame(codec.ID_LEVEL, _forge(z, codec.ID_LEVEL, fake, key_known, snd), z.now_ms, ATTACKER))
            polluted = polluted or _is_fake(z)                      # 정상 프레임이 곧 덮어쓰므로 주입 직후에 본다
            z.tick(0.05)
    elif name == "spoof_valve":
        z.bus.send(Frame(codec.ID_CMD, _forge(z, codec.ID_CMD, codec.enc_onoff(True, True), key_known, snd), z.now_ms, ATTACKER))
    elif name == "replay_level":
        for f in recorded:                           # 4초 전의 진짜 프레임(MAC 도 진짜)을 그대로 다시 보냄
            z.bus.send(Frame(f.can_id, f.data, z.now_ms, ATTACKER))
            z.tick(0.05)
    elif name == "flood":
        for _ in range(300):
            z.bus.send(Frame(0x010, b"\x00" * 8, z.now_ms, ATTACKER))
    elif name == "unknown_id":
        z.bus.send(Frame(0x7DF, b"\x02\x01\x00", z.now_ms, ATTACKER))
    z.tick(0.5)
    return {
        "scenario": name, "auth": auth, "key_known": key_known,
        "alerts": sorted({a["type"] for a in z.ids.alerts[base_alerts:]}),
        "baseline_alerts": base_alerts,
        "gateway_polluted": polluted,
        "actuator_obeyed": z.actuator.valve and z.actuator.pump,
        "gateway_rejected": z.gateway.rejected, "actuator_rejected": z.actuator.rejected,
    }


if __name__ == "__main__":
    import json
    for n in SCENARIOS:
        for auth in (False, True):
            print(json.dumps(run(n, auth), ensure_ascii=False))
