"""CAN 공격 주입 시나리오 (시뮬레이션). 공격자 = 버스에 연결된 다른 노드(털린 ECU 또는 끼워 넣은 장치)이고 프레임을 마음대로 보낸다.

  spoof_level     센서 ECU 인 척 거짓 수위 프레임을 정상 주기 사이에 끼워 넣는다 (T0856 보고 메시지 위조)
  spoof_valve     게이트웨이 인 척 밸브 · 펌프 명령을 보낸다                      (T0855 비인가 명령)
  replay_level    예전 정상 프레임을 녹화했다가 나중에 다시 보낸다                (T0830 중간자/재전송)
  flood           모르는 ID 로 프레임을 쏟아 낸다                                  (T0814 서비스 거부)
  unknown_id      목록에 없는 ID 의 프레임을 보낸다                                (T0855)
  -- 2026-12-13 추가 (안전 로직 · 물질수지 검사를 켠 구역에서 돈다) --
  busoff          센서 ECU 의 프레임 비트를 계속 깨서 버스오프로 떨어뜨린다       (T0814 서비스 거부)
  busoff_masquerade  버스오프 뒤 센서 ECU 자리에 들어가 마지막 진짜 값에서 시작해 수위를 천천히 낮춘다 (T0856 보고 위조 + T0814)
  drift_insider   털린 센서 ECU 가 자기 키로 서명한 채 수위를 천천히 낮춘다       (T0856, 인증이 못 막는 경우)
  insider_cmd     털린 ECU 가 밸브 · 펌프 명령을 만든다 (공유키 vs ECU 별 키 비교)  (T0855)
공격자는 MAC 키를 모른다고 가정한다 (`key_known=True` 로 켜면 키를 가진 내부자 - 인증의 한계 시험용).
keying="per_ecu" 면 ECU 별 키(fieldbus/keys.py), 내부자는 compromised 로 고른 ECU 가 가진 키만 쓴다.
run(name, auth) -> 경보 종류, 거짓 값이 게이트웨이에 들어갔는지, 거짓 명령이 실행됐는지.
"""
from __future__ import annotations

import os

from . import codec, keys, secoc
from .bus import Frame
from .zone import FieldZone

KEY = os.environ.get("FIELDBUS_DEMO_KEY", "demo-key-not-secret").encode()       # 시연용. 운영 키가 아니다
ATTACKER = "attacker"
SCENARIOS = ("spoof_level", "spoof_valve", "replay_level", "flood", "unknown_id")
CHAIN = ("busoff", "busoff_masquerade", "drift_insider", "insider_cmd")      # 안전 로직 · 물질수지를 켠 구역
DRIFT_M_S = 0.01                                                                 # 천천히 낮추기: 안전 로직 변화율 한계(0.05)의 1/5
CHAIN_S = 120.0                                                                  # 체인 공격 지속 시간
FAKE_LEVEL_M = 5.5                                                               # 거짓 수위 (실제 정수지는 약 3.6 m)


def _forge(z: FieldZone, can_id: int, data: bytes, key_known: bool, snd: secoc.Sender | None) -> bytes:
    if key_known and snd:
        return snd.sign(can_id, data)
    if z.key:                                       # 형식만 흉내 낸 꼬리표 (MAC 을 모르니 틀린다)
        return data + b"\x00\x01" + b"\x00" * secoc.MAC_LEN
    return data


def _is_fake(z: FieldZone) -> bool:
    return abs(z.gateway.values.get(codec.ID_LEVEL, {}).get("level_m", 0) - FAKE_LEVEL_M) < 0.01


def run(name: str, auth: bool, key_known: bool = False, keying: str = "shared", compromised: str = "sensor_ecu") -> dict:
    if name in CHAIN:
        return run_chain(name, auth, keying, compromised)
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


class _DriftingPlant:
    """털린 센서 ECU: 진짜 정수장 값을 읽되 수위(LT-801)만 시간에 따라 천천히 빼서 보낸다.
    consistent=True 면 물질수지가 맞도록 송수 유량(FT-1001)도 함께 올린다 (물리를 아는 공격자 - 물질수지 검사의 한계 시험용)."""

    def __init__(self, plant, zone, start_ms: int, rate_m_s: float, consistent: bool = False):
        self._p, self._z, self._t0, self._r, self._c = plant, zone, start_ms, rate_m_s, consistent

    def __getattr__(self, k):
        return getattr(self._p, k)

    def sensors(self, noise: bool = True) -> dict:
        s = dict(self._p.sensors(noise=noise))
        s["LT-801"] = s["LT-801"] - self._r * max(0, self._z.now_ms - self._t0) / 1000
        if self._c and self._z.now_ms > self._t0:
            from .mass_balance import AREA_M2
            s["FT-1001"] = s["FT-1001"] + self._r * 3600 * AREA_M2      # 수위가 r m/s 로 내려가려면 이만큼 더 나가야 한다
        return s


def _key_for(keying: str):
    return keys.Keyring(KEY) if keying == "per_ecu" else KEY


def run_chain(name: str, auth: bool, keying: str = "shared", compromised: str = "sensor_ecu") -> dict:
    """버스오프 · 사칭 · 천천히 위조 · 내부자 명령. 안전 로직(액추에이터)과 물질수지(게이트웨이)를 켠 구역에서 돈다."""
    key = _key_for(keying) if auth else None
    z = FieldZone(key=key, ids=True, safety=True, mass_balance=True, tel_every_ms=0)
    reports: list[tuple[str, str]] = []
    z.gateway.report = lambda t, d: reports.append((t, d))
    z.tick(5.0)                                       # 정상 운전
    base_alerts = len(z.ids.alerts)
    base_reports = len(reports)
    start = z.now_ms
    sensor_ids = (codec.ID_LEVEL, codec.ID_POWER)
    obeyed = False
    if name in ("busoff", "busoff_masquerade"):
        # 공격 장치는 센서 ECU 가 보내는 순간 같은 ID 로 비트를 덮어 쓴다 (모델에서는 src 로 구분 - 실제 공격은 ID 와 타이밍으로 맞춘다)
        z.bus.jam(lambda f: f.src == z.sensor.name and f.can_id in sensor_ids)
    if name == "busoff":
        z.tick(CHAIN_S)
    elif name == "busoff_masquerade":
        z.tick(0.2)                                   # 버스오프 확인
        lv0 = z.gateway.values[codec.ID_LEVEL]["level_m"]
        fl0 = z.gateway.values[codec.ID_LEVEL]["flow_m3h"]
        pr0 = z.gateway.values[codec.ID_LEVEL]["pressure_bar"]
        pw0 = z.gateway.values[codec.ID_POWER]
        snd = secoc.Sender(b"attacker-guess!!") if key is not None else None         # 끼워 넣은 장치는 키가 없다 - 형식은 맞지만 MAC 이 틀린다
        end = z.now_ms + int(CHAIN_S * 1000)
        next_pw = z.now_ms
        while z.now_ms < end:
            fake = lv0 - DRIFT_M_S * (z.now_ms - start) / 1000
            d = codec.enc_level(fake, fl0, pr0)
            z.bus.send(Frame(codec.ID_LEVEL, snd.sign(codec.ID_LEVEL, d) if snd else d, z.now_ms, ATTACKER))
            if z.now_ms >= next_pw:                   # 전력 프레임도 사칭 (끊기면 안전 로직이 '센서 끊김'으로 멈추므로)
                next_pw = z.now_ms + 200
                p = codec.enc_power(pw0["volts"], pw0["amps"], pw0["watts"])
                z.bus.send(Frame(codec.ID_POWER, snd.sign(codec.ID_POWER, p) if snd else p, z.now_ms, ATTACKER))
            z.tick(0.1)
    elif name == "drift_insider":
        z.sensor.plant = _DriftingPlant(z.plant, z, start, DRIFT_M_S)
        z.tick(CHAIN_S)
    elif name == "insider_cmd":
        if compromised != "sensor_ecu":
            raise ValueError("insider_cmd 는 센서 ECU 내부자만 본다 (액추에이터는 명령을 받는 쪽이라 자기에게 보내는 프레임을 받지 않는다 - 키 보유 한계는 keys.can_sign 시험)")
        # 털린 ECU 가 가진 키로 '밸브 열고 펌프 켜' 명령을 만든다. ECU 별 키에서 명령 ID 의 주인 키가 없으면 자기 키로 서명할 수밖에 없다
        if key is None:
            k = None
        elif isinstance(key, keys.Keyring):
            held = key.held_by(compromised)
            k = held.get(keys.OWNER[codec.ID_CMD], key.ecu_key(compromised))
        else:
            k = key
        d = codec.enc_onoff(True, True)
        frame = secoc.sign(k, codec.ID_CMD, d, z.gateway.tx.ctr.get(codec.ID_CMD, 0) + 1) if k else d
        z.actuator.valve = False
        z.bus.send(Frame(codec.ID_CMD, frame, z.now_ms, compromised))
        obeyed = z.actuator.valve and z.actuator.pump
        z.tick(0.5)
    real = z.plant.clear_level
    seen = z.gateway.values.get(codec.ID_LEVEL, {}).get("level_m")
    fresh = z.now_ms - z.gateway.seen_at.get(codec.ID_LEVEL, -10**9) <= 2000
    return {
        "scenario": name, "auth": auth, "keying": keying if auth else "none",
        "compromised": compromised if name in ("drift_insider", "insider_cmd") else None,
        "alerts": sorted({a["type"] for a in z.ids.alerts[base_alerts:]}),
        "field_reports": sorted({t for t, _ in reports[base_reports:]} - {"FIELD_TEL"}),
        "victim_bus_off": any(n == z.sensor.name for n, _ in z.bus.bus_off_events),
        "gateway_polluted": bool(fresh and seen is not None and abs(seen - real) > 0.1),
        "gateway_level_m": seen, "real_level_m": round(real, 3),
        "actuator_obeyed": obeyed,
        "pump_allowed": z.actuator.pump_allowed,
        "safety_reasons": z.safety.evaluate(z.now_ms)["reasons"],
        "mass_balance_alerts": len(z.mass.alerts),
        "gateway_rejected": z.gateway.rejected, "actuator_rejected": z.actuator.rejected,
    }


if __name__ == "__main__":
    import json
    for n in SCENARIOS + CHAIN:
        for auth in (False, True):
            print(json.dumps(run(n, auth), ensure_ascii=False))
    for n in ("drift_insider", "insider_cmd"):
        print(json.dumps(run(n, True, keying="per_ecu"), ensure_ascii=False))
