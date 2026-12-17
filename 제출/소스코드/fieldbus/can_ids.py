"""CAN-IDS (기준 구현, Python) - 버스를 엿보는 수동 탭. 제어 경로 밖에 있어서 IDS 가 죽어도 제어는 계속된다.

규칙 (이름은 rules/catalog.json sensor_events 와 같다):
  CAN_ID_UNKNOWN      허용 목록에 없는 CAN ID
  CAN_PERIOD_ANOMALY  주기 프레임이 기대 주기의 절반보다 빨리 오거나(끼어든 프레임), 기대 주기의 3배 넘게 안 옴(막힘 · 침묵)
  CAN_FLOOD           1초에 허용량보다 많은 프레임 (서비스 거부)
  CAN_AUTH_FAIL       MAC 이 틀린 프레임 (위조)         - 키가 있을 때만
  CAN_REPLAY          MAC 은 맞는데 카운터가 새롭지 않은 프레임 (재전송) - 키가 있을 때만
  CAN_BUS_ERROR       1초에 같은 ID 의 오류 프레임이 ERROR_BURST 개 이상 (버스오프 공격: 남의 프레임 비트를 깨서 그 ECU 를 버스에서 떨어뜨림)
한계: 키가 없으면 값이 위조돼도 주기만 맞으면 못 잡는다 (주기 규칙은 '끼어든' 프레임만 본다). IDS 가 MAC 키를 가지므로 IDS 가 털리면 키가 샌다.
프레임 수준 모델이라 실제 버스의 비트 타이밍은 보지 않는다. 오류 프레임은 bus.py 의 오류 격리 모델이 만든 것만 본다 (실제 버스의 잡음 오류율은 재 보지 않았다).
키는 공유키(bytes) 또는 ECU 별 키(keys.Keyring) - ECU 별이면 ID 의 주인 키로 검증한다.
알림은 종류마다 1초에 한 번만 낸다 (알림 폭주 방지) - 막힌 알림 수는 suppressed 에 센다.
"""
from __future__ import annotations

import json

from . import codec, keys, secoc
from .bus import Frame, VirtualBus

KNOWN = {codec.ID_LEVEL: 100, codec.ID_POWER: 200, codec.ID_ACT: 500, codec.ID_CMD: None}    # ID -> 기대 주기(ms), None = 비주기(명령)
FLOOD_PER_S = 100                                  # 정상 약 17 프레임/s
ALERT_EVERY_MS = 1000
SILENT_FACTOR = 3.0
ERROR_BURST = 8                                    # 정상 시뮬레이션의 오류 프레임은 0. 실제 버스는 잡음으로 드물게 난다 - 같은 ID 1초 8개면 TEC 64(오류 수동의 절반)
FAST_FACTOR = 0.5


class CanIds:
    def __init__(self, bus: VirtualBus, key=None, report=None, log_path=None):
        self.key = key
        self.report = report or (lambda t, d: None)
        self.log_path = log_path
        self.alerts: list[dict] = []
        self.suppressed = 0
        self.last_seen: dict[int, int] = {}
        self.counters: dict[int, int] = {}
        self.window: list[int] = []
        self.err_window: dict[int, list[int]] = {}
        self._last_alert: dict[str, int] = {}
        bus.tap(self.on_frame)

    def _alert(self, kind: str, detail: str, now_ms: int) -> None:
        if now_ms - self._last_alert.get(kind, -10**9) < ALERT_EVERY_MS:
            self.suppressed += 1
            return
        self._last_alert[kind] = now_ms
        a = {"type": kind, "detail": detail[:31], "t_ms": now_ms}
        self.alerts.append(a)
        self.report(kind, a["detail"])
        if self.log_path:                              # Wazuh 가 읽는 JSON 한 줄 (tools/gen_wazuh_rules.py 의 can-ids 센서 룰)
            with open(self.log_path, "a", encoding="utf-8") as f:
                f.write(json.dumps({"ts": now_ms / 1000, "source": "can-ids", "type": kind, "detail": a["detail"]}, ensure_ascii=False) + "\n")

    def on_frame(self, f: Frame) -> None:
        now = f.t_ms
        if f.error:                                   # 오류 프레임: 데이터가 없다 - 오류 집중만 본다
            w = [t for t in self.err_window.get(f.can_id, []) if now - t < 1000] + [now]
            self.err_window[f.can_id] = w
            if len(w) >= ERROR_BURST:
                self._alert("CAN_BUS_ERROR", f"id {f.can_id:#x} err {len(w)}/s", now)
            return
        self.window = [t for t in self.window if now - t < 1000] + [now]
        if len(self.window) > FLOOD_PER_S:
            self._alert("CAN_FLOOD", f"{len(self.window)} frames/s", now)
        if f.can_id not in KNOWN:
            self._alert("CAN_ID_UNKNOWN", f"id {f.can_id:#x}", now)
            return
        k = keys.mac_key(self.key, f.can_id)
        if k:
            if not secoc.mac_ok(k, f.can_id, f.data):
                self._alert("CAN_AUTH_FAIL", f"id {f.can_id:#x} bad mac", now)
                return                                # 위조 프레임은 주기 기준을 더럽히지 않는다
            ctr = secoc.split(f.data)[1]
            last = self.counters.get(f.can_id)
            if last is not None and not (0 < ((ctr - last) & 0xFFFF) <= secoc.MAX_JUMP):
                self._alert("CAN_REPLAY", f"id {f.can_id:#x} ctr {ctr}", now)
                return
            self.counters[f.can_id] = ctr
        period = KNOWN[f.can_id]
        if period:
            prev = self.last_seen.get(f.can_id)
            if prev is not None and now - prev < period * FAST_FACTOR:
                self._alert("CAN_PERIOD_ANOMALY", f"id {f.can_id:#x} gap {now - prev}ms", now)
            self.last_seen[f.can_id] = now

    def tick(self, now_ms: int) -> None:
        """침묵 검사: 주기 프레임이 기대 주기의 3배 넘게 안 왔다."""
        for cid, period in KNOWN.items():
            seen = self.last_seen.get(cid)
            if period and seen is not None and now_ms - seen > period * SILENT_FACTOR:
                self._alert("CAN_PERIOD_ANOMALY", f"id {cid:#x} silent {now_ms - seen}ms", now_ms)
