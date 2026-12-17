"""필드 게이트웨이 - 버스의 프레임을 받아 최신 값을 모으고, 주기마다 서버 사건(FIELD_TEL)으로 보고한다.

필드 구역에서 상위(OT/IT)로 나가는 유일한 길이다. 서버는 사건 종류를 제한하지 않으므로 서버 수정 없이 기존 경로(RTU 에뮬레이터 -> 서버)에 실린다.
보낼 때는 detail 31자 제한(RTU 사건 형식)에 맞춘다.
"""
from __future__ import annotations

from . import codec, keys
from .bus import Frame, VirtualBus

TEL_EVERY_MS = 30000
STALE_MS = 2000                       # 이보다 오래된 값은 보고에 '-' 로 낸다 (낡은 값을 조용히 쓰지 않는다)


class FieldGateway:
    name = "gateway"

    def __init__(self, bus: VirtualBus, report=None, tel_every_ms: int = TEL_EVERY_MS, key=None, keepalive_ms: int = 0):
        self.bus = bus
        self.keepalive_ms = keepalive_ms                 # >0 이면 이 주기로 '운전 허용' 명령을 보낸다 (액추에이터 와치독 갱신)
        self._next_keepalive = 0
        self.rx = keys.receiver(key, self.name)          # key = 공유키 bytes 또는 keys.Keyring (ECU 별 키)
        self.tx = keys.sender(key, self.name)
        self.rejected = 0                                # 인증 실패로 버린 프레임 수
        self.observers = []                              # 값이 갱신될 때마다 observer(can_id, t_ms) 를 부른다 (수동 검사기용)
        self.report = report or (lambda etype, detail: None)
        self.tel_every_ms = tel_every_ms
        self.values: dict = {}
        self.seen_at: dict[int, int] = {}
        self._next_tel = 0
        bus.attach(self)

    def on_frame(self, frame: Frame) -> None:
        data = frame.data
        if self.rx and frame.can_id in (codec.ID_LEVEL, codec.ID_POWER, codec.ID_ACT):
            data, _why = self.rx.verify(frame.can_id, frame.data)
            if data is None:                             # 위조 · 재전송은 값에 반영하지 않는다 (낡아 가면 '-' 로 보고된다)
                self.rejected += 1
                return
        dec = {codec.ID_LEVEL: codec.dec_level, codec.ID_POWER: codec.dec_power, codec.ID_ACT: codec.dec_onoff}.get(frame.can_id)
        if dec and len(data) >= 2:
            self.values[frame.can_id] = dec(data)
            self.seen_at[frame.can_id] = frame.t_ms
            for ob in self.observers:
                ob(frame.can_id, frame.t_ms)

    def command(self, valve: bool, pump: bool, now_ms: int) -> None:
        d = codec.enc_onoff(valve, pump)
        self.bus.send(Frame(codec.ID_CMD, self.tx.sign(codec.ID_CMD, d) if self.tx else d, now_ms, self.name))

    def _fresh(self, can_id: int, now_ms: int):
        return self.values.get(can_id) if now_ms - self.seen_at.get(can_id, -10**9) <= STALE_MS else None

    def telemetry(self, now_ms: int) -> str:
        lv, pw = self._fresh(codec.ID_LEVEL, now_ms), self._fresh(codec.ID_POWER, now_ms)
        return (f"L{lv['level_m']:.2f} " if lv else "L- ") + (f"I{pw['amps']:.1f}" if pw else "I-")

    def tick(self, now_ms: int) -> None:
        if self.keepalive_ms > 0 and now_ms >= self._next_keepalive:
            self._next_keepalive = now_ms + self.keepalive_ms
            self.command(False, True, now_ms)
        if now_ms >= self._next_tel and self.tel_every_ms > 0:
            self._next_tel = now_ms + self.tel_every_ms
            self.report("FIELD_TEL", self.telemetry(now_ms)[:31])
