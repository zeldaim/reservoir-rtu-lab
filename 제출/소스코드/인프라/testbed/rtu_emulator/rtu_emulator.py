#!/usr/bin/env python3
"""RTU 에뮬레이터 (Virtual OT 모드) - 실제 네트워크에서 Modbus TCP 를 말하는 가상 현장 장치.

  Simulation 모드  Wokwi 의 ESP32 펌웨어(firmware/rtu_py)  - 보존. 장치 로직과 하드웨어를 시험한다.
  Virtual OT 모드  이 에뮬레이터                           - 같은 판단 로직(logic.py)을 PC 에서 돌리고, 실제 TCP 로 Modbus 를 서비스한다.

  판단 로직은 펌웨어와 **같은 파일**(firmware/rtu_py/logic.py)이다. 여기서 새로 만든 것은 (1) 탱크 물리 모델,
  (2) Modbus TCP 서버(레지스터 지도), (3) 서버 보고 · 안전 모드 수신뿐이다.

레지스터 지도 (단위 번호 1, 주소 0부터):
  입력 레지스터 FC04  0 수위 cm · 1 모터 온도 ×10 · 2 상태 비트(1=수동 · 2=인터록 · 4=센서 의심 · 8=안전 모드 · 16=통신 단절 독립 운전)
                      3 유입 유량 ×10 (0.1 L/s) · 4 유출 유량 ×10 (밸브 + 수요). 2026-12-08 물리 모델 physics.py
  코일 FC01/05/15     0 밸브 · 1 펌프 · 2 수동 모드   (자동일 때는 실제 상태를 보여 주고, 수동 모드에서는 명령이다)
  홀딩 레지스터 FC03/06/16  0 수위 상한(밸브 열고 펌프 끔) · 1 수위 하한(펌프 켬) - 설정값. 범위 밖 값은 거부하고 되돌린다
의도적 취약점 (공격 시나리오용): Modbus 에는 인증이 없어서, 닿기만 하면 누구나 수동 모드 · 밸브 · 펌프 · 설정값을 바꿀 수 있다.
  RTU 자신의 방어는 두 가지: ① 서버가 내린 안전 모드면 쓰기를 거부하고 자동 모드 · 기본 설정값으로 복귀 (3.11 한계를 장치 쪽에서 해결)
                         ② **로컬 인터록은 Modbus 로 바꿀 수 없다** - 모터 과열 · 넘침(HH) · 센서 위조 래치는 수동 모드에서도 펌프를 끈다.
통신 방어(방화벽 · 허용 목록)는 RTU 밖에 있다 - 이 에뮬레이터는 일부러 "방어 없는 현장 장치" 역할이다.
"""
from __future__ import annotations

import argparse
import asyncio
import os
import queue
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "firmware" / "rtu_py"))
sys.path.insert(0, str(ROOT / "modbus"))

import config as FWC  # noqa: E402  (펌웨어 설정 - 같은 값)
import logic  # noqa: E402  (펌웨어 판단 로직 - 같은 파일)
from pymodbus.datastore import ModbusSequentialDataBlock, ModbusServerContext, ModbusSlaveContext  # noqa: E402

import gateway as gw_mod  # noqa: E402  (Modbus 서버 · 보고 전송 재사용)

sys.path.insert(0, str(Path(__file__).resolve().parent))
import physics  # noqa: E402  (탱크 물질수지)

SP_MIN, SP_MAX = 20, 195                 # 설정값 허용 범위 (cm) - 밖이면 RTU 가 거부한다
MB_RX_MIN_S = 2.0                        # 쓰기 수신 보고 간격 (출발지별)
STATE_EVERY_MS = 30000                   # 판단 상태(CONTROL) 보고 주기 (시뮬레이션 시간). 서버가 RTU 상태를 알아야 SCADA 값과 비교할 수 있다
DEFAULT_SP = (FWC.LEVEL_HIGH, FWC.LEVEL_LOW)
FAULTS = ("level_stuck", "level_replay")  # 주입할 수 있는 센서 고장 · 위조. 파일 RTU_FAULT_FILE 에 이름을 쓰면 켜진다
#   level_stuck   센서 값이 멈춤 (장애 F1)
#   level_replay  직전 30초의 센서 값을 앞뒤로 되감아 재생 (위조 C1) - 정상 범위 안에서 움직이고 급변도 없어서 임계치 · 급변 규칙을 피한다
REPLAY_TICKS = 150                        # 30초 (0.2초 걸음)
HB_TIMEOUT_S = float(os.environ.get("HB_TIMEOUT_S", "10"))      # 서버 heartbeat(안전 모드 조회 성공)가 이만큼 끊기면 통신 단절
COMM_LOSS_POLICY = os.environ.get("COMM_LOSS_POLICY", "safe")   # safe = 독립 안전 제어로 전환 · hold = 마지막 상태 유지 (예전 동작)


class Cfg:
    """펌웨어 설정의 복사본 - 설정값(홀딩 레지스터)이 바뀌면 이 객체가 바뀐다."""


for _k in dir(FWC):
    if _k.isupper():
        setattr(Cfg, _k, getattr(FWC, _k))


class RtuEmulator:
    """물리 모델 + 판단 로직 + 레지스터 동기화. 시간은 tick() 에 넣어 주므로 시험에서 마음대로 돌릴 수 있다."""

    def __init__(self, report=None, level0: float = 120.0, motor0: float = 30.0, cfg=Cfg):
        self.cfg = cfg
        self.report = report or (lambda etype, detail: None)     # 서버로 보낼 사건 (종류, 상세)
        self.level, self.motor = float(level0), float(motor0)
        self.tank = physics.Tank(cfg.TANK_CM, level0)            # level = 참 수위 (탱크 모델)
        self.fault: str | None = None                             # 센서 고장 (None = 정상)
        self.sensed = float(level0)                               # 센서가 보는 수위 - 레지스터와 판단 로직은 이것을 쓴다
        self._recent: list[float] = []                            # 최근 센서 값 (재생 위조가 녹화하는 것)
        self._replay: list[float] = []
        self._replay_i = 0
        self.valve = self.pump = False                            # 실제 액추에이터 상태
        self.manual = False
        self.safe_mode = False
        self.isolated = False                                     # 통신 단절로 독립 안전 제어 중 (S6)
        self.last_writer = "?"
        self.process = logic.Process(self, cfg)
        self.now_ms = 0
        store = ModbusSlaveContext(co=ModbusSequentialDataBlock(0, [0] * 8), ir=ModbusSequentialDataBlock(0, [0] * 8),
                                   di=ModbusSequentialDataBlock(0, [0] * 8), hr=ModbusSequentialDataBlock(0, [0] * 8), zero_mode=True)
        self.context = ModbusServerContext(slaves=store, single=True)
        self.slave = self.context[0]
        self.slave.setValues(3, 0, list(DEFAULT_SP))
        self._last_rx: dict[tuple[str, bool], float] = {}
        self._state_at: int | None = None
        self.field = None                                         # 필드버스 구역(fieldbus.zone.FieldZone) - 연결하면 게이트웨이 역할도 한다

    def attach_field(self, zone) -> None:
        """필드 구역을 붙인다. 구역의 FIELD_TEL 사건이 이 RTU 의 보고 경로로 나간다."""
        self.field = zone
        zone.gateway.report = lambda t, d: self.report(t, d)

    # ── 판단 로직 어댑터(_Fx)가 부르는 것들 ──
    def log(self, etype, detail):
        self.report(etype, detail)

    def valve_cmd(self, want: bool) -> bool:
        return bool(self.slave.getValues(1, 0, 1)[0]) if self.manual else want

    def pump_cmd(self, want: bool) -> bool:
        p = self.process
        w = bool(self.slave.getValues(1, 1, 1)[0]) if self.manual else want
        # 로컬 인터록 · 넘침 보호 · 센서 위조 래치는 수동 모드에서도 이긴다 - Modbus 로는 못 푼다
        # 넘침 보호는 수위 센서와 따로 있는 고수위 스위치(플로트)로 본다 - 그래서 참 수위를 쓴다 (센서가 고장 나도 넘치지 않게)
        return w and not p.interlock and p.suspect is None and self.level < self.cfg.LEVEL_HH

    # ── 레지스터 ↔ 설정 ──
    def _sync_in(self):
        """Modbus 로 들어온 쓰기를 반영한다 (수동 모드 · 설정값)."""
        co = self.slave.getValues(1, 0, 3)
        want_manual = bool(co[2])
        if want_manual != self.manual:
            self.manual = want_manual
            self.report("MODE", f"{'manual' if want_manual else 'auto'} by {self.last_writer}"[:31])
        hr = self.slave.getValues(3, 0, 2)
        for i, (name, cur) in enumerate((("LEVEL_HIGH", self.cfg.LEVEL_HIGH), ("LEVEL_LOW", self.cfg.LEVEL_LOW))):
            v = int(hr[i])
            if v == cur:
                continue
            if SP_MIN <= v <= SP_MAX and (self.cfg.LEVEL_LOW < v if name == "LEVEL_HIGH" else v < self.cfg.LEVEL_HIGH):
                setattr(self.cfg, name, v)
                self.report("CFG_CHANGE", f"{name} {cur}->{v} by {self.last_writer}"[:31])
            else:
                self.slave.setValues(3, i, [cur])                # 범위 밖(또는 상한 ≤ 하한) 값은 거부하고 되돌린다
                self.report("CFG_REJECT", f"{name} {v} by {self.last_writer}"[:31])

    def _sync_out(self):
        p = self.process
        bits = ((1 if self.manual else 0) | (2 if p.interlock else 0) | (4 if p.suspect else 0) | (8 if self.safe_mode else 0)
                | (16 if self.isolated else 0))
        self.slave.setValues(4, 0, [int(round(self.sensed)), int(round(self.motor * 10)), bits,
                                    int(round(self.tank.q_in * 10)), int(round(self.tank.q_out * 10))])
        if not self.manual:                                      # 자동일 때 코일은 실제 상태
            self.slave.setValues(1, 0, [int(self.valve), int(self.pump)])
        self.slave.setValues(1, 2, [int(self.manual)])

    # ── 안전 모드 (서버가 내림) ──
    def set_safe_mode(self, on: bool):
        if on and not self.safe_mode:
            self.manual = False                                  # 자동으로 복귀
            self.slave.setValues(1, 2, [0])
            for i, v in enumerate(DEFAULT_SP):                   # 설정값도 기본으로
                setattr(self.cfg, ("LEVEL_HIGH", "LEVEL_LOW")[i], v)
            self.slave.setValues(3, 0, list(DEFAULT_SP))
            self.report("SAFE_MODE", "on: auto + default setpoints")
        elif not on and self.safe_mode:
            self.report("SAFE_MODE", "off")
        self.safe_mode = on

    def isolate_sensor(self) -> None:
        """서버가 센서를 못 믿는다고 판정(모델 불일치, S1) → 펌웨어의 센서 의심 래치를 건다: 펌프 정지, 조작반 확인(panel_ack)으로만 해제.
        장치 자체 판단과 같은 래치를 쓰므로 Modbus 로는 못 푼다. 이미 걸려 있으면 아무것도 안 한다."""
        self.process._set_suspect("model", "server: model mismatch", self.now_ms)

    def set_comm_lost(self, lost: bool, silent_s: float = 0.0, policy: str | None = None) -> None:
        """서버 heartbeat 가 끊기면(S6) 정책에 따라: safe = 자동 + 기본 설정값 + 원격 쓰기 거부 (중앙이 확인할 수 없는 명령은 받지 않는다),
        hold = 마지막 상태 유지. 돌아오면 독립 운전을 풀고 서버의 안전 모드 판단을 다시 따른다. 끊긴 동안의 사건은 큐에 쌓였다가 복구 뒤 전송된다."""
        policy = policy or COMM_LOSS_POLICY
        if lost and not self.isolated and policy == "safe":
            self.isolated = True
            self.manual = False
            self.slave.setValues(1, 2, [0])
            for i, v in enumerate(DEFAULT_SP):
                setattr(self.cfg, ("LEVEL_HIGH", "LEVEL_LOW")[i], v)
            self.slave.setValues(3, 0, list(DEFAULT_SP))
            self.report("COMM_LOSS", f"hb {silent_s:.0f}s: local safe control"[:31])
        elif not lost and self.isolated:
            self.isolated = False
            self.report("COMM_RESTORED", f"after {silent_s:.0f}s"[:31])

    # ── 한 걸음 ──
    def tick(self, dt_s: float, now_ms: int):
        """물리를 dt_s 만큼 진행하고 판단 로직을 한 번 돌린다."""
        self.now_ms = now_ms
        if self.field is not None:
            self.field.tick(dt_s)
        self._sync_in()
        # 물리 (12-08): 물질수지 physics.py - 펌프 곡선 · 토리첼리 유출 · 하루 주기 수요 (예전: 펌프 +2.0 · 밸브 -1.5 · 소비 -0.2 cm/s 고정)
        self.tank.level = self.level                              # 밖에서 level 을 바꿨으면(시험) 그 값에서 이어 간다
        self.level = self.tank.step(dt_s, self.pump, self.valve)
        if self.fault == "level_replay" and self._replay:          # 위조: 녹화한 값을 앞 → 뒤 → 앞 으로 (끝에서 처음으로 튀지 않게)
            n = len(self._replay)
            k = self._replay_i % (2 * n - 2) if n > 1 else 0
            self.sensed = self._replay[k if k < n else 2 * n - 2 - k]
            self._replay_i += 1
        elif self.fault != "level_stuck":                         # 고장 '수위 고정': 센서 값이 마지막 값에 멈춘다 (참 수위는 계속 변한다)
            self.sensed = self.level
            self._recent = (self._recent + [self.sensed])[-REPLAY_TICKS:]
        self.motor += ((55.0 if self.pump else 25.0) - self.motor) * min(1.0, dt_s / 60.0)     # 1차 지연: 펌프가 돌면 55도 쪽으로, 멈추면 25도 쪽으로 (시정수 60초)
        self.process.step(max(0, self.cfg.TANK_CM - int(self.sensed)), self.motor, now_ms)
        if self._state_at is None or now_ms - self._state_at >= STATE_EVERY_MS:      # 부팅 직후 한 번 + 주기적으로: "로직이 판단한" 밸브 · 펌프 상태
            self._state_at = now_ms                                                    # (수동 명령으로 실제 상태가 달라지면 이것과 어긋난다 = 불일치 탐지의 기준)
            p = self.process
            self.report("CONTROL", f"L{int(self.sensed)} valve {'open' if p.valve_open else 'shut'} pump {'on' if p.pump_on else 'off'}")
        self._sync_out()

    def panel_ack(self) -> None:
        """현장 조작반에서 운전원이 PIN 으로 확인 - 센서 의심 래치를 푼다 (펌웨어 logic.operator_ack 그대로).
        Modbus 로는 부를 수 없다: 원격 공격자가 래치를 풀 수 있으면 래치의 의미가 없다. 테스트베드에서는 RTU 컨테이너 안 파일(RTU_ACK_FILE)."""
        self.process.operator_ack(self.now_ms)

    def set_fault(self, name: str | None) -> None:
        """센서 고장 켜기 · 끄기 (장애 시나리오). 바뀔 때 사건으로 남긴다 - 실제 장치는 고장을 모르므로 이 사건은 시험용 표시다."""
        name = name if name in FAULTS else None
        if name != self.fault:
            self.fault = name
            if name == "level_replay":
                self._replay = list(self._recent)
                self._replay_i = max(len(self._replay) - 1, 0)    # 가장 최근 값에서 시작해 거꾸로 (첫 순간에도 튀지 않게)
            if name is None:
                self.sensed = self.level
            self.report("FAULT_SIM", f"{name or 'cleared'}"[:31])

    def rx(self, ip: str, text: str, ok: bool):
        """Modbus 쓰기 수신 기록 (출발지별 2초에 한 건)."""
        self.last_writer = ip
        now, key = time.monotonic(), (ip, ok)                     # 허용과 거부는 따로 센다 (거부 기록이 허용 기록에 묻히지 않게)
        if now - self._last_rx.get(key, -1e9) >= MB_RX_MIN_S:
            self._last_rx[key] = now
            self.report("MB_RX", f"{text} ip={ip} {'ok' if ok else 'rej'}"[:31])


class _Fx(logic.Effects):
    """Process 가 시키는 일을 RTU 의 실제 액추에이터 상태로 옮기는 어댑터 (수동 모드 · 인터록 보호 포함)."""

    def __init__(self, rtu: RtuEmulator):
        self.rtu = rtu

    def log(self, etype, detail): self.rtu.log(etype, detail)
    def valve(self, is_open): self.rtu.valve = self.rtu.valve_cmd(is_open)
    def pump(self, on): self.rtu.pump = self.rtu.pump_cmd(on)


def make_rtu(**kw) -> RtuEmulator:
    rtu = RtuEmulator(**kw)
    rtu.process = logic.Process(_Fx(rtu), rtu.cfg)               # 판단 로직을 어댑터에 연결
    return rtu


# ── 네트워크: Modbus 서버 · 서버 보고 · 안전 모드 수신 ──
class Service:
    def __init__(self, rtu: RtuEmulator, host: str, port: int, server_url: str | None, secrets: dict, time_scale: float = 1.0):
        self.rtu, self.host, self.port, self.url, self.secrets, self.scale = rtu, host, port, server_url, secrets, time_scale
        self.outq: queue.SimpleQueue = queue.SimpleQueue()
        rtu.report = lambda t, d: self.outq.put({"type": t, "detail": d})
        self.stop = threading.Event()
        self.last_hb = time.monotonic()                          # 서버 heartbeat 마지막 성공 (S6)
        self.lost_since: float | None = None
        self.backlog: list[dict] = []

    def _gate(self, request, peer, cn=None) -> bool:
        """안전 모드면 쓰기를 거부한다. 거부해도 시도는 기록한다."""
        if int(request.function_code) in gw_mod.READ_FCS:
            return False
        ip = peer[0] if isinstance(peer, (tuple, list)) and peer else "unknown"
        ev = gw_mod.describe_request(request, peer)
        text = ev["detail"].split(" ip=")[0] if ev else "write"
        if self.rtu.safe_mode or self.rtu.isolated:             # 서버 안전 모드 · 통신 단절 독립 운전 중에는 원격 쓰기 거부
            self.rtu.rx(ip, text, ok=False)
            return True
        self.rtu.rx(ip, text, ok=True)
        return False

    async def _serve(self):
        srv = gw_mod._Server(self.rtu.context, address=(self.host, self.port), request_tracer=lambda r, p: None)
        srv.gate = self._gate
        await srv.serve_forever()

    def _loop(self):
        last = time.monotonic()
        t0 = last
        fault_file = Path(os.environ.get("RTU_FAULT_FILE", "/tmp/rtu_fault"))
        ack_file = Path(os.environ.get("RTU_ACK_FILE", "/tmp/rtu_ack"))
        while not self.stop.is_set():
            time.sleep(0.2)
            try:                                                  # 장애 주입: 시나리오 실행기가 컨테이너 안 파일에 고장 이름을 쓴다
                self.rtu.set_fault(fault_file.read_text().strip() or None)
            except OSError:
                self.rtu.set_fault(None)
            if ack_file.exists():                                 # 현장 조작반 확인 (한 번 쓰고 지운다)
                ack_file.unlink(missing_ok=True)
                self.rtu.panel_ack()
            now = time.monotonic()
            if self.url:                                          # 통신 단절 판단 (heartbeat 타임아웃) - 실제 시간 기준
                silent = now - self.last_hb
                if silent > HB_TIMEOUT_S:
                    if self.lost_since is None:
                        self.lost_since = self.last_hb
                    self.rtu.set_comm_lost(True, silent)
                elif self.lost_since is not None:                 # 복구: 끊겼던 길이를 남긴다
                    self.rtu.set_comm_lost(False, self.last_hb - self.lost_since)
                    self.lost_since = None
            dt = (now - last) * self.scale
            last = now
            self.rtu.tick(dt, int((now - t0) * 1000 * self.scale))

    def _sender(self):
        while not self.stop.is_set():
            try:
                ev = self.outq.get(timeout=0.2)
            except queue.Empty:
                continue
            if self.url:
                # 통신 단절 동안 실패한 보고는 버리지 않고 쌓아 두었다가(최대 200건) heartbeat 가 돌아오면 순서대로 보낸다 (S6 증거 보존)
                for e in self.flush_backlog() + [ev]:
                    sent = gw_mod.post_with_retry(lambda x: gw_mod.post_event(self.url, self.secrets, x), e, tries=2)
                    if not sent and time.monotonic() - self.last_hb > 2:
                        self.backlog = (self.backlog + [e])[-200:]
            print("보고:", ev["type"], ev["detail"], flush=True)

    def flush_backlog(self) -> list[dict]:
        """heartbeat 가 살아 있으면 쌓인 보고를 꺼내 준다 (보낼 차례)."""
        if not self.backlog or time.monotonic() - self.last_hb > 2:
            return []
        out, self.backlog = self.backlog, []
        return out

    def _safe_poll(self):
        """서버의 안전 모드 (장치 토큰으로 summary 조회) - 1초마다."""
        while not self.stop.is_set():
            try:
                req = urllib.request.Request(f"{self.url}/api/v1/sites/{self.secrets['SITE_ID']}/summary",
                                             headers={"Authorization": f"Bearer {self.secrets['DEVICE_TOKEN']}"})
                import json
                s = json.loads(urllib.request.urlopen(req, timeout=2).read())
                self.rtu.set_safe_mode(bool(s["safe_mode"]))
                if s.get("sensor_isolate"):
                    self.rtu.isolate_sensor()
                self.last_hb = time.monotonic()
            except (urllib.error.URLError, OSError, KeyError, ValueError):
                pass                                              # 서버가 안 보여도 제어는 계속된다 (마지막 안전 모드 상태 유지)
            time.sleep(1.0)

    def run(self):
        threading.Thread(target=self._loop, daemon=True).start()
        threading.Thread(target=self._sender, daemon=True).start()
        if self.url:
            threading.Thread(target=self._safe_poll, daemon=True).start()
        print(f"RTU 에뮬레이터 Modbus {self.host}:{self.port} · 서버 {self.url or '(없음)'} · 시간 배율 {self.scale}", flush=True)
        asyncio.run(self._serve())


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default=os.environ.get("RTU_HOST", "0.0.0.0"))
    ap.add_argument("--port", type=int, default=int(os.environ.get("RTU_PORT", "502")))
    ap.add_argument("--server", default=os.environ.get("SERVER_URL"))
    ap.add_argument("--scale", type=float, default=float(os.environ.get("TIME_SCALE", "1")))
    ap.add_argument("--level0", type=float, default=120.0)
    a = ap.parse_args()
    secrets = {"DEVICE_SECRET": os.environ.get("DEVICE_SECRET", ""), "SITE_ID": os.environ.get("SITE_ID", ""),
               "DEVICE_TOKEN": os.environ.get("DEVICE_TOKEN", "")}
    Service(make_rtu(level0=a.level0), a.host, a.port, a.server, secrets, a.scale).run()


if __name__ == "__main__":
    main()
