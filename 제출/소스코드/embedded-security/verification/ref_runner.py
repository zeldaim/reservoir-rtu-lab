"""Python 기준 구현으로 같은 명령 줄을 해석하는 실행기 - C 실행기(tools/ecu_runner.c)와 출력이 글자 단위로 같아야 한다.

기준 구현(진짜 장치 코드): firmware/rtu_py/ecu_safety.py · ecu_secoc.py · logic.py(Process). 여기에 판단 로직을 새로 쓰지 않는다 - 서식과 입력 검사 어댑터만 있다.

명령 (한 줄에 하나, 공백 구분):
  S new | S set <필드> <값> | S feed <t_ms> <수위|-> <압력|-> <전류|-> | S cmd <t_ms> | S estop | S release | S reset | S eval <t_ms> | S trips
  F rx <키hex> | F tx <키hex> | F sign <id> <payload hex|-> <카운터> | F txsign <id> <payload hex|-> | F txset <id> <카운터>
  F macok <id> <프레임hex|-> | F verify <id> <프레임hex|->
  F rxsync <0|1> <n> | F challenge <nonce hex> | F syncresp <id> <nonce hex> | F sync <id> <답 hex|->   (카운터 동기화, 12-13)
  G new | G set <필드> <값> | G init | G step <t_ms> <거리cm> <모터C> | G ack
출력: EV <종류> <상세> (보고된 사건) · EVAL · RESET · TRIPS · SIGN · TXSIGN · MACOK · VERIFY · SYNCRESP · SYNC · INIT · STEP · ACK · ERR <코드>

C 와 일부러 같게 맞춘 입력 방어(Python 구현 자체에는 없는 것, 어댑터가 같은 규칙으로 흉내 낸다):
  프레임: 11비트 밖 ID -> err -3, 64바이트 초과 -> err -2, 서명 페이로드 58바이트 초과 -> err -2
  센서 가드: 거리가 NaN · 무한대면 센서 무응답으로 본다 (Python Process 는 int(nan) 에서 예외로 죽는다)
제외한 것: HH/LL 경보 이벤트(ALARM), 펌프 보호 가드(PUMP_GUARD, 기본 꺼짐), LCD · 소리.
"""
from __future__ import annotations

import binascii
import math
import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
FW = ROOT / "firmware" / "rtu_py"
if str(FW) not in sys.path:
    sys.path.insert(0, str(FW))

import config as fwconfig  # noqa: E402
import ecu_safety  # noqa: E402
import ecu_secoc  # noqa: E402
import logic  # noqa: E402

LOGGED = {"SENSOR_ERR", "LEVEL_JUMP", "SENSOR_SUSPECT", "SUSPECT_CLR", "CONTROL", "INTERLOCK"}
INT_FIELDS = {"tank_cm", "level_high", "level_low", "level_hh", "jump_cm_per_s", "jump_window_ms", "jump_rate_window_ms", "jump_latch_cm", "sensor_latch", "level_freeze_ms", "level_median_n"}
FLOAT_FIELDS = {"motor_min_c", "motor_max_c", "motor_drop_c", "motor_hot_c", "motor_reset_c"}
SAFETY_INT = {"stale_ms", "watchdog_ms", "level_rate_window_ms"}
SAFETY_FLOAT = {"level_hh_m", "pressure_max_bar", "current_max_a", "level_rate_max_m_s"}
MAX_FRAME = 64
MAX_ID = 0x7FF
MAX_SIGN_PAYLOAD = MAX_FRAME - ecu_secoc.TAIL


def _opt(tok: str):
    return None if tok == "-" else float(tok)


def _unhex(tok: str):
    """'-' = 빈 바이트열. 잘못된 hex 면 None (C 의 unhex 와 같은 규칙: 홀수 길이 · 비 hex 문자 · 길이 초과)."""
    if tok == "-":
        return b""
    try:
        if len(tok) % 2:
            return None
        return binascii.unhexlify(tok)
    except (binascii.Error, ValueError):
        return None


def _hex(b: bytes) -> str:
    return binascii.hexlify(b).decode() if b else "-"


class _Fx:
    """logic.Process 가 시키는 일을 기록하는 가짜 효과 통로."""

    def __init__(self, out):
        self.out = out
        self.pump_cmd = 0
        self.valve_cmd = 0

    def log(self, etype, detail):
        if etype in LOGGED:
            self.out.append("EV %s %s" % (etype, detail))

    def sound(self, *a): pass
    def door(self, *a): pass
    def led_ok(self, *a): pass
    def led_ng(self, *a): pass
    def line(self, *a): pass
    def valve(self, v): self.valve_cmd = int(bool(v))
    def pump(self, v): self.pump_cmd = int(bool(v))


class RefRunner:
    def __init__(self):
        self.out: list[str] = []
        self.safety = None
        self.rx = None
        self.tx = None
        self.rx_key = None
        self.g_over: dict = {}
        self.proc = None
        self.fx = None

    def run(self, lines):
        for line in lines:
            toks = line.split()
            if not toks or toks[0].startswith("#"):
                continue
            if toks[0] == "S":
                self._safety(toks)
            elif toks[0] == "F":
                self._frame(toks)
            elif toks[0] == "G":
                self._guard(toks)
            else:
                self.out.append("ERR cmd")
        return self.out

    # ── 안전 로직 ──
    def _safety(self, t):
        o = self.out
        if t[1] == "new":
            self.safety = ecu_safety.SafetyLogic(report=lambda k, d: o.append("EV %s %s" % (k, d)))
            return
        if self.safety is None:
            o.append("ERR not-ready")
            return
        s = self.safety
        if t[1] == "set":
            if t[2] in SAFETY_FLOAT:
                setattr(s.limits, t[2], float(t[3]))
            elif t[2] in SAFETY_INT:
                setattr(s.limits, t[2], int(float(t[3])))
            else:
                o.append("ERR field")
        elif t[1] == "feed":
            s.feed(int(t[2]), level_m=_opt(t[3]), pressure_bar=_opt(t[4]), amps=_opt(t[5]))
        elif t[1] == "cmd":
            s.on_command_ok(int(t[2]))
        elif t[1] == "estop":
            s.estop()
        elif t[1] == "release":
            s.release_estop()
        elif t[1] == "reset":
            o.append("RESET %d" % int(s.reset()))
        elif t[1] == "eval":
            r = s.evaluate(int(t[2]))
            o.append("EVAL pump=%d valve=%d reasons=%s" % (int(r["pump_allowed"]), int(r["valve_allowed"]), ",".join(r["reasons"]) or "-"))
        elif t[1] == "trips":
            o.append("TRIPS %d" % s.trips)
        else:
            o.append("ERR cmd")

    # ── 프레임 검증 ──
    def _frame(self, t):
        o = self.out
        cmd = t[1]
        if cmd == "rx":
            key = _unhex(t[2])
            if key is None:
                o.append("ERR hex")
                return
            self.rx_key, self.rx = key, ecu_secoc.Receiver(key)
        elif cmd == "tx":
            key = _unhex(t[2])
            if key is None:
                o.append("ERR hex")
                return
            self.tx = ecu_secoc.Sender(key)
        elif cmd == "sign":
            data = _unhex(t[3])
            if data is None or self.rx_key is None:
                o.append("ERR hex")
                return
            cid = int(t[2])
            if cid > MAX_ID:
                o.append("ERR -3")
            elif len(data) > MAX_SIGN_PAYLOAD:
                o.append("ERR -2")
            else:
                o.append("SIGN " + _hex(ecu_secoc.sign(self.rx_key, cid, data, int(t[4]))))
        elif cmd == "txsign":
            data = _unhex(t[3])
            if data is None or self.tx is None:
                o.append("ERR hex")
                return
            cid = int(t[2])
            if cid > MAX_ID:
                o.append("ERR -3")
            elif len(data) > MAX_SIGN_PAYLOAD:
                o.append("ERR -2")
            else:
                o.append("TXSIGN " + _hex(self.tx.sign(cid, data)))
        elif cmd == "txset":
            cid = int(t[2])
            if cid <= MAX_ID and self.tx is not None:
                self.tx.ctr[cid] = int(t[3]) & 0xFFFF
        elif cmd == "macok":
            data = _unhex(t[3])
            if data is None or self.rx_key is None:
                o.append("ERR hex")
                return
            cid = int(t[2])
            ok = 0 if (cid > MAX_ID or len(data) < ecu_secoc.TAIL or len(data) > MAX_FRAME) else int(ecu_secoc.mac_ok(self.rx_key, cid, data))
            o.append("MACOK %d" % ok)
        elif cmd == "verify":
            data = _unhex(t[3])
            if data is None or self.rx is None:
                o.append("ERR hex")
                return
            cid = int(t[2])
            if cid > MAX_ID:
                o.append("VERIFY err -3")
            elif len(data) > MAX_FRAME:
                o.append("VERIFY err -2")
            else:
                payload, why = self.rx.verify(cid, data)
                o.append("VERIFY ok payload=" + _hex(payload) if why == "ok" else "VERIFY " + why)
        elif cmd == "rxsync":
            n = int(t[3])
            if self.rx is None or n < 1 or n > 255:
                o.append("ERR -1")
                return
            self.rx.require_sync, self.rx.resync_after = bool(int(t[2])), n
        elif cmd == "challenge":
            nonce = _unhex(t[2])
            if nonce is None or self.rx is None:
                o.append("ERR hex")
            elif len(nonce) != ecu_secoc.NONCE_LEN:
                o.append("ERR -1")
            else:
                self.rx.challenge(nonce)
        elif cmd == "syncresp":
            nonce = _unhex(t[3])
            if nonce is None or self.tx is None:
                o.append("ERR hex")
                return
            cid = int(t[2])
            if cid > MAX_ID:
                o.append("ERR -3")
            elif len(nonce) != ecu_secoc.NONCE_LEN:
                o.append("ERR -1")
            else:
                o.append("SYNCRESP " + _hex(self.tx.sync_response(cid, nonce)))
        elif cmd == "sync":
            resp = _unhex(t[3])
            if resp is None or self.rx is None:
                o.append("ERR hex")
                return
            cid = int(t[2])
            o.append("SYNC err -3" if cid > MAX_ID else "SYNC " + self.rx.sync(cid, resp))
        else:
            o.append("ERR cmd")

    # ── 센서 가드 (logic.Process) ──
    def _guard(self, t):
        o = self.out
        if t[1] == "new":
            self.g_over, self.proc = {}, None
        elif t[1] == "set":
            if t[2] in INT_FIELDS:
                self.g_over[t[2]] = int(float(t[3]))
            elif t[2] in FLOAT_FIELDS:
                self.g_over[t[2]] = float(t[3])
            else:
                o.append("ERR field")
        elif t[1] == "init":
            n = self.g_over.get("level_median_n", 1)
            tank = self.g_over.get("tank_cm", 200)
            if n < 1 or n > 9 or tank <= 0 or self.g_over.get("jump_rate_window_ms", 0) < 0:
                self.proc = None
                o.append("INIT err")
                return
            cfg = SimpleNamespace(**{k: v for k, v in vars(fwconfig).items() if k.isupper()})
            for k, v in self.g_over.items():
                setattr(cfg, k.upper(), bool(v) if k == "sensor_latch" else v)
            self.fx = _Fx(o)
            self.proc = logic.Process(self.fx, cfg)
            o.append("INIT ok")
        elif self.proc is None:
            o.append("ERR not-ready")
        elif t[1] == "step":
            dist = float(t[3])
            if dist < 0 or not math.isfinite(dist):
                dist = -1.0
            self.proc.step(dist, float(t[4]), int(t[2]))
            p = self.proc
            o.append("STEP lvl=%d valve=%d pump_on=%d interlock=%d suspect=%s pump=%d valve_cmd=%d" % (
                p.level_now, int(p.valve_open), int(p.pump_on), int(p.interlock), p.suspect or "none", self.fx.pump_cmd, self.fx.valve_cmd))
        elif t[1] == "ack":
            self.proc.operator_ack(0)
            o.append("ACK")
        else:
            o.append("ERR cmd")


def run_lines(lines):
    return RefRunner().run(lines)
