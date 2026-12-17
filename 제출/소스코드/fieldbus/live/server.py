#!/usr/bin/env python3
"""필드버스 실시간 관제 화면 - 실제 필드버스 코드(fieldbus/)를 실시간으로 돌리고, 공격 · 방어를 브라우저에서 눈으로 본다.

  python fieldbus/live/server.py [--port 8097] [--speed 1] [--metrics-port 9106]
  브라우저: http://127.0.0.1:8097/        (이 PC 에서만 열린다)
  --metrics-port: Prometheus 지표(/metrics)를 따로 내보낸다 → monitoring/ 의 Grafana "필드버스 실시간" 대시보드
  --socketcan vcan0: (리눅스 · WSL) 가상 버스 대신 리눅스 CAN 소켓에 ECU 를 올린다. 밖에서 cansend · cangen 으로 넣은 프레임이
                     화면에 빨간 '위조'로 지나간다. /combo.html 은 왼쪽 관제 화면 + 오른쪽 터미널(POST /term 으로 받은 줄)을 한 화면에.
                     버스오프는 vcan 에 물리 계층이 없어 이 모드에서는 안 된다.

화면: 정수지 수위(실제 vs 게이트웨이가 받은 값) · 펌프 · 밸브, CAN 버스 위를 지나가는 프레임(공격 프레임 빨강, 오류 프레임 주황),
      센서 ECU 의 송신 오류 카운터(TEC) → 버스오프, 경보(IDS · 안전 로직 · 물질수지), 수위 그래프.
공격 버튼: 버스오프 · 버스오프 뒤 사칭 + 천천히 낮춤 · 털린 센서 ECU 의 천천히 위조 · 털린 센서 ECU 의 밸브 명령 · 복구.
방어 모드: 인증 없음 / 공유키 / ECU 별 키 (바꾸면 구역을 새로 만든다).

전부 시뮬레이션이다(가상 CAN · 정수장 모델). 공격 동작은 fieldbus/attack.py 의 체인 시나리오와 같은 방법이다.
"""
from __future__ import annotations

import argparse
import json
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from fieldbus import attack, codec, keys, secoc  # noqa: E402
from fieldbus.bus import Frame  # noqa: E402
from fieldbus.mass_balance import WINDOWS  # noqa: E402
from fieldbus.zone import FieldZone  # noqa: E402

HERE = Path(__file__).resolve().parent
MODES = ("none", "shared", "per_ecu")
STEP_S = 0.05
NAMES = {codec.ID_LEVEL: "수위", codec.ID_POWER: "전력", codec.ID_CMD: "명령", codec.ID_ACT: "상태"}


class Live:
    """구역 하나와 진행 중인 공격. tick() 은 시뮬레이션 50ms 한 걸음."""

    def __init__(self, mode: str = "shared", warmup_s: float = 70.0, bus_factory=None, bus_label: str = "가상"):
        self.lock = threading.Lock()
        self.bus_factory = bus_factory                   # None = 가상 버스, 아니면 SocketCanBus 를 만드는 함수
        self.bus_label = bus_label
        self.term: list[dict] = []                       # 합친 화면의 터미널 줄 (POST /term)
        self.caption = ""                                # 녹화용 설명 자막 (POST /caption)
        self.alert_counts: dict[str, int] = {}           # Prometheus 카운터 - 구역을 새로 만들어도 이어서 센다
        self.totals = {"bus_off": 0, "errors": 0, "gw_rejected": 0, "act_rejected": 0}
        self._base = dict(self.totals)
        self.warmup_s = warmup_s
        self.mode = mode
        self.reset(mode)

    def reset(self, mode: str | None = None) -> None:
        if getattr(self, "z", None) is not None:          # 지난 구역의 누적값을 카운터 기준에 더해 둔다 (카운터가 줄지 않게)
            self._base = dict(self._totals_now())
        self.mode = mode or self.mode
        self._forger = None
        old = getattr(self, "z", None)
        if old is not None and hasattr(old.bus, "close"):
            old.bus.close()
        key = None if self.mode == "none" else (keys.Keyring(attack.KEY) if self.mode == "per_ecu" else attack.KEY)
        bus = self.bus_factory() if self.bus_factory else None
        self.z = FieldZone(key=key, ids=True, safety=True, mass_balance=True, tel_every_ms=0, bus=bus)
        self.events: list[dict] = []
        self.frames: list[dict] = []
        self.attack: str | None = None
        self.masq: dict | None = None
        self.series: list[tuple] = []
        self.z.gateway.report = self._report
        self.z.bus.tap(self._tap)
        self._warming = True
        for _ in range(int(self.warmup_s / STEP_S)):        # 정상 운전을 미리 돌려 물질수지 창 · 그래프를 채운다
            self.tick()
        self._warming = False
        z = self.z
        self._warm_end = {"bus_off": sum(1 for n, _ in z.bus.bus_off_events if n == z.sensor.name), "errors": len(z.bus.errors),
                          "gw_rejected": z.gateway.rejected, "act_rejected": z.actuator.rejected}
        self.events = []
        self.frames = []
        self._log("info", f"정상 운전 중 · 방어 모드: {self.mode_label()}")

    def mode_label(self) -> str:
        return {"none": "인증 없음", "shared": "공유키 인증", "per_ecu": "ECU 별 키 인증"}[self.mode]

    def _log(self, kind: str, text: str) -> None:
        key = text.split(" ")[0] + (" " + text.split(" ")[1] if text.startswith(("CAN_", "SAFETY_TRIP")) and len(text.split(" ")) > 1 else "")
        t = round(self.z.now_ms / 1000, 1)
        for i in range(len(self.events) - 1, max(-1, len(self.events) - 8), -1):      # 최근 같은 경보는 한 줄로 묶어 ×N
            e = self.events[i]
            if kind == "alert" and e["kind"] == "alert" and e.get("key") == key:
                e.update(t=t, text=text, n=e.get("n", 1) + 1)
                self.events.append(self.events.pop(i))
                return
        self.events.append({"t": t, "kind": kind, "text": text, "key": key, "n": 1})
        self.events = self.events[-60:]

    def _report(self, etype: str, detail: str) -> None:
        if etype != "FIELD_TEL":
            if not getattr(self, "_warming", False):
                key = etype if etype != "SAFETY_TRIP" else "SAFETY_TRIP_" + detail.split(" ")[0]
                self.alert_counts[key] = self.alert_counts.get(key, 0) + 1
            self._log("alert", f"{etype} {detail}")

    def _totals_now(self) -> dict:
        z, sens = self.z, self.z.sensor.name
        now = {"bus_off": sum(1 for n, _ in z.bus.bus_off_events if n == sens), "errors": len(z.bus.errors),
               "gw_rejected": z.gateway.rejected, "act_rejected": z.actuator.rejected}
        if getattr(self, "_warming", False):
            return dict(self._base)
        return {k: self._base[k] + now[k] - self._warm_end.get(k, 0) for k in now}

    def metrics(self) -> str:
        """Prometheus 텍스트 형식. 값은 시뮬레이션이다."""
        z = self.z
        s = self.snapshot(z.now_ms)
        out = [
            "# HELP fieldbus_level_real_m 정수지 실제 수위 (공정 모델)", "# TYPE fieldbus_level_real_m gauge", f"fieldbus_level_real_m {s['real_level']}",
            "# HELP fieldbus_level_reported_m 게이트웨이가 받은 수위 (보고가 2초 넘게 끊기면 없음)", "# TYPE fieldbus_level_reported_m gauge",
        ]
        if s["seen_level"] is not None:
            out.append(f"fieldbus_level_reported_m {s['seen_level']}")
        st = {"error_active": 0, "error_passive": 1, "bus_off": 2}[s["sensor_state"]]
        t = self._totals_now()
        out += [
            "# TYPE fieldbus_pump_running gauge", f"fieldbus_pump_running {int(s['pump_running'])}",
            "# TYPE fieldbus_pump_allowed gauge", f"fieldbus_pump_allowed {int(s['pump_allowed'])}",
            "# HELP fieldbus_sensor_tec 센서 ECU 송신 오류 카운터 (256 = 버스오프)", "# TYPE fieldbus_sensor_tec gauge", f"fieldbus_sensor_tec {s['sensor_tec']}",
            "# HELP fieldbus_sensor_state 0 정상 · 1 오류 수동 · 2 버스오프", "# TYPE fieldbus_sensor_state gauge", f"fieldbus_sensor_state {st}",
            "# TYPE fieldbus_bus_off_total counter", f"fieldbus_bus_off_total {t['bus_off']}",
            "# TYPE fieldbus_error_frames_total counter", f"fieldbus_error_frames_total {t['errors']}",
            "# TYPE fieldbus_mac_rejected_total counter",
            f'fieldbus_mac_rejected_total{{node="gateway"}} {t["gw_rejected"]}', f'fieldbus_mac_rejected_total{{node="actuator"}} {t["act_rejected"]}',
            "# HELP fieldbus_mass_balance_residual_m 물질수지 잔차 (60초 창)", "# TYPE fieldbus_mass_balance_residual_m gauge",
            f"fieldbus_mass_balance_residual_m {s['residual'] if s['residual'] is not None else 0}",
            "# TYPE fieldbus_mass_balance_limit_m gauge", f"fieldbus_mass_balance_limit_m {s['mb_limit']}",
            "# TYPE fieldbus_alerts_total counter",
        ]
        out += [f'fieldbus_alerts_total{{type="{k}"}} {v}' for k, v in sorted(self.alert_counts.items())]
        out += ["# HELP fieldbus_defense_mode 지금 방어 모드", "# TYPE fieldbus_defense_mode gauge"]
        out += [f'fieldbus_defense_mode{{mode="{m}"}} {int(m == self.mode)}' for m in MODES]
        return "\n".join(out) + "\n"

    def _tap(self, f: Frame) -> None:
        who = "error" if f.error else ("attacker" if f.src in ("attacker", "ext") or f.src == self._forger else f.src)
        self.frames.append({"id": f.can_id, "name": NAMES.get(f.can_id, hex(f.can_id)), "src": who, "t": f.t_ms})
        self.frames = self.frames[-400:]

    # ── 공격 ──
    def start(self, name: str) -> str:
        z = self.z
        if name == "busoff":
            z.bus.jam(lambda f: f.src == z.sensor.name and f.can_id in (codec.ID_LEVEL, codec.ID_POWER))
            self._log("attack", "공격: 버스오프 - 센서 ECU 프레임의 비트를 계속 깬다")
        elif name == "masquerade":
            if not any(n == z.sensor.name for n, _ in z.bus.bus_off_events):
                z.bus.jam(lambda f: f.src == z.sensor.name and f.can_id in (codec.ID_LEVEL, codec.ID_POWER))
            lv = z.gateway.values[codec.ID_LEVEL]
            self.masq = {"t0": z.now_ms, "lv0": lv["level_m"], "fl": lv["flow_m3h"], "pr": lv["pressure_bar"],
                         "pw": dict(z.gateway.values[codec.ID_POWER]), "next_lv": z.now_ms, "next_pw": z.now_ms,
                         "snd": secoc.Sender(b"attacker-guess!!") if z.key is not None else None}
            self._log("attack", "공격: 버스오프 뒤 센서 사칭 + 수위를 초당 0.01 m 씩 낮춘다")
        elif name == "drift":
            z.sensor.plant = attack._DriftingPlant(z.plant, z, z.now_ms, attack.DRIFT_M_S)
            self._forger = z.sensor.name
            self._log("attack", "공격: 털린 센서 ECU 가 자기 키로 수위를 초당 0.01 m 씩 낮춘다")
        elif name == "cmd":
            k = None
            if isinstance(z.key, keys.Keyring):
                k = z.key.held_by("sensor_ecu").get(keys.OWNER[codec.ID_CMD], z.key.ecu_key("sensor_ecu"))
            elif z.key is not None:
                k = z.key
            d = codec.enc_onoff(True, True)
            data = secoc.sign(k, codec.ID_CMD, d, z.gateway.tx.ctr.get(codec.ID_CMD, 0) + 1) if k else d
            before = z.actuator.rejected
            self._forger = "sensor_ecu"
            z.bus.send(Frame(codec.ID_CMD, data, z.now_ms, "sensor_ecu"))
            self._forger = None
            ok = z.actuator.rejected == before
            self._log("attack", "공격: 털린 센서 ECU 가 '밸브 열고 펌프 켜' 명령 위조 → " + ("액추에이터가 받아들임" if ok else "액추에이터가 거부"))
            return name
        else:
            raise ValueError(name)
        self.attack = name
        return name

    def tick(self) -> None:
        z = self.z
        m = self.masq
        if m:
            if z.now_ms >= m["next_lv"]:
                m["next_lv"] = z.now_ms + 100
                fake = m["lv0"] - attack.DRIFT_M_S * (z.now_ms - m["t0"]) / 1000
                d = codec.enc_level(fake, m["fl"], m["pr"])
                z.bus.send(Frame(codec.ID_LEVEL, m["snd"].sign(codec.ID_LEVEL, d) if m["snd"] else d, z.now_ms, "attacker"))
            if z.now_ms >= m["next_pw"]:
                m["next_pw"] = z.now_ms + 200
                p = codec.enc_power(m["pw"]["volts"], m["pw"]["amps"], m["pw"]["watts"])
                z.bus.send(Frame(codec.ID_POWER, m["snd"].sign(codec.ID_POWER, p) if m["snd"] else p, z.now_ms, "attacker"))
        z.tick(STEP_S)
        if z.now_ms % 500 < 50:
            seen = z.gateway.values.get(codec.ID_LEVEL, {}).get("level_m")
            fresh = z.now_ms - z.gateway.seen_at.get(codec.ID_LEVEL, -10**9) <= 2000
            self.series.append((round(z.now_ms / 1000, 1), round(z.plant.clear_level, 3), seen if fresh else None))
            self.series = self.series[-480:]

    def snapshot(self, since_ms: int) -> dict:
        z = self.z
        sens = z.sensor.name
        r = z.safety.evaluate(z.now_ms)
        seen = z.gateway.values.get(codec.ID_LEVEL, {}).get("level_m")
        fresh = z.now_ms - z.gateway.seen_at.get(codec.ID_LEVEL, -10**9) <= 2000
        resid = z.mass.residual(WINDOWS[0][0]) if z.mass else None
        return {
            "t": round(z.now_ms / 1000, 1), "now_ms": z.now_ms, "mode": self.mode, "bus": self.bus_label, "term": self.term[-40:], "mode_label": self.mode_label(), "attack": self.attack,
            "real_level": round(z.plant.clear_level, 3), "seen_level": seen if fresh else None,
            "pump_running": bool(z.plant.pump_a_run and not z.plant.pump_inhibit), "pump_allowed": r["pump_allowed"],
            "valve": z.actuator.valve, "reasons": r["reasons"],
            "sensor_state": z.bus.state(sens, z.now_ms), "sensor_tec": min(256, z.bus.tec.get(sens, 0)),
            "bus_off_count": sum(1 for n, _ in z.bus.bus_off_events if n == sens), "errors": len(z.bus.errors),
            "gw_rejected": z.gateway.rejected, "act_rejected": z.actuator.rejected,
            "residual": None if resid is None else round(resid, 3), "mb_limit": WINDOWS[0][1],
            "frames": [f for f in self.frames if f["t"] > since_ms][-120:],
            "events": self.events[-14:], "series": self.series[-240:], "caption": self.caption,
        }


def make_handler(live: Live):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, code: int, body: bytes, ctype: str) -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path in ("/", "/index.html") or self.path.startswith("/?"):
                self._send(200, (HERE / "index.html").read_bytes(), "text/html; charset=utf-8")
            elif self.path == "/combo.html":
                self._send(200, (HERE / "combo.html").read_bytes(), "text/html; charset=utf-8")
            elif self.path.startswith("/state"):
                since = int(self.path.split("since=")[1]) if "since=" in self.path else 0
                with live.lock:
                    snap = live.snapshot(since)
                self._send(200, json.dumps(snap, ensure_ascii=False).encode(), "application/json")
            else:
                self._send(404, b"not found", "text/plain")

        def do_POST(self):
            parts = self.path.strip("/").split("/")
            try:
                with live.lock:
                    if parts[0] == "attack" and len(parts) == 2:
                        live.start(parts[1])
                    elif parts[0] == "mode" and len(parts) == 2 and parts[1] in MODES:
                        live.reset(parts[1])
                    elif parts[0] == "reset":
                        live.reset()
                    elif parts[0] == "term":
                        n = int(self.headers.get("Content-Length", "0") or 0)
                        raw = self.rfile.read(min(n, 2000)).decode("utf-8", "replace")
                        kind, _, text = raw.partition("\t")
                        if kind == "clear":
                            live.term = []
                        else:
                            live.term.append({"kind": kind if kind in ("cmd", "out", "cap", "warn") else "out", "text": text[:300]})
                            live.term = live.term[-200:]
                    elif parts[0] == "caption":
                        n = int(self.headers.get("Content-Length", "0") or 0)
                        live.caption = self.rfile.read(min(n, 400)).decode("utf-8", "replace")
                    else:
                        raise ValueError("unknown")
                self._send(200, b'{"ok":true}', "application/json")
            except (ValueError, KeyError):
                self._send(400, b'{"ok":false}', "application/json")
    return H


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8097)
    ap.add_argument("--speed", type=float, default=1.0, help="시뮬레이션 배속 (1 = 실제 시간)")
    ap.add_argument("--mode", choices=MODES, default="shared")
    ap.add_argument("--metrics-port", type=int, default=0, help="Prometheus 지표 포트 (0 = 안 함, monitoring/prometheus.yml 은 9106)")
    ap.add_argument("--socketcan", metavar="CHANNEL", help="리눅스 CAN 소켓 (예: vcan0) 에 ECU 를 올린다 - python-can 필요")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--warmup", type=float, default=70.0, help="시작 전에 미리 돌릴 시뮬레이션 초 (물질수지 창을 채운다)")
    a = ap.parse_args(argv)
    factory, label = None, "가상"
    if a.socketcan:
        from fieldbus.bus_socketcan import SocketCanBus
        factory, label = (lambda: SocketCanBus(a.socketcan)), f"리눅스 {a.socketcan}"
    live = Live(a.mode, a.warmup, factory, label)

    def loop():
        nxt = time.perf_counter()
        while True:
            with live.lock:
                live.tick()
            nxt += STEP_S / a.speed
            time.sleep(max(0.0, nxt - time.perf_counter()))

    threading.Thread(target=loop, daemon=True).start()
    if a.metrics_port:
        class M(BaseHTTPRequestHandler):
            def log_message(self, *x):
                pass

            def do_GET(self):
                if self.path != "/metrics":
                    self.send_response(404); self.end_headers(); return
                with live.lock:
                    body = live.metrics().encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
                self.end_headers()
                self.wfile.write(body)
        # 지표도 화면과 같은 주소(--host)에 연다 - 기본은 127.0.0.1, 컨테이너(demo/docker-compose.yml)에서는 0.0.0.0 이라 Prometheus 컨테이너가 긁을 수 있다
        threading.Thread(target=ThreadingHTTPServer((a.host, a.metrics_port), M).serve_forever, daemon=True).start()
        print(f"지표: http://{a.host}:{a.metrics_port}/metrics")
    srv = ThreadingHTTPServer((a.host, a.port), make_handler(live))
    print(f"http://{a.host}:{a.port}/  (Ctrl+C 로 끝)", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
