#!/usr/bin/env python3
"""정수장 에뮬레이터 - plant/model.py 의 공정을 돌리고, 센서 값을 Modbus TCP 레지스터(regmap.py)로 내보낸다. 시뮬레이션이다.

  python plant/plant_emulator.py --port 5030 --scale 20      (시간 배율 20: 1초가 20초의 공정 시간)
홀딩 레지스터 쓰기가 곧바로 공정 설정값(pH 목표 · 약품 투입 덮어쓰기)에 반영된다 - 인증이 없는 것이 의도다 (시험용 취약점, regmap.py 참고).
원수 탁도는 하루 주기 + 비 오는 사건(규칙적 시각)으로 변한다. 같은 시드면 같은 값이 나온다.
"""
from __future__ import annotations

import argparse
import asyncio
import math
import os
import random
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from plant import regmap  # noqa: E402
from plant.model import Plant  # noqa: E402

try:                                            # pymodbus 는 서버로 띄울 때만 필요하다 (모델 · 레지스터 시험은 없이도 돈다)
    from pymodbus.datastore import ModbusSequentialDataBlock, ModbusServerContext, ModbusSlaveContext
    from pymodbus.server import ModbusTcpServer
except ImportError:  # pragma: no cover
    ModbusTcpServer = None


def raw_turbidity(t: float) -> float:
    """원수 탁도(NTU): 기본 18 + 하루 주기 + 비 사건(하루에 두 번, 각 40분)."""
    base = 18 + 5 * math.sin(2 * math.pi * t / 86400)
    h = (t % 86400) / 3600
    rain = 55 if (6.0 <= h < 6.67 or 17.0 <= h < 17.67) else 0
    return base + rain


class PlantEmulator:
    def __init__(self, seed: int = 0):
        self.plant = Plant(rng=random.Random(seed))
        self.ir = [0] * (regmap.STATUS_ADDR + 1)
        self.hr = list(regmap.DEFAULT_HOLDING)
        self.lock = threading.Lock()
        self.faults: dict[str, tuple[str, float]] = {}      # 센서 조작: {태그: ("freeze"|"bias", 값)} - 물리 공정은 그대로고 보고되는 값만 속인다
        self._frozen: dict[str, float] = {}
        self.on_tick = None                                # 공정을 진행할 때마다 입력 레지스터 한 벌을 받는 콜백 (plant/monitor.py)
        self.replay = None                                 # plant/real_data.Replay - 실제 공공데이터를 pH · 탁도 · 염소 태그에 재생 (모델 < 재생 < RTU)
        self.replay_values: dict[str, float] = {}
        self.external: dict[str, float] = {}               # RTU(ESP32) 가 잰 값 - 이 태그는 시뮬레이션 대신 이 값을 보고한다 (rtu_feed.py)
        self.store = None
        if ModbusTcpServer is not None:
            self.store = ModbusSlaveContext(ir=ModbusSequentialDataBlock(0, [0] * 32),
                                            hr=ModbusSequentialDataBlock(0, list(regmap.DEFAULT_HOLDING) + [0] * 26),
                                            co=ModbusSequentialDataBlock(0, [0] * 8), di=ModbusSequentialDataBlock(0, [0] * 8), zero_mode=True)
            self.context = ModbusServerContext(slaves=self.store, single=True)
        self.sync_out()

    def _apply_holding(self, hr: list[int]) -> None:
        sp = self.plant.sp
        sp.ph = max(5.0, min(9.0, hr[0] / regmap.HOLDING_SCALE))
        sp.cl = max(0.0, min(5.0, hr[1] / regmap.HOLDING_SCALE))
        sp.alum_ff = max(0.0, min(5.0, hr[2] / regmap.HOLDING_SCALE))

        def ov(v):
            return None if v == regmap.NONE else max(0.0, min(200.0, v / regmap.HOLDING_SCALE))
        sp.lime_override, sp.alum_override, sp.cl_override = ov(hr[3]), ov(hr[4]), ov(hr[5])

    def sync_in(self) -> None:
        """Modbus 에서 쓴 홀딩 레지스터를 공정 설정값으로 (인증 없음 - 의도된 취약점)."""
        if self.store is not None:
            self.hr = list(self.store.getValues(3, 0, count=len(regmap.HOLDING)))
        self._apply_holding(self.hr)

    def set_fault(self, tag: str, kind: str, value: float = 0.0) -> None:
        """센서 값 조작(시험용). freeze = 지금 값을 계속 보고, bias = 보고값에 value 를 더한다."""
        self.faults[tag] = (kind, value)
        self._frozen.pop(tag, None)

    def set_external(self, values: dict[str, float]) -> None:
        """RTU 가 보낸 센서 값으로 해당 태그를 대체한다. 빈 딕셔너리면 전부 시뮬레이션으로 되돌린다."""
        self.external = dict(values)

    def clear_faults(self) -> None:
        self.faults.clear()
        self._frozen.clear()

    def _apply_faults(self, sensors: dict) -> dict:
        for tag, (kind, val) in self.faults.items():
            if kind == "freeze":
                sensors[tag] = self._frozen.setdefault(tag, sensors[tag])
            elif kind == "bias":
                sensors[tag] = max(0.0, sensors[tag] + val)
        return sensors

    def sync_out(self) -> None:
        p = self.plant
        status = (1 if p.pump_a_run else 0) | (2 if p.pump_b_run else 0) | (4 if any(x is not None for x in (p.sp.lime_override, p.sp.alum_override, p.sp.cl_override)) else 0)
        sensors = self._apply_faults(p.sensors(noise=True))
        sensors.update(self.replay_values)
        sensors.update(self.external)
        self.ir = regmap.encode_inputs(sensors, status)
        if self.store is not None:
            self.store.setValues(4, 0, self.ir)
            self.store.setValues(1, 0, [int(p.pump_a_run)])

    def metrics_text(self, mon=None) -> str:
        """Prometheus 텍스트 형식 - 센서 값(RTU 가 잰 값인지 포함)과 관제 모니터 점수. Grafana 대시보드(monitoring/)가 이걸 본다."""
        with self.lock:
            d = regmap.decode_inputs(list(self.ir))
            ext = set(self.external)
        out = ["# TYPE plant_sensor_value gauge", "# TYPE plant_sensor_from_rtu gauge"]
        for tag, desc, unit, _ in regmap.INPUTS:
            out.append(f'plant_sensor_value{{tag="{tag}",desc="{desc}",unit="{unit}"}} {d[tag]}')
            out.append(f'plant_sensor_from_rtu{{tag="{tag}"}} {1 if tag in ext else 0}')
        out.append("# TYPE plant_sensor_source gauge")                 # 값 출처: 0 = 시뮬레이션 · 1 = 실제 공공데이터 재생 · 2 = ESP32 가 잰 값 (우선순위 2 > 1 > 0)
        for tag, *_ in regmap.INPUTS:
            out.append(f'plant_sensor_source{{tag="{tag}"}} {2 if tag in ext else (1 if tag in self.replay_values else 0)}')
        if self.replay is not None:
            out += ["# TYPE plant_replay_info gauge", f'plant_replay_info{{plant="{self.replay.s.plant}",use_kind="{self.replay.s.use_kind}"}} 1']
        if mon is not None:
            out += ["# TYPE plant_monitor_score gauge", f"plant_monitor_score {mon.last_score}",
                    "# TYPE plant_monitor_threshold gauge", f"plant_monitor_threshold {mon.thr}",
                    "# TYPE plant_monitor_reports_total counter", f"plant_monitor_reports_total {mon.reports}"]
        return "\n".join(out) + "\n"

    def advance(self, seconds: float) -> None:
        """공정 시간을 seconds 만큼 진행 (1초 걸음). 시험에서는 이걸 직접 부른다."""
        with self.lock:
            for _ in range(int(seconds)):
                self.sync_in()
                self.plant.step(1.0, raw_turb=raw_turbidity(self.plant.t))
                if self.replay is not None:
                    self.replay_values = self.replay.at(self.plant.t)
            self.sync_out()
            if self.on_tick is not None:
                self.on_tick(list(self.ir))

    def run(self, host: str, port: int, scale: float) -> None:
        def loop():
            last = time.monotonic()
            while True:
                time.sleep(0.5)
                now = time.monotonic()
                self.advance((now - last) * scale)
                last = now
        threading.Thread(target=loop, daemon=True).start()
        print(f"정수장 에뮬레이터 Modbus {host}:{port} · 시간 배율 {scale} · 센서 {len(regmap.INPUTS)}개 (시뮬레이션)", flush=True)

        async def serve():
            srv = ModbusTcpServer(self.context, address=(host, port))
            await srv.serve_forever()
        asyncio.run(serve())


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=5030)
    ap.add_argument("--scale", type=float, default=10.0)
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--rtu-url", help="RTU 서버 주소. 주면 ESP32 가 보낸 pH · 탁도 · 염소를 센서 값으로 쓴다 (rtu_feed.py)")
    ap.add_argument("--rtu-site", default="reservoir-1")
    ap.add_argument("--metrics-port", type=int, default=0, help="Prometheus 지표를 이 포트로 내보낸다 (0 = 안 함). Grafana 대시보드용")
    ap.add_argument("--replay", help="실제 공공데이터 CSV (docs/REPLICATE.md 6). pH · 탁도 · 염소를 모델 대신 이 시설의 실제 값으로 재생한다 (RTU 값은 그 위에 덮어쓴다)")
    ap.add_argument("--replay-plant", default="성남정수장")
    ap.add_argument("--replay-use", default="생활정수")
    ap.add_argument("--replay-start-frac", type=float, default=0.7, help="재생을 시작할 위치 (기준선은 그 앞 구간으로만 배운다)")
    ap.add_argument("--replay-hour-s", type=float, default=120.0, help="데이터 1시간을 공정 몇 초로 재생할까 (기본 120 = 시간 배율 20 에서 실제 6초)")
    ap.add_argument("--monitor-real", action="store_true", help="--replay 한 시설의 평소 값(기준선)에서 벗어나면 PLANT_BASE 로 서버에 보고 (--rtu-url · PLANT_MON_* 필요)")
    ap.add_argument("--monitor", action="store_true", help="센서 관계 탐지를 실시간으로 돌려 깨지면 서버에 PLANT_REL 로 보고 (--rtu-url 필요, PLANT_MON_* 환경변수)")
    ap.add_argument("--monitor-warmup", type=float, default=0.0, help="켜진 뒤 이 초 동안은 모니터가 보고하지 않는다 (공정이 초기 상태에서 자리 잡는 동안의 오탐 방지)")
    ap.add_argument("--no-rtu-feed", action="store_true", help="--rtu-url 을 모니터 보고에만 쓰고 RTU 값을 센서 값으로 쓰지 않는다 (가짜 장치의 고정 값이 모델과 안 맞아 관계 탐지가 늘 울리는 데모용)")
    ap.add_argument("--rtu-token", default=os.environ.get("RTU_OPERATOR_TOKEN", ""), help="운전원 토큰 (환경변수 RTU_OPERATOR_TOKEN 권장)")
    a = ap.parse_args()
    em = PlantEmulator(a.seed)
    mon = None
    label, det, thr, etype = "PLANT_REL", None, None, "PLANT_REL"
    if a.replay:
        from plant import real_data
        sm = real_data.load(a.replay)
        key = (a.replay_plant, a.replay_use)
        if key not in sm:
            raise SystemExit(f"데이터에 {key} 가 없다. 있는 시설 예: {sorted(sm)[:5]}")
        em.replay = real_data.Replay(sm[key], a.replay_start_frac, a.replay_hour_s)
        print(f"재생: {key[0]} {key[1]} {len(sm[key])}시간 (기준선은 앞 {a.replay_start_frac:.0%}, 재생은 그 뒤부터, 1시간 = 공정 {a.replay_hour_s:.0f}초)", flush=True)
        if a.monitor_real:
            from plant import monitor
            det, thr = monitor.build_real(sm[key], a.replay_start_frac)
            label, etype = "PLANT_BASE", "PLANT_BASE"
    if a.monitor and a.replay:
        raise SystemExit("--replay 와 --monitor 는 같이 쓸 수 없다 (모델 관계 탐지는 재생값과 맞지 않아 항상 울린다). --monitor-real 을 쓴다")
    if a.monitor_real and not a.replay:
        raise SystemExit("--monitor-real 은 --replay 가 필요하다")
    if a.monitor:
        from plant import monitor
        det, thr = monitor.build()
    if det is not None:
        if not a.rtu_url:
            raise SystemExit("모니터는 --rtu-url 이 필요하다")
        from plant import monitor
        mon = monitor.PlantMonitor(monitor.poster_from_env(a.rtu_url, a.rtu_site), det, thr, event_type=etype, warmup_s=a.monitor_warmup)

        def tick(ir):
            try:
                if mon.observe(ir):
                    print(f"{label} 보고 (점수 {mon.last_score:.1f} > 문턱 {thr:.1f})", flush=True)
            except Exception as e:                       # 보고 실패가 공정 시뮬레이션을 멈추면 안 된다
                print(f"{label} 보고 실패:", type(e).__name__, flush=True)
        em.on_tick = tick
    if a.rtu_url and not a.no_rtu_feed:
        from plant import rtu_feed

        def poll():
            while True:
                try:
                    got = rtu_feed.sync(em, rtu_feed.fetch_events(a.rtu_url, a.rtu_site, a.rtu_token), time.time())
                    print("RTU 값 사용:", got or "없음(시뮬레이션)", flush=True)
                except Exception as e:                   # 서버가 안 보여도 에뮬레이터는 계속 돈다
                    em.set_external({})
                    print("RTU 서버 읽기 실패:", type(e).__name__, flush=True)
                time.sleep(5)
        threading.Thread(target=poll, daemon=True).start()
    if a.metrics_port:
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

        class H(BaseHTTPRequestHandler):
            def do_GET(self):
                body = em.metrics_text(mon).encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; version=0.0.4")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass
        threading.Thread(target=ThreadingHTTPServer((a.host, a.metrics_port), H).serve_forever, daemon=True).start()
        print(f"지표 http://{a.host}:{a.metrics_port}/metrics", flush=True)
    em.run(a.host, a.port, a.scale)


if __name__ == "__main__":
    main()
