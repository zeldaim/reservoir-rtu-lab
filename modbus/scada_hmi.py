#!/usr/bin/env python3
"""SCADA 화면(HMI) - 브라우저로 보는 감시 화면. 게이트웨이를 Modbus TCP 로 주기적으로 읽고, 서버가 아는 RTU 상태와 비교한다.

  python modbus/scada_hmi.py --server http://127.0.0.1:8090 --modbus-port 5020      → 브라우저에서 http://127.0.0.1:8095
  (운전원 토큰: 환경변수 OPERATOR_TOKEN. 사이트 ID 는 firmware/rtu/secrets.h 에서 읽는다 - gateway.py 와 같다)

화면이 보여주는 것:
  - SCADA 가 Modbus 로 읽은 값: 수위 · 발전 · 양수 · 밸브 · 펌프  (정상 SCADA 는 읽기만 한다)
  - 서버가 RTU 사건에서 계산한 같은 값 → 둘이 다르면 "데이터 불일치" (누가 Modbus 값을 바꿨거나, 게이트웨이/서버가 어긋난 것)
  - 서버의 차단 목록 · 안전 모드 · 최근 탐지 · 자동 대응
이 화면 자체는 읽기만 한다 (쓰기 함수 없음). 127.0.0.1 에만 연다.
한계: 진짜 SCADA/HMI 제품(Node-RED, Ignition 등)이 아니다. 값 조회 · 비교 · 표시만 하는 최소 화면이다.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gateway as gw_mod  # noqa: E402  (상태 계산 · 서버 조회 함수를 같이 쓴다)
from pymodbus.client import ModbusTcpClient  # noqa: E402

TOL_LEVEL_CM, TOL_KW = 3, 0.2          # 값이 이 정도 안쪽으로 다르면 같은 값으로 본다 (읽는 시각이 달라서 생기는 흔들림)


def read_scada(client: ModbusTcpClient) -> dict:
    """SCADA 가 하는 일: 입력 레지스터 3개 + 코일 2개를 읽는다 (읽기 함수만)."""
    ir = client.read_input_registers(0, 3, slave=1)
    co = client.read_coils(0, 2, slave=1)
    if ir.isError() or co.isError():
        raise OSError("Modbus 읽기 실패")
    return {"level": ir.registers[0], "gen": ir.registers[1] / 10, "pump_kw": ir.registers[2] / 10,
            "valve": bool(co.bits[0]), "pump": bool(co.bits[1])}


def read_scada_rtu(client: ModbusTcpClient) -> dict:
    """RTU 에뮬레이터(testbed/rtu_emulator)의 레지스터 지도로 읽는다: 입력 0 수위 · 1 모터 온도×10 · 2 상태 비트 · 3 유입 · 4 유출 유량×10,
    코일 0 밸브 · 1 펌프 · 2 수동 모드. 유량까지 읽어야 라우터 센서가 응답에서 물질수지(수위 변화 = 유입 - 유출)를 검사할 수 있다 (12-08)."""
    ir = client.read_input_registers(0, 5, slave=1)
    co = client.read_coils(0, 3, slave=1)
    if ir.isError() or co.isError():
        raise OSError("Modbus 읽기 실패")
    bits = ir.registers[2]
    return {"level": ir.registers[0], "motor": ir.registers[1] / 10, "valve": bool(co.bits[0]), "pump": bool(co.bits[1]),
            "manual": bool(co.bits[2]), "interlock": bool(bits & 2), "suspect": bool(bits & 4), "rtu_safe": bool(bits & 8),
            "rtu_isolated": bool(bits & 16),
            "q_in": ir.registers[3] / 10, "q_out": ir.registers[4] / 10, "gen": None, "pump_kw": None}


def compare(scada: dict, rtu: dict) -> list[str]:
    """SCADA 가 읽은 값 ↔ 서버가 RTU 사건에서 계산한 값. 다른 항목의 설명 목록 (비었으면 일치)."""
    if not rtu.get("known"):
        return []                                           # 서버가 아직 RTU 상태를 모르면 비교하지 않는다 (불일치가 아니라 '모름')
    diffs = []
    if scada.get("gen") is not None and abs(scada["level"] - rtu["level"]) > TOL_LEVEL_CM:      # RTU 지도에서는 서버의 수위가 '마지막 제어 시점' 값이라 비교하지 않는다
        diffs.append(f"수위: SCADA {scada['level']}cm ≠ RTU {rtu['level']}cm")
    if scada.get("manual"):
        diffs.append("수동 모드: RTU 가 자동 제어가 아니라 외부 명령으로 움직이고 있다 (제어 명령 무결성)")
    if scada["valve"] != rtu["valve"]:
        diffs.append(f"밸브: SCADA {'열림' if scada['valve'] else '닫힘'} ≠ RTU {'열림' if rtu['valve'] else '닫힘'}")
    if scada["pump"] != rtu["pump"]:
        diffs.append(f"펌프: SCADA {'켜짐' if scada['pump'] else '꺼짐'} ≠ RTU {'켜짐' if rtu['pump'] else '꺼짐'}")
    if scada.get("gen") is not None and abs(scada["gen"] - rtu["gen"]) > TOL_KW:
        diffs.append(f"발전: SCADA {scada['gen']}kW ≠ RTU {rtu['gen']}kW")
    return diffs


def parse_metrics(text: str) -> dict:
    """사이드카 /metrics (Prometheus 텍스트)에서 화면에 쓸 값만 읽는다. 모르는 줄은 건너뛴다.
    반환: {"requests": {함수코드: n}, "denied": {이유: n}, "level": cm 또는 None, "safe_mode": 0/1 또는 None, "blocked": n 또는 None}"""
    out = {"requests": {}, "denied": {}, "level": None, "safe_mode": None, "blocked": None}
    for line in text.splitlines():
        m = re.match(r'^(\w+)(?:\{([^}]*)\})?\s+(\S+)$', line.strip())
        if not m:
            continue
        name, labels, raw = m.groups()
        try:
            val = float(raw)
        except ValueError:
            continue
        if val != val:                                          # NaN (수위를 못 읽는 중)
            val = None
        lab = dict(re.findall(r'(\w+)="([^"]*)"', labels or ""))
        if name == "rtu_modbus_requests_total" and val is not None:
            out["requests"][lab.get("fc", "?")] = int(val)
        elif name == "rtu_modbus_denied_total" and val is not None:
            out["denied"][lab.get("reason", "?")] = int(val)
        elif name == "rtu_level_cm":
            out["level"] = val
        elif name == "rtu_safe_mode" and val is not None:
            out["safe_mode"] = int(val)
        elif name == "rtu_blocked_sources" and val is not None:
            out["blocked"] = int(val)
    return out


def build_state(read, fetch_rtu, fetch_policy, fetch_detections, now=None, fetch_sidecar=None) -> dict:
    """화면에 줄 상태 한 덩어리. 각 조회 함수가 실패해도 화면은 계속 나온다 (그 칸에 오류를 표시)."""
    st = {"time": time.strftime("%H:%M:%S", time.localtime(now)), "errors": []}
    try:
        st["scada"] = read()
    except Exception as e:                                  # noqa: BLE001 - 화면은 죽지 않는다
        st["scada"], _ = None, st["errors"].append(f"Modbus: {e}")
    try:
        st["rtu"] = fetch_rtu()
    except Exception as e:                                  # noqa: BLE001
        st["rtu"], _ = None, st["errors"].append(f"서버(RTU 상태): {e}")
    try:
        blocked, safe = fetch_policy()
        st["blocked"], st["safe_mode"] = sorted(blocked), bool(safe)
    except Exception as e:                                  # noqa: BLE001
        st["blocked"], st["safe_mode"], _ = [], False, st["errors"].append(f"서버(차단 목록): {e}")
    try:
        st["detections"] = fetch_detections()
    except Exception as e:                                  # noqa: BLE001
        st["detections"], _ = [], st["errors"].append(f"서버(탐지): {e}")
    st["sidecar"] = None                                    # 사이드카 지표를 줄 때만 채운다 (화면의 '보안 사이드카' 카드)
    if fetch_sidecar is not None:
        try:
            st["sidecar"] = fetch_sidecar()
        except Exception as e:                              # noqa: BLE001
            st["errors"].append(f"사이드카 지표: {e}")
    st["mismatch"] = compare(st["scada"], st["rtu"]) if st["scada"] and st["rtu"] else []
    if st["safe_mode"] or st["blocked"]:
        st["status"] = "defense"                            # 방어 동작 중 (차단 · 안전 모드)
    elif st["mismatch"]:
        st["status"] = "mismatch"
    elif st["errors"]:
        st["status"] = "offline"
    else:
        st["status"] = "ok"
    return st


PAGE = r"""<!doctype html><html lang="ko"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>SCADA 화면 - 배수지 RTU</title><style>
:root{
  --bg:#060c14;--panel:#0b1522;--panel2:#0e1c2d;--line:#1d354f;--line2:#2b4d70;
  --ink:#e8f1fa;--mut:#89a3be;--dim:#536d88;
  --ok:#22c55e;--ok-bg:rgba(34,197,94,.14);--ok-glow:0 0 10px rgba(34,197,94,.65);
  --warn:#f59e0b;--warn-bg:rgba(245,158,11,.15);--warn-glow:0 0 10px rgba(245,158,11,.65);
  --bad:#ef4444;--bad-bg:rgba(239,68,68,.18);--bad-glow:0 0 12px rgba(239,68,68,.78);
  --water:#1e88e5;--water2:#4fc3f7;--pipe:#556f8a;--tank:#8ba6c2
}
*{box-sizing:border-box}
html,body{margin:0;background:var(--bg);color:var(--ink);font:13px/1.4 system-ui,"Malgun Gothic",sans-serif;overflow-x:hidden}
body{background:radial-gradient(circle at 50% 0%,rgba(56,189,248,.07),transparent 55%),linear-gradient(180deg,#07101c,#050910)}
.seg{font-family:ui-monospace,"Cascadia Code","Consolas",monospace;font-variant-numeric:tabular-nums;letter-spacing:.03em}
.num{font-variant-numeric:tabular-nums}
.sub{color:var(--mut)}

/* 상단 헤더 & 경보/모드 바 */
.topbar{display:grid;grid-template-columns:auto 1fr auto;align-items:center;gap:10px;padding:7px 14px;background:linear-gradient(180deg,#0f1e30,#09121e);border-bottom:1px solid var(--line2)}
@media (max-width:980px){.topbar{grid-template-columns:1fr}}
.brand{display:flex;align-items:center;gap:10px;min-width:0}
.brand-mark{width:34px;height:34px;border-radius:6px;background:linear-gradient(135deg,#0284c7,#1d4ed8);border:1px solid #60a5fa;display:flex;align-items:center;justify-content:center;font-weight:900;font-size:13px;color:#fff;flex:none}
.brand-title{font-size:12px;font-weight:800;letter-spacing:.05em;color:#bae6fd}
.brand-sub{font-size:11px;color:var(--mut);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.plant-banner{text-align:center;padding:4px 10px;border-radius:4px;background:rgba(15,31,49,.85);border:1px solid var(--line)}
.plant-banner h1{margin:0;font-size:18px;font-weight:800;letter-spacing:.04em;color:#f0f9ff}
.plant-banner .sub{font-size:11px;color:var(--mut);margin-top:1px}
.net-box{display:flex;flex-direction:column;gap:3px;background:var(--panel);border:1px solid var(--line);border-radius:4px;padding:5px 9px;font-size:11px}
.net-row{display:flex;align-items:center;justify-content:space-between;gap:8px}
.net-row .mut{color:var(--mut)}
.led{width:8px;height:8px;border-radius:50%;display:inline-block;flex:none;background:var(--dim)}
.led.on{background:var(--ok);box-shadow:var(--ok-glow);animation:blink 1.5s infinite}
.led.warn{background:var(--warn);box-shadow:var(--warn-glow)}
.led.bad{background:var(--bad);box-shadow:var(--bad-glow);animation:blink .8s infinite}
.led.off{background:var(--dim)}
@keyframes blink{50%{opacity:.3}}

.strip{display:grid;grid-template-columns:repeat(6,minmax(0,1fr));gap:8px;padding:8px 14px;background:#08101b;border-bottom:1px solid var(--line)}
@media (max-width:1080px){.strip{grid-template-columns:repeat(3,minmax(0,1fr))}}
@media (max-width:560px){.strip{grid-template-columns:repeat(2,minmax(0,1fr))}}
.sbox{background:var(--panel);border:1px solid var(--line);border-radius:5px;padding:6px 10px;display:flex;align-items:center;justify-content:space-between;gap:8px;min-width:0}
.sbox .k{font-size:10px;color:var(--mut);font-weight:700;letter-spacing:.04em}
.sbox .v{font-size:13px;font-weight:800;white-space:nowrap}
#banner{border-radius:5px;padding:6px 10px;display:flex;align-items:center;justify-content:space-between;gap:8px;border:1px solid var(--line);background:var(--panel);font-weight:800;font-size:12px;min-width:0}
#banner.ok{border-color:rgba(34,197,94,.6);color:var(--ok);background:linear-gradient(90deg,rgba(34,197,94,.16),var(--panel))}
#banner.mismatch{border-color:rgba(239,68,68,.75);color:#fca5a5;background:linear-gradient(90deg,rgba(239,68,68,.24),var(--panel));animation:alarm 1s infinite}
#banner.defense{border-color:rgba(245,158,11,.7);color:#fde68a;background:linear-gradient(90deg,rgba(245,158,11,.2),var(--panel))}
#banner.offline{color:var(--mut)}
@keyframes alarm{50%{box-shadow:inset 0 0 18px rgba(239,68,68,.25)}}

/* 메인 3열 제어실 그리드 */
main{display:grid;grid-template-columns:minmax(0,6.4fr) minmax(0,3.2fr) minmax(0,2.4fr);gap:10px;padding:10px 14px 14px}
@media (max-width:1200px){main{grid-template-columns:repeat(2,minmax(0,1fr))}.col-right{grid-column:1/-1}}
@media (max-width:860px){main{grid-template-columns:1fr}.col-mid,.col-right{grid-column:1/-1}}
.col-left,.col-mid,.col-right{display:flex;flex-direction:column;gap:10px;min-width:0}

.card{background:linear-gradient(180deg,var(--panel2),var(--panel));border:1px solid var(--line);border-radius:6px;padding:10px 12px;box-shadow:inset 0 1px 0 rgba(255,255,255,.04);min-width:0}
.chdr{display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:8px;padding-bottom:5px;border-bottom:1px solid rgba(255,255,255,.07)}
.chdr h2{margin:0;font-size:11px;font-weight:800;letter-spacing:.06em;color:#bae6fd;text-transform:uppercase}
.badge{font-size:10px;font-weight:700;padding:2px 6px;border-radius:3px;background:#08111c;border:1px solid var(--line2);color:var(--mut);flex:none}

svg{width:100%;height:auto;display:block}
.pipe-rim{stroke:#070e17;stroke-width:13;fill:none;stroke-linecap:round;stroke-linejoin:round}
.pipe{stroke:var(--pipe);stroke-width:8.5;fill:none;stroke-linecap:round;stroke-linejoin:round}
.flow{stroke:var(--water2);stroke-width:3.5;fill:none;stroke-dasharray:7 7;stroke-linecap:round;opacity:0}
.flow.on{opacity:1;animation:dash .65s linear infinite}
@keyframes dash{to{stroke-dashoffset:-14}}
.wave{animation:wave 2.8s linear infinite}
@keyframes wave{to{transform:translateX(-80px)}}
.spin{transform-box:fill-box;transform-origin:center}
.spin.on{animation:spin .9s linear infinite}
@keyframes spin{to{transform:rotate(360deg)}}
.lbl{fill:var(--ink);font-size:11px;font-weight:700}
.mut{fill:var(--mut);font-size:10px}
.big{fill:#f8fafc;font-size:22px;font-weight:800}

/* 원형 게이지 & 막대 게이지 */
.g-pair{display:grid;grid-template-columns:1fr;gap:8px}                 /* 중앙 열이 좁아서 게이지 카드를 세로로 쌓는다 (가로로 놓으면 수치가 잘린다) */
.gcard{background:#08101a;border:1px solid var(--line);border-radius:5px;padding:8px;min-width:0}
.gtop{display:flex;align-items:center;gap:8px}
.gtop svg{width:110px;height:75px;flex:none}
.gtitle{font-size:10px;color:var(--mut);font-weight:700}
.gval{font-size:18px;font-weight:800;margin-top:1px;white-space:nowrap}
.gsub{font-size:10px;color:var(--mut);margin-top:2px;line-height:1.25}
.mbar{margin-top:6px;height:7px;background:#050910;border:1px solid var(--line);border-radius:3px;overflow:hidden}
.mbar-in{height:100%;width:0%;background:var(--water2);transition:width .25s,background .25s}

/* LED 상태 칩 */
.kv-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:7px}
.kv{background:#08101a;border:1px solid var(--line);border-radius:5px;padding:7px 8px;min-width:0}
.kv .k{font-size:10px;color:var(--mut);font-weight:700}
.kv .v{margin-top:4px;display:flex;flex-wrap:wrap;gap:4px;align-items:center}
.pill{display:inline-flex;align-items:center;gap:4px;padding:2px 6px;border-radius:3px;font-size:11px;font-weight:700;border:1px solid var(--line);background:#0d1826;color:var(--ink)}
.p-ok{color:var(--ok);border-color:rgba(34,197,94,.45);background:var(--ok-bg)}
.p-warn{color:var(--warn);border-color:rgba(245,158,11,.5);background:var(--warn-bg)}
.p-bad{color:#fca5a5;border-color:rgba(239,68,68,.6);background:var(--bad-bg)}
.p-mut{color:var(--mut)}

.ip-wrap{display:flex;flex-wrap:wrap;gap:5px;margin-top:6px}
.ip-chip{font-family:ui-monospace,Consolas,monospace;font-size:11px;padding:2px 6px;border-radius:3px;background:var(--bad-bg);border:1px solid rgba(239,68,68,.55);color:#fecaca}

/* 우측 요약 표 */
.sum-list{margin:0;padding:0;list-style:none}
.sum-row{display:flex;align-items:center;justify-content:space-between;gap:8px;padding:6px 4px;border-bottom:1px solid rgba(255,255,255,.06);font-size:12px}
.sum-row:last-child{border-bottom:none}
.sum-k{color:#b6cbe0;display:flex;align-items:center;gap:6px;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.sum-v{font-weight:800;white-space:nowrap}

table{width:100%;border-collapse:collapse;font-size:11px;table-layout:fixed}
th,td{padding:5px 6px;border-bottom:1px solid var(--line);text-align:left;overflow:hidden;text-overflow:ellipsis}
th{color:var(--mut);background:#08101a;font-weight:700}
td.diff{color:#fecaca;background:var(--bad-bg);font-weight:800}
.diff-box{margin-top:6px;display:flex;flex-direction:column;gap:4px}
.diff-msg{font-size:11px;color:#fca5a5;background:var(--bad-bg);border:1px solid rgba(239,68,68,.45);border-radius:4px;padding:4px 7px}

.legend{display:flex;flex-wrap:wrap;gap:10px;margin-top:6px;font-size:10px;color:var(--mut)}
.legend span{display:inline-flex;align-items:center;gap:4px}
.sw{width:11px;height:3px;display:inline-block;border-radius:2px}
.swb{width:11px;height:9px;display:inline-block;border-radius:2px}

.det{display:flex;gap:7px;align-items:baseline;padding:5px 2px;border-bottom:1px solid rgba(255,255,255,.05);font-size:11px;flex-wrap:wrap}
.det:last-child{border-bottom:none}
.det-msg{color:var(--ink);word-break:break-word;flex:1;min-width:140px}
.chip{flex:none;padding:1px 7px;border-radius:3px;font-size:10px;font-weight:800;color:#fff;background:#364b63}
.chip.hi{background:#b91c1c}
.chip.md{background:#b45309}
.chip.lo{background:#0369a1}

/* 보안 사이드카 지표 (--sidecar-metrics 를 줬을 때만 보인다) */
.sc-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:7px}
.sc-box{background:#08101a;border:1px solid var(--line);border-radius:5px;padding:6px 8px}
.sc-box .k{font-size:10px;color:var(--mut);font-weight:700}
.sc-box .v{font-size:17px;font-weight:800;margin-top:2px}
.sc-reasons{display:flex;flex-direction:column;gap:4px;margin-top:8px}
.sc-r{display:flex;justify-content:space-between;gap:8px;font-size:11px;padding:3px 6px;border-radius:4px;border:1px solid var(--line);background:#0a1420}
.sc-r.bad{border-color:rgba(239,68,68,.5);background:var(--bad-bg);color:#fecaca}
.sc-r.warn{border-color:rgba(245,158,11,.5);background:var(--warn-bg);color:#fde68a}

#errcard{border-color:rgba(239,68,68,.75);background:linear-gradient(180deg,#261015,#14090d)}
.err{color:#fecaca;font-size:12px;font-weight:700;word-break:break-word}

.foot{padding:4px 14px 16px;font-size:10px;color:var(--dim);display:flex;justify-content:space-between;gap:10px;flex-wrap:wrap}
</style></head><body>

<header class="topbar">
  <div class="brand">
    <div class="brand-mark seg">RTU</div>
    <div style="min-width:0">
      <div class="brand-title">RESERVOIR &amp; RTU TELEMETRY</div>
      <div class="brand-sub">Modbus TCP 읽기 전용 · 이 PC 의 시연 환경 (실제 시설 아님)</div>
    </div>
  </div>
  <div class="plant-banner">
    <h1>배수지 RTU · SCADA 감시 화면</h1>
    <div class="sub">실시간 감시 · RTU 상태 대조 · 보안 방어 모니터 (읽기 전용)</div>
  </div>
  <div class="net-box">
    <div class="net-row"><span class="mut">POLLING</span><span class="seg" style="color:#7dd3fc">1000 ms · RO</span></div>
    <div class="net-row"><span style="display:inline-flex;align-items:center;gap:5px"><i id="pollLed" class="led off"></i><span class="mut">CLOCK</span></span><span id="clock" class="seg" style="font-weight:700">--:--:--</span></div>
  </div>
</header>

<div class="strip">
  <div id="banner" class="offline" style="grid-column:span 2">
    <div style="display:flex;align-items:center;gap:8px;min-width:0">
      <i id="bled" class="led off"></i>
      <span id="btext" style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap">연결 중 · 상태 조회 대기</span>
    </div>
    <span id="bcode" class="seg" style="font-size:10px;padding:2px 6px;border:1px solid currentColor;border-radius:3px;flex:none">OFFLINE</span>
  </div>
  <div class="sbox"><span class="k">MODE</span><span id="topMode" class="v seg">-</span></div>
  <div class="sbox"><span class="k">SAFE MODE</span><span id="topSafe" class="v seg">-</span></div>
  <div class="sbox"><span class="k">BLOCKED</span><span id="topBlk" class="v seg">-</span></div>
  <div class="sbox"><span class="k">MISMATCH</span><span id="topMis" class="v seg">-</span></div>
</div>

<main>
  <div class="col-left">
    <section class="card">
      <div class="chdr"><h2>공정 라인 · 배수지 P&amp;ID (SCADA 측정)</h2><span class="badge seg">0–200 cm</span></div>
      <svg viewBox="0 0 740 330" role="img" aria-label="배수지 단계별 공정 및 탱크·펌프·밸브 계통도">
        <defs>
          <clipPath id="tankclip"><rect x="332" y="138" width="144" height="148" rx="6"/></clipPath>
          <linearGradient id="wgOk" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="#4fc3f7"/><stop offset="100%" stop-color="#156599"/></linearGradient>
          <linearGradient id="wgWarn" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="#fbbf24"/><stop offset="100%" stop-color="#92400e"/></linearGradient>
          <linearGradient id="wgBad" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="#f87171"/><stop offset="100%" stop-color="#991b1b"/></linearGradient>
        </defs>
        <rect x="8" y="6" width="724" height="318" rx="6" fill="#070e17" stroke="#1b324b"/>

        <g id="stages">
          <rect x="20" y="16" width="160" height="44" rx="4" fill="#0c1b2c" stroke="#244263"/>
          <circle cx="36" cy="30" r="9" fill="#0284c7"/><text x="36" y="33" text-anchor="middle" fill="#fff" font-size="10" font-weight="800">1</text>
          <text x="52" y="29" class="lbl">유입 계측</text><text x="52" y="45" class="mut seg" id="st1Txt">MODBUS IN</text>

          <rect x="190" y="16" width="170" height="44" rx="4" fill="#0c1b2c" stroke="#244263"/>
          <circle cx="206" cy="30" r="9" fill="#0284c7"/><text x="206" y="33" text-anchor="middle" fill="#fff" font-size="10" font-weight="800">2</text>
          <text x="222" y="29" class="lbl">양수 펌프 계통</text><text x="222" y="45" class="mut seg" id="st2Txt">PUMP / PWR</text>

          <rect x="370" y="16" width="180" height="44" rx="4" fill="#0c1b2c" stroke="#244263"/>
          <circle cx="386" cy="30" r="9" fill="#0284c7"/><text x="386" y="33" text-anchor="middle" fill="#fff" font-size="10" font-weight="800">3</text>
          <text x="402" y="29" class="lbl">배수지 저류조</text><text x="402" y="45" class="mut seg" id="st3Txt">LVL 0-200cm</text>

          <rect x="560" y="16" width="160" height="44" rx="4" fill="#0c1b2c" stroke="#244263"/>
          <circle cx="576" cy="30" r="9" fill="#0284c7"/><text x="576" y="33" text-anchor="middle" fill="#fff" font-size="10" font-weight="800">4</text>
          <text x="592" y="29" class="lbl">유출 · RTU 대조</text><text x="592" y="45" class="mut seg" id="st4Txt">VALVE / SYNC</text>
        </g>

        <path class="pipe-rim" d="M28 232 H332"/>
        <path class="pipe" d="M28 232 H332"/>
        <path id="fin" class="flow" d="M28 232 H332"/>
        <text x="28" y="214" class="mut">유입 (INFLOW)</text>

        <g transform="translate(148,232)">
          <circle r="27" fill="#0d1b2c" stroke="var(--tank)" stroke-width="3"/>
          <g id="impeller" class="spin">
            <path d="M0 -16 L7 0 L0 16 L-7 0 Z" fill="#38bdf8"/>
            <path d="M-16 0 L0 -7 L16 0 L0 7 Z" fill="#7dd3fc"/>
          </g>
          <circle r="4.5" fill="#f8fafc"/>
        </g>
        <text x="148" y="274" text-anchor="middle" class="lbl">양수 펌프</text>
        <text id="pumpTxt" x="148" y="289" text-anchor="middle" class="mut seg">-</text>

        <rect x="24" y="84" width="186" height="96" rx="4" fill="#091320" stroke="#213b57"/>
        <text x="34" y="102" class="mut">LT-101 · 수위 측정</text>
        <text id="lvl" x="34" y="130" class="big seg">- cm</text>
        <text x="34" y="152" class="mut">MOTOR · 온도 (≥70°C 경보)</text>
        <text id="motor" x="34" y="171" class="lbl seg" font-size="15">-</text>

        <rect x="332" y="138" width="144" height="148" rx="6" fill="#09121d" stroke="var(--tank)" stroke-width="3.5"/>
        <g clip-path="url(#tankclip)">
          <g id="water" transform="translate(0,286)">
            <rect id="wrect" x="290" y="4" width="230" height="160" fill="url(#wgOk)" opacity=".9"/>
            <path class="wave" d="M250 4 q20 -7 40 0 t40 0 t40 0 t40 0 t40 0 t40 0 t40 0 t40 0 t40 0 V24 H250Z" fill="#7dd3fc" opacity=".75"/>
          </g>
        </g>
        <g id="sp"></g>
        <text x="404" y="128" text-anchor="middle" class="lbl">배수지 탱크 (200cm)</text>

        <path class="pipe-rim" d="M476 232 H712"/>
        <path class="pipe" d="M476 232 H712"/>
        <path id="fout" class="flow" d="M476 232 H712"/>
        <text x="712" y="214" text-anchor="end" class="mut">유출 (OUTFLOW)</text>

        <g transform="translate(576,232)">
          <circle r="27" fill="#0d1b2c" stroke="var(--tank)" stroke-width="3"/>
          <g id="vshape">
            <path d="M-15 -12 L15 12 M-15 12 L15 -12" stroke="var(--bad)" stroke-width="5" stroke-linecap="round"/>
          </g>
        </g>
        <text x="576" y="274" text-anchor="middle" class="lbl">유출 밸브</text>
        <text id="valveTxt" x="576" y="289" text-anchor="middle" class="mut seg">-</text>

        <rect x="506" y="84" width="210" height="96" rx="4" fill="#091320" stroke="#213b57"/>
        <text x="516" y="102" class="mut">RTU / GATEWAY TELEMETRY</text>
        <text id="pidMode" x="516" y="123" class="lbl seg">MODE: -</text>
        <text id="pidPwr" x="516" y="143" class="mut seg">PWR: -</text>
        <text id="pidDiag" x="516" y="163" class="mut seg">DIAG: -</text>
      </svg>
    </section>

    <section class="card">
      <div class="chdr"><h2>최근 수위 추이 (2분 · 1초 샘플)</h2><span id="trendInfo" class="badge seg">0 / 120 s</span></div>
      <svg viewBox="0 0 740 156" role="img" aria-label="최근 2분 수위 추이">
        <rect x="40" y="8" width="686" height="128" fill="#070e17" stroke="#1b324b"/>
        <g id="grid"></g>
        <g id="marks"></g>
        <polyline id="trend" fill="none" stroke="var(--water2)" stroke-width="2.5" stroke-linejoin="round" stroke-linecap="round"/>
      </svg>
      <div class="legend">
        <span><i class="sw" style="background:var(--warn)"></i>상한 170cm / 하한 50cm</span>
        <span><i class="sw" style="background:var(--bad)"></i>고갈 ≤20cm / 넘침 ≥190cm</span>
        <span><i class="swb" style="background:rgba(239,68,68,.25);border:1px solid rgba(239,68,68,.6)"></i>불일치 구간</span>
        <span><i class="swb" style="background:rgba(245,158,11,.25);border:1px solid rgba(245,158,11,.6)"></i>방어 동작 구간</span>
      </div>
    </section>
  </div>

  <div class="col-mid">
    <section class="card">
      <div class="chdr"><h2>계기 게이지 (수위 · 모터 온도)</h2><span class="badge seg">GAUGE</span></div>
      <div class="g-pair">
        <div class="gcard">
          <div class="gtop">
            <svg viewBox="0 0 100 68" role="img" aria-label="수위 원형 게이지">
              <path d="M12 58 A38 38 0 0 1 88 58" fill="none" stroke="#16293d" stroke-width="9" stroke-linecap="round"/>
              <path id="lvlArc" d="M12 58 A38 38 0 0 1 88 58" fill="none" stroke="var(--water2)" stroke-width="9" stroke-linecap="round" stroke-dasharray="119.4" stroke-dashoffset="119.4"/>
              <line id="lvlNeedle" x1="50" y1="58" x2="18" y2="58" stroke="#f8fafc" stroke-width="2.2" stroke-linecap="round"/>
              <circle cx="50" cy="58" r="4" fill="#e8f1fa"/>
            </svg>
            <div style="min-width:0">
              <div class="gtitle">수위 (상170 / 하50)</div>
              <div id="lvlGVal" class="gval seg">-</div>
              <div id="lvlGSub" class="gsub">≤20 고갈 · ≥190 넘침</div>
            </div>
          </div>
          <div class="mbar"><div id="lvlBar" class="mbar-in"></div></div>
        </div>

        <div class="gcard">
          <div class="gtop">
            <svg viewBox="0 0 100 68" role="img" aria-label="모터 온도 원형 게이지">
              <path d="M12 58 A38 38 0 0 1 88 58" fill="none" stroke="#16293d" stroke-width="9" stroke-linecap="round"/>
              <path d="M70 24 A38 38 0 0 1 88 58" fill="none" stroke="rgba(239,68,68,.35)" stroke-width="9" stroke-linecap="round"/>
              <path id="motArc" d="M12 58 A38 38 0 0 1 88 58" fill="none" stroke="var(--ok)" stroke-width="9" stroke-linecap="round" stroke-dasharray="119.4" stroke-dashoffset="119.4"/>
              <line id="motNeedle" x1="50" y1="58" x2="18" y2="58" stroke="#f8fafc" stroke-width="2.2" stroke-linecap="round"/>
              <circle cx="50" cy="58" r="4" fill="#e8f1fa"/>
            </svg>
            <div style="min-width:0">
              <div class="gtitle">모터 온도 (≥70°C)</div>
              <div id="motGVal" class="gval seg">-</div>
              <div id="motGSub" class="gsub">RTU 온도 대기</div>
            </div>
          </div>
          <div class="mbar"><div id="motBar" class="mbar-in"></div></div>
        </div>
      </div>

      <div class="kv-grid" style="margin-top:8px">
        <div class="kv"><div class="k">펌프 · 밸브</div><div id="pvPill" class="v"><span class="pill p-mut">-</span></div></div>
        <div class="kv"><div class="k">제어 모드</div><div id="modePill" class="v"><span class="pill p-mut">-</span></div></div>
        <div class="kv"><div class="k">인터록 · 센서 의심</div><div id="diagPill" class="v"><span class="pill p-mut">-</span></div></div>
        <div class="kv"><div class="k">안전 모드 · 차단</div><div id="defPill" class="v"><span class="pill p-mut">-</span></div></div>
      </div>

      <div style="margin-top:8px;padding-top:6px;border-top:1px solid rgba(255,255,255,.06)">
        <div style="display:flex;justify-content:space-between;font-size:11px;color:var(--mut)">
          <span>차단된 출발지</span><span id="blkCnt" class="seg">0건</span>
        </div>
        <div id="blocked" class="ip-wrap"><span class="sub">차단된 출발지 없음</span></div>
      </div>
    </section>

    <section class="card">
      <div class="chdr"><h2>SCADA ↔ RTU 비교</h2><span class="badge seg">COMPARE</span></div>
      <table>
        <colgroup><col style="width:30%"><col style="width:35%"><col style="width:35%"></colgroup>
        <thead><tr><th>항목</th><th>SCADA</th><th>RTU</th></tr></thead>
        <tbody id="cmp"><tr><td colspan="3" class="sub">비교 대기 중</td></tr></tbody>
      </table>
      <div id="diffs" class="diff-box"></div>
    </section>
  </div>

  <div class="col-right">
    <section class="card">
      <div class="chdr"><h2>RTU · 방어 요약</h2><span class="badge seg">SUMMARY</span></div>
      <ul class="sum-list">
        <li class="sum-row"><span class="sum-k"><i id="sLed1" class="led off"></i>제어 모드</span><span id="sumMode" class="sum-v seg">-</span></li>
        <li class="sum-row"><span class="sum-k"><i id="sLed2" class="led off"></i>안전 모드</span><span id="sumSafe" class="sum-v seg">-</span></li>
        <li class="sum-row"><span class="sum-k"><i id="sLed3" class="led off"></i>차단 출발지</span><span id="sumBlk" class="sum-v seg">-</span></li>
        <li class="sum-row"><span class="sum-k"><i id="sLed4" class="led off"></i>불일치 항목</span><span id="sumMis" class="sum-v seg">-</span></li>
        <li class="sum-row"><span class="sum-k"><i class="led on"></i>전력 / 계측</span><span id="sumPwr" class="sum-v seg">-</span></li>
      </ul>
    </section>

    <section class="card" id="sccard" style="display:none">
      <div class="chdr"><h2>보안 사이드카 (신원 · 역할 · 안전 범위)</h2><span class="badge seg">/metrics</span></div>
      <div class="sc-grid">
        <div class="sc-box"><div class="k">요청 / 분</div><div id="scRate" class="v seg">-</div></div>
        <div class="sc-box"><div class="k">거부 누계</div><div id="scDenied" class="v seg">0</div></div>
      </div>
      <div id="scReasons" class="sc-reasons"></div>
      <div class="sub" style="font-size:10px;margin-top:6px">사이드카가 RTU 앞에서 거부한 요청의 이유별 누계. unsafe = 허용된 신원이어도 지금 수위와 안 맞는 명령</div>
    </section>

    <section class="card">
      <div class="chdr"><h2>최근 탐지</h2><span id="detCnt" class="badge seg">0건</span></div>
      <div id="dets"><div class="sub">최근 탐지 없음</div></div>
    </section>

    <section class="card" id="errcard" style="display:none">
      <div class="chdr"><h2>오류</h2><span class="badge" style="color:#fca5a5;border-color:rgba(239,68,68,.5)">ERR</span></div>
      <div id="errs" class="err"></div>
    </section>
  </div>
</main>
<div class="foot"><span>읽기 전용 화면 · 쓰기 기능 없음 · 127.0.0.1 에서만 연다</span><span>SCADA(Modbus) 값과 서버가 RTU 사건에서 계산한 값을 1초마다 비교</span></div>

<script>
const $=id=>document.getElementById(id),NS='http://www.w3.org/2000/svg';
const HIGH=170,LOW=50,HH=190,LL=20,MOTOR_WARN=70,HIST=120,ARC=119.4,hist=[],reqHist=[];
const B={
  ok:{led:'on',code:'NORMAL',txt:'정상 · SCADA 측정값과 RTU 상태 일치'},
  mismatch:{led:'bad',code:'MISMATCH',txt:'경보 · 데이터 불일치 (SCADA ≠ RTU)'},
  defense:{led:'warn',code:'DEFENSE',txt:'주의 · 방어 동작 중 (차단 · 안전 모드)'},
  offline:{led:'off',code:'OFFLINE',txt:'연결 저하 · 일부 값 조회 실패'}
};
const el=(t,a)=>{const e=document.createElementNS(NS,t);for(const k in a)e.setAttribute(k,a[k]);return e};
const esc=s=>String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
const clamp=(v,a,b)=>Math.max(a,Math.min(b,v));
const tankY=v=>286-clamp(v,0,200)*(148/200);
const trY=v=>136-clamp(v,0,200)*(128/200);

function setGauge(arcId,needleId,ratio){
  const r=clamp(ratio,0,1);
  $(arcId).setAttribute('stroke-dashoffset',(ARC*(1-r)).toFixed(1));
  const deg=180-r*180,rad=deg*Math.PI/180;
  $(needleId).setAttribute('x2',(50+30*Math.cos(rad)).toFixed(1));
  $(needleId).setAttribute('y2',(58-30*Math.sin(rad)).toFixed(1));
}

(function initSvg(){
  const g=$('sp');
  [[HH,'190','rgba(239,68,68,.8)','3 3'],[HIGH,'170','var(--warn)','4 3'],[LOW,'50','var(--warn)','4 3'],[LL,'20','rgba(239,68,68,.8)','3 3']].forEach(([v,t,col,dash])=>{
    const y=tankY(v);
    g.append(el('line',{x1:332,x2:476,y1:y,y2:y,stroke:col,'stroke-dasharray':dash,'stroke-width':1.4}));
    const tx=el('text',{x:480,y:y+3.5,fill:col,'font-size':'9.5','font-weight':'700','class':'seg'});
    tx.textContent=t;
    g.append(tx);
  });
  const gr=$('grid');
  [0,20,50,100,150,170,190,200].forEach(v=>{
    const y=trY(v);
    const isLim=(v===HIGH||v===LOW),isExt=(v===HH||v===LL);
    const col=isExt?'rgba(239,68,68,.45)':(isLim?'rgba(245,158,11,.5)':'rgba(255,255,255,.07)');
    const ln={x1:40,x2:726,y1:y,y2:y,stroke:col};
    if(isLim||isExt)ln['stroke-dasharray']='4 3';
    gr.append(el('line',ln));
    if([0,50,100,150,200].includes(v)){
      const lb=el('text',{x:34,y:y+3.5,'text-anchor':'end',fill:'var(--mut)','font-size':'10','class':'seg'});
      lb.textContent=v;
      gr.append(lb);
    }
  });
})();

function drawTrend(){
  const n=hist.length;
  $('trendInfo').textContent=n+' / '+HIST+' s';
  if(!n){$('trend').setAttribute('points','');$('marks').innerHTML='';return}
  const X=i=>40+(686*(i+Math.max(0,HIST-n)))/(HIST-1);
  $('trend').setAttribute('points',hist.map((p,i)=>X(i).toFixed(1)+','+trY(p.v).toFixed(1)).join(' '));
  const m=$('marks');m.innerHTML='';let st=-1;
  for(let i=0;i<=n;i++){
    const k=i<n?hist[i].k:'';
    if(st>=0&&(i===n||k!==hist[st].k)){
      const c=hist[st].k,x1=X(st),x2=X(i-1);
      m.append(el('rect',{x:x1.toFixed(1),y:8,width:Math.max(3,(x2-x1)).toFixed(1),height:128,fill:c==='mismatch'?'rgba(239,68,68,.22)':'rgba(245,158,11,.2)'}));
      st=-1;
    }
    if(i<n&&k&&st<0)st=i;
  }
}

function levelTone(v){
  if(v>=HH||v<=LL)return 'bad';
  if(v>=HIGH||v<=LOW)return 'warn';
  return 'ok';
}

function renderScada(c,status){
  if(!c){
    $('water').setAttribute('transform','translate(0,286)');
    $('lvl').textContent='- cm';$('lvl').style.fill='var(--mut)';
    $('motor').textContent='-';$('motor').style.fill='var(--mut)';
    $('lvlGVal').textContent='-';$('lvlGVal').style.color='var(--mut)';
    $('lvlGSub').textContent='SCADA 연결 없음';$('lvlBar').style.width='0%';
    setGauge('lvlArc','lvlNeedle',0);
    $('motGVal').textContent='-';$('motGVal').style.color='var(--mut)';
    $('motGSub').textContent='SCADA 연결 없음';$('motBar').style.width='0%';
    setGauge('motArc','motNeedle',0);
    $('impeller').setAttribute('class','spin');
    $('fin').setAttribute('class','flow');$('fout').setAttribute('class','flow');
    $('pumpTxt').textContent='-';$('valveTxt').textContent='-';
    $('pidMode').textContent='MODE: -';$('pidPwr').textContent='PWR: -';$('pidDiag').textContent='DIAG: -';
    $('pvPill').innerHTML='<span class="pill p-mut">미수신</span>';
    $('modePill').innerHTML='<span class="pill p-mut">미수신</span>';
    $('diagPill').innerHTML='<span class="pill p-mut">미수신</span>';
    $('topMode').textContent='-';$('topMode').style.color='var(--mut)';
    $('sumMode').textContent='-';$('sumPwr').textContent='-';
    $('sLed1').className='led off';
    return;
  }

  const lv=Number(c.level)||0,lt=levelTone(lv);
  const wFill=lt==='bad'?'url(#wgBad)':(lt==='warn'?'url(#wgWarn)':'url(#wgOk)');
  const lCol=lt==='bad'?'#f87171':(lt==='warn'?'#fbbf24':'#f8fafc');

  $('water').setAttribute('transform','translate(0,'+tankY(lv)+')');
  $('wrect').setAttribute('fill',wFill);
  $('lvl').textContent=lv+' cm';$('lvl').style.fill=lCol;
  $('st3Txt').textContent='LVL '+lv+' cm';

  setGauge('lvlArc','lvlNeedle',lv/200);
  $('lvlArc').setAttribute('stroke',lt==='bad'?'var(--bad)':(lt==='warn'?'var(--warn)':'var(--water2)'));
  $('lvlGVal').textContent=lv+' cm';$('lvlGVal').style.color=lCol;
  $('lvlGSub').textContent=lv>=HH?'넘침 경보 (≥190cm)':(lv<=LL?'고갈 경보 (≤20cm)':(lv>=HIGH?'상한 주의 (≥170cm)':(lv<=LOW?'하한 주의 (≤50cm)':'정상 범위')));
  $('lvlBar').style.width=clamp((lv/200)*100,0,100).toFixed(1)+'%';
  $('lvlBar').style.background=lt==='bad'?'var(--bad)':(lt==='warn'?'var(--warn)':'var(--water2)');

  $('impeller').setAttribute('class','spin'+(c.pump?' on':''));
  $('fin').setAttribute('class','flow'+(c.pump?' on':''));
  $('fout').setAttribute('class','flow'+(c.valve?' on':''));
  $('pumpTxt').textContent=c.pump?'ON (가동)':'OFF (정지)';
  $('pumpTxt').setAttribute('fill',c.pump?'var(--ok)':'var(--mut)');
  $('valveTxt').textContent=c.valve?'OPEN (열림)':'CLOSE (닫힘)';
  $('valveTxt').setAttribute('fill',c.valve?'var(--ok)':'#fca5a5');
  $('st2Txt').textContent='PUMP '+(c.pump?'ON':'OFF');
  $('st4Txt').textContent='VALVE '+(c.valve?'OPEN':'CLS');
  $('vshape').innerHTML=c.valve
    ?'<path d="M-16 -10 L0 0 L-16 10 Z M16 -10 L0 0 L16 10 Z" fill="var(--ok)"/>'
    :'<path d="M-15 -12 L15 12 M-15 12 L15 -12" stroke="var(--bad)" stroke-width="5" stroke-linecap="round"/>';

  $('pvPill').innerHTML=
    '<span class="pill '+(c.pump?'p-ok':'p-mut')+'"><i class="led '+(c.pump?'on':'off')+'"></i>펌프 '+(c.pump?'ON':'OFF')+'</span>'+
    '<span class="pill '+(c.valve?'p-ok':'p-warn')+'"><i class="led '+(c.valve?'on':'warn')+'"></i>밸브 '+(c.valve?'OPEN':'CLOSE')+'</span>';

  if(c.gen===null){
    const t=Number(c.motor)||0,hot=t>=MOTOR_WARN,mCol=hot?'#f87171':'#f8fafc';
    $('motor').textContent=t.toFixed(1)+'°C'+(c.interlock?' [인터록]':'');
    $('motor').style.fill=mCol;
    setGauge('motArc','motNeedle',t/100);
    $('motArc').setAttribute('stroke',hot?'var(--bad)':'var(--ok)');
    $('motGVal').textContent=t.toFixed(1)+'°C';$('motGVal').style.color=mCol;
    $('motGSub').textContent=hot?'과열 경보 (≥70°C)':'정상 온도 (<70°C)';
    $('motBar').style.width=clamp(t,0,100).toFixed(1)+'%';
    $('motBar').style.background=hot?'var(--bad)':'var(--ok)';

    $('modePill').innerHTML=c.manual
      ?'<span class="pill p-bad"><i class="led bad"></i>수동 (외부 명령)</span>'
      :'<span class="pill p-ok"><i class="led on"></i>자동 제어</span>';
    $('topMode').textContent=c.manual?'MANUAL':'AUTO';
    $('topMode').style.color=c.manual?'#fca5a5':'var(--ok)';
    $('sumMode').textContent=c.manual?'수동 (외부)':'자동';
    $('sLed1').className='led '+(c.manual?'bad':'on');
    $('pidMode').textContent='MODE: '+(c.manual?'MANUAL':'AUTO');

    const bits=[],names=[];
    if(c.interlock){bits.push('<span class="pill p-warn"><i class="led warn"></i>인터록</span>');names.push('INTERLOCK')}
    if(c.suspect){bits.push('<span class="pill p-bad"><i class="led bad"></i>센서 의심</span>');names.push('SENSOR?')}
    if(c.rtu_safe){bits.push('<span class="pill p-warn"><i class="led warn"></i>RTU 안전</span>');names.push('RTU SAFE')}
    $('diagPill').innerHTML=bits.length?bits.join(''):'<span class="pill p-ok"><i class="led on"></i>정상</span>';
    $('pidDiag').textContent='DIAG: '+(names.length?names.join(','):'NORMAL');
    $('pidPwr').textContent='PWR: RTU MAP (N/A)';
    $('sumPwr').textContent='RTU 지도 (전력 없음)';
  }else{
    $('motor').textContent='N/A (GW)';$('motor').style.fill='var(--mut)';
    setGauge('motArc','motNeedle',0);
    $('motArc').setAttribute('stroke','var(--dim)');
    $('motGVal').textContent='-';$('motGVal').style.color='var(--mut)';
    $('motGSub').textContent='게이트웨이 지도 미제공';$('motBar').style.width='0%';

    $('modePill').innerHTML='<span class="pill p-ok"><i class="led on"></i>자동 (GW)</span>';
    $('topMode').textContent='AUTO (GW)';$('topMode').style.color='var(--ok)';
    $('sumMode').textContent='자동 (GW)';$('sLed1').className='led on';
    $('diagPill').innerHTML='<span class="pill p-mut">GW 지도 미제공</span>';
    const gkw=Number(c.gen)||0,pkw=Number(c.pump_kw)||0;
    $('pidMode').textContent='MODE: AUTO (GW)';
    $('pidPwr').textContent='GEN '+gkw.toFixed(1)+'kW · PMP '+pkw.toFixed(1)+'kW';
    $('pidDiag').textContent='DIAG: GW MAP';
    $('sumPwr').textContent=gkw.toFixed(1)+'kW / '+pkw.toFixed(1)+'kW';
  }

  const mk=(status==='mismatch'||c.manual)?'mismatch':(status==='defense'?'defense':'');
  hist.push({v:lv,k:mk});
  if(hist.length>HIST)hist.shift();
  drawTrend();
}

function renderDefense(s){
  const safe=Boolean(s.safe_mode),blks=Array.isArray(s.blocked)?s.blocked:[];
  $('topSafe').textContent=safe?'ON':'OFF';$('topSafe').style.color=safe?'var(--warn)':'var(--ok)';
  $('topBlk').textContent=blks.length+'건';$('topBlk').style.color=blks.length?'#fca5a5':'var(--ok)';
  $('blkCnt').textContent=blks.length+'건';
  $('sumSafe').textContent=safe?'활성 (ON)':'비활성 (OFF)';$('sLed2').className='led '+(safe?'warn':'on');
  $('sumBlk').textContent=blks.length+'건';$('sLed3').className='led '+(blks.length?'bad':'on');
  $('defPill').innerHTML=
    '<span class="pill '+(safe?'p-warn':'p-ok')+'"><i class="led '+(safe?'warn':'on')+'"></i>안전 '+(safe?'ON':'OFF')+'</span>'+
    '<span class="pill '+(blks.length?'p-bad':'p-mut')+'"><i class="led '+(blks.length?'bad':'off')+'"></i>차단 '+blks.length+'</span>';
  $('blocked').innerHTML=blks.length
    ?blks.map(ip=>'<span class="ip-chip">'+esc(ip)+'</span>').join('')
    :'<span class="sub">차단된 출발지 없음</span>';
}

function renderCompare(s){
  const c=s.scada,r=s.rtu,mis=Array.isArray(s.mismatch)?s.mismatch:[];
  $('topMis').textContent=mis.length+'건';$('topMis').style.color=mis.length?'#fca5a5':'var(--ok)';
  $('sumMis').textContent=mis.length+'건';$('sLed4').className='led '+(mis.length?'bad':'on');

  if(!c||!r||!r.known){
    $('cmp').innerHTML='<tr><td colspan="3" class="sub">서버가 아직 RTU 상태를 모릅니다</td></tr>';
  }else{
    const rows=[
      ['밸브',c.valve?'열림':'닫힘',r.valve?'열림':'닫힘'],
      ['펌프',c.pump?'켜짐':'꺼짐',r.pump?'켜짐':'꺼짐']
    ];
    if(c.gen!==null){
      rows.unshift(['수위(cm)',c.level,r.level]);
      rows.push(['발전(kW)',c.gen,r.gen]);
    }
    if(c.manual!==undefined){
      rows.push(['모드',c.manual?'수동':'자동','자동']);
    }
    $('cmp').innerHTML=rows.map(x=>{
      const d=mis.length>0&&String(x[1])!==String(x[2]);
      return '<tr><td>'+esc(x[0])+'</td><td class="seg'+(d?' diff':'')+'">'+esc(x[1])+'</td><td class="seg">'+esc(x[2])+'</td></tr>';
    }).join('');
  }
  $('diffs').innerHTML=mis.map(m=>'<div class="diff-msg">'+esc(m)+'</div>').join('');
}

function detSev(kind){
  if(/UNAUTH|HONEYPOT|SPOOF|FDI|INTRUSION|TAMPER|FLOOD/i.test(kind))return 'hi';
  if(/RECON|SCAN|PROBE|BRUTE|ANOMALY|WARN/i.test(kind))return 'md';
  return 'lo';
}

function renderDets(dets){
  const list=Array.isArray(dets)?dets:[];
  $('detCnt').textContent=list.length+'건';
  if(!list.length){$('dets').innerHTML='<div class="sub">최근 탐지 없음</div>';return}
  $('dets').innerHTML=list.map(d=>{
    const m=String(d).match(/^(\S+)\s+(\S+)\s*(.*)$/)||[0,'--:--:--','EVENT',String(d)];
    return '<div class="det"><span class="sub seg">'+esc(m[1])+'</span><span class="chip '+detSev(m[2])+'">'+esc(m[2])+'</span><span class="det-msg">'+esc(m[3])+'</span></div>';
  }).join('');
}

// 사이드카 지표 (s.sidecar 가 null 이면 카드를 숨긴다 - --sidecar-metrics 를 안 줬거나 못 읽을 때)
function renderSidecar(sc){
  const card=$('sccard');
  if(!sc){card.style.display='none';reqHist.length=0;return}
  card.style.display='block';
  const total=Object.values(sc.requests||{}).reduce((a,b)=>a+b,0);
  reqHist.push({t:Date.now(),n:total});
  while(reqHist.length>1&&Date.now()-reqHist[0].t>60000)reqHist.shift();
  const dt=(reqHist[reqHist.length-1].t-reqHist[0].t)/60000;
  $('scRate').textContent=dt>0.01?Math.round((reqHist[reqHist.length-1].n-reqHist[0].n)/dt)+'':'-';
  const den=sc.denied||{},keys=Object.keys(den).sort();
  $('scDenied').textContent=Object.values(den).reduce((a,b)=>a+b,0);
  $('scReasons').innerHTML=keys.length
    ?keys.map(k=>'<div class="sc-r '+(/^unsafe|no_role|fc|addr/.test(k)?'bad':'warn')+'"><span class="seg">'+esc(k)+'</span><b class="seg">'+esc(den[k])+'</b></div>').join('')
    :'<div class="sub" style="font-size:11px">거부된 요청 없음</div>';
}

async function tick(){
  try{
    const res=await fetch('/state',{cache:'no-store'});
    if(!res.ok)throw new Error('HTTP '+res.status);
    const s=await res.json();
    const st=B[s.status]?s.status:'offline',meta=B[st];

    $('clock').textContent=s.time||'--:--:--';
    $('pollLed').className='led on';
    $('banner').className=st;
    $('bled').className='led '+meta.led;
    $('btext').textContent=meta.txt;
    $('bcode').textContent=meta.code;

    renderScada(s.scada||null,st);
    renderDefense(s);
    renderCompare(s);
    renderDets(s.detections);
    renderSidecar(s.sidecar||null);

    const errs=Array.isArray(s.errors)?s.errors:[];
    $('errcard').style.display=errs.length?'block':'none';
    $('errs').textContent=errs.join(' · ');
  }catch(e){
    $('pollLed').className='led bad';
    $('banner').className='offline';
    $('bled').className='led off';
    $('btext').textContent='연결 오류 · /state 응답 실패';
    $('bcode').textContent='DISCONNECTED';
  }
}
tick();
setInterval(tick,1000);
</script></body></html>"""


def make_handler(get_state):
    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/state":
                body, ctype = json.dumps(get_state(), ensure_ascii=False).encode(), "application/json; charset=utf-8"
            elif self.path in ("/", "/index.html"):
                body, ctype = PAGE.encode(), "text/html; charset=utf-8"
            else:
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass
    return H


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--server", default="http://127.0.0.1:8090")
    ap.add_argument("--modbus-host", default="127.0.0.1")
    ap.add_argument("--modbus-port", type=int, default=5020)
    ap.add_argument("--map", choices=["gateway", "rtu"], default="gateway", help="레지스터 지도: gateway(modbus/gateway.py) 또는 rtu(testbed/rtu_emulator)")
    ap.add_argument("--port", type=int, default=8095)
    ap.add_argument("--bind", default="127.0.0.1", help="화면을 여는 주소 (컨테이너 안에서는 0.0.0.0 - 게시 포트는 호스트의 127.0.0.1 에만 연다)")
    ap.add_argument("--site", default=None, help="사이트 ID (기본: firmware/rtu/secrets.h 의 SITE_ID)")
    ap.add_argument("--poll-s", type=float, default=0.0,
                    help="이 간격(초)으로 화면과 상관없이 계속 읽는다 - 실제 SCADA 처럼. 0 이면 화면(/state)이 열릴 때만 읽는다(예전 동작)")
    ap.add_argument("--sidecar-metrics", default=None, help="사이드카 /metrics 주소 (예: http://127.0.0.1:9102/metrics). 주면 화면에 '보안 사이드카' 카드가 나온다")
    a = ap.parse_args()
    site = a.site or gw_mod.read_secrets()["SITE_ID"]
    token = os.environ.get("OPERATOR_TOKEN", "")
    lock = threading.Lock()
    client = ModbusTcpClient(a.modbus_host, port=a.modbus_port, timeout=2)

    def read():
        if not client.connected and not client.connect():
            raise OSError(f"게이트웨이 {a.modbus_host}:{a.modbus_port} 에 접속 못 함")
        return read_scada_rtu(client) if a.map == "rtu" else read_scada(client)

    def det():
        req = urllib.request.Request(f"{a.server}/api/v1/sites/{site}/detections?minutes=60", headers={"Authorization": f"Bearer {token}"})
        ds = json.loads(urllib.request.urlopen(req, timeout=5).read())["detections"]
        return [f"{time.strftime('%H:%M:%S', time.localtime(d['created_at']))}  {d['kind']}  {d.get('detail', '')}" for d in ds[-8:]][::-1]

    def sidecar():
        return parse_metrics(urllib.request.urlopen(a.sidecar_metrics, timeout=3).read().decode("utf-8", "replace"))

    last_state: dict = {}

    def get_state():
        # pymodbus 클라이언트는 한 번에 한 요청. 다른 읽기가 진행 중이면 기다리지 않고 직전 결과를 준다 (12-08 시연 녹화에서 발견:
        # 링크가 끊긴 동안 화면 요청이 2초 시간 제한마다 잠금 앞에 줄을 섰다가 복구 순간 한꺼번에 읽어 5초에 81건 →
        # 라우터 센서가 정상 SCADA 를 MODBUS_FLOOD 로 탐지했다. 탐지는 옳았고 고칠 곳은 SCADA 쪽이었다)
        if not lock.acquire(blocking=False):
            if last_state:
                return last_state["v"]
            lock.acquire()
        try:
            st = build_state(read, lambda: gw_mod.derive_state(gw_mod.fetch_events(a.server, site, token)),
                             lambda: gw_mod.fetch_policy(a.server, site, token), det, fetch_sidecar=sidecar if a.sidecar_metrics else None)
            last_state["v"] = st
            return st
        finally:
            lock.release()
    def poll_forever():
        """화면을 아무도 안 열어도 SCADA 는 주기적으로 읽는다. 라우터 센서의 통신 품질 · 물질수지 검사가 이 폴링을 본다 (12-08:
        예전엔 화면 요청 때만 읽어서 테스트베드의 '정상 폴링'이 실제로는 시나리오가 화면을 부를 때뿐이었다)."""
        while True:
            time.sleep(a.poll_s)
            with lock:
                try:
                    read()
                except Exception:                            # noqa: BLE001 - 통신 실패는 화면 쪽이 보여 준다. 다음 주기에 다시 연결
                    client.close()

    if a.poll_s > 0:
        threading.Thread(target=poll_forever, daemon=True).start()
    print(f"SCADA 화면: http://127.0.0.1:{a.port}  (게이트웨이 {a.modbus_host}:{a.modbus_port} · 서버 {a.server} · 읽기 전용)", flush=True)
    ThreadingHTTPServer((a.bind, a.port), make_handler(get_state)).serve_forever()


if __name__ == "__main__":
    main()
