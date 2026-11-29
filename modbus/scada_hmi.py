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
    """RTU 에뮬레이터(testbed/rtu_emulator)의 레지스터 지도로 읽는다: 입력 0 수위 · 1 모터 온도×10 · 2 상태 비트, 코일 0 밸브 · 1 펌프 · 2 수동 모드."""
    ir = client.read_input_registers(0, 3, slave=1)
    co = client.read_coils(0, 3, slave=1)
    if ir.isError() or co.isError():
        raise OSError("Modbus 읽기 실패")
    bits = ir.registers[2]
    return {"level": ir.registers[0], "motor": ir.registers[1] / 10, "valve": bool(co.bits[0]), "pump": bool(co.bits[1]),
            "manual": bool(co.bits[2]), "interlock": bool(bits & 2), "suspect": bool(bits & 4), "rtu_safe": bool(bits & 8),
            "gen": None, "pump_kw": None}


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


def build_state(read, fetch_rtu, fetch_policy, fetch_detections, now=None) -> dict:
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
  --bg:#070a0e;--bg2:#0c1117;--card:#101720;--card2:#151f2b;
  --ink:#e6edf5;--mut:#8b9bb0;--dim:#56667a;
  --line:#243242;--line-hi:#394d63;
  --ok:#22c55e;--ok-bg:rgba(34,197,94,.12);--ok-glow:0 0 10px rgba(34,197,94,.65);
  --warn:#eab308;--warn-bg:rgba(234,179,8,.13);--warn-glow:0 0 10px rgba(234,179,8,.65);
  --bad:#ef4444;--bad-bg:rgba(239,68,68,.14);--bad-glow:0 0 12px rgba(239,68,68,.75);
  --water:#2589bd;--water2:#4fc3f7;--pipe:#47586b;--tank:#7d92a8
}
*{box-sizing:border-box}
html,body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.45 system-ui,"Malgun Gothic",sans-serif;overflow-x:hidden}
body{background-image:radial-gradient(circle at 50% 0%,rgba(79,195,247,.05),transparent 55%),linear-gradient(180deg,var(--bg),#05080b)}
.num{font-variant-numeric:tabular-nums;letter-spacing:.02em}
.seg{font-family:ui-monospace,"Cascadia Code","Consolas",monospace;font-variant-numeric:tabular-nums;letter-spacing:.04em}

header{padding:11px 18px;background:linear-gradient(180deg,#121a24,#0b1016);border-bottom:1px solid var(--line);display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap}
.title-wrap{display:flex;align-items:center;gap:12px;min-width:0}
.rack-badge{font-size:11px;font-weight:700;padding:4px 8px;border-radius:4px;border:1px solid var(--line-hi);background:var(--card2);color:var(--water2);letter-spacing:.06em;flex:none}
h1{font-size:17px;margin:0;font-weight:700;letter-spacing:.01em}
.sub{color:var(--mut);font-size:12px;margin-top:2px;overflow:hidden;text-overflow:ellipsis}
.hdr-right{display:flex;align-items:center;gap:14px;flex-wrap:wrap}
.ro-tag{font-size:11px;font-weight:700;padding:3px 9px;border-radius:4px;border:1px solid #2e4359;background:#0d1620;color:#8ab8df}
.live{display:inline-flex;align-items:center;gap:7px;font-size:12px;color:var(--mut);background:var(--card);padding:4px 10px;border-radius:4px;border:1px solid var(--line)}
.led{width:9px;height:9px;border-radius:50%;display:inline-block;flex:none;background:var(--dim)}
.led.on{background:var(--ok);box-shadow:var(--ok-glow);animation:blink 1.5s infinite}
.led.warn{background:var(--warn);box-shadow:var(--warn-glow)}
.led.bad{background:var(--bad);box-shadow:var(--bad-glow);animation:blink .8s infinite}
.led.off{background:var(--dim);box-shadow:none}
@keyframes blink{50%{opacity:.3}}

#banner{margin:12px 18px 0;padding:10px 14px;border-radius:6px;font-weight:700;display:flex;align-items:center;justify-content:space-between;gap:12px;border:1px solid var(--line);background:linear-gradient(90deg,#121922,#0d131a);position:relative;overflow:hidden}
#banner::before{content:"";position:absolute;left:0;top:0;bottom:0;width:5px;background:var(--dim)}
#banner.ok{border-color:rgba(34,197,94,.55);color:var(--ok);background:linear-gradient(90deg,rgba(34,197,94,.14),var(--card) 35%)}
#banner.ok::before{background:var(--ok);box-shadow:var(--ok-glow)}
#banner.mismatch{border-color:rgba(239,68,68,.7);color:#fca5a5;background:linear-gradient(90deg,rgba(239,68,68,.22),var(--card) 40%);animation:alarm 1s infinite}
#banner.mismatch::before{background:var(--bad);box-shadow:var(--bad-glow)}
#banner.defense{border-color:rgba(234,179,8,.65);color:#fde047;background:linear-gradient(90deg,rgba(234,179,8,.18),var(--card) 40%)}
#banner.defense::before{background:var(--warn);box-shadow:var(--warn-glow)}
#banner.offline{border-color:var(--line-hi);color:var(--mut)}
@keyframes alarm{50%{box-shadow:inset 0 0 24px rgba(239,68,68,.22)}}
.b-left{display:flex;align-items:center;gap:10px;min-width:0}
.b-mode{font-size:11px;padding:2px 8px;border-radius:3px;border:1px solid currentColor;opacity:.9;flex:none}

main{display:grid;grid-template-columns:repeat(12,minmax(0,1fr));gap:12px;padding:12px 18px 24px}
.card{background:linear-gradient(180deg,var(--card2),var(--card));border:1px solid var(--line);border-radius:8px;padding:12px 14px;box-shadow:inset 0 1px 0 rgba(255,255,255,.04);min-width:0}
.card-hdr{display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:8px;padding-bottom:6px;border-bottom:1px solid rgba(255,255,255,.06)}
.card h2{font-size:12px;margin:0;color:#b8c7d9;font-weight:700;letter-spacing:.05em;text-transform:uppercase}
.tag-mini{font-size:11px;color:var(--mut);padding:1px 6px;border-radius:3px;background:var(--bg2);border:1px solid var(--line);flex:none}

.c7{grid-column:span 7}.c5{grid-column:span 5}.c8{grid-column:span 8}.c4{grid-column:span 4}.c6{grid-column:span 6}.c12{grid-column:1/-1}
@media (max-width:1040px){.c7,.c5,.c8,.c4,.c6{grid-column:1/-1}}

svg{width:100%;height:auto;display:block}
.pipe{stroke:var(--pipe);stroke-width:11;fill:none;stroke-linecap:round;stroke-linejoin:round}
.pipe-rim{stroke:#19232e;stroke-width:15;fill:none;stroke-linecap:round;stroke-linejoin:round}
.flow{stroke:var(--water2);stroke-width:4;fill:none;stroke-dasharray:8 8;stroke-linecap:round;opacity:0}
.flow.on{opacity:1;animation:dash .65s linear infinite}
@keyframes dash{to{stroke-dashoffset:-16}}
.wave{animation:wave 2.8s linear infinite}
@keyframes wave{to{transform:translateX(-80px)}}
.spin{transform-box:fill-box;transform-origin:center}
.spin.on{animation:spin .9s linear infinite}
@keyframes spin{to{transform:rotate(360deg)}}
.lbl{fill:var(--ink);font-size:12px;font-weight:600}
.mut{fill:var(--mut);font-size:11px}
.big{fill:var(--ink);font-size:26px;font-weight:700}

.gauges-row{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px;margin-bottom:10px}
@media (max-width:560px){.gauges-row{grid-template-columns:1fr}}
.gbox{background:var(--bg2);border:1px solid var(--line);border-radius:6px;padding:10px;display:flex;align-items:center;gap:10px;min-width:0}
.gbox svg{width:116px;height:78px;flex:none}
.ginfo{min-width:0;flex:1}
.gtitle{font-size:11px;color:var(--mut);font-weight:600}
.gval{font-size:21px;font-weight:700;margin:2px 0;white-space:nowrap}
.gsub{font-size:11px;color:var(--mut);line-height:1.35}
.bar-wrap{margin-top:6px;height:8px;background:#080c10;border:1px solid var(--line);border-radius:4px;overflow:hidden;position:relative}
.bar-fill{height:100%;width:0%;background:var(--ok);transition:width .25s,background .25s}

.status-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:8px}
.kv{background:var(--bg2);border:1px solid var(--line);border-radius:6px;padding:8px 10px;min-width:0}
.kv .k{font-size:11px;color:var(--mut);display:flex;align-items:center;justify-content:space-between;gap:6px}
.kv .v{font-size:15px;font-weight:700;margin-top:4px;display:flex;align-items:center;gap:7px;flex-wrap:wrap}
.pill{display:inline-flex;align-items:center;gap:5px;padding:2px 8px;border-radius:4px;font-size:12px;font-weight:700;border:1px solid var(--line);background:var(--card)}
.p-ok{color:var(--ok);border-color:rgba(34,197,94,.45);background:var(--ok-bg)}
.p-warn{color:var(--warn);border-color:rgba(234,179,8,.5);background:var(--warn-bg)}
.p-bad{color:#fca5a5;border-color:rgba(239,68,68,.6);background:var(--bad-bg)}
.p-mut{color:var(--mut)}

.blk-box{margin-top:8px;padding:8px 10px;border-radius:6px;background:var(--bg2);border:1px solid var(--line);font-size:12px}
.blk-list{display:flex;flex-wrap:wrap;gap:6px;margin-top:6px}
.ip-tag{font-family:ui-monospace,Consolas,monospace;font-size:12px;padding:2px 7px;border-radius:4px;background:var(--bad-bg);border:1px solid rgba(239,68,68,.55);color:#fecaca}

table{width:100%;border-collapse:collapse;font-size:12px;table-layout:fixed}
th,td{text-align:left;padding:6px 7px;border-bottom:1px solid var(--line);overflow:hidden;text-overflow:ellipsis}
th{color:var(--mut);font-weight:700;background:var(--bg2)}
td.diff{color:#fecaca;background:var(--bad-bg);font-weight:700;border-bottom-color:rgba(239,68,68,.45)}
.diffs-wrap{margin-top:8px;display:flex;flex-direction:column;gap:4px}
.diff-item{font-size:12px;color:#fca5a5;background:var(--bad-bg);border:1px solid rgba(239,68,68,.4);border-radius:4px;padding:5px 8px}

.legend{display:flex;flex-wrap:wrap;gap:12px;margin-top:8px;font-size:11px;color:var(--mut)}
.legend span{display:inline-flex;align-items:center;gap:5px}
.sw{width:12px;height:3px;display:inline-block;border-radius:2px}
.sw-box{width:12px;height:10px;display:inline-block;border-radius:2px}

.det{display:flex;gap:8px;align-items:baseline;padding:6px 4px;border-bottom:1px solid rgba(255,255,255,.05);font-size:12px;flex-wrap:wrap}
.det:last-child{border-bottom:none}
.det-msg{color:var(--ink);word-break:break-word;flex:1;min-width:160px}
.chip{flex:none;padding:2px 8px;border-radius:4px;font-size:11px;font-weight:700;color:#fff;background:#374657;letter-spacing:.02em}
.chip.hi{background:#b91c1c;box-shadow:0 0 8px rgba(239,68,68,.35)}
.chip.md{background:#a16207}
.chip.lo{background:#0369a1}

#errcard{border-color:rgba(239,68,68,.7);background:linear-gradient(180deg,#241115,#150b0e)}
.err{color:#fecaca;font-size:12px;font-weight:600;word-break:break-word}
</style></head><body>
<header>
  <div class="title-wrap">
    <span class="rack-badge">RTU-HMI · 01</span>
    <div>
      <h1>배수지 RTU - SCADA 감시 화면</h1>
      <div class="sub">Modbus TCP 읽기 전용 · 이 PC 의 시연 환경 (실제 시설 아님)</div>
    </div>
  </div>
  <div class="hdr-right">
    <span class="ro-tag">READ ONLY · POLL 1s</span>
    <div class="live"><i id="pollLed" class="led off"></i><span id="clock" class="seg">--:--:--</span></div>
  </div>
</header>

<div id="banner" class="offline">
  <div class="b-left"><i id="bled" class="led off"></i><span id="btext">연결 중 · 상태 조회 대기</span></div>
  <span id="bcode" class="b-mode seg">OFFLINE</span>
</div>

<main>
  <section class="card c7">
    <div class="card-hdr"><h2>공정도 (P&amp;ID · SCADA 측정)</h2><span class="tag-mini">TANK 0–200 cm</span></div>
    <svg viewBox="0 0 740 315" role="img" aria-label="배수지 탱크, 펌프, 밸브 공정도">
      <defs>
        <clipPath id="tankclip"><rect x="292" y="42" width="156" height="224" rx="6"/></clipPath>
        <linearGradient id="wgOk" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="#4fc3f7"/><stop offset="100%" stop-color="#156599"/></linearGradient>
        <linearGradient id="wgWarn" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="#facc15"/><stop offset="100%" stop-color="#a16207"/></linearGradient>
        <linearGradient id="wgBad" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="#f87171"/><stop offset="100%" stop-color="#991b1b"/></linearGradient>
      </defs>
      <rect x="14" y="12" width="712" height="292" rx="6" fill="#090d12" stroke="#1e2a38"/>

      <path class="pipe-rim" d="M36 242 H292"/>
      <path class="pipe" d="M36 242 H292"/>
      <path id="fin" class="flow" d="M36 242 H292"/>
      <text x="36" y="224" class="mut">유입 라인</text>

      <g transform="translate(124,242)">
        <circle r="28" fill="#121a24" stroke="var(--tank)" stroke-width="3"/>
        <g id="impeller" class="spin">
          <path d="M0 -17 L7 0 L0 17 L-7 0 Z" fill="#93c5fd"/>
          <path d="M-17 0 L0 -7 L17 0 L0 7 Z" fill="#60a5fa"/>
        </g>
        <circle r="5" fill="#e6edf5"/>
      </g>
      <text x="124" y="284" text-anchor="middle" class="lbl">양수 펌프</text>
      <text id="pumpTxt" x="124" y="298" text-anchor="middle" class="mut seg">-</text>

      <rect x="292" y="42" width="156" height="224" rx="6" fill="#0c1218" stroke="var(--tank)" stroke-width="3.5"/>
      <g clip-path="url(#tankclip)">
        <g id="water" transform="translate(0,266)">
          <rect id="wrect" x="250" y="6" width="240" height="240" fill="url(#wgOk)" opacity=".88"/>
          <path id="wwave" class="wave" d="M210 6 q20 -8 40 0 t40 0 t40 0 t40 0 t40 0 t40 0 t40 0 t40 0 t40 0 V28 H210Z" fill="#7dd3fc" opacity=".75"/>
        </g>
      </g>
      <g id="sp"></g>
      <text x="370" y="29" text-anchor="middle" class="lbl">배수지 탱크 (0–200 cm)</text>

      <path class="pipe-rim" d="M448 242 H704"/>
      <path class="pipe" d="M448 242 H704"/>
      <path id="fout" class="flow" d="M448 242 H704"/>
      <text x="704" y="224" text-anchor="end" class="mut">유출 라인</text>

      <g transform="translate(562,242)">
        <circle r="28" fill="#121a24" stroke="var(--tank)" stroke-width="3"/>
        <g id="vshape">
          <path d="M-16 -13 L16 13 M-16 13 L16 -13" stroke="var(--bad)" stroke-width="5.5" stroke-linecap="round"/>
        </g>
      </g>
      <text x="562" y="284" text-anchor="middle" class="lbl">유출 밸브</text>
      <text id="valveTxt" x="562" y="298" text-anchor="middle" class="mut seg">-</text>

      <rect x="502" y="50" width="206" height="128" rx="6" fill="#0e151e" stroke="#263547"/>
      <text x="516" y="70" class="mut">수위 디지털 지시</text>
      <text id="lvl" x="516" y="102" class="big seg">- cm</text>
      <text x="516" y="128" class="mut">모터 온도 지시 (경보 ≥70°C)</text>
      <text id="motor" x="516" y="156" class="lbl seg" font-size="18" font-weight="700">-</text>
    </svg>
  </section>

  <section class="card c5">
    <div class="card-hdr"><h2>계기 게이지 · 운전 상태</h2><span class="tag-mini">ANALOG / LED</span></div>
    <div class="gauges-row">
      <div class="gbox">
        <svg viewBox="0 0 120 80" role="img" aria-label="수위 원형 게이지">
          <path d="M14 68 A46 46 0 0 1 106 68" fill="none" stroke="#1e2b3a" stroke-width="10" stroke-linecap="round"/>
          <path id="lvlArc" d="M14 68 A46 46 0 0 1 106 68" fill="none" stroke="var(--water2)" stroke-width="10" stroke-linecap="round" stroke-dasharray="144.5" stroke-dashoffset="144.5"/>
          <line id="lvlNeedle" x1="60" y1="68" x2="22" y2="68" stroke="#f8fafc" stroke-width="2.5" stroke-linecap="round"/>
          <circle cx="60" cy="68" r="4.5" fill="#e6edf5"/>
          <text x="14" y="79" class="mut" font-size="9">0</text>
          <text x="53" y="18" class="mut" font-size="9">100</text>
          <text x="95" y="79" class="mut" font-size="9">200</text>
        </svg>
        <div class="ginfo">
          <div class="gtitle">수위 게이지 (상한 170 / 하한 50)</div>
          <div id="lvlGVal" class="gval seg">-</div>
          <div id="lvlGSub" class="gsub">고갈 ≤20cm · 넘침 ≥190cm</div>
          <div class="bar-wrap"><div id="lvlBar" class="bar-fill"></div></div>
        </div>
      </div>

      <div class="gbox">
        <svg viewBox="0 0 120 80" role="img" aria-label="모터 온도 원형 게이지">
          <path d="M14 68 A46 46 0 0 1 106 68" fill="none" stroke="#1e2b3a" stroke-width="10" stroke-linecap="round"/>
          <path d="M84 28 A46 46 0 0 1 106 68" fill="none" stroke="rgba(239,68,68,.35)" stroke-width="10" stroke-linecap="round"/>
          <path id="motArc" d="M14 68 A46 46 0 0 1 106 68" fill="none" stroke="var(--ok)" stroke-width="10" stroke-linecap="round" stroke-dasharray="144.5" stroke-dashoffset="144.5"/>
          <line id="motNeedle" x1="60" y1="68" x2="22" y2="68" stroke="#f8fafc" stroke-width="2.5" stroke-linecap="round"/>
          <circle cx="60" cy="68" r="4.5" fill="#e6edf5"/>
          <text x="12" y="79" class="mut" font-size="9">0°</text>
          <text x="76" y="21" fill="#fca5a5" font-size="9">70°+</text>
          <text x="94" y="79" class="mut" font-size="9">100°</text>
        </svg>
        <div class="ginfo">
          <div class="gtitle">모터 온도 게이지 (경보 ≥70°C)</div>
          <div id="motGVal" class="gval seg">-</div>
          <div id="motGSub" class="gsub">RTU 온도 센싱 대기</div>
          <div class="bar-wrap"><div id="motBar" class="bar-fill"></div></div>
        </div>
      </div>
    </div>

    <div class="status-grid">
      <div class="kv">
        <div class="k"><span>펌프 · 밸브</span><span class="seg" style="font-size:10px">COIL 0/1</span></div>
        <div id="pvStatus" class="v"><span class="pill p-mut">-</span></div>
      </div>
      <div class="kv">
        <div class="k"><span>제어 모드</span><span class="seg" style="font-size:10px">CTRL</span></div>
        <div id="modeStatus" class="v"><span class="pill p-mut">-</span></div>
      </div>
      <div class="kv">
        <div class="k"><span>인터록 · 센서 의심</span><span class="seg" style="font-size:10px">BITS</span></div>
        <div id="diagStatus" class="v"><span class="pill p-mut">-</span></div>
      </div>
      <div class="kv">
        <div class="k"><span>전력 · 안전 모드</span><span class="seg" style="font-size:10px">PWR/SAFE</span></div>
        <div id="pwrSafeStatus" class="v"><span class="pill p-mut">-</span></div>
      </div>
    </div>

    <div class="blk-box">
      <div style="display:flex;justify-content:space-between;align-items:center;gap:8px">
        <span style="color:var(--mut);font-weight:600">방어 요약 · 차단된 출발지</span>
        <span id="blkn" class="seg" style="font-weight:700">0건</span>
      </div>
      <div id="safeDetail" class="sub" style="margin-top:4px">안전 모드: -</div>
      <div id="blocked" class="blk-list"><span class="sub">차단된 출발지 없음</span></div>
    </div>
  </section>

  <section class="card c8">
    <div class="card-hdr"><h2>최근 수위 추이 (2분 · 1초 샘플)</h2><span id="trendInfo" class="tag-mini seg">0 / 120 s</span></div>
    <svg viewBox="0 0 740 168" role="img" aria-label="최근 2분 수위 추이 그래프">
      <rect x="42" y="8" width="684" height="140" fill="#090d12" stroke="#1e2a38"/>
      <g id="grid"></g>
      <g id="marks"></g>
      <polyline id="trend" fill="none" stroke="var(--water2)" stroke-width="2.5" stroke-linejoin="round" stroke-linecap="round"/>
    </svg>
    <div class="legend">
      <span><i class="sw" style="background:var(--warn)"></i>상한 170cm / 하한 50cm 기준선</span>
      <span><i class="sw" style="background:var(--bad)"></i>고갈 ≤20cm / 넘침 ≥190cm 경보대</span>
      <span><i class="sw-box" style="background:rgba(239,68,68,.25);border:1px solid rgba(239,68,68,.6)"></i>불일치 구간</span>
      <span><i class="sw-box" style="background:rgba(234,179,8,.25);border:1px solid rgba(234,179,8,.6)"></i>방어 동작 구간</span>
    </div>
  </section>

  <section class="card c4">
    <div class="card-hdr"><h2>SCADA ↔ RTU 비교</h2><span class="tag-mini">INTEGRITY</span></div>
    <table>
      <colgroup><col style="width:32%"><col style="width:34%"><col style="width:34%"></colgroup>
      <thead><tr><th>항목</th><th>SCADA</th><th>RTU</th></tr></thead>
      <tbody id="cmp"><tr><td colspan="3" class="sub">비교 대기 중</td></tr></tbody>
    </table>
    <div id="diffs" class="diffs-wrap"></div>
  </section>

  <section class="card c12">
    <div class="card-hdr"><h2>최근 탐지 이벤트</h2><span id="detCount" class="tag-mini seg">0건</span></div>
    <div id="dets"><div class="sub">최근 탐지 없음</div></div>
  </section>

  <section class="card c12" id="errcard" style="display:none">
    <div class="card-hdr"><h2>수집 및 연동 오류</h2><span class="tag-mini" style="color:#fca5a5;border-color:rgba(239,68,68,.5)">ERROR</span></div>
    <div id="errs" class="err"></div>
  </section>
</main>

<script>
const $=id=>document.getElementById(id),NS='http://www.w3.org/2000/svg';
const HIGH=170,LOW=50,HH=190,LL=20,MOTOR_WARN=70,HIST=120,ARC_LEN=144.5,hist=[];
const B={
  ok:{led:'on',code:'NORMAL',txt:'정상 · SCADA 측정값과 서버 RTU 상태가 일치합니다'},
  mismatch:{led:'bad',code:'MISMATCH',txt:'경보 · 데이터 불일치 (SCADA 측정값과 RTU 상태가 다릅니다)'},
  defense:{led:'warn',code:'DEFENSE',txt:'주의 · 방어 동작 중 (출발지 차단 또는 안전 모드 활성)'},
  offline:{led:'off',code:'OFFLINE',txt:'연결 저하 · 일부 계측 또는 서버 상태를 가져오지 못했습니다'}
};
const el=(t,a)=>{const e=document.createElementNS(NS,t);for(const k in a)e.setAttribute(k,a[k]);return e};
const esc=s=>String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
const clamp=(v,a,b)=>Math.max(a,Math.min(b,v));
const tankY=v=>266-clamp(v,0,200)*(224/200);
const trY=v=>148-clamp(v,0,200)*(140/200);

function setGauge(arcId,needleId,ratio){
  const r=clamp(ratio,0,1);
  $(arcId).setAttribute('stroke-dashoffset',(ARC_LEN*(1-r)).toFixed(1));
  const deg=180-r*180,rad=deg*Math.PI/180;
  $(needleId).setAttribute('x2',(60+36*Math.cos(rad)).toFixed(1));
  $(needleId).setAttribute('y2',(68-36*Math.sin(rad)).toFixed(1));
}

(function initStaticSvg(){
  const g=$('sp');
  [[HH,'넘침 190','rgba(239,68,68,.75)','3 3'],[HIGH,'상한 170','var(--warn)','5 4'],[LOW,'하한 50','var(--warn)','5 4'],[LL,'고갈 20','rgba(239,68,68,.75)','3 3']].forEach(([v,t,col,dash])=>{
    const y=tankY(v);
    g.append(el('line',{x1:292,x2:448,y1:y,y2:y,stroke:col,'stroke-dasharray':dash,'stroke-width':1.5}));
    const tx=el('text',{x:453,y:y+3.5,fill:col,'font-size':'10','font-weight':'600'});
    tx.textContent=t;
    g.append(tx);
  });

  const gr=$('grid');
  [0,20,50,100,170,190,200].forEach(v=>{
    const y=trY(v);
    const isLim=(v===HIGH||v===LOW);
    const isExt=(v===HH||v===LL);
    const col=isExt?'rgba(239,68,68,.45)':(isLim?'rgba(234,179,8,.55)':'rgba(255,255,255,.07)');
    gr.append(el('line',{x1:42,x2:726,y1:y,y2:y,stroke:col,'stroke-dasharray':(isLim||isExt)?'5 4':null}));
    if([0,50,100,150,200].includes(v)){
      const lb=el('text',{x:36,y:y+3.5,'text-anchor':'end',fill:'var(--mut)','font-size':'10','class':'seg'});
      lb.textContent=v;
      gr.append(lb);
    }
  });
})();

function drawTrend(){
  const n=hist.length;
  $('trendInfo').textContent=n+' / '+HIST+' s';
  if(!n){$('trend').setAttribute('points','');$('marks').innerHTML='';return}
  const X=i=>42+(684*(i+Math.max(0,HIST-n)))/(HIST-1);
  $('trend').setAttribute('points',hist.map((p,i)=>X(i).toFixed(1)+','+trY(p.v).toFixed(1)).join(' '));
  const m=$('marks');m.innerHTML='';let st=-1;
  for(let i=0;i<=n;i++){
    const k=i<n?hist[i].k:'';
    if(st>=0&&(i===n||k!==hist[st].k)){
      const c=hist[st].k;
      const x1=X(st),x2=X(i-1);
      m.append(el('rect',{x:x1.toFixed(1),y:8,width:Math.max(3,(x2-x1)).toFixed(1),height:140,fill:c==='mismatch'?'rgba(239,68,68,.2)':'rgba(234,179,8,.18)'}));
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
    $('water').setAttribute('transform','translate(0,266)');
    $('lvl').textContent='- cm';$('lvl').style.fill='var(--mut)';
    $('lvlGVal').textContent='-';$('lvlGVal').style.color='var(--mut)';
    $('lvlGSub').textContent='SCADA 연결 없음';$('lvlBar').style.width='0%';
    setGauge('lvlArc','lvlNeedle',0);
    $('motGVal').textContent='-';$('motGVal').style.color='var(--mut)';
    $('motGSub').textContent='SCADA 연결 없음';$('motBar').style.width='0%';
    setGauge('motArc','motNeedle',0);
    $('motor').textContent='-';$('motor').style.fill='var(--mut)';
    $('impeller').setAttribute('class','spin');
    $('fin').setAttribute('class','flow');$('fout').setAttribute('class','flow');
    $('pumpTxt').textContent='-';$('valveTxt').textContent='-';
    $('pvStatus').innerHTML='<span class="pill p-mut">미수신</span>';
    $('modeStatus').innerHTML='<span class="pill p-mut">미수신</span>';
    $('diagStatus').innerHTML='<span class="pill p-mut">미수신</span>';
    $('pwrSafeStatus').innerHTML='<span class="pill p-mut">미수신</span>';
    return;
  }

  const lv=Number(c.level)||0;
  const lt=levelTone(lv);
  const wCol=lt==='bad'?'url(#wgBad)':(lt==='warn'?'url(#wgWarn)':'url(#wgOk)');
  const lCol=lt==='bad'?'#f87171':(lt==='warn'?'#facc15':'var(--ink)');
  $('water').setAttribute('transform','translate(0,'+tankY(lv)+')');
  $('wrect').setAttribute('fill',wCol);
  $('lvl').textContent=lv+' cm';
  $('lvl').style.fill=lCol;

  const pct=clamp((lv/200)*100,0,100);
  setGauge('lvlArc','lvlNeedle',lv/200);
  $('lvlArc').setAttribute('stroke',lt==='bad'?'var(--bad)':(lt==='warn'?'var(--warn)':'var(--water2)'));
  $('lvlGVal').textContent=lv+' cm';
  $('lvlGVal').style.color=lCol;
  $('lvlGSub').textContent=lv>=HH?'경보: 넘침 임계(≥190cm) 초과':(lv<=LL?'경보: 고갈 임계(≤20cm) 도달':(lv>=HIGH?'주의: 상한(170cm) 이상':(lv<=LOW?'주의: 하한(50cm) 이하':'정상 범위 (21–189cm)')));
  $('lvlBar').style.width=pct.toFixed(1)+'%';
  $('lvlBar').style.background=lt==='bad'?'var(--bad)':(lt==='warn'?'var(--warn)':'var(--water2)');

  $('impeller').setAttribute('class','spin'+(c.pump?' on':''));
  $('fin').setAttribute('class','flow'+(c.pump?' on':''));
  $('fout').setAttribute('class','flow'+(c.valve?' on':''));
  $('pumpTxt').textContent=c.pump?'가동 (ON)':'정지 (OFF)';
  $('pumpTxt').setAttribute('fill',c.pump?'var(--ok)':'var(--mut)');
  $('valveTxt').textContent=c.valve?'개방 (OPEN)':'차단 (CLOSE)';
  $('valveTxt').setAttribute('fill',c.valve?'var(--ok)':'#fca5a5');
  $('vshape').innerHTML=c.valve
    ?'<path d="M-17 -11 L0 0 L-17 11 Z M17 -11 L0 0 L17 11 Z" fill="var(--ok)"/>'
    :'<path d="M-16 -13 L16 13 M-16 13 L16 -13" stroke="var(--bad)" stroke-width="5.5" stroke-linecap="round"/>';

  $('pvStatus').innerHTML=
    '<span class="pill '+(c.pump?'p-ok':'p-mut')+'"><i class="led '+(c.pump?'on':'off')+'"></i>펌프 '+(c.pump?'ON':'OFF')+'</span>'+
    '<span class="pill '+(c.valve?'p-ok':'p-warn')+'"><i class="led '+(c.valve?'on':'warn')+'"></i>밸브 '+(c.valve?'OPEN':'CLOSE')+'</span>';

  if(c.gen===null){
    const t=Number(c.motor)||0;
    const hot=t>=MOTOR_WARN;
    const mCol=hot?'#f87171':'var(--ink)';
    $('motor').textContent=t.toFixed(1)+'°C'+(c.interlock?' [인터록]':'');
    $('motor').style.fill=mCol;
    setGauge('motArc','motNeedle',t/100);
    $('motArc').setAttribute('stroke',hot?'var(--bad)':'var(--ok)');
    $('motGVal').textContent=t.toFixed(1)+' °C';
    $('motGVal').style.color=mCol;
    $('motGSub').textContent=hot?'경보: 모터 과열(≥70°C)':'정상 온도 (<70°C)';
    $('motBar').style.width=clamp(t,0,100).toFixed(1)+'%';
    $('motBar').style.background=hot?'var(--bad)':'var(--ok)';

    $('modeStatus').innerHTML=c.manual
      ?'<span class="pill p-bad"><i class="led bad"></i>수동 모드 (외부 명령)</span>'
      :'<span class="pill p-ok"><i class="led on"></i>자동 제어</span>';

    const bits=[];
    if(c.interlock)bits.push('<span class="pill p-warn"><i class="led warn"></i>인터록 활성</span>');
    if(c.suspect)bits.push('<span class="pill p-bad"><i class="led bad"></i>센서 의심</span>');
    if(c.rtu_safe)bits.push('<span class="pill p-warn"><i class="led warn"></i>RTU 안전</span>');
    $('diagStatus').innerHTML=bits.length?bits.join(''):'<span class="pill p-ok"><i class="led on"></i>정상 (의심 없음)</span>';
    $('pwrSafeStatus').innerHTML='<span class="pill p-mut">RTU 지도 (전력 없음)</span>';
  }else{
    $('motor').textContent='N/A (게이트웨이)';$('motor').style.fill='var(--mut)';
    setGauge('motArc','motNeedle',0);
    $('motArc').setAttribute('stroke','var(--dim)');
    $('motGVal').textContent='-';$('motGVal').style.color='var(--mut)';
    $('motGSub').textContent='게이트웨이 지도에 온도 없음';$('motBar').style.width='0%';

    $('modeStatus').innerHTML='<span class="pill p-ok"><i class="led on"></i>자동 (게이트웨이)</span>';
    $('diagStatus').innerHTML='<span class="pill p-mut">게이트웨이 지도에 미제공</span>';
    const gkw=Number(c.gen)||0,pkw=Number(c.pump_kw)||0;
    $('pwrSafeStatus').innerHTML='<span class="pill p-ok">발전 '+gkw.toFixed(1)+'kW</span><span class="pill p-mut">양수 '+pkw.toFixed(1)+'kW</span>';
  }

  const mk=(status==='mismatch'||(c&&c.manual))?'mismatch':(status==='defense'?'defense':'');
  hist.push({v:lv,k:mk});
  if(hist.length>HIST)hist.shift();
  drawTrend();
}

function renderDefense(s){
  const safe=Boolean(s.safe_mode);
  const blks=Array.isArray(s.blocked)?s.blocked:[];
  $('blkn').textContent=blks.length+'건';
  $('safeDetail').textContent='안전 모드: '+(safe?'활성 (방어 개입 중)':'비활성');
  $('safeDetail').style.color=safe?'#fde047':'var(--mut)';
  $('blocked').innerHTML=blks.length
    ?blks.map(ip=>'<span class="ip-tag">'+esc(ip)+'</span>').join('')
    :'<span class="sub">차단된 출발지 없음</span>';

  const parts=[];
  if(safe)parts.push('<span class="pill p-warn"><i class="led warn"></i>안전 모드 ON</span>');
  else parts.push('<span class="pill p-ok"><i class="led on"></i>안전 모드 OFF</span>');
  if(blks.length)parts.push('<span class="pill p-bad"><i class="led bad"></i>차단 '+blks.length+'</span>');
  if(s.scada&&s.scada.gen!==null){
    parts.push('<span class="pill p-mut">전력 '+Number(s.scada.gen).toFixed(1)+'kW</span>');
  }
  $('pwrSafeStatus').innerHTML=parts.join('');
}

function renderCompare(s){
  const c=s.scada,r=s.rtu,mis=Array.isArray(s.mismatch)?s.mismatch:[];
  if(!c||!r||!r.known){
    $('cmp').innerHTML='<tr><td colspan="3" class="sub">서버가 아직 RTU 상태를 모릅니다 (사건 미수신)</td></tr>';
  }else{
    const rows=[
      ['밸브',c.valve?'열림':'닫힘',r.valve?'열림':'닫힘'],
      ['펌프',c.pump?'켜짐':'꺼짐',r.pump?'켜짐':'꺼짐']
    ];
    if(c.gen!==null){
      rows.unshift(['수위 (cm)',c.level,r.level]);
      rows.push(['발전 (kW)',c.gen,r.gen]);
    }
    if(c.manual!==undefined){
      rows.push(['제어 모드',c.manual?'수동':'자동','자동(기준)']);
    }
    $('cmp').innerHTML=rows.map(x=>{
      const isDiff=mis.length>0&&String(x[1])!==String(x[2]);
      return '<tr><td>'+esc(x[0])+'</td><td class="seg'+(isDiff?' diff':'')+'">'+esc(x[1])+'</td><td class="seg">'+esc(x[2])+'</td></tr>';
    }).join('');
  }
  $('diffs').innerHTML=mis.map(m=>'<div class="diff-item">불일치 · '+esc(m)+'</div>').join('');
}

function detSeverity(kind){
  if(/UNAUTH|HONEYPOT|SPOOF|FDI|INTRUSION|TAMPER|FLOOD/i.test(kind))return 'hi';
  if(/RECON|SCAN|PROBE|BRUTE|ANOMALY|WARN/i.test(kind))return 'md';
  return 'lo';
}

function renderDetections(dets){
  const list=Array.isArray(dets)?dets:[];
  $('detCount').textContent=list.length+'건';
  if(!list.length){
    $('dets').innerHTML='<div class="sub">최근 탐지 없음</div>';
    return;
  }
  $('dets').innerHTML=list.map(d=>{
    const m=String(d).match(/^(\S+)\s+(\S+)\s*(.*)$/)||[0,'--:--:--','EVENT',String(d)];
    const sev=detSeverity(m[2]);
    return '<div class="det"><span class="sub seg">'+esc(m[1])+'</span><span class="chip '+sev+'">'+esc(m[2])+'</span><span class="det-msg">'+esc(m[3])+'</span></div>';
  }).join('');
}

async function tick(){
  try{
    const res=await fetch('/state',{cache:'no-store'});
    if(!res.ok)throw new Error('HTTP '+res.status);
    const s=await res.json();
    const st=B[s.status]?s.status:'offline';
    const meta=B[st];

    $('clock').textContent=s.time||'--:--:--';
    $('pollLed').className='led on';
    $('banner').className=st;
    $('bled').className='led '+meta.led;
    $('btext').textContent=meta.txt;
    $('bcode').textContent=meta.code;

    renderScada(s.scada||null,st);
    renderDefense(s);
    renderCompare(s);
    renderDetections(s.detections);

    const errs=Array.isArray(s.errors)?s.errors:[];
    $('errcard').style.display=errs.length?'block':'none';
    $('errs').textContent=errs.join(' · ');
  }catch(e){
    $('pollLed').className='led bad';
    $('banner').className='offline';
    $('bled').className='led off';
    $('btext').textContent='연결 오류 · /state 응답을 가져올 수 없습니다';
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

    def get_state():
        with lock:                                           # pymodbus 클라이언트는 한 번에 한 요청
            return build_state(read, lambda: gw_mod.derive_state(gw_mod.fetch_events(a.server, site, token)),
                               lambda: gw_mod.fetch_policy(a.server, site, token), det)
    print(f"SCADA 화면: http://127.0.0.1:{a.port}  (게이트웨이 {a.modbus_host}:{a.modbus_port} · 서버 {a.server} · 읽기 전용)", flush=True)
    ThreadingHTTPServer((a.bind, a.port), make_handler(get_state)).serve_forever()


if __name__ == "__main__":
    main()
