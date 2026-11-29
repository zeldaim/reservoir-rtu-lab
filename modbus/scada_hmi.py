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
:root{--bg:#eef2f5;--card:#fff;--ink:#17202a;--mut:#5d6d7e;--line:#d5dbe1;--ok:#1e8449;--bad:#c0392b;--warn:#b9770e;--water:#2e86c1;--water2:#5dade2;--pipe:#9aa7b2;--tank:#52606d}
@media (prefers-color-scheme:dark){:root{--bg:#0d1217;--card:#17202a;--ink:#e6edf3;--mut:#93a1ad;--line:#2d3945;--ok:#58d68d;--bad:#ec7063;--warn:#f5b041;--water:#3498db;--water2:#5dade2;--pipe:#5d6d7e;--tank:#8fa1b3}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 system-ui,"Malgun Gothic",sans-serif}
header{padding:12px 22px;display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap}
h1{font-size:19px;margin:0}.sub{color:var(--mut);font-size:13px}
.live{display:inline-flex;align-items:center;gap:6px;font-size:12px;color:var(--mut)}.live i{width:9px;height:9px;border-radius:50%;background:var(--ok);animation:pulse 1.4s infinite}
@keyframes pulse{50%{opacity:.25}}
#banner{margin:0 22px;padding:12px 16px;border-radius:10px;font-weight:600;display:flex;align-items:center;gap:10px;border:1px solid var(--line);background:var(--card);transition:background .3s,border-color .3s}
#banner.ok{border-color:var(--ok);color:var(--ok)}#banner.mismatch{border-color:var(--bad);color:var(--bad);animation:alarm 1s infinite}
#banner.defense{border-color:var(--warn);color:var(--warn)}#banner.offline{color:var(--mut)}
@keyframes alarm{50%{background:rgba(192,57,43,.14)}}
main{display:grid;grid-template-columns:repeat(12,1fr);gap:14px;padding:16px 22px 28px}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px 16px}
.card h2{font-size:13px;margin:0 0 8px;color:var(--mut);font-weight:600;letter-spacing:.02em}
.c8{grid-column:span 8}.c4{grid-column:span 4}.c12{grid-column:1/-1}
@media (max-width:900px){.c8,.c4{grid-column:1/-1}}
svg{width:100%;height:auto;display:block}
.pipe{stroke:var(--pipe);stroke-width:10;fill:none;stroke-linecap:round}
.flow{stroke:var(--water2);stroke-width:4;fill:none;stroke-dasharray:9 9;stroke-linecap:round;opacity:0}.flow.on{opacity:1;animation:dash .7s linear infinite}
@keyframes dash{to{stroke-dashoffset:-18}}
.wave{animation:wave 3s linear infinite}@keyframes wave{to{transform:translateX(-80px)}}
.spin{transform-box:fill-box;transform-origin:center}.spin.on{animation:spin 1s linear infinite}@keyframes spin{to{transform:rotate(360deg)}}
.lbl{fill:var(--ink);font-size:13px}.mut{fill:var(--mut);font-size:11px}.big{fill:var(--ink);font-size:30px;font-weight:700}
.pill{display:inline-block;padding:2px 10px;border-radius:12px;font-size:13px;border:1px solid var(--line)}
.on-t{color:var(--ok);border-color:var(--ok)}
table{width:100%;border-collapse:collapse;font-size:13px}td,th{text-align:left;padding:5px 6px;border-bottom:1px solid var(--line);vertical-align:top}
td.diff{color:var(--bad);font-weight:700}.err{color:var(--bad);font-size:13px}
.det{display:flex;gap:8px;align-items:baseline;padding:5px 0;border-bottom:1px solid var(--line);font-size:13px}
.chip{flex:none;padding:1px 8px;border-radius:10px;font-size:11px;font-weight:700;color:#fff;background:var(--mut)}
.chip.hi{background:var(--bad)}.chip.md{background:var(--warn)}.chip.lo{background:var(--water)}
.stat{display:flex;gap:18px;flex-wrap:wrap}.stat div{min-width:90px}.stat b{font-size:22px;display:block}
</style></head><body>
<header><div><h1>배수지 RTU - SCADA 감시 화면</h1><div class="sub">Modbus TCP 읽기 전용 · 이 PC 의 시연 환경 (실제 시설 아님)</div></div><div class="live"><i></i><span id="clock">-</span></div></header>
<div id="banner" class="offline"><span id="bicon">…</span><span id="btext">연결 중</span></div>
<main>
<div class="card c8"><h2>공정도 (SCADA 가 읽은 값)</h2>
<svg viewBox="0 0 760 330" role="img" aria-label="탱크, 펌프, 밸브가 있는 공정도">
<defs><clipPath id="tankclip"><rect x="300" y="40" width="160" height="240" rx="8"/></clipPath>
<linearGradient id="wg" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="var(--water2)"/><stop offset="1" stop-color="var(--water)"/></linearGradient></defs>
<path class="pipe" d="M40 250 H300"/><path id="fin" class="flow" d="M40 250 H300"/>
<circle cx="130" cy="250" r="30" fill="var(--card)" stroke="var(--tank)" stroke-width="3"/>
<g id="impeller" class="spin"><path d="M130 232 L138 250 L130 268 L122 250 Z" fill="var(--mut)"/><path d="M112 250 L130 242 L148 250 L130 258 Z" fill="var(--mut)"/></g>
<text x="130" y="302" text-anchor="middle" class="lbl">펌프</text><text id="pumpTxt" x="130" y="318" text-anchor="middle" class="mut">-</text>
<text x="40" y="236" class="mut">유입</text>
<rect x="300" y="40" width="160" height="240" rx="8" fill="none" stroke="var(--tank)" stroke-width="4"/>
<g clip-path="url(#tankclip)"><g id="water" transform="translate(0,280)"><rect x="260" y="8" width="260" height="260" fill="url(#wg)" opacity=".85"/>
<path class="wave" d="M220 8 q20 -9 40 0 t40 0 t40 0 t40 0 t40 0 t40 0 t40 0 t40 0 t40 0 V30 H220Z" fill="var(--water2)" opacity=".9"/></g></g>
<g id="sp"></g>
<text x="380" y="26" text-anchor="middle" class="lbl">배수지 탱크 200cm</text>
<path class="pipe" d="M460 250 H720"/><path id="fout" class="flow" d="M460 250 H720"/>
<g transform="translate(580,250)"><circle r="30" fill="var(--card)" stroke="var(--tank)" stroke-width="3"/>
<g id="vshape"><path d="M-18 -14 L18 14 M-18 14 L18 -14" stroke="var(--bad)" stroke-width="6" stroke-linecap="round"/></g></g>
<text x="580" y="302" text-anchor="middle" class="lbl">유출 밸브</text><text id="valveTxt" x="580" y="318" text-anchor="middle" class="mut">-</text>
<text x="690" y="236" class="mut">유출</text>
<text x="600" y="70" class="mut">수위</text><text id="lvl" x="600" y="104" class="big">- cm</text>
<text x="600" y="138" class="mut">모터 온도</text><text id="motor" x="600" y="170" class="lbl" font-size="22" font-weight="700">-</text>
</svg></div>
<div class="card c4"><h2>방어 상태</h2>
<div class="stat"><div>안전 모드<b id="safe">-</b></div><div>차단 출발지<b id="blkn">-</b></div></div>
<p class="sub" id="blocked" style="margin:10px 0 0"></p>
<h2 style="margin-top:16px">제어 모드</h2><p style="margin:0" id="mode">-</p>
<h2 style="margin-top:16px">전력</h2><p style="margin:0" id="pw">-</p></div>
<div class="card c8"><h2>수위 추이 (최근 2분)</h2>
<svg viewBox="0 0 760 170" role="img" aria-label="수위 추이"><g id="grid"></g><polyline id="trend" fill="none" stroke="var(--water)" stroke-width="2.5" stroke-linejoin="round"/><g id="marks"></g></svg>
<div class="sub">점선: 상한 170cm(밸브 열고 펌프 끔) · 하한 50cm(펌프 켬) · 빨간 띠: 불일치 구간 · 노란 띠: 방어 동작 구간</div></div>
<div class="card c4"><h2>SCADA ↔ RTU 비교</h2><table><tr><th>항목</th><th>SCADA</th><th>RTU</th></tr><tbody id="cmp"></tbody></table><div id="diffs"></div></div>
<div class="card c12"><h2>최근 탐지</h2><div id="dets"><div class="sub">-</div></div></div>
<div class="card c12" id="errcard" style="display:none"><div id="errs" class="err"></div></div>
</main>
<script>
const $=id=>document.getElementById(id),NS='http://www.w3.org/2000/svg',HIGH=170,LOW=50,HH=190,LL=20,HIST=120,hist=[];
const B={ok:['✔','정상 - SCADA 값과 RTU 상태가 일치'],mismatch:['⚠','데이터 불일치 - SCADA 가 보는 값이 RTU 상태와 다르다'],defense:['🛡','방어 동작 중 - 차단 · 안전 모드'],offline:['…','연결 문제 - 일부 값을 못 가져왔다']};
const el=(t,a)=>{const e=document.createElementNS(NS,t);for(const k in a)e.setAttribute(k,a[k]);return e};
const Y=v=>280-Math.max(0,Math.min(200,v))*1.2;
(function(){const g=$('sp');[[HIGH,'상한 170'],[LOW,'하한 50']].forEach(([v,t])=>{g.append(el('line',{x1:300,x2:460,y1:Y(v),y2:Y(v),stroke:'var(--warn)','stroke-dasharray':'5 4','stroke-width':2}));const x=el('text',{x:468,y:Y(v)+4,class:'mut'});x.textContent=t;g.append(x)});
const gr=$('grid');[0,50,100,150,200].forEach(v=>{const y=150-v*0.7;gr.append(el('line',{x1:40,x2:750,y1:y,y2:y,stroke:'var(--line)'}));const t=el('text',{x:4,y:y+4,class:'mut'});t.textContent=v;gr.append(t)});
[HIGH,LOW].forEach(v=>gr.append(el('line',{x1:40,x2:750,y1:150-v*0.7,y2:150-v*0.7,stroke:'var(--warn)','stroke-dasharray':'5 4'})))})();
function draw(){const n=hist.length;if(!n)return;const X=i=>40+(710*(i+Math.max(0,HIST-n)))/(HIST-1);
$('trend').setAttribute('points',hist.map((p,i)=>X(i).toFixed(1)+','+(150-p.v*0.7).toFixed(1)).join(' '));
const m=$('marks');m.innerHTML='';let st=-1;for(let i=0;i<=n;i++){const k=i<n?hist[i].k:'';if(st>=0&&(i===n||k!==hist[st].k)){const c=hist[st].k;m.append(el('rect',{x:X(st),y:6,width:Math.max(3,X(i-1)-X(st)),height:144,fill:c==='mismatch'?'var(--bad)':'var(--warn)',opacity:.18}));st=-1}if(i<n&&k&&st<0)st=i}}
async function tick(){try{const s=await (await fetch('/state')).json();
$('clock').textContent=s.time;$('banner').className=s.status;$('bicon').textContent=B[s.status][0];$('btext').textContent=B[s.status][1];
const c=s.scada;
if(c){$('water').setAttribute('transform','translate(0,'+Y(c.level)+')');$('lvl').textContent=c.level+' cm';$('lvl').style.fill=(c.level>=HH||c.level<=LL)?'var(--bad)':'var(--ink)';
$('impeller').setAttribute('class','spin'+(c.pump?' on':''));$('fin').setAttribute('class','flow'+(c.pump?' on':''));$('fout').setAttribute('class','flow'+(c.valve?' on':''));
$('pumpTxt').textContent=c.pump?'켜짐':'꺼짐';$('valveTxt').textContent=c.valve?'열림':'닫힘';
$('vshape').innerHTML=c.valve?'<path d="M-20 -12 L0 0 L-20 12 Z M20 -12 L0 0 L20 12 Z" fill="var(--ok)"/>':'<path d="M-18 -14 L18 14 M-18 14 L18 -14" stroke="var(--bad)" stroke-width="6" stroke-linecap="round"/>';
if(c.gen===null){const t=c.motor;$('motor').textContent=t.toFixed(1)+' °C'+(c.interlock?'  [인터록]':'');$('motor').style.fill=t>=70?'var(--bad)':'var(--ink)';
$('mode').innerHTML=(c.manual?'<span class="pill" style="color:var(--bad);border-color:var(--bad)">⚠ 수동 (외부 명령)</span>':'<span class="pill on-t">자동</span>')+(c.suspect?' <span class="pill" style="color:var(--bad);border-color:var(--bad)">센서 의심</span>':'');$('pw').textContent='RTU 지도에는 전력 없음'}
else{$('motor').textContent='-';$('mode').textContent='자동 (게이트웨이 지도)';$('pw').innerHTML='발전 <b>'+c.gen.toFixed(1)+'</b> kW · 양수 <b>'+c.pump_kw.toFixed(1)+'</b> kW'}
const k=s.status==='mismatch'?'mismatch':(s.status==='defense'?'defense':'');hist.push({v:c.level,k});if(hist.length>HIST)hist.shift();draw()}
$('safe').textContent=s.safe_mode?'켜짐':'꺼짐';$('safe').style.color=s.safe_mode?'var(--warn)':'var(--ok)';$('blkn').textContent=s.blocked.length;$('blocked').textContent=s.blocked.length?s.blocked.join(', '):'차단된 출발지 없음';
const r=s.rtu,rows=[];if(c&&r&&r.known){rows.push(['밸브',c.valve?'열림':'닫힘',r.valve?'열림':'닫힘'],['펌프',c.pump?'켜짐':'꺼짐',r.pump?'켜짐':'꺼짐']);if(c.gen!==null)rows.unshift(['수위(cm)',c.level,r.level]),rows.push(['발전(kW)',c.gen,r.gen]);
$('cmp').innerHTML=rows.map(x=>'<tr><td>'+x[0]+'</td><td'+(s.mismatch.length&&String(x[1])!==String(x[2])?' class="diff"':'')+'>'+x[1]+'</td><td>'+x[2]+'</td></tr>').join('')}
else $('cmp').innerHTML='<tr><td colspan="3" class="sub">서버가 아직 RTU 상태를 모른다 (사건 없음)</td></tr>';
$('diffs').innerHTML=s.mismatch.map(m=>'<div class="err">'+m+'</div>').join('');
const sev=d=>/UNAUTH|HONEYPOT|SPOOF|FDI|INTRUSION/i.test(d)?'hi':(/RECON|SCAN|PROBE|BRUTE/i.test(d)?'md':'lo');
$('dets').innerHTML=s.detections.length?s.detections.map(d=>{const m=d.match(/^(\S+)\s+(\S+)\s*(.*)$/)||[0,'',d,''];return '<div class="det"><span class="sub">'+m[1]+'</span><span class="chip '+sev(m[2])+'">'+m[2]+'</span><span>'+m[3]+'</span></div>'}).join(''):'<div class="sub">최근 탐지 없음</div>';
$('errs').textContent=s.errors.join(' · ');$('errcard').style.display=s.errors.length?'block':'none'}catch(e){$('banner').className='offline';$('btext').textContent='화면 서버에 연결 못 함'}}
tick();setInterval(tick,1000);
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
