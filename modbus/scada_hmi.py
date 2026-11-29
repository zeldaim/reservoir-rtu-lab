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


PAGE = """<!doctype html><html lang="ko"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>SCADA 화면 - 배수지 RTU</title><style>
:root{--bg:#f4f6f8;--card:#fff;--ink:#17202a;--mut:#5d6d7e;--line:#d5dbe1;--ok:#1e8449;--bad:#c0392b;--warn:#b9770e;--water:#2e86c1}
@media (prefers-color-scheme:dark){:root{--bg:#10151a;--card:#1a222a;--ink:#e6edf3;--mut:#93a1ad;--line:#2d3945;--ok:#58d68d;--bad:#ec7063;--warn:#f5b041;--water:#5dade2}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 system-ui,"Malgun Gothic",sans-serif}
header{padding:14px 20px;border-bottom:1px solid var(--line);display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap}
h1{font-size:18px;margin:0}.sub{color:var(--mut);font-size:13px}
#banner{margin:16px 20px 0;padding:12px 16px;border-radius:8px;font-weight:600;border:1px solid var(--line);background:var(--card)}
#banner.ok{border-color:var(--ok);color:var(--ok)}#banner.mismatch{border-color:var(--bad);color:var(--bad)}
#banner.defense{border-color:var(--warn);color:var(--warn)}#banner.offline{color:var(--mut)}
main{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:14px;padding:16px 20px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px 16px}
.card h2{font-size:13px;margin:0 0 8px;color:var(--mut);font-weight:600}
.tank{height:150px;width:70px;border:2px solid var(--mut);border-radius:6px;position:relative;overflow:hidden;background:transparent}
.tank i{position:absolute;left:0;right:0;bottom:0;background:var(--water);opacity:.75;transition:height .4s}
.row{display:flex;gap:16px;align-items:flex-end}.big{font-size:30px;font-weight:700}
.pill{display:inline-block;padding:2px 10px;border-radius:12px;font-size:13px;border:1px solid var(--line)}
.on{color:var(--ok);border-color:var(--ok)}.off{color:var(--mut)}
table{width:100%;border-collapse:collapse;font-size:13px}td,th{text-align:left;padding:4px 6px;border-bottom:1px solid var(--line);vertical-align:top}
.cmp td.diff{color:var(--bad);font-weight:600}.wide{grid-column:1/-1}ul{margin:0;padding-left:18px}.err{color:var(--bad);font-size:13px}
</style></head><body>
<header><div><h1>배수지 RTU - SCADA 감시 화면</h1><div class="sub">Modbus TCP 읽기 전용 · 이 PC 의 시연 환경 (실제 시설 아님)</div></div><div class="sub" id="clock"></div></header>
<div id="banner" class="offline">연결 중…</div>
<main>
<div class="card"><h2>수위 (SCADA 가 읽은 값)</h2><div class="row"><div class="tank"><i id="fill" style="height:0"></i></div><div><div class="big" id="level">-</div><div class="sub">탱크 200cm</div></div></div></div>
<div class="card"><h2>밸브 · 펌프</h2><p>밸브 <span class="pill" id="valve">-</span></p><p>펌프 <span class="pill" id="pump">-</span></p></div>
<div class="card"><h2 id="h2x">전력</h2><p id="l1">발전 <b id="gen">-</b> kW</p><p id="l2">양수 <b id="pk">-</b> kW</p></div>
<div class="card"><h2>방어 상태</h2><p>안전 모드 <span class="pill" id="safe">-</span></p><p>차단된 출발지: <span id="blocked">-</span></p></div>
<div class="card wide cmp"><h2>SCADA 값 ↔ RTU 상태 (서버가 사건으로 계산)</h2><table><tr><th>항목</th><th>SCADA(Modbus)</th><th>RTU(서버)</th></tr><tbody id="cmp"></tbody></table><div id="diffs"></div></div>
<div class="card wide"><h2>최근 탐지</h2><ul id="dets"><li class="sub">-</li></ul></div>
<div class="card wide"><div id="errs" class="err"></div></div>
</main>
<script>
const $=id=>document.getElementById(id), onoff=(e,v,a,b)=>{e.textContent=v?a:b;e.className='pill '+(v?'on':'off')};
const B={ok:'정상 - SCADA 값과 RTU 상태가 일치',mismatch:'⚠ 데이터 불일치 - SCADA 가 보는 값이 RTU 상태와 다르다',defense:'🛡 방어 동작 중 - 차단 · 안전 모드',offline:'연결 문제 - 일부 값을 못 가져왔다'};
async function tick(){try{const s=await (await fetch('/state')).json();
$('clock').textContent=s.time;$('banner').className=s.status;$('banner').textContent=B[s.status];
if(s.scada){const c=s.scada;$('level').textContent=c.level+' cm';$('fill').style.height=Math.max(0,Math.min(100,c.level/2))+'%';
onoff($('valve'),c.valve,'열림','닫힘');onoff($('pump'),c.pump,'켜짐','꺼짐');
if(c.gen===null){$('h2x').textContent='모터 · 모드';$('l1').innerHTML='모터 온도 <b>'+c.motor.toFixed(1)+'</b> °C '+(c.interlock?'<span class="pill">인터록</span>':'');$('l2').innerHTML='제어 모드 <b>'+(c.manual?'⚠ 수동(외부 명령)':'자동')+'</b>'+(c.suspect?' <span class="pill">센서 의심</span>':'')}
else{$('gen').textContent=c.gen.toFixed(1);$('pk').textContent=c.pump_kw.toFixed(1)}}
onoff($('safe'),s.safe_mode,'켜짐 (쓰기 전부 거부)','꺼짐');$('blocked').textContent=s.blocked.length?s.blocked.join(', '):'없음';
const r=s.rtu,c=s.scada,rows=[];if(c&&r&&r.known){const d=(a,b)=>String(a)!==String(b)?' class="diff"':'';
rows.push(['밸브',c.valve?'열림':'닫힘',r.valve?'열림':'닫힘'],['펌프',c.pump?'켜짐':'꺼짐',r.pump?'켜짐':'꺼짐']);if(c.gen!==null)rows.unshift(['수위(cm)',c.level,r.level]),rows.push(['발전(kW)',c.gen,r.gen]);
$('cmp').innerHTML=rows.map(x=>`<tr><td>${x[0]}</td><td${s.mismatch.length&&d(x[1],x[2])?' class="diff"':''}>${x[1]}</td><td>${x[2]}</td></tr>`).join('')}
else $('cmp').innerHTML='<tr><td colspan="3" class="sub">서버가 아직 RTU 상태를 모른다 (사건 없음)</td></tr>';
$('diffs').innerHTML=s.mismatch.map(m=>'<div class="err">'+m+'</div>').join('');
$('dets').innerHTML=s.detections.length?s.detections.map(d=>'<li>'+d+'</li>').join(''):'<li class="sub">최근 탐지 없음</li>';
$('errs').textContent=s.errors.join(' · ')}catch(e){$('banner').className='offline';$('banner').textContent='화면 서버에 연결 못 함'}}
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
