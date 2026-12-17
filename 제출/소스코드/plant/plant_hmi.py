#!/usr/bin/env python3
"""정수장 10단계 처리공정 SCADA 화면 - 센서 값(탁도 · pH · 염소 · 유량 · 압력)을 Modbus 로 읽어 공정도에 표시한다. 읽기 전용, 시뮬레이션.

  python plant/plant_hmi.py --modbus-port 5030 --port 8110       실제 Modbus 로 plant_emulator.py 를 읽는다
  python plant/plant_hmi.py --demo --port 8110                   에뮬레이터를 같은 프로세스 안에서 돌린다 (Modbus 없이 화면 확인용)
  python plant/plant_hmi.py --demo --demo-attack --port 8110     시작하자마자 석회 과투입(올즈마형)을 걸어 둔 시연
--demo 에서는 모든 값이 시뮬레이션이다 (plant/model.py). Modbus 로 읽을 때 정수 pH · 탁도 · 잔류염소는 에뮬레이터가 받은 값
(장치가 보낸 값 또는 실제 정수장 기록 재생 - 데모 패키지는 성남정수장 공공데이터)이고 나머지 공정 값은 시뮬레이션이다. 화면 아래에도 그렇게 표시한다.
경보 기준은 시험용 설정값이다(탁도 · pH · 잔류염소는 정수 수질 관리에서 흔히 보는 항목이지만 이 값들이 법정 기준과 같다고 주장하지 않는다).
"""
from __future__ import annotations

import argparse
import json
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from plant import regmap  # noqa: E402

# 시험용 경보 기준: (경고 하한, 경보 하한, 경고 상한, 경보 상한) - None 은 그쪽 기준 없음
LIMITS = {
    "AIT-801": (None, None, 0.5, 1.0),        # 여과수 탁도 NTU
    "AIT-802": (6.5, 5.8, 8.0, 8.5),          # 정수 pH
    "AIT-803": (0.3, 0.1, 3.0, 4.0),          # 잔류염소 mg/L
    "PIT-701": (None, None, 2.6, 3.0),        # 모래 여과기 압력 (막힘)
    "PIT-1001": (2.4, 2.0, None, None),       # 송수 압력
}
NAMES = {"AIT-801": "여과수 탁도", "AIT-802": "정수 pH", "AIT-803": "잔류염소", "PIT-701": "모래 여과기 압력", "PIT-1001": "송수 압력"}
UNITS = {"AIT-801": "NTU", "AIT-802": "", "AIT-803": "mg/L", "PIT-701": "bar", "PIT-1001": "bar"}


def evaluate_alarms(tags: dict, status: int) -> list[dict]:
    """센서 값에서 경보 목록. level: alarm(경보) | warn(경고). 약품 투입 덮어쓰기(상태 비트 4)는 그 자체로 경고다 - 평소에는 자동 제어다."""
    out = []
    for tag, (wl, al, wh, ah) in LIMITS.items():
        v = tags.get(tag)
        if v is None:
            continue
        lvl = None
        if ah is not None and v >= ah or al is not None and v <= al:
            lvl = "alarm"
        elif wh is not None and v >= wh or wl is not None and v <= wl:
            lvl = "warn"
        if lvl:
            out.append({"tag": tag, "level": lvl, "msg": f"{NAMES[tag]} {v:g}{(' ' + UNITS[tag]) if UNITS[tag] else ''}"})
    if status & 4:
        out.append({"tag": "DOSING", "level": "warn", "msg": "약품 투입이 수동으로 덮어써짐 (자동 제어가 아님)"})
    return sorted(out, key=lambda a: a["level"] != "alarm")


def build_state(read, now=None) -> dict:
    """화면에 줄 상태. read() -> 입력 레지스터 20개. 실패해도 화면은 계속 나온다."""
    st = {"time": time.strftime("%H:%M:%S", time.localtime(now)), "sim": True, "errors": [], "tags": None, "status": 0, "alarms": [], "state": "offline"}
    try:
        d = regmap.decode_inputs(read())
        st["status"] = int(d.pop("status"))
        st["tags"] = d
        st["alarms"] = evaluate_alarms(d, st["status"])
        st["state"] = "alarm" if any(a["level"] == "alarm" for a in st["alarms"]) else ("warn" if st["alarms"] else "ok")
    except Exception as e:  # noqa: BLE001 - 화면은 죽지 않는다
        st["errors"].append(f"Modbus: {e}")
    return st


PAGE = r"""<!doctype html><html lang="ko"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>정수장 처리공정 SCADA (시뮬레이션)</title><style>
:root{--bg:#060c14;--panel:#0b1522;--panel2:#0e1c2d;--line:#1d354f;--line2:#2b4d70;--ink:#e8f1fa;--mut:#89a3be;--dim:#536d88;
--ok:#22c55e;--warn:#f59e0b;--bad:#ef4444;--water:#1e88e5;--water2:#4fc3f7;--pipe:#556f8a;--tank:#8ba6c2}
*{box-sizing:border-box}html,body{margin:0;background:var(--bg);color:var(--ink);font:13px/1.4 system-ui,"Malgun Gothic",sans-serif}
body{background:radial-gradient(circle at 50% 0,rgba(56,189,248,.07),transparent 55%),linear-gradient(180deg,#07101c,#050910)}
.seg{font-family:ui-monospace,Consolas,monospace;font-variant-numeric:tabular-nums}
.topbar{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:8px 16px;background:linear-gradient(180deg,#0f1e30,#09121e);border-bottom:1px solid var(--line2);flex-wrap:wrap}
h1{margin:0;font-size:19px;letter-spacing:.04em}.sub{color:var(--mut);font-size:11px}
.simbadge{border:1px solid var(--warn);color:var(--warn);padding:2px 8px;border-radius:3px;font-size:11px;font-weight:800;letter-spacing:.08em}
.strip{display:grid;grid-template-columns:2fr repeat(5,1fr);gap:8px;padding:8px 16px;background:#08101b;border-bottom:1px solid var(--line)}
@media (max-width:1000px){.strip{grid-template-columns:repeat(2,1fr)}}
.box{background:var(--panel);border:1px solid var(--line);border-radius:5px;padding:6px 10px;min-width:0}
.box .k{font-size:10px;color:var(--mut);font-weight:700}.box .v{font-size:19px;font-weight:800;margin-top:1px;white-space:nowrap}
#banner{display:flex;align-items:center;gap:8px;font-weight:800;font-size:13px;border-width:1px}
#banner.ok{border-color:rgba(34,197,94,.6);color:var(--ok)}#banner.warn{border-color:rgba(245,158,11,.7);color:#fde68a}
#banner.alarm{border-color:rgba(239,68,68,.8);color:#fca5a5;animation:al 1s infinite}#banner.offline{color:var(--mut)}
@keyframes al{50%{box-shadow:inset 0 0 18px rgba(239,68,68,.3)}}
.led{width:9px;height:9px;border-radius:50%;background:var(--dim);display:inline-block;flex:none}
.led.ok{background:var(--ok);box-shadow:0 0 9px rgba(34,197,94,.7)}.led.warn{background:var(--warn);box-shadow:0 0 9px rgba(245,158,11,.7)}.led.alarm{background:var(--bad);box-shadow:0 0 10px rgba(239,68,68,.8)}
main{padding:10px 16px 14px;display:grid;gap:10px}
.card{background:linear-gradient(180deg,var(--panel2),var(--panel));border:1px solid var(--line);border-radius:6px;padding:10px 12px}
.chdr{display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;padding-bottom:5px;border-bottom:1px solid rgba(255,255,255,.07)}
.chdr h2{margin:0;font-size:11px;font-weight:800;letter-spacing:.06em;color:#bae6fd}
.badge{font-size:10px;font-weight:700;padding:2px 6px;border-radius:3px;background:#08111c;border:1px solid var(--line2);color:var(--mut)}
svg{width:100%;height:auto;display:block}
.pipe{stroke:var(--pipe);stroke-width:9;fill:none;stroke-linecap:round}.pipe-rim{stroke:#070e17;stroke-width:13;fill:none;stroke-linecap:round}
.flow{stroke:var(--water2);stroke-width:3;fill:none;stroke-dasharray:7 7;opacity:0;stroke-linecap:round}.flow.on{opacity:1;animation:dash .7s linear infinite}
@keyframes dash{to{stroke-dashoffset:-14}}
.spin{transform-box:fill-box;transform-origin:center}.spin.on{animation:spin 1s linear infinite}.spin.slow.on{animation-duration:4s}@keyframes spin{to{transform:rotate(360deg)}}
.lbl{fill:var(--ink);font-size:10.5px;font-weight:700}.mut{fill:var(--mut);font-size:9.5px}.tagk{fill:var(--mut);font-size:9px}.tagv{fill:#f8fafc;font-size:12px;font-weight:800}
.tagbox{fill:#081320;stroke:#244263}.tagbox.warn{stroke:var(--warn);fill:rgba(245,158,11,.1)}.tagbox.alarm{stroke:var(--bad);fill:rgba(239,68,68,.14)}
.two{display:grid;grid-template-columns:1.2fr 1fr;gap:10px}@media (max-width:1000px){.two{grid-template-columns:1fr}}
.al{display:flex;gap:8px;align-items:center;padding:5px 7px;margin-bottom:4px;border-radius:4px;border:1px solid var(--line);font-size:12px}
.al.alarm{border-color:rgba(239,68,68,.6);background:rgba(239,68,68,.15);color:#fecaca}.al.warn{border-color:rgba(245,158,11,.6);background:rgba(245,158,11,.14);color:#fde68a}
.eq{display:grid;grid-template-columns:repeat(2,1fr);gap:7px}.eq div{background:#08101a;border:1px solid var(--line);border-radius:5px;padding:6px 8px}
.eq .k{font-size:10px;color:var(--mut)}.eq .v{font-weight:800;margin-top:2px}
.foot{padding:2px 16px 14px;font-size:10px;color:var(--dim)}
</style></head><body>
<header class="topbar"><div><h1>정수장 처리공정 SCADA</h1><div class="sub">10단계 처리공정 · 센서 19개 (Modbus 읽기 전용) · 모든 값은 시뮬레이션</div></div>
<div style="display:flex;gap:10px;align-items:center"><span class="simbadge">SIMULATION</span><span id="clock" class="seg">--:--:--</span></div></header>
<div class="strip">
<div id="banner" class="box offline"><i id="bled" class="led"></i><span id="btext">연결 중</span></div>
<div class="box"><div class="k">여과수 탁도 (NTU)</div><div id="kTurb" class="v seg">-</div></div>
<div class="box"><div class="k">정수 pH</div><div id="kPh" class="v seg">-</div></div>
<div class="box"><div class="k">잔류염소 (mg/L)</div><div id="kCl" class="v seg">-</div></div>
<div class="box"><div class="k">송수 유량 (m³/h)</div><div id="kFlow" class="v seg">-</div></div>
<div class="box"><div class="k">경보 / 경고</div><div id="kAl" class="v seg">-</div></div></div>
<main>
<section class="card"><div class="chdr"><h2>처리공정도 · 1 취수 → 10 송수</h2><span class="badge seg">P&amp;ID</span></div>
<svg id="pid" viewBox="0 0 1200 500" role="img" aria-label="정수장 10단계 처리공정도"></svg></section>
<div class="two">
<section class="card"><div class="chdr"><h2>경보 · 경고</h2><span id="alCnt" class="badge seg">0건</span></div><div id="alist"><div class="sub">경보 없음</div></div></section>
<section class="card"><div class="chdr"><h2>설비 상태</h2><span class="badge seg">EQUIPMENT</span></div>
<div class="eq"><div><div class="k">원수 펌프 P-101A</div><div id="eP" class="v">-</div></div><div><div class="k">약품 투입 (자동/수동)</div><div id="eD" class="v">-</div></div>
<div><div class="k">모래 여과기 차압 상태</div><div id="eF" class="v">-</div></div><div><div class="k">송수 펌프 P-1001</div><div id="eT" class="v">-</div></div></div></section></div>
</main>
<div class="foot">읽기 전용 화면 · 쓰기 기능 없음 · 값은 시뮬레이션이며 실제 정수장 데이터가 아니다 · 경보 기준은 시험용 설정값</div>
<script>
const $=id=>document.getElementById(id),NS='http://www.w3.org/2000/svg',SW=116,X0=22;
const LIM={'AIT-801':[null,null,.5,1],'AIT-802':[6.5,5.8,8,8.5],'AIT-803':[.3,.1,3,4],'PIT-701':[null,null,2.6,3],'PIT-1001':[2.4,2,null,null]};
const tone=(t,v)=>{const l=LIM[t];if(!l||v==null)return '';const[wl,al,wh,ah]=l;if((ah!=null&&v>=ah)||(al!=null&&v<=al))return 'alarm';if((wh!=null&&v>=wh)||(wl!=null&&v<=wl))return 'warn';return ''};
const STAGES=[
 [1,'취수',[['LT-101','수위','m',2],['AIT-101','원수 탁도','NTU',1],['AIT-102','원수 pH','',2]]],
 [2,'원수 펌프',[['FT-101','유량','m³/h',0],['PIT-101','압력','bar',2]]],
 [3,'급속 혼화',[['AIT-301','혼화 pH','',2],['DP-201','응집제','mg/L',1],['DP-203','석회','mg/L',1]]],
 [4,'응집지',[]],
 [5,'침전지',[['AIT-501','출구 탁도','NTU',2]]],
 [6,'여과 급수조',[['LT-601','수위','m',2]]],
 [7,'모래 여과기',[['PIT-701','압력','bar',2]]],
 [8,'활성탄 여과기',[['PIT-702','압력','bar',2],['AIT-801','여과수 탁도','NTU',2]]],
 [9,'정수지',[['LT-801','수위','m',2],['AIT-802','정수 pH','',2],['AIT-803','잔류염소','mg/L',2],['DP-202','염소 투입','mg/L',1]]],
 [10,'송수 펌프',[['FT-1001','유량','m³/h',0],['PIT-1001','압력','bar',2]]]];
const el=(t,a,p)=>{const e=document.createElementNS(NS,t);for(const k in a)e.setAttribute(k,a[k]);if(p)p.append(e);return e};
const txt=(p,x,y,s,c,a)=>{const e=el('text',{x,y,class:c||'lbl','text-anchor':a||'middle'},p);e.textContent=s;return e};
const svg=$('pid'),refs={};
function build(){
 el('path',{class:'pipe-rim',d:'M10 300 H1190'},svg);el('path',{class:'pipe',d:'M10 300 H1190'},svg);el('path',{id:'flowLine',class:'flow',d:'M10 300 H1190'},svg);
 STAGES.forEach(([n,name,tags],i)=>{
  const x=X0+i*SW,cx=x+SW/2-6,g=el('g',{},svg);
  el('circle',{cx:x+10,cy:22,r:9,fill:'#0284c7'},g);txt(g,x+10,25.5,n,'lbl').setAttribute('fill','#fff');txt(g,x+24,26,name,'lbl','start');
  tags.forEach(([t,k,u,d],j)=>{const by=44+j*36;const b=el('rect',{x:x,y:by,width:SW-12,height:32,rx:3,class:'tagbox',id:'b-'+t},g);
    txt(g,x+5,by+11,k+' '+t,'tagk','start');refs[t]={d,u,txt:txt(g,x+5,by+26,'-','tagv','start'),box:b}});
  // 설비 그림 (y 180~300)
  const eqg=el('g',{},g);
  if(n===1){el('rect',{x:cx-38,y:190,width:76,height:112,rx:4,fill:'#09121d',stroke:'var(--tank)','stroke-width':3},eqg);refs.w1=el('rect',{x:cx-35,y:300,width:70,height:0,fill:'#2589bd',opacity:.85},eqg);for(let k=0;k<4;k++)el('line',{x1:cx-38,x2:cx-24,y1:198+k*10,y2:198+k*10,stroke:'#6b8099'},eqg)}
  if(n===2||n===10){el('rect',{x:cx-14,y:252,width:28,height:16,fill:'#35506d'},eqg);el('circle',{cx,cy:300,r:26,fill:'#0d1b2c',stroke:'var(--tank)','stroke-width':3},eqg);const imp=el('g',{class:'spin',id:'imp'+n},eqg);el('path',{d:`M${cx} 284 L${cx+7} 300 L${cx} 316 L${cx-7} 300Z`,fill:'#38bdf8'},imp);el('path',{d:`M${cx-16} 300 L${cx} 293 L${cx+16} 300 L${cx} 307Z`,fill:'#7dd3fc'},imp);refs['imp'+n]=imp}
  if(n===3||n===4){el('rect',{x:cx-40,y:196,width:80,height:106,rx:4,fill:'#09121d',stroke:'var(--tank)','stroke-width':3},eqg);el('rect',{x:cx-37,y:232,width:74,height:67,fill:n===3?'#1f6b94':'#2a6f95',opacity:.8},eqg);el('line',{x1:cx,x2:cx,y1:178,y2:280,stroke:'#9db3c8','stroke-width':3},eqg);const bl=el('g',{class:'spin slow',id:'agi'+n},eqg);el('rect',{x:cx-24,y:262,width:48,height:5,fill:'#cbd5e1'},bl);el('rect',{x:cx-14,y:246,width:28,height:5,fill:'#cbd5e1'},bl);refs['agi'+n]=bl}
  if(n===5){el('ellipse',{cx,cy:226,rx:52,ry:17,fill:'#0f2b44',stroke:'var(--tank)','stroke-width':3},eqg);el('path',{d:`M${cx-52} 226 V262 Q${cx} 312 ${cx+52} 262 V226`,fill:'#0c2238',stroke:'var(--tank)','stroke-width':3},eqg);const rk=el('g',{class:'spin slow',id:'rake'},eqg);el('line',{x1:cx-44,x2:cx+44,y1:226,y2:226,stroke:'#7dd3fc','stroke-width':3},rk);refs.rake=rk;txt(eqg,cx,318,'슬러지 →','mut')}
  if(n===6||n===9){const w=n===6?70:86;el('rect',{x:cx-w/2,y:200,width:w,height:102,rx:4,fill:'#09121d',stroke:'var(--tank)','stroke-width':3},eqg);refs['w'+n]=el('rect',{x:cx-w/2+3,y:302,width:w-6,height:0,fill:n===9?'#2f9fc4':'#2589bd',opacity:.85},eqg)}
  if(n===7||n===8){el('rect',{x:cx-30,y:182,width:60,height:122,rx:28,fill:'#0b1a2a',stroke:'var(--tank)','stroke-width':3},eqg);const layers=n===7?[['#c9a85a',250,40],['#9c8248',222,28],['#5b6b7a',206,16]]:[['#33383f',246,48],['#1f2328',214,32],['#5b6b7a',200,14]];layers.forEach(([c,yy,h])=>el('rect',{x:cx-26,y:yy,width:52,height:h,fill:c,opacity:.9},eqg));el('circle',{cx:cx+34,cy:204,r:10,fill:'#0d1b2c',stroke:'var(--tank)','stroke-width':2},eqg);txt(eqg,cx,326,n===7?'F-701':'F-702','mut')}
  refs.pipeX=cx;
 });
 // 약품 주입 설비 (알럼 · 염소 · 석회) - 아래쪽
 [[0,'알럼 DP-201','#d9b84a',22+2*SW-10,360],[1,'석회 DP-203','#6fbf6f',22+2*SW+70,360],[2,'염소 DP-202','#4aa3df',22+8*SW+10,360]].forEach(([i,name,col,x,y],k)=>{
  const g=el('g',{},svg);el('rect',{x,y,width:46,height:62,rx:6,fill:'#0b1a2a',stroke:col,'stroke-width':2.5},g);el('rect',{x:x+3,y:y+22,width:40,height:37,fill:col,opacity:.55},g);txt(g,x+23,y+14,name.split(' ')[0],'lbl');
  const pm=el('circle',{cx:x+23,cy:y+84,r:12,fill:'#0d1b2c',stroke:col,'stroke-width':2.5},g);const sp=el('g',{class:'spin',id:'dp'+i},g);el('path',{d:`M${x+23} ${y+74} L${x+27} ${y+84} L${x+23} ${y+94} L${x+19} ${y+84}Z`,fill:col},sp);refs['dp'+i]=sp;
  el('path',{d:`M${x+23} ${y+72} V${y+62}`,stroke:col,'stroke-width':3,fill:'none'},g);
  const tgtx=k===2?x+23:(k===0?22+2*SW+SW/2-6-14:22+2*SW+SW/2-6+14);el('path',{d:`M${x+23} ${y+96} V${y+112} H${tgtx} V${k===2?306:262}`,stroke:col,'stroke-width':3,fill:'none','stroke-dasharray':'6 4'},g);
  txt(g,x+23,y+126,name.split(' ')[1],'mut');
 });
}
build();
const hist={t:[],p:[],c:[]};
function fmt(v,d){return v==null?'-':v.toFixed(d)}
async function tick(){
 try{const s=await (await fetch('/state',{cache:'no-store'})).json();
  $('clock').textContent=s.time;
  if(!s.tags){$('banner').className='box offline';$('bled').className='led';$('btext').textContent='연결 저하 · 센서 값 조회 실패';return}
  const T=s.tags,al=s.alarms||[],nA=al.filter(a=>a.level==='alarm').length,nW=al.length-nA;
  $('banner').className='box '+s.state;$('bled').className='led '+s.state;
  $('btext').textContent=s.state==='ok'?'정상 · 수질 항목이 기준 안':(s.state==='warn'?'경고 · 확인 필요':'경보 · 수질 이상');
  $('kTurb').textContent=fmt(T['AIT-801'],3);$('kPh').textContent=fmt(T['AIT-802'],2);$('kCl').textContent=fmt(T['AIT-803'],2);$('kFlow').textContent=fmt(T['FT-1001'],0);$('kAl').textContent=nA+' / '+nW;
  [['kTurb','AIT-801'],['kPh','AIT-802'],['kCl','AIT-803']].forEach(([id,t])=>{const c=tone(t,T[t]);$(id).style.color=c==='alarm'?'#fca5a5':(c==='warn'?'#fde68a':'#f8fafc')});
  for(const t in refs){const r=refs[t];if(r&&r.txt){const v=T[t];r.txt.textContent=v==null?'-':v.toFixed(r.d)+' '+r.u;const c=tone(t,v);r.box.setAttribute('class','tagbox '+c)}}
  const lv=(v,max,h)=>Math.max(0,Math.min(1,v/max))*h;
  const setW=(k,v,max,h,y0)=>{if(refs[k]){const hh=lv(v,max,h);refs[k].setAttribute('height',hh);refs[k].setAttribute('y',y0-hh)}};
  setW('w1',T['LT-101'],5,100,300);setW('w6',T['LT-601'],5,98,300);setW('w9',T['LT-801'],5.5,98,300);
  const run=T['FT-101']>1;$('flowLine').setAttribute('class','flow'+(run?' on':''));
  [['imp2',run],['imp10',T['FT-1001']>1],['agi3',run],['agi4',run],['rake',run],['dp0',T['DP-201']>0.5],['dp1',T['DP-203']>0.5],['dp2',T['DP-202']>0.3]].forEach(([k,on])=>{if(refs[k])refs[k].setAttribute('class','spin'+((k.startsWith('agi')||k==='rake')?' slow':'')+(on?' on':''))});
  $('alCnt').textContent=al.length+'건';
  $('alist').innerHTML=al.length?al.map(a=>'<div class="al '+a.level+'"><i class="led '+a.level+'"></i><b>'+(a.level==='alarm'?'경보':'경고')+'</b><span>'+a.msg.replace(/&/g,'&amp;').replace(/</g,'&lt;')+'</span></div>').join(''):'<div class="sub">경보 없음</div>';
  $('eP').textContent=(s.status&1)?'가동':'정지';$('eT').textContent=T['FT-1001']>1?'가동':'정지';
  $('eD').textContent=(s.status&4)?'⚠ 수동 덮어쓰기':'자동';$('eD').style.color=(s.status&4)?'#fde68a':'#22c55e';
  const dp=T['PIT-701']-1.2;$('eF').textContent='차압 '+dp.toFixed(2)+' bar'+(dp>1.2?' (역세척 임박)':'');
 }catch(e){$('btext').textContent='화면 서버 연결 실패';$('banner').className='box offline'}
}
tick();setInterval(tick,1000);
</script></body></html>"""


FOOT_SIM = "값은 시뮬레이션이며 실제 정수장 데이터가 아니다"
FOOT_MODBUS = "공정 · 장비 값은 시뮬레이션 · 정수 pH · 탁도 · 잔류염소는 에뮬레이터가 받은 값(장치 보고 또는 실제 정수장 기록 재생)"


def make_handler(get_state, page=PAGE):
    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/state":
                body, ctype = json.dumps(get_state(), ensure_ascii=False).encode(), "application/json; charset=utf-8"
            elif self.path in ("/", "/index.html"):
                body, ctype = page.encode(), "text/html; charset=utf-8"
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
    ap.add_argument("--modbus-host", default="127.0.0.1")
    ap.add_argument("--modbus-port", type=int, default=5030)
    ap.add_argument("--port", type=int, default=8110)
    ap.add_argument("--bind", default="127.0.0.1")
    ap.add_argument("--demo", action="store_true", help="Modbus 없이 에뮬레이터를 같은 프로세스에서 돌린다 (화면 확인용)")
    ap.add_argument("--demo-attack", action="store_true", help="--demo 에서 시작하자마자 석회 과투입(올즈마형)을 건다")
    ap.add_argument("--scale", type=float, default=30.0, help="--demo 시간 배율")
    a = ap.parse_args()
    if a.demo:
        from plant.plant_emulator import PlantEmulator
        em = PlantEmulator()
        em.advance(1200)                                   # 정상 운전 상태로 시작

        def attack():                                       # 석회 60 mg/L 덮어쓰기 (홀딩 레지스터 3)
            if em.store is not None:
                em.store.setValues(3, 3, [6000])
            else:
                em.hr[3] = 6000

        def loop():
            last = time.monotonic()
            while True:
                time.sleep(0.5)
                now = time.monotonic()
                if a.demo_attack:
                    attack()
                em.advance((now - last) * a.scale)
                last = now
        threading.Thread(target=loop, daemon=True).start()
        read = lambda: em.ir
        mode = "데모(에뮬레이터 내장)"
    else:
        from pymodbus.client import ModbusTcpClient
        client = ModbusTcpClient(a.modbus_host, port=a.modbus_port, timeout=2)

        def read():
            if not client.connected and not client.connect():
                raise OSError(f"정수장 에뮬레이터 {a.modbus_host}:{a.modbus_port} 에 접속 못 함")
            r = client.read_input_registers(0, regmap.STATUS_ADDR + 1, slave=1)
            if r.isError():
                raise OSError("Modbus 읽기 실패")
            return r.registers
        mode = f"Modbus {a.modbus_host}:{a.modbus_port}"
    lock = threading.Lock()

    def get_state():
        with lock:
            return build_state(read)
    print(f"정수장 SCADA 화면: http://127.0.0.1:{a.port}  ({mode} · 읽기 전용 · 시뮬레이션)", flush=True)
    page = PAGE if a.demo else PAGE.replace(FOOT_SIM, FOOT_MODBUS).replace("· 모든 값은 시뮬레이션</div>", "· 공정 값은 시뮬레이션 · 수질 3종은 받은 값</div>")        # Modbus 로 읽으면 수질 3종은 장치 · 실제 기록 값일 수 있다 (12-17)
    ThreadingHTTPServer((a.bind, a.port), make_handler(get_state, page)).serve_forever()


if __name__ == "__main__":
    main()
