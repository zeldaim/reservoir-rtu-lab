#!/usr/bin/env python3
"""홈랩 Zabbix 에서 '수위 미확인' 경보의 발화→해제 한 주기를 재고, 화면을 캡처한다.
전제: zabbix-lab 이 떠 있고(포트 8081) 호스트 rtu-sidecar-real 이 있어야 한다. 관리자 비밀번호는 환경변수 ZBX_PW 로 받는다 (파일에 쓰지 않는다).
  ZBX_PW=... python recovery_cycle.py <출력폴더> [사이드카컨테이너]
순서: 호스트 매크로 {$RTU.LEVEL.NODATA} 를 1m 로 → RTU 스텁 종료 → 경보 발화 대기 → 스텁 재기동 → 해제 대기 → 매크로 삭제. 매 10초 화면(Latest data + Problems)을 찍어 GIF 로 묶는다."""
import json, os, subprocess, sys, time, urllib.request
from pathlib import Path
from playwright.sync_api import sync_playwright
from PIL import Image, ImageDraw, ImageFont
sys.stdout.reconfigure(encoding="utf-8")
OUT = Path(sys.argv[1]); OUT.mkdir(parents=True, exist_ok=True)
C = sys.argv[2] if len(sys.argv) > 2 else "zabbix-lab-rtu-sidecar-1"
PW = os.environ["ZBX_PW"]; BASE = "http://127.0.0.1:8081"; HOST = "rtu-sidecar-real"
ENV = {**os.environ, "MSYS_NO_PATHCONV": "1"}
def api(m, p, auth=None):
    h = {"Content-Type": "application/json"}
    if auth: h["Authorization"] = "Bearer " + auth
    r = urllib.request.urlopen(urllib.request.Request(BASE + "/api_jsonrpc.php", json.dumps({"jsonrpc": "2.0", "method": m, "params": p, "id": 1}).encode(), h))
    return json.loads(r.read())["result"]
tok = api("user.login", {"username": "Admin", "password": PW})
hid = api("host.get", {"output": ["hostid"], "filter": {"host": HOST}}, tok)[0]["hostid"]
def trig():
    return api("trigger.get", {"hostids": hid, "output": ["value"], "search": {"description": "level unknown"}}, tok)[0]["value"]
def item():
    i = api("item.get", {"hostids": hid, "filter": {"key_": "rtu.level_cm"}, "output": ["lastvalue", "lastclock", "state"]}, tok)[0]
    return i["lastvalue"], int(time.time()) - int(i["lastclock"]), i["state"]
KILL = "import os,signal\nfor p in os.listdir('/proc'):\n  if p.isdigit() and p!=str(os.getpid()):\n    try:\n      if 'rtu_stub' in open(f'/proc/{p}/cmdline').read(): os.kill(int(p),9)\n    except Exception: pass"
frames, log = [], []
FONT = ImageFont.truetype("C:/Windows/Fonts/malgun.ttf", 18)
def say(s):
    line = f"{time.strftime('%H:%M:%S')} {s}"; print(line, flush=True); log.append(line)
with sync_playwright() as pw:
    br = pw.chromium.launch(channel="chrome", headless=True)
    pg = br.new_page(viewport={"width": 1400, "height": 900})
    pg.goto(BASE + "/index.php"); pg.fill("input[name=name]", "Admin"); pg.fill("input[name=password]", PW); pg.keyboard.press("Enter"); pg.wait_for_load_state("networkidle")
    def shot(phase, t):
        imgs = []
        for url in (f"/zabbix.php?action=latest.view&hostids%5B%5D={hid}&filter_set=1&name=level",
                    f"/zabbix.php?action=problem.view&hostids%5B%5D={hid}&filter_set=1&show=1&severities%5B%5D=2&severities%5B%5D=3&severities%5B%5D=4&severities%5B%5D=5"):
            pg.goto(BASE + url); pg.wait_for_load_state("networkidle"); pg.wait_for_timeout(500)
            p = OUT / "_tmp.png"; pg.locator("table.list-table").last.screenshot(path=str(p)); imgs.append(Image.open(p).convert("RGB").copy())
        W = max(i.width for i in imgs); h0, h1 = imgs[0].height, imgs[1].height
        im = Image.new("RGB", (W, 40 + h0 + 30 + h1), "white"); im.paste(imgs[0], (0, 40)); im.paste(imgs[1], (0, 70 + h0))
        d = ImageDraw.Draw(im); d.rectangle([0, 0, W, 36], fill=(30, 30, 30)); d.text((10, 8), f"{phase}   t+{t}s   trigger(level unknown)={trig()}   item={item()}", fill="white", font=FONT)
        frames.append((phase, t, im)); return im
    hm = api("usermacro.create", {"hostid": hid, "macro": "{$RTU.LEVEL.NODATA}", "value": "1m"}, tok)
    try:
        say("macro {$RTU.LEVEL.NODATA}=1m set; baseline trigger=%s item=%s" % (trig(), item()))
        shot("1 정상", 0).save(OUT / "1_before.png")
        t0 = time.time(); subprocess.run(["docker", "exec", C, "python", "-c", KILL], env=ENV); say("RTU stub killed")
        fired = None; saved = False
        while time.time() - t0 < 240:
            t = int(time.time() - t0); say(f"outage t+{t}s trigger={trig()} item={item()}")
            im = shot("2 스텁 중지", t)
            if trig() == "1":
                fired = t; im.save(OUT / "2_fired.png"); break
            time.sleep(5)
        subprocess.run(["docker", "exec", "-d", C, "python", "/real/rtu_stub.py"], env=ENV); say("RTU stub restarted")
        t1 = time.time(); cleared = None
        while time.time() - t1 < 240:
            t = int(time.time() - t1); say(f"recovery t+{t}s trigger={trig()} item={item()}")
            im = shot("3 스텁 재기동", t)
            if trig() == "0":
                cleared = t; im.save(OUT / "3_cleared.png"); break
            time.sleep(5)
        say(f"RESULT fired_after={fired}s cleared_after={cleared}s")
    finally:
        for x in api("usermacro.get", {"hostids": hid, "filter": {"macro": "{$RTU.LEVEL.NODATA}"}, "output": ["hostmacroid"]}, tok):
            api("usermacro.delete", [x["hostmacroid"]], tok)
        say("macro removed"); br.close()
(OUT / "_tmp.png").unlink(missing_ok=True)
small = [f[2].resize((1000, int(f[2].height * 1000 / f[2].width))) for f in frames]
small[0].save(OUT / "recovery_cycle.gif", save_all=True, append_images=small[1:], duration=1200, loop=0, optimize=True)
(OUT / "recovery_cycle.log").write_text("\n".join(log) + "\n", encoding="utf-8")
