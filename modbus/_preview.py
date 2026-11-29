# 화면 확인용: 가짜 상태로 SCADA 화면을 띄운다 (Modbus · 서버 없이). 상태가 시간에 따라 변한다.
import json, math, sys, time
from unittest.mock import MagicMock
import importlib.abc, importlib.machinery
class _F(importlib.abc.MetaPathFinder, importlib.abc.Loader):
    def find_spec(self, name, path, target=None):
        return importlib.machinery.ModuleSpec(name, self, is_package=True) if name.startswith("pymodbus") else None
    def create_module(self, spec):
        m = MagicMock(); m.__path__ = []; m.__spec__ = spec; return m
    def exec_module(self, m): pass
sys.meta_path.insert(0, _F())
from http.server import ThreadingHTTPServer
sys.path.insert(0, '.')
import scada_hmi as h
import os
MAP = os.environ.get('PREVIEW_MAP', 'rtu')           # rtu | gateway (전력 칸이 있는 지도)
FORCE = os.environ.get('PREVIEW_STATE', 'cycle')      # cycle | ok | defense | mismatch | offline
t0 = time.time()
def state():
    t = time.time() - t0
    lvl = int(100 + 80 * math.sin(t / 12))
    st = {"time": time.strftime("%H:%M:%S"), "errors": [], "scada": {"level": lvl, "motor": 40 + 25 * math.sin(t / 20) + 15, "valve": lvl > 120, "pump": lvl < 80, "manual": t % 60 > 45, "interlock": False, "suspect": False, "rtu_safe": False, "gen": None, "pump_kw": None},
          "rtu": {"known": True, "level": lvl, "valve": lvl > 120, "pump": lvl < 80, "gen": 0}, "blocked": ["192.168.30.10"] if t % 60 > 30 else [], "safe_mode": t % 60 > 30,
          "detections": ["12:01:07  MODBUS_UNAUTH_WRITE  비인가 Modbus 쓰기 1건: 192.168.30.10 → fc5 주소 1 값 0", "12:00:41  RECON_SCAN  열린 포트 2/10: 502/modbus", "11:58:12  HONEYPOT_HIT  허니팟 접촉", "11:55:03  MB_RATE  분당 300건 초과"]}
    if os.environ.get('PREVIEW_SIDECAR', '1') == '1':             # 사이드카 지표 카드 (요청은 계속 늘고, 안전 범위 위반 거부가 가끔 생긴다)
        n = int(t)
        st['sidecar'] = {'requests': {'4': 120 + 5 * n, '5': 2 + n // 20}, 'denied': {'unsafe:valve_close_at_overflow': 1 + n // 25, 'rate': n // 40, 'no_role': 2 if n > 20 else 0}, 'level': 100, 'safe_mode': 0, 'blocked': 0}
        st['sidecar']['denied'] = {k: v for k, v in st['sidecar']['denied'].items() if v}
    if MAP == "gateway":
        st["scada"].update({"gen": 13.4, "pump_kw": 0.0 if not st["scada"]["pump"] else 5.2, "motor": None, "manual": False})
        st["rtu"].update({"gen": 13.4})
    st["mismatch"] = h.compare(st["scada"], st["rtu"]) if st["scada"]["manual"] else []
    st["status"] = "defense" if st["safe_mode"] else ("mismatch" if st["mismatch"] else "ok")
    if FORCE != "cycle":
        st["status"] = FORCE
        st["safe_mode"], st["blocked"] = FORCE == "defense", (["192.168.30.10"] if FORCE == "defense" else [])
        st["scada"]["manual"] = FORCE == "mismatch"
        st["mismatch"] = ["밸브: SCADA 열림 ≠ RTU 닫힘", "수동 모드: RTU 가 자동 제어가 아니라 외부 명령으로 움직이고 있다 (제어 명령 무결성)"] if FORCE == "mismatch" else []
        if FORCE == "offline":
            st["scada"], st["errors"] = None, ["Modbus: 게이트웨이 127.0.0.1:5020 에 접속 못 함"]
    return st
ThreadingHTTPServer(("127.0.0.1", int(os.environ.get("PREVIEW_PORT", "8096"))), h.make_handler(state)).serve_forever()
