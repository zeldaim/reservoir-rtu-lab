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
t0 = time.time()
def state():
    t = time.time() - t0
    lvl = int(100 + 80 * math.sin(t / 12))
    st = {"time": time.strftime("%H:%M:%S"), "errors": [], "scada": {"level": lvl, "motor": 40 + 25 * math.sin(t / 20) + 15, "valve": lvl > 120, "pump": lvl < 80, "manual": t % 60 > 45, "interlock": False, "suspect": False, "rtu_safe": False, "gen": None, "pump_kw": None},
          "rtu": {"known": True, "level": lvl, "valve": lvl > 120, "pump": lvl < 80, "gen": 0}, "blocked": ["192.168.30.10"] if t % 60 > 30 else [], "safe_mode": t % 60 > 30,
          "detections": ["12:01:07  MODBUS_UNAUTH_WRITE  비인가 Modbus 쓰기 1건: 192.168.30.10 → fc5 주소 1 값 0", "12:00:41  RECON_SCAN  열린 포트 2/10: 502/modbus", "11:58:12  HONEYPOT_HIT  허니팟 접촉", "11:55:03  MB_RATE  분당 300건 초과"]}
    st["mismatch"] = h.compare(st["scada"], st["rtu"]) if st["scada"]["manual"] else []
    st["status"] = "defense" if st["safe_mode"] else ("mismatch" if st["mismatch"] else "ok")
    return st
ThreadingHTTPServer(("127.0.0.1", 8096), h.make_handler(state)).serve_forever()
