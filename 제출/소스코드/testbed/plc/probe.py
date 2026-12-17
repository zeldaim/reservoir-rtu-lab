#!/usr/bin/env python3
"""PLC Modbus 한 번 읽기/쓰기 (시나리오 · 수동 확인용). 출력은 JSON 한 줄.
  probe.py HOST read
  probe.py HOST coil ADDR 0|1
  probe.py HOST reg ADDR VALUE"""
import json
import sys

from pymodbus.client import ModbusTcpClient

host, cmd = sys.argv[1], sys.argv[2]
c = ModbusTcpClient(host, port=502, timeout=3)
if not c.connect():
    print(json.dumps({"ok": False, "error": "connect"}))
    sys.exit(2)
try:
    if cmd == "coil":
        r = c.write_coil(int(sys.argv[3]), sys.argv[4] == "1", slave=1)
    elif cmd == "reg":
        r = c.write_register(int(sys.argv[3]), int(sys.argv[4]), slave=1)
    if cmd in ("coil", "reg") and r.isError():
        print(json.dumps({"ok": False, "error": str(r)}))
        sys.exit(1)
    ir = c.read_input_registers(0, count=5, slave=1).registers
    co = c.read_coils(0, count=4, slave=1).bits[:4]
    hr = c.read_holding_registers(0, count=2, slave=1).registers
    print(json.dumps({"ok": True, "level": ir[0], "motor_c": (ir[1] - 65536 if ir[1] > 32767 else ir[1]) / 10, "status": ir[2],
                      "q_in": ir[3] / 10, "q_out": ir[4] / 10, "valve": co[0], "pump": co[1], "manual": co[2], "ack": co[3],
                      "sp_high": hr[0], "sp_low": hr[1]}))
finally:
    c.close()
