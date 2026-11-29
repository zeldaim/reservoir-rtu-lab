#!/usr/bin/env python3
"""SCADA 흉내 · 공격 시연 클라이언트 - 게이트웨이(gateway.py)에 Modbus TCP 로 접속한다.

  python modbus/scada_demo.py read       정상 SCADA: 레지스터를 읽는다 (읽기만 - 서버에 보고되지 않음)
  python modbus/scada_demo.py attack     공격자: 인증 없이 펌프 코일을 쓴다 (FC05) → 서버가 탐지
  python modbus/scada_demo.py scan       정찰: 쓰기 없이 존재하지 않는 주소(8~40)를 읽는다 → 서버가 MODBUS_RECON 탐지
  python modbus/scada_demo.py killchain  공격자가 실제로 하는 순서: 포트 스캔(허니팟 포함) → 그 뒤 쓰기 공격 (3.20)

killchain 모드가 보여주는 것: 공격자가 먼저 열린 포트를 찾다가(허니팟 포함) 허니팟에 접속하면, 서버는 그걸
"실제 서비스가 없는 포트에 접속함 = 공격 의도 거의 확실"로 보고 **Modbus 쓰기를 한 번도 안 받고도** 그 출발지를
차단하고 안전 모드를 켠다. 그래서 공격자가 "진짜" 공격(쓰기)을 시도할 때는 이미 막혀 있다 - 스캔 단계에서 끊긴다.

Modbus 에는 로그인이 없다. 접속만 되면 쓰기가 그대로 통과한다는 것이 시연의 요점이다.
시연 대상은 이 PC 의 시연용 게이트웨이(127.0.0.1)뿐이다. 다른 시스템에 쓰지 않는다.
"""
import argparse
import socket
import sys
import time

from pymodbus.client import ModbusTcpClient


def touch_honeypot(host: str, ports: list[int]) -> int:
    """허니팟 포트에 접속만 해 본다 (스캔 흉내) - 데이터는 안 보낸다. 돌려주는 값 = 접속에 성공한 포트 수."""
    hit = 0
    for p in ports:
        try:
            with socket.create_connection((host, p), timeout=1.0) as s:
                s.recv(64)
                hit += 1
                print(f"  [스캔] {host}:{p} 열림 (허니팟)")
        except OSError:
            print(f"  [스캔] {host}:{p} 닫힘/무응답")
    return hit


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["read", "attack", "scan", "killchain"])
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=5020)
    ap.add_argument("--honeypot-ports", default="2323,2404,44818")
    ap.add_argument("--wait", type=float, default=3.0, help="허니팟 접속 → 서버 탐지 → 게이트웨이 정책 반영까지 기다리는 시간(초)")
    a = ap.parse_args()
    if a.mode == "killchain":
        ports = [int(p) for p in a.honeypot_ports.split(",") if p.strip()]
        print(f"[1/2 스캔] {a.host} 의 포트 {ports} 를 두드려 본다 (아직 Modbus 쓰기는 안 함)")
        hit = touch_honeypot(a.host, ports)
        print(f"[스캔 결과] {hit}/{len(ports)} 열림 - 이 중 하나라도 허니팟이면 서버가 이미 차단했을 것")
        print(f"[대기] 서버 탐지 · 대응 전파를 {a.wait}초 기다린다…")
        time.sleep(a.wait)
    c = ModbusTcpClient(a.host, port=a.port)
    if not c.connect():
        print("게이트웨이에 접속하지 못했다 - gateway.py 가 떠 있는지 확인")
        return 1
    try:
        if a.mode == "scan":                                # 읽기만으로 하는 정찰: 지도(주소 0~7) 밖을 훑는다. 쓰기가 없어 기존 쓰기 규칙은 못 본다
            bad = sum(1 for addr in range(8, 41) if c.read_input_registers(addr, 1, slave=1).isError())
            print(f"[정찰] 주소 8~40 읽기 33건 중 {bad}건이 '없는 주소' 오류 - 쓰기는 한 건도 없다")
            return 0
        if a.mode == "killchain":
            r = c.write_coil(1, False, slave=1)
            print("[2/2 공격]" + ("" if r.isError() else " 아무도 막지 않음 -") +
                  (" 거부됨 - 스캔 단계(허니팟)에서 이미 차단된 상태였다" if r.isError() else " 성공"))
            return 0
        ir = c.read_input_registers(0, 3, slave=1)
        co = c.read_coils(0, 2, slave=1)
        print(f"[읽기] 수위 {ir.registers[0]}cm · 발전 {ir.registers[1] / 10:.1f}kW · 양수 {ir.registers[2] / 10:.1f}kW"
              f" · 밸브 {'열림' if co.bits[0] else '닫힘'} · 펌프 {'켜짐' if co.bits[1] else '꺼짐'}")
        if a.mode == "attack":
            r = c.write_coil(1, False, slave=1)             # 펌프 코일을 끈다 - 인증 없음
            print("[공격] 펌프 코일 쓰기(FC05, 주소 1, 값 0):", "성공 - 아무도 막지 않았다 (열린 모드)" if not r.isError() else f"거부 - 게이트웨이가 실행 전에 막았다 {r}")
            co = c.read_coils(0, 2, slave=1)
            print(f"[확인] 펌프 코일은 지금 {'켜짐' if co.bits[1] else '꺼짐'}")
    finally:
        c.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
