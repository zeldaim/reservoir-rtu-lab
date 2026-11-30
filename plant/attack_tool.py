#!/usr/bin/env python3
"""정수장 시험망용 클라이언트 (컨테이너 안에서 실행). 읽기와 홀딩 레지스터 쓰기만 한다. 결과는 한 줄 JSON.

  attack_tool.py read HOST PORT                   입력 레지스터 20개를 읽어 센서 값으로 풀어서 출력
  attack_tool.py write-reg HOST PORT ADDR VALUE   홀딩 레지스터 쓰기 (FC06) - 주소 0~2 설정값, 3~5 약품 투입 덮어쓰기(65535 = 자동)
  attack_tool.py connect HOST PORT                연결이 되는가
대상은 이 시험망의 정수장 에뮬레이터 · 사이드카뿐이다.
"""
import json
import socket
import sys

sys.path.insert(0, "/repo")


def out(**kw):
    print(json.dumps(kw, ensure_ascii=False))


def main():
    cmd, a = sys.argv[1], sys.argv[2:]
    if cmd == "connect":
        try:
            socket.create_connection((a[0], int(a[1])), timeout=3).close()
            out(reachable=True)
        except OSError as e:
            out(reachable=False, error=type(e).__name__)
        return
    from pymodbus.client import ModbusTcpClient
    c = ModbusTcpClient(a[0], port=int(a[1]), timeout=3)
    if not c.connect():
        out(ok=False, error="연결 실패")
        return
    if cmd == "read":
        from plant import regmap
        r = c.read_input_registers(0, regmap.STATUS_ADDR + 1, slave=1)
        if r.isError():
            out(ok=False, error=str(r)[:80])
        else:
            d = regmap.decode_inputs(r.registers)
            out(ok=True, status=int(d.pop("status")), tags=d)
    elif cmd == "write-reg":
        r = c.write_register(int(a[2]), int(a[3]), slave=1)
        out(ok=not r.isError(), response=str(r)[:80])
    else:
        out(error="모르는 명령")


if __name__ == "__main__":
    main()
