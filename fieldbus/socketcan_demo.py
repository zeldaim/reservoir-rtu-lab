"""SocketCAN 실시간 데모 (리눅스: WSL2 · Ubuntu). ECU 들이 vcan0 에 프레임을 내보내고 CAN-IDS 가 지켜본다. 다른 터미널에서 cansend 로 공격을 넣어 본다.

  터미널 1:  python -m fieldbus.socketcan_demo --seconds 60 [--auth]
  터미널 2:  candump vcan0                                   # ECU 프레임이 실제 CAN 소켓에 흐르는 것을 본다
  터미널 3:  cansend vcan0 7DF#020100                        # 모르는 ID           -> CAN_ID_UNKNOWN
             cansend vcan0 100##100A0A0A0A0A0A               # 위조 수위(FD 프레임)  -> CAN_PERIOD_ANOMALY (인증 켜면 CAN_AUTH_FAIL)
             cangen vcan0 -g 1 -n 300 -I 010 -L 8            # 플러딩              -> CAN_FLOOD
vcan 이므로 물리 계층은 없다 (리눅스 CAN 스택 + 표준 도구로 시험한다는 뜻).
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from fieldbus.bus_socketcan import SocketCanBus  # noqa: E402
from fieldbus.zone import FieldZone  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--channel", default="vcan0")
    ap.add_argument("--seconds", type=float, default=30.0)
    ap.add_argument("--auth", action="store_true", help="메시지 인증(E1) 켜기")
    a = ap.parse_args()
    key = b"demo-key-not-secret" if a.auth else None
    seen = 0
    z = FieldZone(bus=SocketCanBus(a.channel), key=key, ids=True, safety=True, power_check=True, tel_every_ms=0, realtime=True)
    print(f"{a.channel} 에서 {a.seconds:.0f}초 실행 (인증 {'켬' if a.auth else '끔'}). 다른 터미널에서 cansend 로 공격을 넣어 보세요.", flush=True)
    for _ in range(int(a.seconds)):
        z.tick(1.0)
        for al in z.ids.alerts[seen:]:
            print(f"[{al['t_ms'] / 1000:6.2f}s] CAN-IDS {al['type']}  {al['detail']}", flush=True)
        seen = len(z.ids.alerts)
    print(f"끝: IDS 경보 {len(z.ids.alerts)}건 · 억제 {z.ids.suppressed} · 게이트웨이 거부 {z.gateway.rejected}", flush=True)
    z.bus.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
