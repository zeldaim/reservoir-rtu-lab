"""리눅스 SocketCAN 버스 어댑터 - VirtualBus 와 같은 인터페이스로 실제 CAN 소켓(vcan0 등)에 프레임을 내보내고 밖에서 들어온 프레임을 받는다.

  리눅스(WSL2 · Ubuntu · CI):  sudo modprobe vcan && sudo ip link add dev vcan0 type vcan && sudo ip link set up vcan0
  pip install python-can       (이 어댑터만 필요. 기존 VirtualBus 와 나머지 시험은 python-can 이 없어도 돈다)

동작: ECU 들은 같은 프로세스 안에 있고(VirtualBus 처럼 즉시 배달), 보낸 프레임을 **소켓에도 쓴다** -> candump vcan0 으로 볼 수 있다.
밖에서 온 프레임(cansend · 다른 프로세스 · 공격 스크립트)은 poll() 이 읽어서 모든 노드와 탭(IDS)에 배달한다. 시각은 시뮬레이션 시각(now_ms)을 붙인다.
프레임 크기: 64바이트까지 보내려고 CAN FD 로 연다(vcan 이 FD 를 지원해야 한다 - 최근 커널은 기본).
한계: 가상 인터페이스(vcan)라서 물리 계층(비트 타이밍 · 전기 신호 · 중재 · 오류 프레임)은 없다. 리눅스 CAN 스택과 표준 도구(candump · cansend · cangen)로 시험했다는 뜻이고 실제 장비 검증이 아니다.
29비트 확장 ID 프레임은 이 프로젝트가 쓰지 않는 ID 이므로 0x7FF 로 접어 CAN_ID_UNKNOWN 이 나게 한다 (11비트로 잘라 알려진 ID 와 겹치는 것을 막으려는 선택). 오류 프레임은 무시한다.
"""
from __future__ import annotations

from .bus import Frame, VirtualBus

EXT_FOLD_ID = 0x7FF


class SocketCanBus(VirtualBus):
    def __init__(self, channel: str = "vcan0"):
        import can                                      # 이 어댑터를 쓸 때만 필요
        super().__init__()
        self._can = can
        self.channel = channel
        self.sock = can.Bus(interface="socketcan", channel=channel, fd=True, receive_own_messages=False)
        self.ext_folded = 0
        self.errors_ignored = 0

    def send(self, frame: Frame) -> None:
        self.sock.send(self._can.Message(arbitration_id=frame.can_id, is_extended_id=False, is_fd=True, bitrate_switch=False, data=frame.data))
        super().send(frame)                              # 같은 프로세스의 노드 · 탭에는 즉시 배달 (소켓은 자기 프레임을 되돌려주지 않는다)

    def poll(self, now_ms: int, realtime: bool = False) -> int:
        """소켓에 쌓인 외부 프레임을 모두 읽어 배달한다. 읽은 개수를 돌려준다.

        realtime=True 면 소켓이 찍은 도착 시각으로 시뮬레이션 시각을 보정한다 (폴링 걸음 50ms 로 시각이 뭉개져
        주기 규칙(기대 주기의 절반)에 인위적인 사각지대가 생기는 것을 줄인다). 보정은 최대 49ms.
        """
        n = 0
        while True:
            m = self.sock.recv(0)
            if m is None:
                return n
            if m.is_error_frame:
                self.errors_ignored += 1
                continue
            cid = m.arbitration_id
            if m.is_extended_id:
                self.ext_folded += 1
                cid = EXT_FOLD_ID
            t = now_ms
            if realtime and m.timestamp:
                import time
                t = now_ms - int(max(0.0, min(49.0, (time.time() - m.timestamp) * 1000)))
            VirtualBus.send(self, Frame(cid, bytes(m.data)[:64], t, "ext"))      # 소켓에 다시 쓰지 않는다
            n += 1

    def close(self) -> None:
        self.sock.shutdown()
