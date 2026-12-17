#!/usr/bin/env python3
"""라우터의 네트워크 센서 (IDS) - 방화벽 라우터가 지나가는 패킷을 읽어서 사건으로 서버에 보고한다.

  보고하는 사건 (서버 규칙은 server/app/modbus_detect.py):
    MB_WRITE     Modbus 쓰기 함수 (FC05 · 06 · 15 · 16)   "fc5 a1 v1 ip=<출발지>"      - 기존 규칙(허용 목록 · 운전 시간)이 그대로 쓴다
    NET_SCAN     한 출발지가 짧은 시간에 서로 다른 포트 여러 개에 SYN   "ports=12 ip=<출발지>"
    NET_LATERAL  허용되지 않은 출발지(IT 망의 침해된 PC 등)가 OT 망으로 연결 시도  "ip=<출발지> dst=<목적지>"
  (2026-12-08 추가 - 비정상 폴링 · 통신 품질 · 공정)
    NET_POLL     허용 목록 밖 출발지의 Modbus 읽기 요청 (정찰 · 몰래 감시)   "fc4 ip=<출발지> dst=<RTU>"
    MB_RATE      한 출발지가 10초에 Modbus 요청 100건 초과 (정상 SCADA 는 초당 2건)   "rate n=101 ip=<출발지>"  - 기존 MODBUS_FLOOD 규칙
    MB_RESP_SLOW Modbus 응답이 0.5초 넘게 걸림 (요청 · 응답을 거래 번호로 짝지어 잰다)   "ms=812 rtu=<RTU>"
    MB_NO_RESP   요청 뒤 3초 안에 응답 없음 (통신 단절 · 장치 정지)   "n=3 rtu=<RTU>"
    PROC_BALANCE 물질수지 위반: 응답의 수위 변화가 유입 - 유출 유량으로 설명되지 않음 (센서 고장 · 위조)   "res=24 exp=25 act=1"
    MB_BAD       형식이 잘못된 Modbus 요청 (명령 주입 C4): 프로토콜 번호 ≠ 0 · MBAP 길이 ≠ 실제 길이 · 표준에 없는 함수 코드
                 "proto ip=<출발지>" · "len ip=.." · "fc90 ip=.."
    PROC_MODEL   모델 예측 불일치 (2026-12-08 2차): 펌프 · 밸브 상태(FC01 응답)만으로 예측한 수위 변화 ↔ 측정 수위.
                 유량계를 쓰지 않으므로 RTU 가 유량값까지 속여도 독립적으로 본다   "res=-21 pred=-2 act=-23"
  **방화벽이 막았더라도 센서는 본다**: 패킷은 라우터 인터페이스로 들어온 시점에 읽고, 막는 것은 nftables 다. 막힌 시도도 탐지가 된다.

구현: AF_PACKET 원시 소켓으로 이더넷 프레임을 직접 해석한다 (scapy 없음). 나가는 패킷은 건너뛰어 같은 패킷을 두 번 세지 않는다.
한계: IPv4 · TCP 만 본다. 암호화된 트래픽은 내용을 못 본다 (Modbus 는 평문). 패킷을 놓칠 수 있다(버퍼 초과). 정상 흉내 공격은 못 잡는다(3.18).
출력: 서버 보고 + JSON 줄 파일(EVENT_LOG) - Wazuh 가 읽을 수 있는 형식.
     + Modbus(502) 프레임 캡처 PCAP 파일(MB_PCAP, 기본 /var/log/ot-ids/modbus.pcap, 5MB 에서 멈춤) - Wireshark 필터 `mbtcp` 로 탐지 근거를 다시 본다.
"""
from __future__ import annotations

import ipaddress
import json
import os
import queue
import socket
import struct
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "modbus"))
sys.path.insert(0, str(ROOT / "testbed" / "rtu_emulator"))
import physics  # noqa: E402  (예측 모델: RTU 에뮬레이터와 같은 공정 식 - 실제 현장이라면 운전 데이터로 계수를 맞춘 모델)

MB_PORT = 502
WRITE_FCS = {5, 6, 15, 16}
SCAN_PORTS, SCAN_WINDOW_S, SCAN_REPORT_S = 8, 10.0, 30.0       # 10초에 서로 다른 포트 8개 이상 -> 스캔, 같은 출발지는 30초에 한 번만 보고
RATE_WINDOW_S, RATE_MAX = 10.0, 100                              # 10초에 100건 넘게 = 정상 SCADA(초당 2건)의 5배 넘음
                                                                 # (40 은 시나리오의 SCADA 콘솔 확인 읽기까지 겹쳐 허용된 콘솔에서 오탐 - 12-08)
ALIVE_S = float(os.environ.get("IDS_ALIVE_S", "30"))                # 이 간격으로 서버에 살아 있음 보고 (관제 화면 끊김 판정, 서버 CONSOLE_STALE_S 보다 짧게)
SLOW_S, NORESP_S = 0.5, 3.0                                      # 응답 0.5초 초과 = 느림, 3초 안에 없음 = 무응답
BAL_WINDOW_S, BAL_TOL_CM = 15.0, 6.0                             # 15초 동안 수위 변화와 유량 적분의 차가 6cm 넘으면 물질수지 위반
BAL_MAX_GAP_S = 2.5                                              # 표본 사이가 이보다 벌어지면 그 창은 판정하지 않는다 (아래 _balance)
CM_PER_LPS = 0.1                                                 # 탱크 단면적 1 m² (testbed/rtu_emulator/physics.py) - 1 L/s = 0.1 cm/s
MODEL_TOL_CM = 8.0                                               # 예측 모델 허용 오차 (15초). 수요는 평균만 알아서 물질수지(6cm)보다 넓다
TANK_CM, LEVEL_HH = 200, 190                                     # 펌웨어 config 와 같은 값 (넘침 보호에 닿으면 펌프가 실제로 꺼진다)
PACKET_OUTGOING = 4                                              # sockaddr_ll.pkttype
RCVBUF = 4 * 1024 * 1024                                         # 원시 소켓 수신 버퍼 4MB (기본 208KB 는 0.02초 폭주에서 넘쳐 패킷을 버렸다 - 12-14)
SOL_PACKET, PACKET_STATISTICS = 263, 6                           # 커널이 이 소켓에서 버린 패킷 수 (struct tpacket_stats)


def parse_frame(frame: bytes):
    """이더넷 프레임 -> dict(src, dst, sport, dport, syn, ack, payload) 또는 None (IPv4 TCP 가 아니면)."""
    if len(frame) < 14 + 20 + 20 or frame[12:14] != b"\x08\x00":
        return None
    ihl = (frame[14] & 0x0F) * 4
    if frame[14] >> 4 != 4 or frame[14 + 9] != 6:
        return None
    src, dst = socket.inet_ntoa(frame[26:30]), socket.inet_ntoa(frame[30:34])
    t = 14 + ihl
    if len(frame) < t + 20:
        return None
    sport, dport = struct.unpack("!HH", frame[t:t + 4])
    off = (frame[t + 12] >> 4) * 4
    flags = frame[t + 13]
    total = struct.unpack("!H", frame[16:18])[0]
    payload = frame[t + off:14 + total] if total else frame[t + off:]
    return {"src": src, "dst": dst, "sport": sport, "dport": dport, "syn": bool(flags & 2) and not flags & 16,
            "payload": payload}


STD_FCS = {1, 2, 3, 4, 5, 6, 7, 8, 11, 12, 15, 16, 17, 20, 21, 22, 23, 24, 43}     # Modbus 표준 함수 코드 (예외 응답 0x80+ 제외)


def malformed(payload: bytes):
    """Modbus 요청 형식 검사 -> 문제 이름 또는 None. 한 TCP 조각에 요청 하나라고 본다(이 테스트베드의 클라이언트 동작)."""
    if len(payload) < 8:
        return "short"
    if payload[2:4] != b"\x00\x00":
        return "proto"
    if struct.unpack("!H", payload[4:6])[0] != len(payload) - 6:
        return "len"
    if payload[7] not in STD_FCS:
        return f"fc{payload[7]}"
    return None


def mbap(payload: bytes):
    """Modbus TCP 머리(MBAP) -> (거래 번호, 함수 코드) 또는 None."""
    if len(payload) < 8 or payload[2:4] != b"\x00\x00":
        return None
    return struct.unpack("!H", payload[0:2])[0], payload[7]


def modbus_write(payload: bytes):
    """Modbus TCP(MBAP + PDU) 쓰기면 (함수코드, 주소, 값) 아니면 None."""
    if len(payload) < 12 or payload[2:4] != b"\x00\x00":
        return None
    fc = payload[7]
    if fc not in WRITE_FCS:
        return None
    addr, val = struct.unpack("!HH", payload[8:12])
    if fc == 5:
        val = 1 if val == 0xFF00 else 0
    return fc, addr, val


class Sensor:
    """패킷을 먹으면 보고할 사건 목록을 돌려준다. 시계는 now 인자로 받아서 시험에서 마음대로 돌릴 수 있다."""

    def __init__(self, ot_net: str, it_net: str, allowed_to_ot: set[str], time_scale: float = 1.0):
        self.ot, self.it = ipaddress.ip_network(ot_net), ipaddress.ip_network(it_net)
        # 공정 시간 배율: 테스트베드 RTU 는 TIME_SCALE(기본 3)배 빠르게 돈다. 유량(L/s)은 '공정의 1초' 기준이라 벽시계로 적분하면
        # 그만큼 틀린다 (12-08: 이걸 빠뜨려 물질수지가 늘 3배 어긋났고, 60초 보고 억제 때문에 가끔 오탐으로만 보였다). 실제 현장은 1
        self.scale = float(time_scale)
        self.allowed = set(allowed_to_ot)
        self.ports: dict[str, dict[int, float]] = {}                # 출발지 -> {목적 포트: 마지막 시각}
        self.last_scan: dict[str, float] = {}
        self.last_lateral: dict[str, float] = {}
        self.reqs: dict[str, list[float]] = {}                      # 출발지 -> 최근 요청 시각 (폴링 속도)
        self.pending: dict[tuple, tuple] = {}                       # (클라이언트, 포트, 거래 번호) -> (시각, RTU, 함수 코드, 시작 주소, 개수)
        self.hist: dict[str, list[tuple]] = {}                      # RTU -> [(시각, 수위, 유입, 유출, 밸브, 펌프)] (FC04 0번부터 5개 응답)
        self.coils: dict[str, tuple[bool, bool]] = {}               # RTU -> 마지막으로 본 (밸브, 펌프) - FC01 0번부터 응답
        self.last: dict[tuple, float] = {}                          # (사건 종류, 키) -> 마지막 보고 시각

    def _once(self, kind: str, key: str, now: float, every: float = SCAN_REPORT_S) -> bool:
        if now - self.last.get((kind, key), -1e9) < every:
            return False
        self.last[(kind, key)] = now
        return True

    def _modbus(self, p: dict, now: float) -> list[dict]:
        """Modbus 요청 · 응답 짝짓기: 폴링 출발지 · 속도, 응답 시간, 물질수지."""
        out, m = [], mbap(p["payload"])
        if m is None:
            if p["dport"] == MB_PORT and malformed(p["payload"]) == "proto":
                bad_src = p["src"]
                if self._once("MB_BAD", f"{bad_src} proto", now, 10.0):
                    out.append({"type": "MB_BAD", "detail": f"proto ip={bad_src}"})
            return out
        tid, fc = m
        pl = p["payload"]
        if p["dport"] == MB_PORT:                                   # 요청
            src = p["src"]
            bad = malformed(pl)
            if bad and self._once("MB_BAD", f"{src} {bad}", now, 10.0):
                out.append({"type": "MB_BAD", "detail": f"{bad} ip={src}"})
            if fc in (1, 2, 3, 4) and src not in self.allowed and self._once("NET_POLL", src, now):
                out.append({"type": "NET_POLL", "detail": f"fc{fc} ip={src} dst={p['dst']}"})
            q = self.reqs.setdefault(src, [])
            q.append(now)
            while q and now - q[0] > RATE_WINDOW_S:
                q.pop(0)
            if len(q) > RATE_MAX and self._once("MB_RATE", src, now):
                out.append({"type": "MB_RATE", "detail": f"rate n={len(q)} ip={src}"})
            start, count = struct.unpack("!HH", pl[8:12]) if len(pl) >= 12 else (0, 0)
            # 통신 품질 · 물질수지는 허용된 SCADA 폴링으로만 잰다 - 방화벽이 막은 공격자 요청은 원래 응답이 없어서 '단절'로 잘못 보인다
            if src in self.allowed:
                self.pending.setdefault((src, p["sport"], tid), (now, p["dst"], fc, start, count))   # 재전송은 처음 시각을 유지
        elif p["sport"] == MB_PORT:                                 # 응답
            req = self.pending.pop((p["dst"], p["dport"], tid), None)
            if req is None:
                return out
            t0, rtu, rfc, start, count = req
            if now - t0 > SLOW_S and self._once("MB_RESP_SLOW", rtu, now):
                out.append({"type": "MB_RESP_SLOW", "detail": f"ms={int((now - t0) * 1000)} rtu={rtu}"})
            if fc == 1 and rfc == 1 and start == 0 and count >= 2 and len(pl) >= 10:
                self.coils[rtu] = (bool(pl[9] & 1), bool(pl[9] & 2))
            if fc == 4 and rfc == 4 and start == 0 and count >= 5 and len(pl) >= 9 + 10:
                lv, _, bits, qi, qo = struct.unpack("!5H", pl[9:19])
                out += self._balance(rtu, now, lv, qi / 10, qo / 10, bits)
        return out

    def _balance(self, rtu: str, now: float, level: int, q_in: float, q_out: float, bits: int = 0) -> list[dict]:
        """물질수지: 창(15초) 동안 실제 수위 변화 vs 유량 적분(사다리꼴)으로 예상한 변화. 탱크가 비었거나 넘침 보호에 닿으면 건너뛴다.
        같은 창에서 예측 모델(_model)도 본다."""
        valve, pump = self.coils.get(rtu, (None, None))
        if pump is not None and (bits & 2 or bits & 4 or level >= LEVEL_HH):   # 인터록 · 센서 의심 래치 · 넘침 보호면 펌프는 실제로 꺼진다
            pump = False
        h = self.hist.setdefault(rtu, [])
        h.append((now, level, q_in, q_out, valve, pump))
        while h and now - h[0][0] > BAL_WINDOW_S * 2:
            h.pop(0)
        old = [x for x in h if now - x[0] >= BAL_WINDOW_S]
        if not old or level <= 1:
            return []
        seg = h[h.index(old[-1]):]
        # 폴링이 몇 초 밀린 사이에 펌프 · 밸브가 바뀌면 사다리꼴 적분 오차가 커진다 (12-08 테스트베드에서 nmap 중 res=-9 오탐).
        # 유량을 모르는 구간이 있으면 판정하지 않는다 - 놓치는 쪽이 낫다 (탐지는 다음 창에서)
        if any(b[0] - a[0] > BAL_MAX_GAP_S for a, b in zip(seg, seg[1:])):
            return []
        exp = sum((a[2] - a[3] + b[2] - b[3]) / 2 * CM_PER_LPS * (b[0] - a[0]) * self.scale for a, b in zip(seg, seg[1:]))
        act = level - seg[0][1]
        res = act - exp
        out = []
        if abs(res) > BAL_TOL_CM and self._once("PROC_BALANCE", rtu, now, 60.0):
            out.append({"type": "PROC_BALANCE", "detail": f"res={res:.0f} exp={exp:.0f} act={act} rtu={rtu}"})
        return out + self._model(rtu, now, seg, act)

    def _model(self, rtu: str, now: float, seg: list[tuple], act: int) -> list[dict]:
        """예측 모델: 펌프 · 밸브 상태와 공정 식(physics.py)으로 창 동안의 수위 변화를 예측한다 - 유량 레지스터를 쓰지 않는다.
        수요는 평균값만 안다(하루 주기 · 잡음은 모름) → 허용 오차를 물질수지보다 넓게. 코일 상태를 모르는 표본이 있으면 판정하지 않는다."""
        if any(x[4] is None or x[5] is None for x in seg):
            return []
        tank = physics.Tank(TANK_CM, seg[0][1])

        def rate(level, valve, pump):                               # 그 표본 시점의 예측 변화율 (cm / 공정초)
            tank.level = level
            return (tank.pump_flow(pump) - tank.valve_flow(valve) - physics.DEMAND_MEAN) * CM_PER_LPS
        # 코일 · 레지스터 어긋남 (12-08 시연 녹화에서 발견): SCADA 는 코일(FC01)을 먼저, 수위(FC04)를 나중에 읽는다. 그 사이에
        # RTU 가 펌프 · 밸브를 바꾸면 그 표본의 수위는 '다음' 코일 상태로 움직인 값이다 → 한 표본(공정 3초)을 반대로 계산해 6~10cm 오차.
        # 그래서 각 표본의 상태를 {이번 코일, 다음 코일} 중 하나로 보고 예측을 범위로 만든다. 상태가 그대로인 구간은 범위 = 한 점 (위조 탐지 그대로).
        # 마지막 표본은 '다음 코일'을 아직 모르므로 판정은 한 표본(벽시계 1초) 늦게: 창의 끝을 끝에서 두 번째 표본으로 둔다.
        if len(seg) < 3:
            return []
        lo, hi, mid = [], [], []
        for i, x in enumerate(seg[:-1]):
            nxt = seg[i + 1]
            rs = [rate(x[1], v, p) for v, p in {(x[4], x[5]), (nxt[4], nxt[5])}]
            lo.append(min(rs)), hi.append(max(rs)), mid.append(rate(x[1], x[4], x[5]))

        def integ(r):
            return sum((r[i] + r[i + 1]) / 2 * (seg[i + 1][0] - seg[i][0]) * self.scale for i in range(len(r) - 1))
        act = seg[-2][1] - seg[0][1]
        pred, p_lo, p_hi = integ(mid), integ(lo), integ(hi)
        res = act - p_hi if act > p_hi else act - p_lo if act < p_lo else 0.0     # 범위 밖으로 벗어난 만큼
        if abs(res) > MODEL_TOL_CM and self._once("PROC_MODEL", rtu, now, 60.0):
            return [{"type": "PROC_MODEL", "detail": f"res={res:.0f} pred={pred:.0f} act={act} rtu={rtu}"}]
        return []

    def sweep(self, now: float) -> list[dict]:
        """응답 없이 NORESP_S 가 지난 요청 -> MB_NO_RESP (RTU 별로 묶어서)."""
        dead: dict[str, int] = {}
        for k, (t0, rtu, *_rest) in list(self.pending.items()):
            if now - t0 > NORESP_S:
                del self.pending[k]
                dead[rtu] = dead.get(rtu, 0) + 1
        return [{"type": "MB_NO_RESP", "detail": f"n={n} rtu={rtu}"} for rtu, n in dead.items() if self._once("MB_NO_RESP", rtu, now)]

    def feed(self, frame: bytes, now: float) -> list[dict]:
        out = self.sweep(now)
        p = parse_frame(frame)
        if p is None:
            return out
        src, dst = p["src"], p["dst"]
        to_ot = ipaddress.ip_address(dst) in self.ot
        # 허용되지 않은 출발지가 OT 망으로 첫 연결(SYN)을 시도: IT 망 출발이면 '이동(lateral movement)', 그 밖이면 일반 스캔 판단에 맡긴다
        if p["syn"] and to_ot and src not in self.allowed and ipaddress.ip_address(src) in self.it:
            if now - self.last_lateral.get(src, -1e9) >= SCAN_REPORT_S:
                self.last_lateral[src] = now
                out.append({"type": "NET_LATERAL", "detail": f"ip={src} dst={dst}:{p['dport']}"[:64]})
        if p["syn"]:
            seen = self.ports.setdefault(src, {})
            seen[p["dport"]] = now
            for k in [k for k, t in seen.items() if now - t > SCAN_WINDOW_S]:
                del seen[k]
            if len(seen) >= SCAN_PORTS and now - self.last_scan.get(src, -1e9) >= SCAN_REPORT_S:
                self.last_scan[src] = now
                out.append({"type": "NET_SCAN", "detail": f"ports={len(seen)} ip={src}"})
        if p["dport"] == MB_PORT and p["payload"]:
            w = modbus_write(p["payload"])
            if w:
                out.append({"type": "MB_WRITE", "detail": f"fc{w[0]} a{w[1]} v{w[2]} ip={src}"})
        if MB_PORT in (p["dport"], p["sport"]) and p["payload"]:
            out += self._modbus(p, now)
        return out


class Pcap:
    """가장 단순한 pcap 쓰기 (libpcap 형식, 이더넷). 최대 크기에서 멈춘다 - 디스크를 채우지 않게."""

    def __init__(self, path: Path, max_bytes: int = 5_000_000):
        self.path, self.max, self.n = path, max_bytes, 0
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        self.size = 24
        self.f = path.open("ab")                                    # 프레임마다 열고 닫으면 폭주 때 캡처 루프가 밀린다

    def write(self, frame: bytes, now: float) -> None:
        if self.size + 16 + len(frame) > self.max:
            return
        self.f.write(struct.pack("<IIII", int(now), int((now % 1) * 1e6), len(frame), len(frame)) + frame)
        self.f.flush()
        self.size += 16 + len(frame)
        self.n += 1


def is_modbus(frame: bytes) -> bool:
    p = parse_frame(frame)
    return p is not None and MB_PORT in (p["sport"], p["dport"])


def main() -> None:
    import gateway as gw_mod
    secrets = {"DEVICE_SECRET": os.environ["DEVICE_SECRET"], "SITE_ID": os.environ["SITE_ID"], "DEVICE_TOKEN": os.environ["DEVICE_TOKEN"]}
    url = os.environ["SERVER_URL"]
    log_path = Path(os.environ.get("EVENT_LOG", "/var/log/ot-ids/events.json"))
    log_path.parent.mkdir(parents=True, exist_ok=True)
    sensor = Sensor(os.environ.get("OT_NET", "192.168.10.0/24"), os.environ.get("IT_NET", "192.168.20.0/24"),
                    {x for x in os.environ.get("ALLOWED_TO_OT", "").split(",") if x}, float(os.environ.get("TIME_SCALE", "1")))
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(3))
    try:
        sock.setsockopt(socket.SOL_SOCKET, 33, RCVBUF)                         # SO_RCVBUFFORCE (NET_ADMIN 필요) - 시스템 상한을 넘겨 잡는다
    except OSError:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, RCVBUF)           # 권한이 없으면 rmem_max 까지만
    print(f"IDS 시작: OT {sensor.ot} · IT {sensor.it} · OT 접근 허용 {sorted(sensor.allowed)} · 서버 {url}", flush=True)
    pcap = Pcap(Path(os.environ.get("MB_PCAP", "/var/log/ot-ids/modbus.pcap")))
    sock.settimeout(1.0)                                                       # 패킷이 끊겨도(통신 단절) 무응답 검사는 돈다
    reports: queue.Queue = queue.Queue()

    def reporter() -> None:
        # 서버 보고는 이 스레드가 한다. 캡처 루프가 HTTP 응답(재시도 포함 수 초)을 기다리는 동안 패킷이 쌓여 버려지던 것을 막는다 (12-14)
        while True:
            ev = reports.get()
            ok = gw_mod.post_with_retry(lambda e: gw_mod.post_event(url, secrets, e), ev)
            if ev["type"] != "IDS_ALIVE" or not ok:                           # 살아 있음 보고는 실패할 때만 찍는다 (로그가 넘치지 않게)
                print("보고" if ok else "보고 실패", ev["type"], ev["detail"], flush=True)

    threading.Thread(target=reporter, daemon=True).start()
    last_stat = last_alive = time.time()
    while True:
        try:
            frame, addr = sock.recvfrom(65535)
        except socket.timeout:
            frame, addr = b"", (None, None, PACKET_OUTGOING + 1)
        if addr[2] == PACKET_OUTGOING:
            continue
        now = time.time()
        if frame and is_modbus(frame):
            pcap.write(frame, now)
        for ev in sensor.feed(frame, now):
            with log_path.open("a", encoding="utf-8") as f:                    # Wazuh 용 JSON 줄
                f.write(json.dumps({"ts": now, "source": "ot-ids", **ev}, ensure_ascii=False) + "\n")
            reports.put(ev)
        if now - last_alive >= ALIVE_S:                                       # 공격이 없으면 보고가 없어서 'IDS 가 죽음' 과 구별이 안 됐다 (12-16)
            last_alive = now                                                   # 같은 큐로 보낸다 - 보고 스레드 하나가 차례로 보내야 X-Seq 가 겹치지 않는다
            reports.put({"type": "IDS_ALIVE", "detail": "up"})
        if now - last_stat >= 5.0:                                             # 5초마다 커널 손실 확인 (읽으면 0 으로 돌아간다)
            last_stat = now
            got, drops = struct.unpack("II", sock.getsockopt(SOL_PACKET, PACKET_STATISTICS, 8))
            if drops:
                print(f"캡처 손실: 최근 {got}개 중 {drops}개를 커널이 버림 - 탐지 수치가 실제보다 작을 수 있다", flush=True)


if __name__ == "__main__":
    main()
