"""사이드카 프록시 시험 - 가짜 RTU(원시 소켓)를 뒤에 두고, 실제 Modbus 클라이언트가 프록시를 거쳐 읽고 쓴다.
핵심 확인: 거부된 쓰기는 RTU 에 **도달하지 않는다** (가짜 RTU 가 받은 쓰기를 기록해서 확인)."""
import asyncio
import json
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
from pymodbus.client import ModbusTcpClient

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gateway import make_ssl_context  # noqa: E402
from sidecar import SidecarPolicy  # noqa: E402
from sidecar_proxy import SidecarProxy, parse_targets  # noqa: E402

CFG = json.loads((Path(__file__).resolve().parent / "sidecar_policy.example.json").read_text(encoding="utf-8"))
CFG["roles"]["scada"]["match"].append("127.0.0.1")            # IP 신원 시험용 (mTLS 시험은 CN 만 쓰도록 따로 정책을 만든다)


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class FakeRtu:
    """원시 Modbus 서버: 수위(입력 레지스터 0)를 돌려주고, 받은 쓰기 요청을 기록한다."""

    def __init__(self):
        self.level = 120
        self.writes: list[tuple[int, int]] = []              # (함수 코드, 주소)
        self.port = free_port()

    async def handle(self, r, w):
        try:
            while True:
                head = await r.readexactly(7)
                tid, pid, ln, uid = struct.unpack(">HHHB", head)
                pdu = await r.readexactly(ln - 1)
                fc = pdu[0]
                if fc == 4:
                    body = bytes([fc, 2]) + struct.pack(">H", self.level)
                elif fc in (1, 2):
                    body = bytes([fc, 1, 0])
                else:                                          # 쓰기: 기록하고 요청을 그대로 되돌린다 (정상 응답)
                    self.writes.append((fc, struct.unpack(">H", pdu[1:3])[0]))
                    body = pdu[:5] if fc in (5, 6, 15, 16) else pdu
                w.write(struct.pack(">HHHB", tid, 0, len(body) + 1, uid) + body)
                await w.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            w.close()


def start(policy, sslctx=None):
    rtu = FakeRtu()
    proxy = SidecarProxy(("127.0.0.1", rtu.port), policy, on_event=lambda ev: proxy_events.append(ev), sslctx=sslctx)
    proxy_events: list = []
    port = free_port()
    loop = asyncio.new_event_loop()

    async def run():
        up = await asyncio.start_server(rtu.handle, "127.0.0.1", rtu.port)
        srv = await proxy.serve("127.0.0.1", port)
        asyncio.ensure_future(proxy.poll_level(0.1))
        await asyncio.gather(up.serve_forever(), srv.serve_forever())
    threading.Thread(target=lambda: loop.run_until_complete(run()), daemon=True).start()
    for _ in range(60):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            break
        except OSError:
            time.sleep(0.1)
    for _ in range(40):                                       # 프록시가 수위를 한 번 읽을 때까지
        if proxy.level is not None:
            break
        time.sleep(0.1)
    return rtu, proxy, port, proxy_events


def test_parse_targets_for_each_write_function():
    assert parse_targets(5, bytes([5]) + struct.pack(">HH", 3, 0xFF00)) == [(3, True)]
    assert parse_targets(5, bytes([5]) + struct.pack(">HH", 3, 0x0000)) == [(3, False)]
    assert parse_targets(6, bytes([6]) + struct.pack(">HH", 1, 99)) == [(1, None)]
    assert parse_targets(15, bytes([15]) + struct.pack(">HHB", 0, 3, 1) + bytes([0b101])) == [(0, True), (1, False), (2, True)]
    assert parse_targets(16, bytes([16]) + struct.pack(">HHB", 0, 2, 4) + bytes(4)) == [(0, None), (1, None)]
    assert parse_targets(5, b"\x05\x00") == []                # 잘린 PDU 는 빈 목록 (정책에서 걸러진다)


def test_read_passes_through_and_returns_rtu_value():
    rtu, proxy, port, ev = start(SidecarPolicy(CFG))
    c = ModbusTcpClient("127.0.0.1", port=port)
    assert c.connect()
    r = c.read_input_registers(0, 1, slave=1)
    assert not r.isError() and r.registers == [120]
    c.close()


def test_denied_writes_never_reach_the_rtu():
    cfg = json.loads(json.dumps(CFG))
    cfg["roles"]["scada"]["match"] = ["10.9.9.9"]             # 127.0.0.1 은 scada 가 아니다 -> monitor(읽기 전용)
    rtu, proxy, port, ev = start(SidecarPolicy(cfg))
    c = ModbusTcpClient("127.0.0.1", port=port)
    assert c.connect()
    assert c.write_coil(0, True, slave=1).isError()
    assert c.write_register(0, 5, slave=1).isError()
    assert rtu.writes == []                                    # RTU 는 쓰기를 한 건도 못 받았다
    assert proxy.metrics.denied["fc"] == 2
    assert any(e["type"] == "MB_WRITE" for e in ev)            # 서버의 자동 차단 입력으로 보고된다
    c.close()


def test_scada_role_least_privilege_on_the_real_rtu_map():
    """RTU 지도: 코일 0 밸브 · 1 펌프 · 2 수동 모드, 홀딩 레지스터 = 수위 설정값. scada 는 밸브 · 펌프만 쓸 수 있고 수동 모드 · 설정값은 못 건드린다."""
    rtu, proxy, port, ev = start(SidecarPolicy(CFG))
    c = ModbusTcpClient("127.0.0.1", port=port)
    assert c.connect()
    assert not c.write_coil(0, True, slave=1).isError()        # 밸브: 허용
    assert c.write_coil(2, True, slave=1).isError()            # 수동 모드: 쓰기 허용 주소 밖
    assert c.write_register(0, 10, slave=1).isError()          # 설정값(FC06): 이 역할이 못 쓰는 함수
    assert rtu.writes == [(5, 0)]                              # 도달한 쓰기는 밸브 하나뿐
    c.close()


def test_process_safety_envelope_uses_live_level_from_the_rtu():
    rtu, proxy, port, ev = start(SidecarPolicy(CFG))
    rtu.level = 195                                            # 넘치기 직전
    for _ in range(40):
        if proxy.level == 195:
            break
        time.sleep(0.1)
    c = ModbusTcpClient("127.0.0.1", port=port)
    assert c.connect()
    assert c.write_coil(0, False, slave=1).isError()           # 넘치기 직전 밸브 닫기: 허용된 신원이어도 거부
    assert rtu.writes == []
    assert proxy.metrics.denied["unsafe:valve_close_at_overflow"] == 1
    assert any(e["type"] == "MB_BLOCK" and "policy unsafe" in e["detail"] for e in ev)   # MB_WRITE 가 아님: 운영 콘솔이 자동 차단되지 않게
    rtu.level = 120
    for _ in range(40):
        if proxy.level == 120:
            break
        time.sleep(0.1)
    assert not c.write_coil(0, False, slave=1).isError()       # 수위가 정상이면 같은 명령이 통과
    c.close()


def _pki(tmp: Path):
    if not shutil.which("openssl"):
        pytest.skip("openssl 없음")

    def sh(*a):
        subprocess.run(a, cwd=tmp, check=True, capture_output=True)
    sh("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.crt", "-days", "2", "-subj", "/CN=lab-ca")
    for name, cn in (("server", "localhost"), ("scada", "scada-hmi"), ("rogue", "rogue-pc")):
        sh("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{name}.key", "-out", f"{name}.csr", "-subj", f"/CN={cn}")
        sh("openssl", "x509", "-req", "-in", f"{name}.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial", "-out", f"{name}.crt", "-days", "2")


def _raw_write_coil(port, ctx, addr, on):
    """원시 TLS 소켓으로 FC05 한 건을 보내고 응답의 함수 코드를 돌려준다 (0x05 = 정상, 0x85 = 예외). pymodbus 의 동기 TLS 클라이언트는 이 시험에서 요청을 보내지 못해서(원인 미확인) 쓰지 않는다."""
    sock = ctx.wrap_socket(socket.create_connection(("127.0.0.1", port), timeout=3), server_hostname="localhost")
    try:
        sock.sendall(struct.pack(">HHHBBHH", 1, 0, 6, 1, 5, addr, 0xFF00 if on else 0))
        return sock.recv(64)[7]
    finally:
        sock.close()


def test_mtls_identity_on_the_proxy(tmp_path):
    """같은 IP(127.0.0.1)에서 접속해도 인증서 CN 이 scada-hmi 면 쓰기가 RTU 까지 가고, rogue-pc 면 프록시가 거부해서 RTU 에는 도달하지 않는다."""
    _pki(tmp_path)
    cfg = {"envelope": CFG["envelope"], "roles": {"scada": {"match": ["cn:scada-hmi"], "fc": [1, 2, 3, 4, 5], "write_addr": [0, 1], "writes_per_min": 6},
                                                 "monitor": {"match": ["*"], "fc": [1, 2, 3, 4]}}}
    server_ctx = make_ssl_context(str(tmp_path / "server.crt"), str(tmp_path / "server.key"), str(tmp_path / "ca.crt"))
    for who, expect_fc, want_reach in (("scada", 0x05, True), ("rogue", 0x85, False)):
        rtu, proxy, port, ev = start(SidecarPolicy(cfg), sslctx=server_ctx)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False                             # 시험용: 서버 인증서는 CA 로 검증, 호스트 이름 비교만 끔
        ctx.load_verify_locations(str(tmp_path / "ca.crt"))
        ctx.load_cert_chain(str(tmp_path / f"{who}.crt"), str(tmp_path / f"{who}.key"))
        assert _raw_write_coil(port, ctx, 0, True) == expect_fc
        assert (rtu.writes == [(5, 0)]) is want_reach          # 같은 IP 인데 인증서 CN 이 결과를 정한다


def test_parse_reg_values_for_fc06_and_fc16():
    from sidecar_proxy import parse_reg_values
    assert parse_reg_values(6, bytes([6]) + struct.pack(">HH", 3, 6000)) == [(3, 6000)]
    assert parse_reg_values(16, bytes([16]) + struct.pack(">HHB", 0, 2, 4) + struct.pack(">HH", 720, 80)) == [(0, 720), (1, 80)]
    assert parse_reg_values(6, b"\x06\x00") == []


def test_plant_policy_on_the_proxy_blocks_override_but_lets_setpoints_through():
    plant_cfg = json.loads((Path(__file__).resolve().parents[1] / "plant" / "sidecar_policy_plant.json").read_text(encoding="utf-8"))
    plant_cfg["roles"]["operator"]["match"].append("127.0.0.1")           # 시험 클라이언트(127.0.0.1)가 운전원이다
    rtu, proxy, port, ev = start(SidecarPolicy(plant_cfg))
    c = ModbusTcpClient("127.0.0.1", port=port)
    assert c.connect()
    assert not c.write_register(0, 730, slave=1).isError()                # pH 목표 7.30: 통과
    assert c.write_register(0, 950, slave=1).isError()                    # 범위 밖: 거부
    assert c.write_register(3, 6000, slave=1).isError()                   # 석회 덮어쓰기: 거부
    assert rtu.writes == [(6, 0)]                                         # RTU 에는 허용된 쓰기 한 건만 도착
    assert proxy.metrics.denied["unsafe:register_range@0"] == 1 and proxy.metrics.denied["addr"] == 1
    c.close()
