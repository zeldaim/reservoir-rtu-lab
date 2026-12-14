"""사이드카 정책 시험 - 순수 정책 엔진 + 게이트웨이 통합(실제 TCP 소켓) + mTLS 신원(인증서 CN)."""
import asyncio
import json
import socket
import ssl
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
from pymodbus.client import ModbusTcpClient

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gateway import Gateway, make_ssl_context  # noqa: E402
from sidecar import Metrics, SidecarPolicy, ident_keys, peer_cn  # noqa: E402

CFG = json.loads((Path(__file__).resolve().parent / "sidecar_policy.example.json").read_text(encoding="utf-8"))


def pol():
    return SidecarPolicy(CFG)


def keys(ip="10.0.0.5", cn=None):
    return ident_keys(ip, cn)


# ── 순수 정책 엔진 ──
def test_cn_identity_is_checked_before_ip():
    assert ident_keys("1.2.3.4", "scada-hmi") == ["cn:scada-hmi", "1.2.3.4"]
    assert pol().role_for(keys("9.9.9.9", "scada-hmi"))[0] == "scada"          # IP 가 낯설어도 인증서 신원이 맞으면 scada


def test_unknown_identity_falls_to_monitor_and_cannot_write():
    ok, why, role = pol().check(5, [(0, True)], keys("6.6.6.6"), 0.0, 100)
    assert (ok, why, role) == (False, "fc", "monitor")                         # 모니터링 역할은 읽기 함수만


def test_read_is_allowed_for_anyone():
    assert pol().check(4, [], keys("6.6.6.6"), 0.0, 100)[0]


def test_scada_can_write_allowed_coils_only():
    p = pol()
    assert p.check(5, [(0, True)], keys(cn="scada-hmi"), 0.0, 100)[0]
    ok, why, _ = p.check(5, [(5, True)], keys(cn="scada-hmi"), 1.0, 100)
    assert (ok, why) == (False, "addr")                                         # 쓰기 허용 주소 밖


def test_scada_cannot_use_register_write_functions():
    ok, why, _ = pol().check(6, [(0, None)], keys(cn="scada-hmi"), 0.0, 100)
    assert (ok, why) == (False, "fc")                                           # 최소 권한: 엔지니어 역할만 FC06


def test_write_rate_limit_counts_only_allowed_writes():
    p = pol()
    for i in range(6):
        assert p.check(5, [(0, i % 2 == 0)], keys(cn="scada-hmi"), float(i), 100)[0]
    ok, why, _ = p.check(5, [(0, True)], keys(cn="scada-hmi"), 7.0, 100)
    assert (ok, why) == (False, "rate")                                         # 분당 6회 초과
    assert p.check(5, [(0, True)], keys(cn="scada-hmi"), 70.0, 100)[0]          # 60초가 지나면 다시 허용


@pytest.mark.parametrize("fc,addr,val,level,why", [
    (5, 0, True, 15, "unsafe:valve_open_at_low"),
    (5, 0, False, 195, "unsafe:valve_close_at_overflow"),
    (5, 1, True, 195, "unsafe:pump_on_at_overflow"),
    (5, 1, False, 40, "unsafe:pump_off_at_low"),
])
def test_process_safety_envelope_blocks_even_authorized_identity(fc, addr, val, level, why):
    ok, reason, _ = pol().check(fc, [(addr, val)], keys(cn="scada-hmi"), 0.0, level)
    assert (ok, reason) == (False, why)


def test_same_commands_are_fine_at_a_safe_level():
    p = pol()
    assert p.check(5, [(0, True)], keys(cn="scada-hmi"), 0.0, 120)[0]
    assert p.check(5, [(1, False)], keys(cn="scada-hmi"), 1.0, 120)[0]


def test_unknown_level_skips_envelope_check():
    assert pol().check(5, [(0, True)], keys(cn="scada-hmi"), 0.0, None)[0]      # 서버 상태를 모르면 검사하지 않는다 (알려진 한계)


def test_peer_cn_reads_common_name_and_tolerates_missing_tls():
    class SslObj:
        def getpeercert(self):
            return {"subject": ((("organizationName", "lab"),), (("commonName", "scada-hmi"),))}

    class Tr:
        def __init__(self, o):
            self.o = o

        def get_extra_info(self, k):
            return self.o if k == "ssl_object" else None
    assert peer_cn(Tr(SslObj())) == "scada-hmi"
    assert peer_cn(Tr(None)) is None and peer_cn(None) is None


def test_metrics_render_is_prometheus_text():
    m = Metrics()
    m.requests[4] += 3
    m.denied["rate"] += 1
    m.level = 120.0
    out = m.render()
    assert 'rtu_modbus_requests_total{fc="4"} 3' in out and 'rtu_modbus_denied_total{reason="rate"} 1' in out and "rtu_level_cm 120.0" in out


# ── 게이트웨이 통합 (실제 TCP 소켓, 신원은 IP) ──
def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _serve(policy, sslctx=None, client_ctx=None, no_client=False):
    seen = []
    g = Gateway(on_event=seen.append, writers=set(), policy=policy)
    port = free_port()
    loop = asyncio.new_event_loop()
    threading.Thread(target=lambda: loop.run_until_complete(g.serve("127.0.0.1", port, sslctx)), daemon=True).start()
    if sslctx is None:                                      # 평문: 포트가 열릴 때까지 기다린다 (TLS 서버에 평문 연결을 맺었다 끊으면 서버가 불안정해져서 TLS 는 아래처럼 클라이언트로 직접 확인)
        for _ in range(60):
            try:
                socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
                break
            except OSError:
                time.sleep(0.1)
    if sslctx is not None:
        time.sleep(0.8)                                     # TLS 서버가 뜰 때까지 (평문 접속 확인은 TLS 서버를 불안정하게 해서 못 쓰고, 고정 대기로 대신한다)
    if no_client:
        c = None                                            # 시험이 직접 원시 TLS 소켓으로 접속한다 (pymodbus 동기 TLS 클라이언트가 간헐적으로 첫 요청을 못 보내서)
    else:
        if client_ctx is not None:
            from pymodbus.client import ModbusTlsClient
            c = ModbusTlsClient("127.0.0.1", port=port, sslctx=client_ctx)
        else:
            c = ModbusTcpClient("127.0.0.1", port=port)
        assert c.connect()
    try:
        g.port = port
        yield g, c, seen
    finally:
        if c is not None:
            c.close()
        loop.call_soon_threadsafe(lambda: asyncio.ensure_future(g.server.shutdown()))


@pytest.fixture
def ip_gw():
    cfg = {"envelope": CFG["envelope"], "roles": {"scada": {"match": ["127.0.0.1"], "fc": [1, 2, 3, 4, 5], "write_addr": [0, 1], "writes_per_min": 6},
                                                 "monitor": {"match": ["*"], "fc": [1, 2, 3, 4]}}}
    yield from _serve(SidecarPolicy(cfg))


def test_gateway_allows_safe_write_and_denies_unsafe_one(ip_gw):
    g, c, seen = ip_gw
    g.level = 120.0
    assert not c.write_coil(0, True, slave=1).isError()                         # 안전한 수위: 허용
    g.level = 195.0
    assert c.write_coil(0, False, slave=1).isError()                            # 넘치기 직전 밸브 닫기: 거부
    assert g.metrics.denied["unsafe:valve_close_at_overflow"] == 1
    assert any(e["type"] == "MB_BLOCK" and "policy unsafe" in e["detail"] for e in seen)   # 허용된 신원이라 MB_WRITE(자동 차단 입력)가 아니다


def test_gateway_unsafe_command_by_authorized_identity_is_not_reported_as_unauth_write(ip_gw):
    g, c, seen = ip_gw
    g.level = 15.0
    assert c.write_coil(0, True, slave=1).isError()
    assert not any(e["type"] == "MB_WRITE" for e in seen)                        # 서버가 이 운영 콘솔을 차단하지 않게


def test_gateway_without_policy_keeps_old_behavior():
    for g, c, seen in _serve(None):
        assert c.write_coil(0, True, slave=1).isError()                         # 허용 목록 비어 있음 = 기본 거부
        assert seen and seen[0]["type"] == "MB_WRITE"


# ── mTLS 신원 (인증서 CN) ──
def _make_pki(tmp: Path):
    try:
        import shutil
        if not shutil.which("openssl"):
            raise FileNotFoundError
    except FileNotFoundError:
        pytest.skip("openssl 없음")
    def sh(*a):
        subprocess.run(a, cwd=tmp, check=True, capture_output=True)
    sh("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.crt", "-days", "2", "-subj", "/CN=lab-ca")
    for name, cn, san in (("server", "localhost", "subjectAltName=IP:127.0.0.1,DNS:localhost"), ("scada", "scada-hmi", None), ("rogue", "rogue-pc", None)):
        sh("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{name}.key", "-out", f"{name}.csr", "-subj", f"/CN={cn}")
        ext = ["-extfile", f"{name}.ext"] if san else []
        if san:
            (tmp / f"{name}.ext").write_text(san)
        sh("openssl", "x509", "-req", "-in", f"{name}.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial", "-out", f"{name}.crt", "-days", "2", *ext)


def _client_ctx(tmp: Path, who: str):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False                      # 시험용: 서버 인증서는 CA 로 검증하고(verify_mode 유지), 호스트 이름 비교만 끈다
    ctx.load_verify_locations(str(tmp / "ca.crt"))
    ctx.load_cert_chain(str(tmp / f"{who}.crt"), str(tmp / f"{who}.key"))
    return ctx


def test_mtls_identity_decides_write_not_ip(tmp_path):
    """같은 IP(127.0.0.1)에서 접속해도 인증서 CN 이 scada-hmi 면 쓰기가 되고 rogue-pc 면 거부된다 = IP 위조 한계를 메운다.
    pymodbus 서버(TLS 프레이머: MBAP 헤더 없이 PDU 만 오간다)에 원시 TLS 소켓으로 접속한다 - pymodbus 동기 TLS 클라이언트는 간헐적으로 첫 요청을 못 보낸다."""
    import struct
    _make_pki(tmp_path)
    server_ctx = make_ssl_context(str(tmp_path / "server.crt"), str(tmp_path / "server.key"), str(tmp_path / "ca.crt"))
    for who, expect_fc in (("scada", 0x05), ("rogue", 0x85)):
        for g, _c, seen in _serve(SidecarPolicy(CFG), sslctx=server_ctx, no_client=True):
            g.level = 120.0
            ctx = _client_ctx(tmp_path, who)
            sock = ctx.wrap_socket(socket.create_connection(("127.0.0.1", g.port), timeout=3), server_hostname="localhost")
            try:
                sock.sendall(bytes([5]) + struct.pack(">HH", 0, 0xFF00))      # FC05 코일 0 = ON
                assert sock.recv(16)[0] == expect_fc
            finally:
                sock.close()


# ── 레지스터 쓰기 범위 · 덮어쓰기 차단 (정수장 정책) ──
PLANT_CFG = json.loads((Path(__file__).resolve().parents[1] / "plant" / "sidecar_policy_plant.json").read_text(encoding="utf-8"))


def test_plant_policy_allows_in_range_setpoint_and_blocks_override_registers():
    p = SidecarPolicy(PLANT_CFG)
    ok, why, _ = p.check(6, [(0, None)], keys("192.168.20.20"), 0.0, None, reg_values=[(0, 730)])
    assert ok and why is None                                               # pH 목표 7.30: 허용
    ok, why, _ = p.check(6, [(0, None)], keys("192.168.20.20"), 1.0, None, reg_values=[(0, 950)])
    assert (ok, why) == (False, "unsafe:register_range@0")                  # pH 목표 9.50: 범위 밖
    ok, why, _ = p.check(6, [(3, None)], keys("192.168.20.20"), 2.0, None, reg_values=[(3, 6000)])
    assert (ok, why) == (False, "addr")                                     # 석회 덮어쓰기 레지스터: 운전원도 못 씀


def test_plant_policy_monitor_cannot_write_registers_at_all():
    p = SidecarPolicy(PLANT_CFG)
    ok, why, role = p.check(6, [(0, None)], keys("6.6.6.6"), 0.0, None, reg_values=[(0, 730)])
    assert (ok, why, role) == (False, "fc", "monitor")


def test_fc16_multi_register_write_checks_every_register():
    p = SidecarPolicy(PLANT_CFG)
    ok, why, _ = p.check(16, [(0, None), (1, None), (2, None), (3, None)], keys("192.168.20.20"), 0.0, None,
                         reg_values=[(0, 720), (1, 80), (2, 100), (3, 6000)])
    assert (ok, why) == (False, "fc")                                       # 이 정책의 운전원 역할은 FC16 자체를 허용하지 않는다
