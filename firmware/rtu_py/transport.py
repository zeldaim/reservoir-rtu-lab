# transport.py - 서버로 실제 HTTPS 요청을 보내는 부분 (Wi-Fi 연결 · 시각 맞춤 · TLS · HTTP)
# MicroPython 전용이다 (network · ssl · ntptime). "무엇을 다시 보낼지"는 netclient.py 가 정하고, 여기는 "한 번 보내는 일"만 한다.
#
# 서버 계약 (server/app/security.py):
#   POST {SERVER_URL}/api/v1/sites/{SITE_ID}/events   본문 {"events":[{"t","type","detail"}, ...]}
#   Authorization: Bearer 토큰 / X-Timestamp: 유닉스 초 / X-Seq: 계속 커지는 번호 / X-Signature: HMAC-SHA256 (sign.py)
#
# 연결 재사용: TLS 핸드셰이크는 느리다 (Wokwi 시뮬레이터에서 11~12초 걸렸고 터널이 약 17초에 끊는다).
# 그래서 한 번 맺은 연결을 계속 쓴다 (HTTP keep-alive). 사건이 없을 때는 NET_KEEPALIVE_MS 마다 /healthz 로 연결을 살려 둔다.
#
# 이 파일은 asyncio 스트림을 쓴다 - 기다리는 동안 다른 작업(수위 제어 · 입력)이 돈다.
# 한계: 핸드셰이크의 암호 계산(C 코드) 자체는 한 번에 끝까지 돈다. 그 시간 동안은 다른 작업도 멈춘다 (STAT 의 gap 으로 측정).
import binascii
import gc

import config
import sign
from compat import asyncio, sleep_ms, ticks_diff, ticks_ms, unix_time

NTP_MIN_VALID = 1700000000      # 이 값보다 작으면 시각이 아직 안 맞은 것 (2023-11)


def parse_url(url):
    """'https://host[:port]' -> (host, port, tls)."""
    url = url.strip().rstrip("/")
    tls = url.startswith("https://")
    if not (tls or url.startswith("http://")):
        raise ValueError("SERVER_URL 은 https:// 또는 http:// 로 시작해야 한다")
    hostport = url.split("://", 1)[1]
    if ":" in hostport:
        host, port = hostport.rsplit(":", 1)
        return host, int(port), tls
    return hostport, (443 if tls else 80), tls


class HttpsTransport:
    def __init__(self, secrets, stats, now_ms, out=print, cfg=config):
        # now_ms: 사건 시각과 같은 시계(부팅 뒤 ms)를 돌려주는 함수. 시계가 둘이면 서버에 보내는 사건 시각이 어긋난다.
        self.s, self.stats, self.now_ms, self.out, self.c = secrets, stats, now_ms, out, cfg
        self.real = True
        self.host, self.port, self.tls = parse_url(secrets.SERVER_URL)
        self.reader = self.writer = None
        self.seq = 0                 # 첫 시각 맞춤 때 유닉스 초 x 1000 에서 시작 -> 재부팅해도 계속 커진다
        self.wlan = None
        # 신뢰 인증서를 하나만 올릴 때 그 번호 (None = TLS_ROOTS_MAX 규칙). 서버 체인과 안 맞으면 _connect 가 다음 번호로 바꾼다.
        self.root_i = getattr(cfg, "TLS_ROOT_FIRST", None)

    # ── Wi-Fi + 시각 ──
    async def ensure(self):
        """Wi-Fi 연결과 NTP 시각 맞춤을 보장한다. 둘 다 되면 True. 서명 시각이 맞아야 서버가 받는다."""
        import network
        if self.wlan is None:
            self.wlan = network.WLAN(network.STA_IF)
            self.wlan.active(True)
        if not self.wlan.isconnected():
            bssid = getattr(self.c, "WIFI_BSSID", None) if self.s.WIFI_SSID == "Wokwi-GUEST" else None
            try:
                self.wlan.config(pm=self.wlan.PM_NONE)      # 절전을 끈다 (DHCP 응답은 방송이라 절전 중에는 놓치기 쉽다)
            except (AttributeError, ValueError, OSError):
                pass
            # Wokwi 가상 AP 는 채널 6 하나다. 주소(BSSID)를 알려 주면 채널을 전부 훑는 스캔을 줄일 수 있다 (C++ 는 채널 6 을 직접 지정한다).
            if bssid:
                self.wlan.connect(self.s.WIFI_SSID, self.s.WIFI_PASS, bssid=bssid)
            else:
                self.wlan.connect(self.s.WIFI_SSID, self.s.WIFI_PASS)
            for _ in range(300):                           # 최대 30초
                if self.wlan.isconnected():
                    break
                await sleep_ms(100)
            if not self.wlan.isconnected():
                self.out("NET wifi 연결 실패 (status=%s) - 인터페이스를 껐다 켜고 다시 시도" % self.wlan.status())
                try:
                    self.wlan.disconnect()
                    self.wlan.active(False)
                    await sleep_ms(300)
                    self.wlan.active(True)                  # 반쯤 걸린 접속 상태를 지우고 처음부터 (다음 시도에서)
                except OSError:
                    pass
                return False
            self.out("NET wifi 연결 ip=%s" % self.wlan.ifconfig()[0])
            await self._sync_time()
        if unix_time() < NTP_MIN_VALID:
            await self._sync_time()
        if unix_time() < NTP_MIN_VALID:
            self.out("NET 시각 맞춤(NTP) 실패 - 다시 시도")
            return False
        if self.seq == 0:
            self.seq = unix_time() * 1000
        return True

    async def _sync_time(self):
        import ntptime
        for _ in range(5):
            try:
                ntptime.settime()                          # 이 호출은 UDP 응답을 잠깐 기다린다 (짧은 블로킹)
                return
            except OSError:
                await sleep_ms(500)

    async def resync_time(self):
        await self._sync_time()

    # ── 연결 ──
    def _tls_context(self):
        import ssl
        import sys
        import ca_roots
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.verify_mode = ssl.CERT_REQUIRED               # 서버 인증서를 반드시 확인한다 (가짜 서버에 사건을 못 보내게)
        roots = ca_roots.CA_ROOTS_B64
        if self.root_i is not None and roots:               # 하나만 올린다 (2개면 X509_ALLOC_FAILED, 2026-12-08 Wokwi 실측)
            self.root_i %= len(roots)
            roots = roots[self.root_i:self.root_i + 1]
        else:
            n_roots = getattr(self.c, "TLS_ROOTS_MAX", 0)   # 0 = 목록 전부. 1 = 첫째(WE1)만 - 이 MicroPython 은 set_ciphers 가 없어 암호를 못 고르므로
            if n_roots:                                     # 서버가 RSA 체인(WR1)을 주면 검증이 실패한다. 실패하면 오류 문구가 달라서 구분된다.
                roots = roots[:n_roots]
        idf = ""
        try:                                                # TLS(mbedTLS)는 파이썬 힙이 아니라 ESP-IDF 힙을 쓴다 - 그쪽 남은 양 (진단용)
            import esp32
            info = esp32.idf_heap_info(esp32.HEAP_DATA)
            idf = " idf_free=%d idf_largest=%d" % (sum(i[1] for i in info), max(i[2] for i in info))
        except (ImportError, AttributeError, OSError):
            pass
        which = "" if self.root_i is None else " (#%d)" % self.root_i     # 0 = WE1, 1 = WR1 (ca_roots.py 순서)
        self.out("NET TLS 신뢰 인증서=%d%s 남은메모리=%d%s" % (len(roots), which, gc.mem_free(), idf))
        for b64 in roots:                                  # 신뢰 목록 (공개 인증서)
            ctx.load_verify_locations(cadata=binascii.a2b_base64(b64))
        del ca_roots
        sys.modules.pop("ca_roots", None)                  # 신뢰 목록 문자열을 메모리에서 내린다 (TLS 가 쓸 공간을 늘리려고)
        return ctx

    async def _connect(self):
        # TLS 는 파이썬과 같은 메모리(힙)를 크게 쓴다. Wokwi 실측: 남은 메모리 65KB 에서 ENOMEM 으로 실패했다.
        # 그래서 연결 전에 쓰레기를 치워 단편화를 줄이고, 연결 뒤에도 한 번 치운다.
        gc.collect()
        ctx = self._tls_context() if self.tls else None
        gc.collect()
        self.reader, self.writer = await asyncio.wait_for(
            asyncio.open_connection(self.host, self.port, ssl=ctx, server_hostname=self.host if self.tls else None), 30)
        self.stats.conn_new += 1
        gc.collect()

    def _drop(self):
        """연결을 닫는다 - 오류 뒤에 반쯤 깨진 연결을 다시 쓰지 않게."""
        try:
            if self.writer is not None:
                self.writer.close()
        except Exception:
            pass
        self.reader = self.writer = None
        gc.collect()                                       # 닫은 TLS 버퍼를 바로 돌려받는다 (다시 연결할 공간)

    async def warmup(self, timeout_ms):
        """제어 작업을 시작하기 전에 Wi-Fi · 시각 · TLS 연결을 먼저 맺는다 (main.Rtu.run_forever 가 부른다).
        왜: TLS 는 ESP-IDF 힙의 연속 공간이 필요한데, 작업들이 돌고 실패한 연결이 쌓이면 그 공간이 쪼개진다
        (2026-12-08 Wokwi: 가장 큰 연속 공간 32KB -> 29KB -> 25KB). 맺은 연결은 연결 유지 요청으로 계속 쓴다.
        timeout_ms 안에 못 맺으면 포기하고 False - 그 뒤는 평소처럼 net 작업이 다시 시도한다."""
        t0 = ticks_ms()

        async def attempt():
            # 연결만 맺으면 인증서 확인이 아직 안 된 상태다 (핸드셰이크는 첫 요청 때) -> /healthz 가 200 이어야 성공.
            while True:
                if await self.ensure() and await self._request("GET", "/healthz") == 200:
                    return True
                await sleep_ms(1000)

        try:
            ok = await asyncio.wait_for(attempt(), timeout_ms / 1000)
        except asyncio.TimeoutError:
            ok = False
        self.out("NET 부팅 연결 %s %dms" % ("성공" if ok else "실패 - 제어를 시작하고 평소처럼 다시 시도", ticks_diff(ticks_ms(), t0)))
        return ok

    # ── 요청 한 번 ──
    async def _request(self, method, path, body=None, headers=None):
        """HTTP 요청 하나. 돌려주는 값 = HTTP 상태 (음수 = 연결 실패). 연결이 살아 있으면 재사용한다."""
        fresh = self.writer is None
        try:
            if fresh:
                await self._connect()
            head = "%s %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: reservoir-rtu-py/1\r\nConnection: keep-alive\r\n" % (
                method, path, self.host)
            for k, v in (headers or {}).items():
                head += "%s: %s\r\n" % (k, v)
            if body is not None:
                head += "Content-Type: application/json\r\nContent-Length: %d\r\n" % len(body)
            self.writer.write(head.encode() + b"\r\n" + (body or b""))
            await self.writer.drain()
            return await self._read_response()
        except Exception as e:
            self.out("NET 연결 오류 %s (%s): %s" % ("새 연결" if fresh else "재사용 연결", type(e).__name__, e))
            self._drop()                                   # 다음에는 새로 맺는다
            # MicroPython 은 TLS 핸드셰이크(인증서 확인)를 연결 때가 아니라 첫 쓰기 · 읽기 때 한다 -> 그 오류는 여기서 잡힌다.
            # "The certificate is not correctly signed by the trusted CA" = 서버 체인이 올린 인증서와 다르다.
            # 메모리가 모자라 둘 다 올릴 수는 없으니 다음 연결에서는 다른 인증서 하나를 올린다 (WE1 <-> WR1).
            if self.tls and self.root_i is not None and "signed" in str(e):
                self.root_i += 1
                self.out("NET 서버 체인이 올린 신뢰 인증서와 다름 - 다음 연결은 다른 인증서로")
            return -1

    async def _read_response(self):
        """응답 상태와 본문을 끝까지 읽는다 (본문을 다 읽어야 같은 연결로 다음 요청을 보낼 수 있다)."""
        status_line = await asyncio.wait_for(self.reader.readline(), 20)
        parts = status_line.split(None, 2)
        if len(parts) < 2:
            raise OSError("빈 응답")
        status = int(parts[1])
        length, chunked, close = 0, False, False
        while True:
            line = await self.reader.readline()
            if line in (b"\r\n", b"\n", b""):
                break
            name, _, value = line.decode().partition(":")
            name, value = name.strip().lower(), value.strip().lower()
            if name == "content-length":
                length = int(value)
            elif name == "transfer-encoding" and "chunked" in value:
                chunked = True
            elif name == "connection" and "close" in value:
                close = True
        if chunked:
            while True:
                size = int((await self.reader.readline()).strip() or b"0", 16)
                if size == 0:
                    await self.reader.readline()
                    break
                await self.reader.readexactly(size)
                await self.reader.readline()
        elif length:
            await self.reader.readexactly(length)
        if close:                                          # 서버가 연결을 닫겠다고 하면 우리도 닫는다
            self._drop()
        return status

    # ── netclient 가 부르는 일 ──
    async def post_events(self, batch):
        self.seq += 1                                      # 다시 보낼 때도 새 번호 · 새 시각 · 새 서명
        ts = unix_time()
        body = sign.build_body(batch, ts, self.now_ms())
        headers = {"Authorization": "Bearer " + self.s.DEVICE_TOKEN, "X-Timestamp": str(ts), "X-Seq": str(self.seq),
                   "X-Signature": sign.sign_request(self.s.DEVICE_SECRET, ts, self.seq, body)}
        return await self._request("POST", "/api/v1/sites/%s/events" % self.s.SITE_ID, body, headers)

    async def keepalive(self):
        """사건이 없을 때 연결을 살려 둔다. 실패하면 조용히 연결을 버린다 (다음 사건 때 새로 맺음)."""
        if self.writer is None:
            return
        if await self._request("GET", "/healthz") == 200:
            self.stats.pings += 1

