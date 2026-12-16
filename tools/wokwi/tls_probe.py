# Wokwi(ESP32 MicroPython) TLS 원인 가르기 - 메모리 때문인가, Wokwi · Cloudflare 쪽 변화 때문인가 (트러블슈팅 2026-12-08 A 의 가설)
#
# 펌웨어의 HttpsTransport 를 그대로 써서 www.cloudflare.com 에 HTTPS 요청 한 번을 보낸다.
# 이 주소는 터널(trycloudflare)과 같은 WE1 체인(Google Trust Services)을 준다 (2026-12-16 openssl 로 확인).
# 그래서 터널 · 서버 없이, 비밀값 없이 같은 TLS 경로를 시험할 수 있다. HTTP 상태가 무엇이든(200 · 301 · 403) 숫자가 나오면 TLS 는 통과다.
#
# 쓰는 법 (펌웨어 Wokwi 프로젝트의 '사본'에서):
#   1. main.py 이름을 main_fw.py 로 바꾸고, 이 파일을 main.py 로 넣는다. rtu_secrets.py 는 필요 없다(있으면 지운다).
#   2. 아래 PRELOAD = False 로 실행 → 결과 A (펌웨어 코드를 올리기 전, 메모리가 가장 넉넉할 때)
#   3. PRELOAD = True 로 바꿔 다시 실행 → 결과 B (펌웨어 모듈을 모두 올린 뒤 - 실제 장치 상태에 가까움)
# 읽는 법:
#   A 성공 · B 실패  → 메모리 (펌웨어가 커져 TLS 가 쓸 연속 공간이 모자람). 펌웨어를 줄이거나 TLS 를 먼저 맺는 시점을 더 앞으로.
#   A · B 모두 실패 → 메모리가 아니다. Wokwi 의 ESP32 MicroPython 빌드 또는 인증서 체인 쪽 (오류 문구를 그대로 적는다)
#   A · B 모두 성공 → 이 경로는 된다. 남은 차이는 터널 · 서버 쪽 (다음은 같은 탐침에 SERVER 를 터널 주소로)
import gc

PRELOAD = False
SERVER = "https://www.cloudflare.com"
TRIES = 3


class Secrets:                     # 비밀값 없음 - Wokwi 공개 Wi-Fi 와 공개 주소뿐
    WIFI_SSID = "Wokwi-GUEST"
    WIFI_PASS = ""
    SERVER_URL = SERVER


class Stats:
    conn_new = 0


def heap(tag):
    gc.collect()
    idf = ""
    try:
        import esp32
        info = esp32.idf_heap_info(esp32.HEAP_DATA)
        idf = " idf_free=%d idf_largest=%d" % (sum(i[1] for i in info), max(i[2] for i in info))
    except (ImportError, AttributeError, OSError):
        pass
    print("PROBE %s py_free=%d%s" % (tag, gc.mem_free(), idf))


heap("시작")
if PRELOAD:                        # main.py 가 올리는 것과 같은 모듈 (코드 크기 · 전역 객체가 메모리를 차지하는 상태)
    for name in ("config", "logic", "netclient", "hal", "lcd1602", "sign", "ecdsa_p256", "fw_pubkey", "updater",
                 "ecu_safety", "ecu_secoc", "compat"):
        try:
            __import__(name)
        except ImportError as e:
            print("PROBE 모듈 없음 %s: %s" % (name, e))
    heap("펌웨어 모듈 적재 뒤")

from compat import asyncio, ticks_ms   # noqa: E402
from transport import HttpsTransport   # noqa: E402


async def run():
    t = HttpsTransport(Secrets, Stats(), ticks_ms)
    if not await t.ensure():
        print("PROBE 결과: Wi-Fi 또는 NTP 실패 - TLS 시험 전 단계 (다시 실행)")
        return
    for i in range(TRIES):
        heap("요청 %d 전" % (i + 1))
        t0 = ticks_ms()
        st = await t._request("GET", "/")
        print("PROBE 요청 %d: 상태 %d (%dms) %s" % (i + 1, st, ticks_ms() - t0,
                                                 "TLS 통과" if st > 0 else "실패 - 바로 위 NET 연결 오류 줄이 원인"))
        if st > 0:
            break
    heap("끝")
    print("PROBE PRELOAD=%s 끝" % PRELOAD)


asyncio.run(run())
