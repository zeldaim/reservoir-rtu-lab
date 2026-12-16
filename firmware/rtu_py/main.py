# main.py - 무인 배수지 원격감시 장치(RTU) 펌웨어 (MicroPython, ESP32 / Wokwi)
#
#   출입통제  버튼 4개 PIN / 레이트 리밋 잠금(60초 5회 -> 30초, 반복 시 2배) / 출입문 서보 / PIR 침입 감지
#   공정      초음파 = 수위계(탱크 200cm) / 서보 = 유출 밸브 / LED = 유입 펌프
#             수위 170cm 넘으면 밸브 열고 펌프 끔, 50cm 아래면 밸브 닫고 펌프 켬
#             경보: 190cm 넘음(넘침) / 20cm 아래(고갈) / 1초에 30cm 넘게 변함(센서 조작 · 누수 의심)
#             모터 과열 인터록: LM35 70도 이상이면 펌프 강제 정지
#   설비실    DHT22 온습도: 40도 이상 과열 / 습도 85% 이상 결로
#   사건 기록 메모리 링 버퍼 + 시리얼 한 줄 JSON, 서버로 HMAC 서명해서 전송 (rtu_secrets.py 가 있을 때)
#
# 구조 - 이 장치는 작업(task) 7개가 번갈아 도는 구조다 (asyncio):
#   process  공정: 수위 -> 밸브 / 펌프 / 경보 / 인터록 (200ms 주기, 가장 중요)
#   input    버튼 / 출입 상태 / LCD 1줄
#   sound    부저
#   sensor   PIR 침입 감지
#   env      설비실 온습도
#   net      사건 전송 (netclient.py)
#   console  시리얼 명령(log, stat), 10초마다 STAT
#
# C++(FreeRTOS) 버전과 다른 점: MicroPython 에는 작업 우선순위와 코어 지정이 없고 작업이 "양보"해야 다음 작업이 돈다.
# 그래서 통신이나 센서 읽기처럼 오래 걸리는 일이 양보 없이 통째로 돌면 다른 작업이 그동안 멈춘다.
# NET_IN_LOOP = True 로 바꾸면 사건을 보내는 동안 부른 쪽이 통째로 멈추는 구조(분리 전)를 재현해서 간격을 비교할 수 있다.
import config as C
import logic
import netclient
from compat import asyncio, block_ms, sleep_ms, ticks_add, ticks_diff, ticks_ms, ticks_us


def _fmt(value, spec):
    return "nan" if value is None else spec % value


class Rtu(logic.Effects):
    """장치 전체. logic 의 판단을 하드웨어(hal)와 사건 기록 · 전송에 연결한다. (logic.Effects 의 구현)"""

    def __init__(self, hal, transport=None, cfg=C, out=print):
        self.hal, self.c, self.out = hal, cfg, out
        self.t0 = ticks_ms()
        self.elog = logic.EventLog(cfg.LOG_MAX, out)
        self.event_q = netclient.EventQueue(cfg.EVENT_QUEUE_MAX)
        self.sound_q = []
        self.stats = netclient.NetStats()
        self.transport = transport or netclient.FakeTransport(cfg)
        self.access = logic.AccessControl(self, cfg)
        self.process = logic.Process(self, cfg)
        self.env = logic.Environment(self, cfg)
        self.plant = logic.PlantSensors(self, cfg)
        self.replay = None
        if cfg.PLANT_SOURCE == "replay":                        # 실제 정수장 수질을 평소 값으로 (표는 쓸 때만 읽는다 - 메모리)
            import kwater_table
            self.replay = logic.PlantReplay(kwater_table.ROWS, cfg)
        self.intrusion = logic.Intrusion(self, self.access, cfg)
        self.access.on_auth = self.process.operator_ack       # 조작반 PIN 이 맞으면 센서 위조 래치도 푼다 (현장 운전원 확인)
        self.fw_confirmed = False
        self.gap_input = 0          # 각 작업이 한 바퀴 도는 간격의 최댓값(마이크로초) - 이게 작아야 안 멈췄다는 증거
        self.gap_process = 0

    def now(self):
        """부팅 뒤 경과 밀리초 - 사건 시각과 로직의 시계는 전부 이것이다."""
        return ticks_diff(ticks_ms(), self.t0)

    # ── logic.Effects 구현: 로직이 시킨 일을 하드웨어와 기록에 연결 ──
    def log(self, etype, detail):
        ev = self.elog.add(self.now(), etype, detail)
        if self.c.NET_IN_LOOP:
            block_ms(self.c.FAKE_NET_MS)        # 분리 전 구조: 사건을 만든 쪽이 전송이 끝날 때까지 멈춘다 (비교 실험)
            self.stats.sent += 1
        elif not self.event_q.put(ev):          # 큐가 차면 기다리지 않는다 (제어가 우선)
            self.out("WARN 사건 큐가 가득 참 - 전송 못 한 사건은 기록에만 남음")

    def sound(self, freq, ms, count):
        if len(self.sound_q) < self.c.SOUND_QUEUE_MAX:
            self.sound_q.append((freq, ms, count))      # 부저는 sound 작업이 낸다 - 부른 쪽은 기다리지 않는다

    def door(self, is_open): self.hal.door(is_open)
    def valve(self, is_open): self.hal.valve(is_open)
    def pump(self, on): self.hal.pump(on)
    def led_ok(self, on): self.hal.led_ok(on)
    def led_ng(self, on): self.hal.led_ng(on)
    def line(self, row, text): self.hal.lcd_line(row, text)

    # ── 측정 출력 ──
    def stat_line(self):
        """STAT 한 줄. gap = 작업이 한 바퀴 도는 간격의 최댓값(읽고 0 으로 되돌림)."""
        s, gp, gi = self.stats, self.gap_process, self.gap_input
        self.gap_process = self.gap_input = 0
        return ("STAT mode=%s gap_max_ms process=%.1f input=%.1f level_cm=%d motor_c=%s room_c=%s room_hum_pct=%s "
                "heap_free_B=%d net=%s net_sent=%d net_fail=%d net_last_ms=%d net_status=%d net_queue=%d "
                "net_conn_new=%d net_ping=%d ph=%s ntu=%s cl=%s" % (
                    "net_in_loop" if self.c.NET_IN_LOOP else "tasks", gp / 1000, gi / 1000, self.process.level_now,
                    _fmt(self.process.motor_now, "%.1f"), _fmt(self.env.temp_now, "%.1f"), _fmt(self.env.hum_now, "%.1f"),
                    self.hal.heap_free(), "real" if getattr(self.transport, "real", False) else "fake",
                    s.sent, s.fail, s.last_ms, s.last_status, len(self.event_q), s.conn_new, s.pings,
                    _fmt(self.plant.values[0], "%.2f"), _fmt(self.plant.values[1], "%.3f"), _fmt(self.plant.values[2], "%.2f")))

    def _confirm_firmware(self):
        try:
            import os
            os.stat("fw_state.json")                # 업데이트를 한 적이 없으면 할 일 없다 (PC 시험에서도 건너뜀)
            import updater
            if updater.confirm(updater.RealFs()):
                self.log("FW_UPDATE", "confirmed")
        except (OSError, ImportError):
            pass

    # ── 작업들 ──
    def _track(self, name, last_us):
        """이번 바퀴와 지난 바퀴 사이 시간을 재서 최댓값을 갱신한다."""
        now_us = ticks_us()
        gap = ticks_diff(now_us, last_us)
        if gap > getattr(self, name):
            setattr(self, name, gap)
        return now_us

    async def process_task(self):
        last_us = ticks_us()
        next_t = ticks_ms()
        while True:
            last_us = self._track("gap_process", last_us)
            self.process.step(self.hal.distance_cm(), self.hal.motor_c(), self.now())
            # 고정 주기: "일한 뒤 200ms 쉼"이면 주기가 200ms + 일한 시간이 된다. 다음 깨어날 시각을 미리 정해서
            # 일이 200ms 안에 끝나면 주기가 정확히 200ms 가 되게 한다 (C++ 의 vTaskDelayUntil 과 같은 생각).
            next_t = ticks_add(next_t, self.c.PROCESS_MS)
            wait = ticks_diff(next_t, ticks_ms())
            if wait < -self.c.PROCESS_MS:           # 너무 밀렸으면 따라잡으려 연달아 돌지 않고 지금부터 다시 센다
                next_t, wait = ticks_ms(), 0
            await sleep_ms(wait if wait > 0 else 0)

    async def input_task(self):
        last_us = ticks_us()
        pressed_last = [False] * 4
        changed_at = [0] * 4
        self.access.start()
        while True:
            last_us = self._track("gap_input", last_us)
            now = self.now()
            pressed = self.hal.buttons()
            for i in range(4):
                if pressed[i] != pressed_last[i] and now - changed_at[i] > self.c.DEBOUNCE_MS:   # 떨림 무시
                    changed_at[i] = now
                    pressed_last[i] = pressed[i]
                    if pressed[i]:                                  # 눌린 순간에만 한 번
                        self.access.key(i + 1, now)
            self.access.tick(now)
            await sleep_ms(5)

    async def sound_task(self):
        while True:
            if self.sound_q:
                freq, ms, count = self.sound_q.pop(0)
                for _ in range(count):
                    self.hal.tone(freq)
                    await sleep_ms(ms)
                    self.hal.no_tone()
                    await sleep_ms(50)
            else:
                await sleep_ms(10)

    async def sensor_task(self):
        while True:
            self.intrusion.poll(self.hal.pir(), self.now())
            await sleep_ms(100)

    async def env_task(self):
        # DHT 는 마이크로초 단위 타이밍으로 읽어서 읽는 동안 짧게 멈춘다. 그래서 읽기 주기를 길게(config.ENV_READ_MS, 지금 30초) 잡는다.
        while True:
            try:
                t, h = self.hal.dht_read()
                self.env.read_ok(t, h)
            except OSError:
                self.env.read_failed()
            await sleep_ms(self.c.ENV_READ_MS)

    async def plant_task(self):
        last_tel = None
        while True:
            now = self.now()
            self.plant.step(self.replay.raws(now) if self.replay else self.hal.plant_raw(), now)
            if self.c.PLANT_TEL_MS and (last_tel is None and now >= 3 * self.c.PLANT_MS or
                                        last_tel is not None and now - last_tel >= self.c.PLANT_TEL_MS):
                tel = self.plant.telemetry()                 # 첫 값은 평균이 차는 몇 초 뒤에
                if tel:
                    last_tel = now
                    self.log("PLANT_TEL", tel)
            await sleep_ms(self.c.PLANT_MS)

    async def net_task(self):
        await netclient.NetWorker(self.event_q, self.transport, self.stats, self.out, self.c).run()

    async def console_task(self):
        """시리얼 명령: log = 사고 기록 전체 / stat = 지금 측정값 (10초마다 자동으로도 나온다)."""
        buf = ""
        last_stat = ticks_ms()
        while True:
            for ch in self.hal.console_read():
                if ch in "\r\n":
                    cmd, buf = buf.strip(), ""
                    if cmd == "log":
                        for line in self.elog.dump_lines():
                            self.out(line)
                    elif cmd == "plant":
                        p = self.plant
                        self.out("PLANT ph=%s ntu=%s cl=%s regs=%s" % (_fmt(p.values[0], "%.2f"), _fmt(p.values[1], "%.3f"),
                                                                       _fmt(p.values[2], "%.2f"), p.regs()))
                    elif cmd == "stat":
                        self.out(self.stat_line())
                elif len(buf) < 32:
                    buf += ch
            if not self.fw_confirmed and self.now() >= self.c.FW_CONFIRM_MS:
                self.fw_confirmed = True            # 새 펌웨어가 이 시간 동안 멀쩡히 돌았다 -> 되돌리지 않도록 확인
                self._confirm_firmware()
            if ticks_diff(ticks_ms(), last_stat) >= self.c.STAT_EVERY_MS:
                last_stat = ticks_ms()
                self.out(self.stat_line())
            await sleep_ms(20)

    async def run_forever(self):
        self.log("BOOT", "mode net_in_loop" if self.c.NET_IN_LOOP else "mode tasks")
        self.out("시리얼 명령: log = 사고 기록 전체 / stat = 지금 측정값 (10초마다 자동)")
        warmup = getattr(self.transport, "warmup", None)           # 실제 HTTPS 전송(transport.py)에만 있다
        if warmup is not None and getattr(self.c, "NET_WARMUP_MS", 0):
            # 실제 전송이면 제어 작업보다 서버 연결을 먼저 맺는다 (TLS 메모리가 가장 넉넉할 때, transport.warmup).
            # 그동안 제어는 돌지 않는다 - 펌프 핀은 hal 이 꺼짐(0)으로 시작하므로 넘치는 쪽으로는 가지 않는다.
            self.out("NET 제어 시작 전에 서버 연결부터 (최대 %d초, 그동안 펌프 꺼짐)" % (self.c.NET_WARMUP_MS // 1000))
            await warmup(self.c.NET_WARMUP_MS)
        tasks = [self.process_task(), self.input_task(), self.sound_task(), self.sensor_task(), self.env_task(),
                 self.console_task()]
        if self.c.PLANT_SENSORS:
            tasks.append(self.plant_task())
        if not self.c.NET_IN_LOOP:                  # 분리 전 구조에서는 사건을 부른 쪽이 직접 보내서 net 작업이 없다
            tasks.append(self.net_task())
        await asyncio.gather(*[asyncio.create_task(t) for t in tasks])


def _boot_update_check():
    """서명된 업데이트가 있으면 확인해서 적용한다 (updater.py). 업데이트 흔적이 없으면 아무것도 import 하지 않는다 (메모리 절약)."""
    import os
    for p in ("update", "fw_state.json", "fw_applying.json"):
        try:
            os.stat(p)
            break
        except OSError:
            pass
    else:
        return ""
    try:
        import updater
        return updater.boot_check()
    except Exception as e:                          # 업데이트 확인이 부팅을 막아서는 안 된다 - 옛 펌웨어로 계속 돈다
        print("FW 업데이트 확인 오류:", type(e).__name__, e)
        return "error " + type(e).__name__


def start():
    """장치에서 시작한다: 진짜 하드웨어를 연결하고, 비밀값(rtu_secrets.py)이 있으면 실제로 서버에 보낸다."""
    import hal
    note = _boot_update_check()
    rtu = Rtu(hal.RealHal())
    if note:
        rtu.log("FW_UPDATE", note[:31])            # 업데이트 확인 결과(적용 · 거부 · 되돌림)를 사건으로 남긴다
    try:
        import rtu_secrets                          # provision.py 가 만든다 (git 에 안 올라감). 없으면 가짜 전송
    except ImportError:
        rtu_secrets = None
    if rtu_secrets is not None and not C.NET_IN_LOOP:
        import transport
        rtu.transport = transport.HttpsTransport(rtu_secrets, rtu.stats, rtu.now, rtu.out, C)
    asyncio.run(rtu.run_forever())


if __name__ == "__main__":        # 장치에 전원이 들어오면 main.py 가 이 이름으로 실행된다 (PC 시험에서 import 할 때는 실행 안 됨)
    start()
