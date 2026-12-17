"""통합 시험: 가짜 하드웨어로 main.Rtu 의 작업 7개를 실제로 돌려 본다 (시간은 실제 시간, 설정만 짧게)."""
import asyncio

import config
import main


class Cfg:
    """config 의 대문자 설정을 복사하고, 시험이 오래 걸리지 않게 시간만 줄인 설정."""


for _k in dir(config):
    if _k.isupper():
        setattr(Cfg, _k, getattr(config, _k))
Cfg.PROCESS_MS = 50
Cfg.DEBOUNCE_MS = 10
Cfg.ENV_READ_MS = 100
Cfg.FAKE_NET_MS = 300
Cfg.NET_KEEPALIVE_MS = 400
Cfg.NET_COLLECT_MS = 40
Cfg.STAT_EVERY_MS = 100000


class FakeHal:
    """main.Rtu 가 쓰는 하드웨어 메서드를 전부 가진 가짜. 값을 바꾸면 센서 입력이 바뀌고, 출력은 기록된다."""

    def __init__(self):
        self.dist, self.motor, self.pressed, self.motion = 100, 25.0, (False,) * 4, False
        self.dht, self.dht_fail, self.console_buf = (25.0, 50.0), False, ""
        self.lcd, self.tones = {0: "", 1: ""}, []
        self.door_state = self.valve_state = self.pump_state = None
        self.ok = self.ng = False

    def buttons(self): return tuple(self.pressed)
    def pir(self): return self.motion
    def distance_cm(self): return self.dist
    def motor_c(self): return self.motor
    def plant_raw(self): return getattr(self, 'plant', (2048, 300, 480))

    def dht_read(self):
        if self.dht_fail:
            raise OSError("dht")
        return self.dht

    def console_read(self):
        s, self.console_buf = self.console_buf, ""
        return s

    def door(self, is_open): self.door_state = is_open
    def valve(self, is_open): self.valve_state = is_open
    def pump(self, on): self.pump_state = on
    def led_ok(self, on): self.ok = on
    def led_ng(self, on): self.ng = on
    def tone(self, freq): self.tones.append(freq)
    def no_tone(self): pass
    def lcd_line(self, row, text): self.lcd[row] = text
    def heap_free(self): return 100000


class Recorder:
    """서버로 보내는 대신 받은 묶음을 기록하는 가짜 통신."""
    real = True

    def __init__(self, delay_s=0.0):
        self.batches, self.delay_s = [], delay_s

    async def ensure(self): return True
    async def keepalive(self): pass
    async def resync_time(self): pass

    async def post_events(self, batch):
        self.batches.append(list(batch))
        await asyncio.sleep(self.delay_s)
        return 200


def run(rtu, scenario, seconds):
    """rtu 를 돌리면서 scenario(코루틴)로 입력을 바꾸고, seconds 뒤에 멈춘다."""
    async def go():
        task = asyncio.ensure_future(rtu.run_forever())
        await scenario()
        await asyncio.sleep(seconds)
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass
    asyncio.run(go())


def types(rtu):
    return [e[1] for e in rtu.elog.items]


def test_level_drives_control_valve_and_lcd():
    hal, out = FakeHal(), []
    rtu = main.Rtu(hal, cfg=Cfg, out=out.append)

    async def scn():
        await asyncio.sleep(0.15)
        hal.dist = 28                                   # 수위 172 -> 밸브 열림
    run(rtu, scn, 0.5)
    assert "BOOT" in types(rtu) and "CONTROL" in types(rtu)
    assert hal.valve_state is True and hal.pump_state is False
    assert hal.lcd[1].startswith("L172 VOPN") and hal.lcd[0] == "PIN ____"


def test_pressing_buttons_opens_door_via_input_task():
    hal = FakeHal()
    rtu = main.Rtu(hal, cfg=Cfg, out=lambda s: None)

    async def press(n):
        pressed = [False] * 4
        pressed[n - 1] = True
        hal.pressed = tuple(pressed)
        await asyncio.sleep(0.05)
        hal.pressed = (False,) * 4
        await asyncio.sleep(0.05)

    async def scn():
        await asyncio.sleep(0.1)
        for n in (2, 4, 1, 3):                          # PIN 2413
            await press(n)
    run(rtu, scn, 0.3)
    assert "OPEN" in types(rtu) and hal.door_state is True and hal.ok is True
    assert hal.lcd[0] == "DOOR OPEN" and 1500 in hal.tones   # 입력음 · 성공음은 sound 작업이 냈다


def test_intrusion_and_env_alarm_reach_log():
    hal = FakeHal()
    rtu = main.Rtu(hal, cfg=Cfg, out=lambda s: None)

    async def scn():
        await asyncio.sleep(0.1)
        hal.motion = True                                # 인증 없이 움직임
        hal.dht = (42.0, 50.0)                           # 설비실 과열
        hal.motor = 75.0                                 # 모터 과열
    run(rtu, scn, 0.5)
    for t in ("INTRUSION", "ENV_HOT", "INTERLOCK"):
        assert t in types(rtu), t


def test_events_flow_to_transport_and_are_counted():
    hal, tr = FakeHal(), Recorder()
    rtu = main.Rtu(hal, transport=tr, cfg=Cfg, out=lambda s: None)

    async def scn():
        await asyncio.sleep(0.1)
        hal.dist = 28
    run(rtu, scn, 0.9)
    sent = [ev[1] for b in tr.batches for ev in b]
    assert "BOOT" in sent and "CONTROL" in sent        # 사건이 net 작업을 거쳐 통신으로 넘어갔다
    assert rtu.stats.sent == len(sent) and rtu.stats.last_status == 200


def test_console_log_and_stat_commands():
    hal, out = FakeHal(), []
    rtu = main.Rtu(hal, cfg=Cfg, out=out.append)

    async def scn():
        await asyncio.sleep(0.1)
        hal.console_buf = "log\nstat\n"
    run(rtu, scn, 0.3)
    assert any(l.startswith("=== 사고 기록") for l in out)
    stat = [l for l in out if l.startswith("STAT mode=tasks")]
    assert stat and "gap_max_ms process=" in stat[0] and "net=fake" in stat[0]


def test_splitting_network_off_the_control_path_keeps_gap_small():
    """분리 전 / 후 비교(핵심 실험): 같은 느린 전송(0.3초)인데
    - 분리 후(net 작업이 따로): 공정 작업 간격이 주기(50ms) 근처로 유지
    - 분리 전(NET_IN_LOOP: 사건을 만든 쪽이 직접 전송): 공정 작업이 전송 시간만큼 멈춘다"""
    def measure(in_loop):
        class C(Cfg):
            NET_IN_LOOP = in_loop
        hal = FakeHal()
        rtu = main.Rtu(hal, transport=Recorder(delay_s=0.3), cfg=C, out=lambda s: None)

        async def scn():
            await asyncio.sleep(0.1)
            hal.dist = 28                                # 사건 발생 (CONTROL)
        run(rtu, scn, 1.5)
        return rtu.gap_process / 1000.0                  # ms

    after = measure(False)
    before = measure(True)
    assert before >= 250, before                         # 전송(300ms)만큼 제어가 멈췄다
    assert after < 200, after                            # 통신이 느려도 제어 주기는 유지
    assert before > after * 2
