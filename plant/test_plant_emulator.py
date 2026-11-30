"""정수장 에뮬레이터 시험 - 레지스터 인코딩, 홀딩 레지스터 쓰기가 공정에 반영되는지(올즈마형 과투입), 실제 Modbus 소켓 읽기."""
import asyncio
import socket
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from plant import regmap  # noqa: E402
from plant.plant_emulator import PlantEmulator, raw_turbidity  # noqa: E402


def test_register_roundtrip_preserves_values_within_scale():
    em = PlantEmulator()
    em.advance(1200)
    d = regmap.decode_inputs(em.ir)
    s = em.plant.sensors(noise=False)
    assert abs(d["AIT-802"] - s["AIT-802"]) < 0.1 and abs(d["AIT-803"] - s["AIT-803"]) < 0.1 and abs(d["AIT-801"] - s["AIT-801"]) < 0.1
    assert len(em.ir) == regmap.STATUS_ADDR + 1


def test_holding_write_lime_override_raises_ph_like_oldsmar():
    """무인증 홀딩 레지스터 쓰기 한 번으로 석회 투입이 덮어써지고 정수 pH 가 기준을 넘는다."""
    em = PlantEmulator()
    em.advance(900)
    assert regmap.decode_inputs(em.ir)["AIT-802"] < 7.6
    em.store.setValues(3, 3, [6000])                         # 석회 60.00 mg/L 덮어쓰기
    em.advance(900)
    d = regmap.decode_inputs(em.ir)
    assert d["AIT-802"] > 8.5 and d["status"] & 4            # pH 상승 + 덮어쓰기 중 상태 비트


def test_holding_none_value_returns_to_automatic_control():
    em = PlantEmulator()
    em.store.setValues(3, 3, [6000])
    em.advance(600)
    em.store.setValues(3, 3, [regmap.NONE])
    em.advance(2400)
    d = regmap.decode_inputs(em.ir)
    assert d["AIT-802"] < 7.8 and not d["status"] & 4


def test_setpoint_registers_are_clamped_to_physical_ranges():
    em = PlantEmulator()
    em.store.setValues(3, 0, [65000])                        # 말도 안 되는 pH 목표
    em.advance(5)
    assert em.plant.sp.ph == 9.0


def test_raw_turbidity_has_rain_events_twice_a_day():
    assert raw_turbidity(6.3 * 3600) > 60 and raw_turbidity(17.3 * 3600) > 60 and raw_turbidity(12 * 3600) < 30


def test_modbus_socket_read_and_write():
    from pymodbus.client import ModbusTcpClient
    from pymodbus.server import ModbusTcpServer
    em = PlantEmulator()
    em.advance(600)
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    async def serve():                                           # pymodbus 서버는 실행 중인 이벤트 루프 안에서 만들어야 한다
        await ModbusTcpServer(em.context, address=("127.0.0.1", port)).serve_forever()
    threading.Thread(target=lambda: asyncio.run(serve()), daemon=True).start()
    for _ in range(50):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            break
        except OSError:
            time.sleep(0.1)
    c = ModbusTcpClient("127.0.0.1", port=port)
    assert c.connect()
    r = c.read_input_registers(0, regmap.STATUS_ADDR + 1, slave=1)
    assert not r.isError() and 6.5 < regmap.decode_inputs(r.registers)["AIT-802"] < 8.0
    assert not c.write_register(3, 6000, slave=1).isError()        # 인증 없는 쓰기가 통한다 (의도된 취약점)
    em.advance(900)
    assert regmap.decode_inputs(c.read_input_registers(0, 20, slave=1).registers)["AIT-802"] > 8.5
    c.close()
