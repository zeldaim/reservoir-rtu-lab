# lcd1602.py - I2C LCD(16x2) 드라이버. PCF8574 확장 칩이 달린 흔한 LCD 보드(주소 0x27)용 최소 구현.
#
# LCD 는 원래 핀이 많아서, I2C 로 한 줄(SDA/SCL)만 연결하도록 PCF8574 가 바이트 하나를 핀 8개로 펴 준다.
# 그 8비트의 배치:  P7..P4 = LCD 데이터 D7..D4 / P3 = 백라이트 / P2 = EN(쓰기 펄스) / P1 = RW / P0 = RS(0 명령, 1 문자)
# LCD 는 4비트 모드라서 바이트 하나를 윗 4비트, 아랫 4비트 두 번에 나눠 보낸다.
import time

_BACKLIGHT = 0x08
_EN = 0x04


class Lcd1602:
    def __init__(self, i2c, addr=0x27):
        self.i2c, self.addr = i2c, addr
        time.sleep_ms(50)                                   # 전원이 들어온 뒤 LCD 가 준비될 때까지
        for _ in range(3):                                  # 4비트 모드로 들어가는 정해진 절차 (데이터시트)
            self._nibble(0x03, 0)
            time.sleep_ms(5)
        self._nibble(0x02, 0)
        for cmd in (0x28,                                   # 4비트 · 2줄 · 5x8 글자
                    0x0C,                                   # 화면 켬 · 커서 숨김
                    0x06,                                   # 글자를 쓰면 커서가 오른쪽으로
                    0x01):                                  # 화면 지움
            self._byte(cmd, 0)
            time.sleep_ms(2)

    def _nibble(self, nib, rs):
        data = (nib << 4) | rs | _BACKLIGHT
        self.i2c.writeto(self.addr, bytes([data | _EN]))    # EN 을 올렸다 내리면 LCD 가 그 4비트를 읽어 간다
        self.i2c.writeto(self.addr, bytes([data & ~_EN]))

    def _byte(self, value, rs):
        self._nibble(value >> 4, rs)
        self._nibble(value & 0x0F, rs)

    def line(self, row, text):
        """row(0 또는 1)줄에 text 를 쓴다. 16칸으로 맞춰 남는 칸은 공백으로 지운다 (영문 · 숫자만)."""
        self._byte(0x80 | (0x40 if row else 0x00), 0)       # 커서를 그 줄 맨 앞으로
        for ch in ("%-16s" % text)[:16]:
            code = ord(ch)
            self._byte(code if code < 128 else 63, 1)       # LCD 기본 글꼴에 없는 글자는 ? 로
