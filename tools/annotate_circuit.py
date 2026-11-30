#!/usr/bin/env python3
"""Wokwi 회로 스크린샷에 부품 이름 · 제품명 · 핀 번호 라벨을 붙인다 (docs/img/circuit.png -> circuit_labeled.png).

  python tools/annotate_circuit.py "<Wokwi 스크린샷.png>"      # 먼저 docs/img/circuit.png 로 잘라 저장하고, 라벨 붙인 그림을 만든다

좌표는 이 스크린샷(2323x1281, 포텐셔미터 4개)의 부품 위치다. 회로(firmware/rtu_py/diagram.json)가 바뀌면 좌표도 다시 잡아야 한다.
제품명은 Wokwi 부품이 **모델로 삼은 실물**의 예시이며 이번에 구매 · 시험한 제품은 아니다 (docs/개발문서 2.x 의 부품 표 참고).
"""
import sys
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[1]
CROP = (300, 15, 2090, 1235)                       # 왼쪽 위 Wokwi 버튼(재생 등)을 빼고 부품 둘레만
FONT = "C:/Windows/Fonts/malgun.ttf"
FONT_B = "C:/Windows/Fonts/malgunbd.ttf"

# (기준 x, 기준 y, 정렬, 제목줄, 설명줄) - 원본 스크린샷 좌표
LABELS = [
    (850, 285, "l", "ESP32-DevKitC V4", "ESP32-WROOM-32 (Espressif)"),
    (735, 205, "l", "택트 스위치 ×4 (6mm)", "조작반 PIN 입력 · GPIO13·12·14·27"),
    (1330, 26, "l", "HC-SR04 초음파", "수위계 · TRIG5 ECHO17"),
    (1595, 26, "l", "HC-SR501 계열 PIR", "침입 감지 · GPIO33"),
    (1815, 26, "l", "DHT22 (AM2302)", "온습도 · GPIO16"),
    (1440, 497, "l", "LCD1602 + I2C 백팩", "HD44780 · PCF8574 (0x27) · SDA21 SCL22"),
    (790, 352, "l", "LED ×3 (5mm)", "열림·거부·펌프 · GPIO25·26·32"),
    (640, 470, "l", "저항 220Ω ×3", "LED 전류 제한"),
    (880, 590, "l", "피에조 부저", "경보음 · GPIO19"),
    (1635, 645, "l", "마이크로 서보 (SG90 계열)", "출입문 · GPIO18"),
    (1635, 810, "l", "마이크로 서보 (SG90 계열)", "유출 밸브 · GPIO23"),
    (610, 600, "r", "10kΩ 포텐셔미터 → LM35", "펌프 모터 온도 · GPIO34"),
    (610, 795, "r", "10kΩ 포텐셔미터 → pH 센서", "정수 pH · GPIO35"),
    (610, 960, "r", "10kΩ 포텐셔미터 → 탁도 센서", "여과수 탁도 · GPIO36 (VP)"),
    (610, 1125, "r", "10kΩ 포텐셔미터 → 염소 센서", "잔류염소 · GPIO39 (VN)"),
]


def main() -> int:
    if len(sys.argv) < 2:
        raise SystemExit(__doc__)
    src = Image.open(sys.argv[1]).convert("RGB")
    crop = src.crop(CROP)
    crop.save(ROOT / "docs" / "img" / "circuit.png")
    im = crop.copy()
    d = ImageDraw.Draw(im)
    fb, fn = ImageFont.truetype(FONT_B, 21), ImageFont.truetype(FONT, 17)
    ox, oy = CROP[0], CROP[1]
    for x, y, align, title, sub in LABELS:
        w = max(d.textlength(title, font=fb), d.textlength(sub, font=fn)) + 16
        h = 56
        bx = x - ox - (w if align == "r" else 0)
        by = y - oy
        d.rounded_rectangle([bx, by, bx + w, by + h], radius=8, fill=(255, 255, 255), outline=(15, 118, 110), width=2)
        d.text((bx + 8, by + 4), title, font=fb, fill=(19, 36, 46))
        d.text((bx + 8, by + 31), sub, font=fn, fill=(87, 96, 106))
    out = ROOT / "docs" / "img" / "circuit_labeled.png"
    im.save(out)
    print("wrote", out, im.size)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
