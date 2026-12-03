#!/usr/bin/env python3
"""embedded-security 의 센서 가드 파일을 firmware/rtu/ (Arduino 스케치 폴더)에 평평하게 복사한다.

Arduino IDE · Wokwi 는 스케치 폴더 바깥의 파일을 못 쓰고 하위 폴더 지원도 제한적이라서 복사본을 둔다. 복사본이 원본과 어긋나면 시험이 실패한다
(embedded-security/tests/test_firmware_sync.py). 복사본은 직접 고치지 않는다 - 원본(embedded-security/)을 고치고 이 스크립트를 다시 돌린다.

  python embedded-security/tools/sync_to_firmware.py          복사
  python embedded-security/tools/sync_to_firmware.py --check  어긋나면 종료 코드 1
"""
import sys
from pathlib import Path

ES = Path(__file__).resolve().parents[1]
DST = ES.parent / "firmware" / "rtu"
FILES = [("include/safety_types.h", "safety_types.h"), ("include/sensor_guard.h", "sensor_guard.h"), ("src/sensor_guard.c", "sensor_guard.c")]
BANNER = "/* 복사본 - 원본: embedded-security/{src} . 직접 고치지 말고 embedded-security/tools/sync_to_firmware.py 로 다시 복사한다. */\n"


def expected(src: str) -> str:
    return BANNER.format(src=src) + (ES / src).read_text(encoding="utf-8").replace("\r\n", "\n")


def main(argv) -> int:
    bad = 0
    for src, name in FILES:
        want = expected(src)
        path = DST / name
        have = path.read_text(encoding="utf-8").replace("\r\n", "\n") if path.exists() else None
        if "--check" in argv:
            if have != want:
                print("DIFF:", name)
                bad += 1
        else:
            path.write_text(want, encoding="utf-8", newline="\n")
            print("복사:", name)
    if "--check" in argv:
        print("OK: 복사본이 원본과 같다" if not bad else "DIFF: 복사본이 원본과 다르다 - sync_to_firmware.py 를 다시 실행하라")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
