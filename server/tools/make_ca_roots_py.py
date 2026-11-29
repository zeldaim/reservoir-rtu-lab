#!/usr/bin/env python3
"""firmware/rtu_py/ca_roots.py 만들기 - MicroPython 장치가 서버(터널) 인증서를 확인할 신뢰 목록 (공개 인증서).

  python server/tools/make_ca_roots_py.py

C++ 펌웨어가 쓰는 firmware/rtu/ca_roots.h (make_ca_roots.py 가 certifi 에서 만든 PEM 목록)를 읽어서,
MicroPython 의 ssl 이 바로 읽을 수 있게 인증서를 DER 로 바꾼 뒤 base64 문자열 목록으로 적는다.
(PEM 줄바꿈 처리 문제를 피하고 파일을 작게 하려는 것 - 장치에서는 binascii.a2b_base64 로 되돌린다.)
공개 인증서라 git 에 올려도 된다. 직접 고치지 말 것.
"""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "firmware" / "rtu" / "ca_roots.h"
OUT = ROOT / "firmware" / "rtu_py" / "ca_roots.py"


def main():
    text = SRC.read_text(encoding="utf-8")
    # 헤더의 문자열 조각을 이어 붙여 PEM 본문을 복원한다 (줄 끝의 \n 표기 제거)
    lines = re.findall(r'^\s*"([^"]*)\\n"\s*$', text, re.M)
    pem = "\n".join(lines)
    certs = re.findall(r"-----BEGIN CERTIFICATE-----\n(.*?)\n-----END CERTIFICATE-----", pem, re.S)
    if not certs:
        raise SystemExit(f"인증서를 찾지 못했다: {SRC}")
    out = ['"""서버(터널 주소) 인증서를 확인할 신뢰 목록 (중간 인증서 + 루트 CA, 공개 인증서) - base64(DER).',
           "만든 것: server/tools/make_ca_roots_py.py (firmware/rtu/ca_roots.h 에서). 직접 고치지 말 것.",
           '"""', "CA_ROOTS_B64 = ["]
    for c in certs:
        out.append(f'    "{c.replace(chr(10), "")}",')
    out.append("]")
    OUT.write_text("\n".join(out) + "\n", encoding="utf-8", newline="\n")
    print(f"만듦: {OUT} (인증서 {len(certs)}개)")


if __name__ == "__main__":
    main()
