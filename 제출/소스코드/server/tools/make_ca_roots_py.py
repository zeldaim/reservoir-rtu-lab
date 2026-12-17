#!/usr/bin/env python3
"""firmware/rtu_py/ca_roots.py 만들기 - MicroPython 장치가 서버(터널) 인증서를 확인할 신뢰 목록 (공개 인증서).

  python server/tools/make_ca_roots_py.py               중간 인증서만 (기본, 메모리를 아낀다)
  python server/tools/make_ca_roots_py.py --with-roots  중간 인증서 + 루트 CA 전부 (발급 중간 인증서가 바뀌었을 때)

왜 중간 인증서만 기본인가: MicroPython 의 TLS 는 파이썬과 같은 메모리(힙)를 쓴다. Wokwi 에서 실제 전송을 켜면 남은 메모리가
65KB 쯤으로 줄어 TLS 연결이 ENOMEM 으로 실패했다 (2026-11-29 실측). 인증서 5개를 올리는 것도 낭비라서, C++ 펌웨어와 같이
서버(터널) 인증서를 직접 발급한 중간 인증서(WE1)만 믿게 했다 - mbedTLS 는 신뢰 목록에 있는 중간 인증서에서 확인을 멈춘다.
단점: 터널 발급 기관의 중간 인증서가 바뀌면(WE1 은 2029-02-20 만료) 검증이 실패한다 -> 그때 --with-roots 로 다시 만든다.

중간 인증서 원본은 server/tools/ca/*.pem, 루트 CA 는 firmware/rtu/ca_roots.h (make_ca_roots.py 가 certifi 에서 만든 것).
공개 인증서라 git 에 올려도 된다. 생성 파일이라 직접 고치지 말 것.
"""
import argparse
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CA_DIR = Path(__file__).resolve().parent / "ca"
HEADER = ROOT / "firmware" / "rtu" / "ca_roots.h"
OUT = ROOT / "firmware" / "rtu_py" / "ca_roots.py"
PEM_RE = re.compile(r"-----BEGIN CERTIFICATE-----\n(.*?)\n-----END CERTIFICATE-----", re.S)


def b64_of(pem_text):
    return [m.replace("\n", "") for m in PEM_RE.findall(pem_text.replace("\r\n", "\n"))]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--with-roots", action="store_true")
    a = ap.parse_args()

    certs = []                                              # (이름, base64)
    for f in sorted(CA_DIR.glob("*.pem")):                  # 중간 인증서
        for b in b64_of(f.read_text(encoding="utf-8")):
            certs.append((f"중간 인증서 {f.stem}", b))
    if not certs:
        raise SystemExit(f"중간 인증서가 없다: {CA_DIR}")
    if a.with_roots:                                        # 루트 CA: C++ 헤더에서 읽는다 (중간 인증서와 겹치는 것은 뺀다)
        lines = re.findall(r'^\s*"([^"]*)\\n"\s*$', HEADER.read_text(encoding="utf-8"), re.M)
        have = {b for _, b in certs}
        for b in b64_of("\n".join(lines)):
            if b not in have:
                certs.append(("루트 CA", b))

    out = ['"""서버(터널 주소) 인증서를 확인할 신뢰 목록 (공개 인증서) - base64(DER).',
           "만든 것: server/tools/make_ca_roots_py.py " + ("--with-roots" if a.with_roots else "(중간 인증서만 - 메모리 절약)") + ". 직접 고치지 말 것.",
           '"""', "CA_ROOTS_B64 = ["]
    for name, b in certs:
        out.append(f"    # {name}")
        out.append(f'    "{b}",')
    out.append("]")
    OUT.write_text("\n".join(out) + "\n", encoding="utf-8", newline="\n")
    print(f"만듦: {OUT} (인증서 {len(certs)}개: {', '.join(n for n, _ in certs)})")


if __name__ == "__main__":
    main()
