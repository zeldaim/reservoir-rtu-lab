#!/usr/bin/env python3
"""Wokwi 에 올릴 파일만 한 폴더(dist/wokwi_rtu_py)에 모은다 - 시험 파일 · 비밀값은 뺀다.

  python tools/pack_wokwi.py                 서버 없이 가짜 전송으로 돌리는 구성 (처음 확인할 때)
  python tools/pack_wokwi.py --with-secrets  rtu_secrets.py 도 포함 (실제 서버로 보낼 때만. 이 폴더를 공유하거나 저장하지 말 것)

Wokwi 에서: MicroPython 프로젝트를 만들고, 이 폴더의 파일을 전부 같은 이름으로 넣는다 (업로드 또는 하나씩 붙여 넣기).
"""
import argparse
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "firmware" / "rtu_py"
OUT = ROOT / "dist" / "wokwi_rtu_py"
FILES = ["main.py", "config.py", "compat.py", "logic.py", "sign.py", "netclient.py", "transport.py",
         "hal.py", "lcd1602.py", "ca_roots.py", "updater.py", "ecdsa_p256.py", "fw_pubkey.py", "kwater_table.py", "diagram.json"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--with-secrets", action="store_true")
    a = ap.parse_args()
    if OUT.exists():
        shutil.rmtree(OUT)                                  # 이 도구가 만든 폴더만 지운다
    OUT.mkdir(parents=True)
    names = FILES + (["rtu_secrets.py"] if a.with_secrets else [])
    for name in names:
        src = SRC / name
        if not src.exists():
            raise SystemExit(f"없음: {src}")
        shutil.copy2(src, OUT / name)
    total = sum((OUT / n).stat().st_size for n in names)
    print(f"{len(names)}개 파일, {total:,} 바이트 -> {OUT}")
    for n in names:
        print(f"  {n:16s} {(OUT / n).stat().st_size:>7,} B")
    if a.with_secrets:
        print("주의: rtu_secrets.py 가 들어 있다 - 이 폴더를 공유 · 커밋하지 말 것")


if __name__ == "__main__":
    main()
