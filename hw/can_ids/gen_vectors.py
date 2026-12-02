"""하드웨어 · 파이썬 공유 시험 벡터 (vectors.json) 생성. 기준 구현(fieldbus/hw_ref.py)이 기대값을 만든다.

  python hw/can_ids/gen_vectors.py          vectors.json 쓰기
  python hw/can_ids/gen_vectors.py --check  저장소 파일이 현재 생성 결과와 같은지 확인 (다르면 종료 코드 1)

can_ids 벡터: 정상 운전 · 위조 수위 주입 · 플러딩 · 모르는 ID 의 실제 버스 기록(FieldZone) + 무작위(고정 시드) 프레임 + valid=0 사이클.
interlock 벡터: 정상 · 과전류 · 과압 · 고수위 · 비상정지 · 리셋 시도 · 무작위(고정 시드).
"""
from __future__ import annotations

import json
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from fieldbus import codec, hw_ref  # noqa: E402
from fieldbus.bus import Frame  # noqa: E402
from fieldbus.zone import FieldZone  # noqa: E402

OUT = Path(__file__).resolve().parent / "vectors.json"


def _zone_frames(scenario: str) -> list[tuple[int, int]]:
    z = FieldZone(tel_every_ms=0)
    z.tick(3.0)
    if scenario == "spoof":
        for _ in range(10):
            z.bus.send(Frame(codec.ID_LEVEL, codec.enc_level(5.5, 104.0, 3.2), z.now_ms, "attacker"))
            z.tick(0.05)
    elif scenario == "flood":
        for _ in range(300):
            z.bus.send(Frame(0x010, b"\x00" * 8, z.now_ms, "attacker"))
    elif scenario == "unknown":
        z.bus.send(Frame(0x7DF, b"\x02\x01\x00", z.now_ms, "attacker"))
    z.tick(1.0)
    return [(f.t_ms, f.can_id) for f in z.bus.log]


def can_ids_vectors() -> list[dict]:
    frames: list[tuple[int, int]] = []
    base = 0
    for sc in ("normal", "spoof", "flood", "unknown"):
        fr = _zone_frames(sc)
        frames += [(base + t, i) for t, i in fr]
        base += fr[-1][0] + 3000
    rng = random.Random(20261202)
    ids = [codec.ID_LEVEL, codec.ID_POWER, codec.ID_CMD, codec.ID_ACT, 0x010, 0x7DF, 0x123]
    t = base
    for _ in range(1500):
        t += rng.choice([0, 1, 20, 49, 50, 51, 99, 100, 101, 249, 250, 499, 500, 999, 1000, 1001])
        frames.append((t, rng.choice(ids)))
    model, out = hw_ref.RuleModel(), []
    rng2 = random.Random(7)
    for t_ms, cid in frames:
        if rng2.random() < 0.05:
            out.append({"valid": 0, "can_id": cid, "t_ms": t_ms & 0xFFFF, "expect": [0, 0, 0]})       # valid=0: 상태는 안 바뀌고 출력은 0
        exp = model.frame(cid, t_ms)
        out.append({"valid": 1, "can_id": cid, "t_ms": t_ms & 0xFFFF, "expect": list(exp)})
    return out


def interlock_vectors() -> list[dict]:
    m, out = hw_ref.InterlockModel(), []

    def add(**kw):
        a = {"cmd_ok": 1, "estop": 0, "reset_btn": 0, "level": 360, "press": 320, "amps": 1100, **kw}
        out.append({**a, "expect": m.step(a["cmd_ok"], a["estop"], a["reset_btn"], a["level"], a["press"], a["amps"])})
    for _ in range(3):
        add()
    add(amps=1431); add(); add(amps=1430); add(reset_btn=1, amps=1431); add(reset_btn=1); add()
    add(press=601); add(); add(press=600); add(reset_btn=1)
    add(level=479); add(level=480); add(); add(reset_btn=1)
    add(estop=1); add(reset_btn=1, estop=1); add(estop=0); add(reset_btn=1); add()
    add(cmd_ok=0); add(cmd_ok=1)
    rng = random.Random(42)
    for _ in range(600):
        add(cmd_ok=int(rng.random() < 0.9), estop=int(rng.random() < 0.03), reset_btn=int(rng.random() < 0.15),
            level=rng.choice([300, 360, 479, 480, 481, 520]), press=rng.choice([300, 599, 600, 601, 800]), amps=rng.choice([0, 1100, 1429, 1430, 1431, 2000]))
    return out


def build() -> str:
    return json.dumps({"_note": "생성 파일 - hw/can_ids/gen_vectors.py. 기대값은 fieldbus/hw_ref.py 기준 구현이 만든다. Verilog(합성 넷리스트)가 이것과 다르면 시험이 실패한다.",
                       "can_ids": can_ids_vectors(), "interlock": interlock_vectors()}, separators=(",", ":")) + "\n"


if __name__ == "__main__":
    text = build()
    if "--check" in sys.argv:
        same = OUT.exists() and OUT.read_text(encoding="utf-8") == text
        print("OK: vectors.json 최신" if same else "DIFF: vectors.json 이 낡았다 - gen_vectors.py 를 다시 실행하라")
        sys.exit(0 if same else 1)
    OUT.write_text(text, encoding="utf-8", newline="\n")
    d = json.loads(text)
    print(f"can_ids {len(d['can_ids'])}개 · interlock {len(d['interlock'])}개 -> {OUT.relative_to(ROOT)}")
