"""음성 대조: 탐지가 *나오면 안 되는* 입력에서 정말 안 나오는지 본다 (wazuh_e2e.py 는 나와야 하는 쪽만 봤다).

  서버 층   격리 서버 컨테이너에 정상 운전 트래픽 + 임계값 바로 아래 경계 사례를 보내 탐지 로그가 비어 있는지 본다.
  Wazuh 층  우리 룰과 닮았지만 맞으면 안 되는 로그 줄을 넣어 우리 룰(100100~) 알럿이 0개인지 본다.
            파이프라인이 죽어서 0 이 나온 것을 가려내려고 같은 입력에 양성 대조 1줄(반드시 알럿이 나와야 함)을 넣는다.

사용: python tools/wazuh_negative.py   (Docker 필요. WAZUH_IMAGE 로 매니저 이미지를 바꿀 수 있다)
한계: 이것은 오탐 '률'이 아니다. 정상 요청 수십 건과 손으로 고른 경계 사례일 뿐이고, 실제 운영 트래픽이 아니다.
"""
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import wazuh_e2e as e2e  # noqa: E402
from wazuh_e2e import DEV, DEVICE_IP, NAME, OP, PORT, TAG, post_events, request, run  # noqa: E402
from wazuh_manager import ROOT, collect  # noqa: E402

from app.grid import hydro_kw  # noqa: E402

ALLOWED_WRITER = "10.2.2.2"
N_NORMAL = 40


def ev(t: str, d: str) -> dict:
    return {"type": t, "detail": d}


def normal_batches() -> list[list[dict]]:
    """정상 운전: 수위 · 밸브 · 펌프 상태 + 그와 맞는 계량, 가끔 PIN 오타 1번."""
    out = []
    for i in range(N_NORMAL):
        level = 60 + (i * 7) % 120
        if i % 3 == 0:
            out.append([ev("CONTROL", f"L{level} valve open pump off"), ev("METER", f"gen={hydro_kw(level, True):.1f}kW pump=0.0kW")])
        elif i % 3 == 1:
            out.append([ev("CONTROL", f"L{level} valve shut pump on"), ev("METER", "gen=0.0kW pump=5.0kW")])
        else:
            out.append([ev("CONTROL", f"L{level} valve shut pump off"), ev("METER", "gen=0.0kW pump=0.0kW")])
        if i % 13 == 0:
            out[-1].append(ev("FAIL", "1/5 in 60s"))            # 운전원 오타 1번 (정상)
    return out


def near_misses() -> list[tuple[str, list[dict]]]:
    """탐지 임계값 바로 아래 (탐지가 나오면 안 된다)."""
    level = 100
    gen_ok = hydro_kw(level, True)
    return [
        # 정상 운전의 오타 FAIL(normal_batches 에서 4번)과 같은 30분 창에 합산되므로 4 + 5 = 9 (기준 10 바로 아래).
        # 처음엔 이것을 9 로 둬서 합계 13 이 됐고, 서버가 (옳게) 탐지했다 - 시험 설계 오류였다.
        ("PIN 실패 합계 9회 (정상 오타 4 + 연속 5, 기준 10)", [ev("FAIL", "x")] * 5),
        ("정수장 센서 이상 1건 (기준 2)", [ev("PLANT_JMP", "turb 0->9")]),
        ("계량 오차 안 (발전 +10%)", [ev("CONTROL", f"L{level} valve open pump off"), ev("METER", f"gen={gen_ok * 1.1:.1f}kW pump=0.0kW")]),
        ("허용 출발지의 운전 시간 안 쓰기", [ev("MB_WRITE", f"fc5 a1 v0 ip={ALLOWED_WRITER}")]),
    ]


# Wazuh 층: (설명, 로그 줄 원문). 우리 룰과 닮았지만 맞으면 안 된다.
BASE = {"ts": 1700000000.0, "site_id": "site-a", "window": "w", "detail": "neg"}
NEGATIVE_LINES = [
    ("모르는 종류", json.dumps({**BASE, "source": "rtu-server", "kind": "SOMETHING_NEW"})),
    ("다른 출처의 같은 종류", json.dumps({**BASE, "source": "other-app", "kind": "PORT_SCAN"})),
    ("kind 필드 없음", json.dumps({**BASE, "source": "rtu-server"})),
    ("kind 소문자", json.dumps({**BASE, "source": "rtu-server", "kind": "port_scan"})),
    ("kind 뒤에 공백", json.dumps({**BASE, "source": "rtu-server", "kind": "PORT_SCAN "})),
    ("종류 이름이 detail 에만 있음", json.dumps({**BASE, "source": "rtu-server", "kind": "INFO", "detail": "PORT_SCAN mentioned"})),
    ("JSON 이 아닌 텍스트 줄", "PORT_SCAN from 10.1.1.6 (plain text, not json)"),
]
POSITIVE = json.dumps({**BASE, "source": "rtu-server", "kind": "PORT_SCAN", "detail": "pos"})


def server_layer() -> tuple[bool, str]:
    fails = sum(1 for batch in normal_batches() + [b for _, b in near_misses()] for x in batch if x["type"] == "FAIL")
    assert fails == 9, f"시험 설계 오류: PIN 실패 합계가 기준(10) 바로 아래인 9 여야 한다 (지금 {fails})"
    b = run("docker", "build", "-q", "-t", TAG, str(ROOT / "server"))
    if b.returncode:
        return False, b.stdout + b.stderr
    run("docker", "rm", "-f", NAME)
    r = run("docker", "run", "-d", "--name", NAME, "-p", f"127.0.0.1:{PORT}:8000",
            "-e", f"DEVICES={json.dumps([DEV])}", "-e", f"OPERATORS={json.dumps([OP])}",
            "-e", "DETECTION_LOG=/tmp/det.json", "-e", f"MODBUS_WRITERS={ALLOWED_WRITER}", "-e", "OP_HOURS=0-24", "-e", "OP_TZ_H=9", TAG)
    if r.returncode:
        return False, r.stdout + r.stderr
    codes = []
    try:
        for _ in range(30):
            if request("GET", "/healthz", {}) == 200:
                break
            time.sleep(1)
        else:
            return False, "서버가 안 떴다: " + run("docker", "logs", NAME).stdout[-300:]
        seq = 0
        for batch in normal_batches():
            seq += 1
            codes.append(post_events(batch, seq))
            time.sleep(0.4)                                 # 서버의 요청 폭주 보호(10초 30건)에 걸리지 않게
        normal_ok = all(c == 200 for c in codes)
        near = []
        for name, batch in near_misses():
            seq += 1
            near.append((name, post_events(batch, seq)))
            time.sleep(0.4)
        op = {"Authorization": f"Bearer {OP['token']}"}
        reads = [request("GET", "/api/v1/sites/site-a/events", op), request("GET", "/healthz", {})]
        time.sleep(1)
        log = run("docker", "exec", NAME, "cat", "/tmp/det.json").stdout
    finally:
        run("docker", "rm", "-f", NAME)
    lines = [x for x in log.splitlines() if x.strip()]
    ok = normal_ok and all(c == 200 for _, c in near) and all(c == 200 for c in reads) and not lines
    msg = (f"정상 운전 POST {len(codes)}건(전부 200: {normal_ok}) + 경계 사례 {len(near)}건 + 조회 {len(reads)}건 "
           f"-> 서버 탐지 로그 {len(lines)}줄")
    if lines:
        msg += " | 나오면 안 되는 탐지: " + "; ".join(json.loads(x)["kind"] + " " + json.loads(x).get("detail", "")[:60] for x in lines)
    return ok, msg


def wazuh_layer() -> tuple[bool, str]:
    text = POSITIVE + "\n" + "".join(line + "\n" for _, line in NEGATIVE_LINES)
    alerts, conf = collect({"neg.json": text})
    pos = [a for a in alerts if a.get("data", {}).get("detail") == "pos"]
    extra = [a for a in alerts if a not in pos]
    ok = conf == "1" and len(pos) == 1 and not extra
    msg = f"양성 대조 1줄 -> 알럿 {len(pos)}개(1이어야 함) | 음성 {len(NEGATIVE_LINES)}줄 -> 우리 룰 알럿 {len(extra)}개(0이어야 함)"
    if extra:
        msg += " | 잘못 맞은 룰: " + "; ".join(a["rule"]["description"] + " <- kind=" + repr(a.get("data", {}).get("kind"))
                                           + " source=" + repr(a.get("data", {}).get("source")) for a in extra)
    return ok, msg


def main() -> int:
    ok1, m1 = server_layer()
    print("[서버 층]", m1)
    if not ok1:
        return 1
    ok2, m2 = wazuh_layer()
    print("[Wazuh 층]", m2)
    return 0 if ok2 else 1


if __name__ == "__main__":
    sys.exit(main())
