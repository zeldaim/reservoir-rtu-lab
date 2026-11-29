#!/usr/bin/env python3
"""실제 소켓 Modbus 트래픽 테스트베드 - 스캔으로 정상 지도를 알아내고, 그 지도에서 정상 · 공격 트래픽을 실제로 쏴서 평가한다.

  cd ml && python -m traffic.live

흐름 (합성 평가 evaluate.py 와 달리 요청이 진짜 TCP 로 게이트웨이에 도착하고, 게이트웨이가 직접 기록한다):
  1. 게이트웨이(modbus/gateway.py)를 이 프로세스 안에서 띄운다 (127.0.0.1, 빈 포트).
  2. **발견(discover)**: 읽기 요청만 보내서 유효한 주소 범위를 찾는다 - 예외 응답이 오지 않는 주소 = 레지스터 지도. 허용 범위(내 게이트웨이)에서만.
  3. **프로필**: 발견한 지도를 정상 행동의 "존재하는 주소"로 쓴다 (지도 밖 판정 · 특징이 하드코딩이 아니라 스캔 결과에서 나온다).
  4. 세션마다 다른 출발지 IP(루프백 별칭 127.x.y.z)로 정상 · 공격 요청표(sim.py)를 실제 소켓으로 재생한다.
  5. 게이트웨이의 요청 기록을 출발지별로 모아 특징을 만들고 evaluate.Detector 로 평가한다.

시간 압축: 60초 윈도우를 K 배 빨리(기본 10배 = 6초) 재생하고, 기록 시각에 K 를 곱해 원래 척도로 되돌려 특징을 만든다.
한계: (1) 재생이 압축이라 지연 · 흔들림이 실제 SCADA 와 다르다. (2) 폭주는 실제 초당 수천 건을 소켓으로 못 쏴서 강도를 낮췄다
(그래도 정상보다 두 자릿수 크다). (3) 정상 · 공격의 행동은 여전히 우리가 정한 요청표다 - 소켓 · 기록 · 예외 응답만 실제다.
"""
from __future__ import annotations

import argparse
import asyncio
import collections
import json
import socket
import struct
import sys
import threading
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "ml"))
sys.path.insert(0, str(ROOT / "modbus"))
from gateway import Gateway  # noqa: E402
from traffic import evaluate, sim  # noqa: E402
from traffic.features import window_features  # noqa: E402

K = 10                                  # 시간 압축 배수
FLOOD_THIN = 10                         # 폭주는 요청표의 10분의 1만 쏜다 (소켓으로 초당 수천 건을 못 쏴서)
DISCOVER_MAX = 32                       # 발견할 때 훑는 주소 상한


# ── 모드버스 프레임을 직접 만든다 (어떤 함수 코드든 보낼 수 있게) ──
def frame(tid: int, fc: int, addr: int, qty: int) -> bytes:
    if fc in (1, 2, 3, 4):
        pdu = struct.pack(">BHH", fc, addr, qty)
    elif fc == 5:
        pdu = struct.pack(">BHH", fc, addr, 0xFF00 if qty else 0)
    elif fc == 8:
        pdu = struct.pack(">BHH", fc, 0, 0)
    elif fc == 17:
        pdu = struct.pack(">B", fc)
    else:                               # 43: 장치 식별 읽기
        pdu = struct.pack(">BBBB", fc, 0x0E, 1, 0)
    return struct.pack(">HHHB", tid, 0, len(pdu) + 1, 1) + pdu


def request(sock, tid, fc, addr, qty) -> bool:
    """요청 한 건을 보내고 응답을 받는다. -> 예외 응답이면 True."""
    sock.sendall(frame(tid, fc, addr, qty))
    head = sock.recv(7)
    if len(head) < 7:
        return True
    n = struct.unpack(">H", head[4:6])[0] - 1
    body = b""
    while len(body) < n:
        chunk = sock.recv(n - len(body))
        if not chunk:
            break
        body += chunk
    return bool(body) and body[0] >= 0x80


def connect(host, port, src_ip=None):
    s = socket.socket()
    s.settimeout(3)
    if src_ip:
        s.bind((src_ip, 0))
    s.connect((host, port))
    return s


# ── 1) 발견: 읽기만으로 유효한 주소를 찾는다 ──
def discover(host, port, src_ip="127.9.9.9") -> dict:
    s = connect(host, port, src_ip)
    valid: dict[int, list[int]] = {}
    tid = 0
    for fc in (1, 2, 3, 4):
        valid[fc] = []
        for addr in range(DISCOVER_MAX):
            tid += 1
            if not request(s, tid, fc, addr, 1):
                valid[fc].append(addr)
    s.close()
    sizes = [max(v) + 1 for v in valid.values() if v]
    return {"valid": valid, "map_size": min(sizes) if sizes else 0, "probes": tid}


# ── 4) 요청표를 실제 소켓으로 재생한다 ──
def replay(host, port, src_ip, schedule, k=K):
    s = connect(host, port, src_ip)
    t0, tid = time.perf_counter(), 0
    try:
        for t, fc, addr, qty, _exc in schedule:
            wait = t / k - (time.perf_counter() - t0)
            if wait > 0:
                time.sleep(wait)
            tid += 1
            request(s, tid, int(fc), int(addr), int(qty))
    finally:
        s.close()


def start_gateway():
    gw = Gateway(open_writes=True)          # 평가용: 쓰기를 통과시켜야 공격 트래픽이 "성공한 쓰기"까지 재현된다 (3.21 의 기본 거부와 별개)
    gw.requests = collections.deque()          # 이 시험은 기록이 많아서 상한을 없앤다 (기본은 10만 건)
    with socket.socket() as t:
        t.bind(("127.0.0.1", 0))
        port = t.getsockname()[1]
    loop = asyncio.new_event_loop()
    threading.Thread(target=lambda: loop.run_until_complete(gw.serve("127.0.0.1", port)), daemon=True).start()
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            return gw, port, loop
        except OSError:
            time.sleep(0.1)
    raise RuntimeError("게이트웨이가 뜨지 않았다")


def sess_ip(i: int) -> str:
    return f"127.{1 + i // 65000 % 200}.{i // 250 % 250}.{1 + i % 250}"      # 세션마다 다른 출발지


def run(seed=0, n_normal=240, n_attack=40):
    rng = np.random.default_rng(seed)
    gw, port, loop = start_gateway()
    disc = discover("127.0.0.1", port)
    map_size = disc["map_size"]
    plan = [("normal", sim.normal_window) for _ in range(n_normal)]
    for name, fn in sim.ATTACKS.items():
        plan += [(name, fn) for _ in range(n_attack)]
    labels = {}
    jobs = []
    for i, (name, fn) in enumerate(plan):
        ip = sess_ip(i)
        labels[ip] = name
        sched = sim.as_array(fn(rng))
        if name == "flood":
            sched = sched[::FLOOD_THIN]
        jobs.append((ip, sched))
    t_start = time.time()
    with ThreadPoolExecutor(max_workers=48) as ex:
        list(ex.map(lambda j: replay("127.0.0.1", port, j[0], j[1]), jobs))
    elapsed = time.time() - t_start

    by_ip = defaultdict(list)
    for ts, ip, fc, addr, qty, exc in list(gw.requests):
        if ip in labels:
            by_ip[ip].append((ts, fc, addr, qty, exc))
    X, names = [], []
    for ip, rows in by_ip.items():
        a = np.array(rows, dtype=float)
        a = a[np.argsort(a[:, 0])]
        a[:, 0] = (a[:, 0] - a[0, 0]) * K                      # 원래 시간 척도로
        X.append(window_features(a, map_size))
        names.append(labels[ip])
    X, names = np.array(X), np.array(names)
    gw.requests.clear()
    loop.call_soon_threadsafe(lambda: asyncio.ensure_future(gw.server.shutdown()))

    nm = np.where(names == "normal")[0]
    perm = rng.permutation(nm)
    cut = [int(len(perm) * 0.6), int(len(perm) * 0.8)]
    Xfit, Xcal, Xte = X[perm[:cut[0]]], X[perm[cut[0]:cut[1]]], X[perm[cut[1]:]]
    det = evaluate.Detector(seed).fit(Xfit, Xcal)
    fa = {m: float(a.mean()) for m, a in det.alarms(Xte).items()}
    de = {}
    for name in sim.ATTACKS:
        Xa = X[names == name]
        de[name] = {m: float(a.mean()) for m, a in det.alarms(Xa).items()} | {"n": int(len(Xa))}
    return {"live": True, "seed": seed, "time_compression": K, "elapsed_s": round(elapsed, 1), "discovered": disc,
            "gateway_records": int(len(X)), "normal_test_windows": int(len(Xte)), "false_alarm": fa, "detection": de}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(ROOT / "ml" / "results" / "traffic_live.json"))
    ap.add_argument("--seed", type=int, default=0)
    a = ap.parse_args()
    res = run(a.seed)
    print(f"발견: 유효 주소 {res['discovered']['valid']} · 지도 크기 {res['discovered']['map_size']} · 발견 요청 {res['discovered']['probes']}건")
    print(f"재생 {res['elapsed_s']}초 · 출발지 {res['gateway_records']}개 · 정상 시험 {res['normal_test_windows']}개")
    evaluate.print_table({**res, "window_s": sim.WINDOW_S, "folds": 1})
    Path(a.out).write_text(json.dumps(res, ensure_ascii=False, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
