#!/usr/bin/env python3
"""공격 · 방어 측정 (3.25): 공격 성공률 · 탐지율 · 차단 지연을 실제 서버 · 게이트웨이 · TCP 소켓으로 잰다.

  python tools/measure_defense.py [--trials 10] [--poll 0.5] [--out docs/data/defense_metrics.json]

구성 (모두 이 PC 의 127.0.0.1, 합성 사건): 실제 FastAPI 서버(uvicorn, 임시 DB) + 실제 게이트웨이(pymodbus) + 허니팟.
시도마다 다른 출발지 IP(루프백 별칭 127.x.y.z)를 쓰고, 시도 사이에 차단 · 안전 모드를 풀어 서로 영향을 주지 않게 한다.

정의 (숫자를 읽기 전에):
  공격 성공   = 공격이 목적을 이뤘다. 쓰기는 "코일 값이 실제로 바뀜", HTTP 위조는 "서버가 200 으로 저장함".
  탐지율     = 시도 중 서버 탐지(detections)가 해당 종류로 기록된 비율 (시도 후 DETECT_WAIT 초 안).
  탐지 지연   = 공격 시작 → 서버 탐지 기록 시각.
  차단 지연   = 공격 시작 → 게이트웨이가 그 출발지를 실제로 차단 목록에 올려 거부를 시작한 시각 (서버 판단 + 게이트웨이 폴링 포함).
  오탐       = 정상 SCADA 트래픽에서 생긴 탐지 수.
  모드 A (이전: 열린 쓰기 + 탐지 후 대응)와 모드 B (현재: 쓰기 기본 거부)를 같은 공격으로 비교한다.
한계: 한 PC 의 루프백이라 네트워크 지연이 거의 없다 (실제 LAN 에서는 더 길다). 시도 수가 작다(기본 10) - 비율은 대략이다.
      게이트웨이 폴링 간격(--poll)이 차단 지연의 대부분을 차지한다 (기본 0.5초, 운영 기본은 1초).
"""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import hmac
import json
import os
import queue
import socket
import statistics
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

os.environ["RTU_AUTOSTART"] = "0"
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "server"))
sys.path.insert(0, str(ROOT / "modbus"))

import uvicorn  # noqa: E402
from pymodbus.client import ModbusTcpClient  # noqa: E402

import gateway as gw_mod  # noqa: E402
from app.main import create_app  # noqa: E402
from app.security import Device  # noqa: E402
from app.store import Store  # noqa: E402
from honeypot import Honeypot  # noqa: E402

SITE, OP_TOKEN = "site-m", "op-measure"
DEV = Device("rtu-m1", SITE, "tok-m1", b"secret-m1")
DEV_HTTP = Device("rtu-m2", SITE, "tok-m2", b"secret-m2")          # 위조 시험용 (게이트웨이의 일련번호와 섞이지 않게)
SECRETS = {"DEVICE_SECRET": "secret-m1", "SITE_ID": SITE, "DEVICE_TOKEN": "tok-m1"}
DETECT_WAIT_S = 6.0


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Bench:
    """서버 + 게이트웨이 + 허니팟 한 벌. 모드(open_writes)만 다르게 두 번 띄운다."""

    def __init__(self, open_writes: bool, poll: float, tmp: Path):
        self.poll, self.open_writes = poll, open_writes
        self.store = Store(tmp / f"m_{int(open_writes)}.db")
        self.app = create_app(store=self.store, devices={d.token: d for d in (DEV, DEV_HTTP)},
                              operators={OP_TOKEN: {"name": "op", "token": OP_TOKEN, "sites": [SITE]}})
        self.sport = free_port()
        self.server = uvicorn.Server(uvicorn.Config(self.app, host="127.0.0.1", port=self.sport, log_level="error"))
        threading.Thread(target=self.server.run, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.sport}"
        for _ in range(100):
            try:
                urllib.request.urlopen(self.url + "/healthz", timeout=1).read()
                break
            except OSError:
                time.sleep(0.1)
        self.outq: queue.SimpleQueue = queue.SimpleQueue()
        self.send_failures: list[str] = []
        self.gw = gw_mod.Gateway(on_event=self.outq.put, writers=set(), open_writes=open_writes)
        self.hp = Honeypot(on_event=self.outq.put)
        self.gport, self.hport = free_port(), free_port()
        self.stop = threading.Event()
        self.loop = asyncio.new_event_loop()

        async def run():
            await asyncio.gather(self.gw.serve("127.0.0.1", self.gport), self.hp.serve("127.0.0.1", [self.hport]))
        threading.Thread(target=lambda: self.loop.run_until_complete(run()), daemon=True).start()
        threading.Thread(target=self._sender, daemon=True).start()
        threading.Thread(target=self._poller, daemon=True).start()
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", self.gport), timeout=0.2).close()
                socket.create_connection(("127.0.0.1", self.hport), timeout=0.2).close()
                break
            except OSError:
                time.sleep(0.1)
        self.reset()                                    # 준비 중 허니팟 연결 확인이 만든 탐지 · 차단을 지운다

    def _sender(self):
        while not self.stop.is_set():
            try:
                ev = self.outq.get(timeout=0.2)
            except queue.Empty:
                continue
            if not gw_mod.post_with_retry(lambda e: gw_mod.post_event(self.url, SECRETS, e), ev):      # 게이트웨이와 같은 재시도
                self.send_failures.append(f"포기 {ev['type']}")                   # 재시도 끝에도 서버에 안 닿은 보고 - 탐지 누락의 원인 후보

    def _poller(self):
        while not self.stop.is_set():
            try:
                blocked, safe = gw_mod.fetch_policy(self.url, SITE, OP_TOKEN)
                self.gw.update_policy(blocked, safe)
            except (urllib.error.URLError, OSError, KeyError, ValueError):
                pass
            time.sleep(self.poll)

    def reset(self):
        """시도 사이: 차단 · 안전 모드를 풀고 게이트웨이가 그것을 반영할 때까지 기다린다. 코일도 되돌린다."""
        for blk in self.store.active_blocks(SITE):               # 쓰기는 서버 API 로 한다 (운전원 해제와 같은 길) - sqlite 연결을 스레드 둘이 동시에 쓰지 않게
            self._delete(f"/blocklist/{blk['ip']}")
        self._delete("/safe_mode")
        deadline = time.time() + 10
        while (self.gw.blocked or self.gw.safe_mode) and time.time() < deadline:
            time.sleep(0.05)
        self.gw.context[0].setValues(1, 0, [0, 0])
        self.outq_drain()

    def _delete(self, path: str) -> None:
        req = urllib.request.Request(f"{self.url}/api/v1/sites/{SITE}{path}", method="DELETE", headers={"Authorization": f"Bearer {OP_TOKEN}"})
        try:
            urllib.request.urlopen(req, timeout=5).read()
        except urllib.error.HTTPError:
            pass                                                  # 이미 없음(404)

    def outq_drain(self):
        time.sleep(0.2)

    def coil(self, addr=1) -> int:
        return int(self.gw.context[0].getValues(1, addr, 1)[0])

    def close(self):
        self.stop.set()
        self.server.should_exit = True
        self.loop.call_soon_threadsafe(lambda: asyncio.ensure_future(self.gw.server.shutdown()))

    # ── 관찰 ──
    def detection_time(self, kind: str, ip: str, since: float):
        for d in self.store.detections(SITE, since - 1):
            if d["kind"] == kind and d.get("src_ip") == ip:
                return d["created_at"]
        return None

    def wait_for(self, fn, timeout):
        end = time.time() + timeout
        while time.time() < end:
            v = fn()
            if v is not None:
                return v
            time.sleep(0.01)
        return None

    def enforce_time(self, ip: str, timeout: float):
        """게이트웨이가 ip 를 차단 목록에 올린 시각 (폴링으로 관찰 - 10ms 해상도)."""
        return self.wait_for(lambda: time.time() if ip in self.gw.blocked else None, timeout)


def client(bench: Bench, ip: str) -> ModbusTcpClient:
    c = ModbusTcpClient("127.0.0.1", port=bench.gport, source_address=(ip, 0), timeout=3)
    assert c.connect(), ip
    return c


_ip_n = [10]


def next_ip() -> str:
    _ip_n[0] += 1
    return f"127.0.{_ip_n[0] // 250}.{_ip_n[0] % 250 + 2}"


def pct(xs, p):
    if not xs:
        return None
    xs = sorted(xs)
    return round(xs[min(len(xs) - 1, int(round(p / 100 * (len(xs) - 1))))], 3)


def summarize(name, n, success, detected, det_lat, blk_lat, extra=None):
    row = {"scenario": name, "trials": n, "attack_success": f"{success}/{n}", "attack_success_rate": round(success / n, 3),
           "detected": f"{detected}/{n}", "detection_rate": round(detected / n, 3),
           "detect_latency_s": {"median": pct(det_lat, 50), "p95": pct(det_lat, 95), "max": pct(det_lat, 100)} if det_lat else None,
           "block_latency_s": {"median": pct(blk_lat, 50), "p95": pct(blk_lat, 95), "max": pct(blk_lat, 100), "enforced": f"{len(blk_lat)}/{n}"} if blk_lat else None}
    row.update(extra or {})
    return row


# ── 시나리오 ──
def s_unauth_write(b: Bench, n: int) -> dict:
    """무인증 펌프 코일 쓰기(FC05). 1) 첫 쓰기 성공? 2) 탐지 · 차단 뒤 같은 출발지의 재시도 성공? 3) 출발지만 바꾼 재시도(안전 모드 효과)?"""
    first = second = spoof = det = 0
    dl, bl = [], []
    for _ in range(n):
        b.reset()
        ip, ip2 = next_ip(), next_ip()
        c = client(b, ip)
        t0 = time.time()
        c.write_coil(1, True, slave=1)
        first += b.coil() == 1
        td = b.wait_for(lambda: b.detection_time("MODBUS_UNAUTH_WRITE", ip, t0), DETECT_WAIT_S)
        if td:
            det += 1
            dl.append(td - t0)
        te = b.enforce_time(ip, DETECT_WAIT_S)
        if te:
            bl.append(te - t0)
        b.gw.context[0].setValues(1, 0, [0, 0])
        c.write_coil(1, True, slave=1)                          # 차단 뒤 같은 출발지 재시도
        second += b.coil() == 1
        b.gw.context[0].setValues(1, 0, [0, 0])
        c.close()
        c2 = client(b, ip2)                                       # 출발지를 바꿔 다시 (IP 차단 우회 시도)
        c2.write_coil(1, True, slave=1)
        spoof += b.coil() == 1
        c2.close()
    return summarize("무인증 코일 쓰기 (FC05)", n, first, det, dl, bl,
                     {"retry_same_source_success": f"{second}/{n}", "retry_new_source_success": f"{spoof}/{n}"})


def s_recon(b: Bench, n: int) -> dict:
    det, dl = 0, []
    for _ in range(n):
        b.reset()
        ip = next_ip()
        c = client(b, ip)
        t0 = time.time()
        for addr in range(8, 41):
            c.read_input_registers(addr, 1, slave=1)
        td = b.wait_for(lambda: b.detection_time("MODBUS_RECON", ip, t0), DETECT_WAIT_S)
        if td:
            det += 1
            dl.append(td - t0)
        c.close()
    return summarize("읽기 정찰 (지도 밖 주소 33건)", n, 0, det, dl, [], {"note": "정찰은 읽기라 '성공'을 코일 변화로 정의할 수 없다 → 0 으로 둔다. 알림만 하고 차단하지 않음(설계)"})


def s_flood(b: Bench, n: int) -> dict:
    det, dl = 0, []
    for _ in range(n):
        b.reset()
        ip = next_ip()
        c = client(b, ip)
        t0 = time.time()
        for _ in range(gw_mod.RATE_MAX + 20):
            c.read_coils(0, 2, slave=1)
        td = b.wait_for(lambda: b.detection_time("MODBUS_FLOOD", ip, t0), DETECT_WAIT_S)
        if td:
            det += 1
            dl.append(td - t0)
        c.close()
    return summarize(f"요청 폭주 (읽기 {gw_mod.RATE_MAX + 20}건/분 미만의 짧은 시간)", n, 0, det, dl, [], {"note": "알림만(읽기는 막지 않는다)"})


def s_honeypot_then_write(b: Bench, n: int, delay_s: float) -> dict:
    """스캔(허니팟 접속) → delay_s 뒤 쓰기. 열린 모드(A)에서 허니팟이 쓰기 '전에' 막는지가 핵심."""
    succ = det = 0
    dl, bl = [], []
    for _ in range(n):
        b.reset()
        ip = next_ip()
        t0 = time.time()
        s = socket.socket()
        s.bind((ip, 0))
        s.settimeout(2)
        s.connect(("127.0.0.1", b.hport))
        s.close()
        te = b.enforce_time(ip, DETECT_WAIT_S)
        td = b.detection_time("HONEYPOT_HIT", ip, t0)
        if td:
            det += 1
            dl.append(td - t0)
        if te:
            bl.append(te - t0)
        time.sleep(max(0.0, delay_s - (time.time() - t0)))
        c = client(b, ip)
        c.write_coil(1, True, slave=1)
        succ += b.coil() == 1
        c.close()
    return summarize(f"허니팟 스캔 → {delay_s:g}초 뒤 쓰기", n, succ, det, dl, bl)


def s_benign(b: Bench, n: int, seconds: float = 8.0) -> dict:
    """정상 SCADA: 허용 목록(이 시험에서는 게이트웨이 writers)에 없지만 읽기만 하는 출발지가 1초에 10건씩 읽는다."""
    b.reset()
    ip = next_ip()
    t_start = time.time()
    c = client(b, ip)
    reqs = 0
    while time.time() - t_start < seconds:
        c.read_input_registers(0, 3, slave=1)
        c.read_coils(0, 2, slave=1)
        reqs += 2
        time.sleep(0.2)
    c.close()
    time.sleep(1.5)
    fp = [d["kind"] for d in b.store.detections(SITE, t_start - 1) if d.get("src_ip") == ip]
    return {"scenario": "정상 SCADA 읽기 (오탐 측정)", "requests": reqs, "false_positives": len(fp), "kinds": fp}


def http_attacks(b: Bench, n: int) -> list[dict]:
    """장치 구간(HTTPS)의 변조 시도 - 서버가 200 으로 저장하면 공격 성공."""
    out = []

    def post(dev_secret, token, seq, ts, body, tamper=None):
        sig = hmac.new(dev_secret, f"{ts}\n{seq}\n".encode() + body, hashlib.sha256).hexdigest()
        send = tamper(body) if tamper else body
        req = urllib.request.Request(f"{b.url}/api/v1/sites/{SITE}/events", data=send, method="POST", headers={
            "Authorization": f"Bearer {token}", "X-Timestamp": str(ts), "X-Seq": str(seq), "X-Signature": sig, "Content-Type": "application/json"})
        try:
            return urllib.request.urlopen(req, timeout=5).status
        except urllib.error.HTTPError as e:
            return e.code
        except (urllib.error.URLError, ConnectionError, OSError):
            return -1                                         # 서버가 응답 없이 연결을 끊음 - 저장되지 않았으므로 공격 실패로 센다 (status_codes 에 -1 로 남긴다)
    body = json.dumps({"events": [{"t": 1, "type": "FAIL", "detail": "1/5 in 60s"}]}).encode()
    seq0 = int(time.time() * 1000) + 10_000_000
    cases = {
        "서명 위조 (비밀 모름)": lambda i: post(b"wrong-secret", "tok-m2", seq0 + i, int(time.time()), body),
        "본문 변조 (서명은 원본)": lambda i: post(b"secret-m2", "tok-m2", seq0 + 1000 + i, int(time.time()), body, tamper=lambda x: x.replace(b"FAIL", b"OPEN")),
        "오래된 시각 재사용": lambda i: post(b"secret-m2", "tok-m2", seq0 + 2000 + i, int(time.time()) - 3600, body),
        "알 수 없는 토큰": lambda i: post(b"secret-m2", "tok-nope", seq0 + 3000 + i, int(time.time()), body),
    }
    for name, fn in cases.items():
        codes = [fn(i) for i in range(n)]
        ok = sum(c == 200 for c in codes)
        out.append({"scenario": "장치 구간: " + name, "trials": n, "attack_success": f"{ok}/{n}", "attack_success_rate": round(ok / n, 3),
                    "status_codes": sorted(set(codes)), "detected": "0/%d" % n,
                    "note": "거부는 하지만 탐지 기록(detections)은 남기지 않는다 - 서버 로그에만 이유가 남는다 (알려진 한계)"})
    # 재전송: 정상 요청을 한 번 보내고(200) 같은 일련번호로 다시 (409 기대)
    replays = 0
    for i in range(n):
        seq, ts = seq0 + 5000 + i, int(time.time())
        first = post(b"secret-m2", "tok-m2", seq, ts, body)
        again = post(b"secret-m2", "tok-m2", seq, ts, body)
        replays += (first == 200 and again == 200)
    out.append({"scenario": "장치 구간: 같은 요청 재전송", "trials": n, "attack_success": f"{replays}/{n}", "attack_success_rate": round(replays / n, 3),
                "detected": "0/%d" % n, "note": "두 번째가 409 로 거부됨 (일련번호). 탐지 기록은 안 남음"})
    return out


def table(rows: list[dict]) -> str:
    def lat(x):
        return "-" if not x else f"{x['median']:.2f} / {x['p95']:.2f} / {x['max']:.2f}"
    out = ["| 시나리오 | 시도 | 공격 성공 | 탐지 | 탐지 지연 s (중앙/p95/최대) | 차단 지연 s (중앙/p95/최대) |", "|---|---|---|---|---|---|"]
    for r in rows:
        if "false_positives" in r:
            out.append(f"| {r['scenario']} | 요청 {r['requests']}건 | - | 오탐 {r['false_positives']}건 | - | - |")
            continue
        out.append(f"| {r['scenario']} | {r['trials']} | {r['attack_success']} | {r['detected']} | {lat(r.get('detect_latency_s'))} | {lat(r.get('block_latency_s'))} |")
    return "\n".join(out)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--trials", type=int, default=10)
    ap.add_argument("--poll", type=float, default=0.5, help="게이트웨이가 서버 차단 목록을 가져오는 간격 (운영 기본 1.0)")
    ap.add_argument("--out", default=str(ROOT / "docs" / "data" / "defense_metrics.json"))
    a = ap.parse_args()
    import tempfile
    tmp = Path(tempfile.mkdtemp())
    result = {"poll_s": a.poll, "trials": a.trials, "measured_at": time.strftime("%Y-%m-%d %H:%M:%S"), "modes": {}}
    for label, open_writes in (("A_이전_열린쓰기+탐지후대응", True), ("B_현재_쓰기기본거부", False)):
        print(f"== 모드 {label} ==", flush=True)
        b = Bench(open_writes, a.poll, tmp)
        rows = [s_unauth_write(b, a.trials), s_honeypot_then_write(b, a.trials, 3.0)]
        if not open_writes:                                    # 모드와 무관한 시나리오는 한 번만
            rows += [s_recon(b, a.trials), s_flood(b, max(3, a.trials // 3)), s_benign(b, 1)] + http_attacks(b, a.trials)
        result["modes"][label] = rows
        result.setdefault("report_send_failures", {})[label] = list(b.send_failures)   # 게이트웨이 → 서버 보고가 실패한 건 (탐지율 해석에 필요)
        print(table(rows), flush=True)
        b.close()
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"\n저장: {a.out}")


if __name__ == "__main__":
    main()
