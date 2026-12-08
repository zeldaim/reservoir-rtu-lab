"""시나리오 증거 묶음 · 통합 사고 타임라인 (2026-12-08 2차 고도화).

시나리오마다 다음 7가지를 한 파일(docs/data/evidence/<ID>.json)로 남긴다:
  1 공격 전 정상 상태        before   - SCADA 화면 값(수위 · 유량 · 상태 비트) + RTU 현장 읽기
  2 공격 실행 시각 · 입력값  inputs   - 누가(컨테이너) 무엇을(명령 · 값) 언제
  3 PCAP 원본 · 감사 로그    pcap     - 라우터 센서 캡처에서 그 구간만 잘라 <ID>.pcap (sha256 · 프레임 수), sensor_log · rtu_reports
  4 탐지 규칙 ID             rules    - 카탈로그 RTU-xxx · Wazuh 룰 번호
  5 탐지 시각 · 근거         detections
  6 차단 · 안전 전환 결과    responses + checks
  7 복구 시각 · 정상화 확인  recovery
그리고 모든 시나리오의 사건을 시각 순서로 합친 타임라인(timeline.md / timeline.json)을 만든다 -
네트워크 센서 · 물리 모델 · 서버 탐지 · 자동 대응 · RTU 보고 · 운전원 조치가 한 줄 시간축에 놓인다.

시각은 모두 호스트 시계(유닉스 초). 컨테이너는 같은 커널 시계를 쓰므로 서로 비교할 수 있다(도커 데스크톱 한 대).
"""
from __future__ import annotations

import hashlib
import json
import re
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "docs" / "data" / "evidence"
PCAP_MAX_FRAMES = 3000                                   # 한 시나리오 캡처 상한 (레포 크기)

_SLICE = (
    "import struct,sys,binascii\n"
    "t0,t1=float(sys.argv[1]),float(sys.argv[2])\n"
    "b=open('/var/log/ot-ids/modbus.pcap','rb').read();o=bytearray(b[:24]);i=24;n=0\n"
    "while i+16<=len(b):\n"
    " s,us,cl,_=struct.unpack('<IIII',b[i:i+16]);t=s+us/1e6\n"
    " if t0<=t<=t1 and n<int(sys.argv[3]):\n"
    "  o+=b[i:i+16+cl];n+=1\n"
    " i+=16+cl\n"
    "sys.stdout.write(binascii.hexlify(bytes(o)).decode())\n"
)


def _wazuh_ids() -> dict[str, str]:
    """Wazuh 룰 파일에서 kind / type -> 룰 번호."""
    xml = (ROOT / "wazuh" / "rules" / "rtu_rules.xml").read_text(encoding="utf-8")
    out = {}
    for rid, body in re.findall(r'<rule id="(\d+)"[^>]*>(.*?)</rule>', xml, re.S):
        m = re.search(r'<field name="(?:kind|type)" type="pcre2">\(\?-i\)\^(\w+)\$</field>', body)
        if m:
            out[m.group(1)] = rid
    return out


def _catalog_ids() -> dict[str, str]:
    c = json.loads((ROOT / "rules" / "catalog.json").read_text(encoding="utf-8"))
    return {r["kind"]: r["id"] for r in c["rules"]}


class Recorder:
    def __init__(self, sh, api, hmi, rtu_read, site: str):
        self.sh, self.api, self.hmi, self.rtu_read, self.site = sh, api, hmi, rtu_read, site
        self.cat, self.wz = _catalog_ids(), _wazuh_ids()
        self.done: list[dict] = []
        OUT.mkdir(parents=True, exist_ok=True)

    # ── 시나리오 안에서 부른다 ──
    def begin(self, sid: str, name: str) -> dict:
        s = self.hmi().get("scada") or {}
        before = {k: s.get(k) for k in ("level", "q_in", "q_out", "valve", "pump", "manual", "suspect", "rtu_safe", "setpoints") if k in s}
        return {"id": sid, "name": name, "t0": time.time(), "before": before, "rtu_local_before": self.rtu_read(),
                "inputs": [], "marks": []}

    def input(self, ctx: dict, actor: str, action: str, **kw) -> None:
        ctx["inputs"].append({"t": time.time(), "actor": actor, "action": action, **kw})

    def mark(self, ctx: dict, what: str, **kw) -> None:
        """운전원 조치 · 복구 확인 같은 사람 쪽 사건."""
        ctx["marks"].append({"t": time.time(), "what": what, **kw})

    def end(self, ctx: dict, passed: bool, recovered_at: float | None, checks: dict) -> dict:
        t0, t1 = ctx["t0"], time.time()
        dets = [d for d in self.api(f"/api/v1/sites/{self.site}/detections?minutes=10").get("detections", [])
                if t0 <= d.get("created_at", 0) <= t1]
        resps = [r for r in self.api(f"/api/v1/sites/{self.site}/responses?minutes=10").get("responses", [])
                 if t0 <= r.get("created_at", 0) <= t1]
        evs = [e for e in self.api(f"/api/v1/sites/{self.site}/events?minutes=10").get("events", [])
               if t0 <= e.get("received_at", 0) <= t1]
        rtu_reports = [e for e in evs if not str(e.get("device_id", "")).startswith("ids")]
        sensor = self._sensor_log(t0, t1)
        pcap = self._pcap(ctx["id"], t0 - 1, t1)
        kinds = sorted({d["kind"] for d in dets})
        types = sorted({e["type"] for e in sensor})
        rec = {
            "id": ctx["id"], "name": ctx["name"], "passed": bool(passed),
            "attack_start": t0, "end": t1,
            "before": ctx["before"], "rtu_local_before": ctx["rtu_local_before"],
            "inputs": ctx["inputs"],
            "rules": [{"kind": k, "catalog": self.cat.get(k), "wazuh": self.wz.get(k)} for k in kinds]
                     + [{"sensor_type": t, "wazuh": self.wz.get(t)} for t in types],
            "detections": [{"t": d["created_at"], "after_s": round(d["created_at"] - t0, 2), "kind": d["kind"],
                            "rule": self.cat.get(d["kind"]), "detail": d.get("detail")} for d in dets],
            "responses": [{"t": r["created_at"], "after_s": round(r["created_at"] - t0, 2), "action": r["action"],
                           "target": r["target"], "detail": r["detail"]} for r in resps],
            "sensor_log": [{"t": e["ts"], "type": e["type"], "detail": e["detail"]} for e in sensor],
            "rtu_reports": [{"t": e["received_at"], "type": e["type"], "detail": e["detail"]} for e in rtu_reports
                            if e["type"] not in ("STATE",)],
            "pcap": pcap,
            "operator": ctx["marks"],
            "recovery": {"recovered_at": recovered_at, "after_s": round(recovered_at - t0, 2) if recovered_at else None, **checks},
        }
        (OUT / f"{ctx['id']}.json").write_text(json.dumps(rec, ensure_ascii=False, indent=1), encoding="utf-8")
        self.done.append(rec)
        return rec

    # ── 수집 ──
    def _sensor_log(self, t0: float, t1: float) -> list[dict]:
        out = self.sh(["docker", "exec", "otlab-router-1", "sh", "-c", "tail -n 2000 /var/log/ot-ids/events.json"]).stdout
        rows = []
        for line in out.splitlines():
            try:
                e = json.loads(line)
            except ValueError:
                continue
            if t0 <= e.get("ts", 0) <= t1:
                rows.append(e)
        return rows

    def _pcap(self, sid: str, t0: float, t1: float) -> dict:
        r = self.sh(["docker", "exec", "otlab-router-1", "python", "-c", _SLICE, str(t0), str(t1), str(PCAP_MAX_FRAMES)], timeout=60)
        try:
            data = bytes.fromhex(r.stdout.strip())
        except ValueError:
            return {"file": None, "error": (r.stderr or "")[-200:]}
        frames, i = 0, 24
        while i + 16 <= len(data):
            frames += 1
            i += 16 + int.from_bytes(data[i + 8:i + 12], "little")
        p = OUT / f"{sid}.pcap"
        p.write_bytes(data)
        return {"file": f"docs/data/evidence/{sid}.pcap", "frames": frames, "bytes": len(data),
                "sha256": hashlib.sha256(data).hexdigest(), "window": [round(t0, 3), round(t1, 3)]}

    # ── 통합 타임라인 ──
    def timeline(self) -> Path:
        rows = []
        for rec in self.done:
            sid = rec["id"]
            rows.append((rec["attack_start"], sid, "시작", rec["name"]))
            for x in rec["inputs"]:
                rows.append((x["t"], sid, "입력", f"{x['actor']}: {x['action']} " + " ".join(f"{k}={v}" for k, v in x.items() if k not in ("t", "actor", "action"))))
            for x in rec["sensor_log"]:
                rows.append((x["t"], sid, "네트워크 센서", f"{x['type']} {x['detail']}"))
            for x in rec["rtu_reports"]:
                rows.append((x["t"], sid, "RTU 보고", f"{x['type']} {x['detail']}"))
            for x in rec["detections"]:
                rows.append((x["t"], sid, "서버 탐지", f"{x['rule']} {x['kind']} - {x['detail']}"))
            for x in rec["responses"]:
                rows.append((x["t"], sid, "자동 대응", f"{x['action']} {x['target']} - {x['detail']}"))
            for x in rec["operator"]:
                rows.append((x["t"], sid, "운전원", x["what"]))
            if rec["recovery"]["recovered_at"]:
                rows.append((rec["recovery"]["recovered_at"], sid, "복구 확인", "정상화 확인"))
        rows.sort(key=lambda r: r[0])
        (OUT / "timeline.json").write_text(json.dumps([{"t": round(t, 3), "scenario": s, "source": src, "what": w} for t, s, src, w in rows],
                                                     ensure_ascii=False, indent=1), encoding="utf-8")
        lines = ["# 통합 사고 타임라인 (자동 생성)", "",
                 "`testbed/scenarios/run_scenarios.py` 가 시나리오마다 증거를 모아 시각 순서로 합친 것. 손으로 고치지 않는다.",
                 "시각은 KST, 출처: 입력(공격 · 고장 주입) · 네트워크 센서(라우터 ids.py) · RTU 보고 · 서버 탐지 · 자동 대응 · 운전원 · 복구 확인.", "",
                 "| 시각 | 시나리오 | 출처 | 내용 |", "|---|---|---|---|"]
        for t, s, src, w in rows:
            hhmmss = time.strftime("%H:%M:%S", time.gmtime(t + 9 * 3600)) + f".{int((t % 1) * 10)}"
            lines.append(f"| {hhmmss} | {s} | {src} | {str(w).replace('|', '/')[:160]} |")
        p = OUT / "timeline.md"
        p.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return p
