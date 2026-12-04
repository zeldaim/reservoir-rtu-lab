"""실제 Wazuh 매니저(Docker)가 서버 탐지 로그 파일을 수집해 알럿을 만드는지 확인한다 (localfile 수집).
서버 코드(Store.add_detection)가 쓴 로그 16줄 + wazuh/samples 25줄을 넣고, alerts.json 의 우리 룰(100100~) 알럿을 대조한다.
사용: python tools/wazuh_collect.py   (Docker 필요, 이미지가 이미 있으면 받지 않는다 - 환경변수 WAZUH_IMAGE 로 바꿀 수 있음)
한계: 에이전트 -> 매니저 전송이 아니라 매니저 컨테이너 안의 localfile 수집이다. 룰과 로그가 같은 카탈로그에서 나와 순환이다 (wazuh_e2e.py 가 실제 HTTP 경로로 보강).
"""
import collections
import json
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from wazuh_manager import ROOT, collect  # noqa: E402

sys.path.insert(0, str(ROOT / "server"))


def main() -> int:
    from app.store import Store
    tmp = Path(tempfile.mkdtemp())
    os.environ["DETECTION_LOG"] = str(tmp / "real.json")
    store = Store(tmp / "t.db")
    cat = json.loads((ROOT / "rules" / "catalog.json").read_text(encoding="utf8"))
    for r in cat["rules"]:
        store.add_detection("site-a", {"kind": r["kind"], "window": "w", "detail": "real-run", "src_ip": "10.0.0.9"}, 0)
    real = (tmp / "real.json").read_text(encoding="utf8")
    n_real = len(real.splitlines())
    samples = [json.loads(l) for l in (ROOT / "wazuh/samples/rtu_samples.jsonl").read_text(encoding="utf8").splitlines()]
    synth = "".join(json.dumps(s["log"], separators=(",", ":")) + "\n" for s in samples)

    alerts, conf = collect({"real.json": real, "synth.json": synth})

    real_al = [a for a in alerts if a.get("data", {}).get("detail") == "real-run"]
    other = [a for a in alerts if a not in real_al]
    c = collections.Counter(a["data"]["kind"] for a in real_al)
    ok_real = len(real_al) == n_real and len(c) == n_real and all(v == 1 for v in c.values())
    ok_synth = sorted(int(a["rule"]["id"]) for a in other) == sorted(s["expect_rule"] for s in samples)
    print(f"localfile 설정 {conf}곳 | 서버 코드가 쓴 로그 {n_real}줄 -> 알럿 {len(real_al)}개 (종류별 1개: {ok_real}) | "
          f"합성 샘플 {len(samples)}줄 -> 알럿 {len(other)}개 (룰 번호 일치: {ok_synth})")
    return 0 if conf == "1" and ok_real and ok_synth else 1


if __name__ == "__main__":
    sys.exit(main())
