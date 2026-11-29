"""에이전트 로그(logs · logs_spec · logs_token)에서 행동 파라미터를 뽑아 agent_profile.json 으로 저장한다.
traffic-persona-lab 의 에이전트 페르소나가 이 파일을 읽는다 (두 레포를 코드로 묶지 않고 JSON 만 넘긴다).
뽑는 것: 응답 후 다음 요청까지 간격의 로그정규 적합, 세션 길이, 상태코드 분포, 첫 경로 조각 빈도(사전 어휘), 인증 값 재사용 정도.
모델 · 프롬프트: qwen2.5:7b-instruct, 같은 시스템 프롬프트 - 다른 모델에는 일반화하지 않는다.
"""
import json, math, statistics as st, sys
from collections import Counter
from pathlib import Path
from urllib.parse import urlparse

rows_by_run = []
for d in ("logs", "logs_spec", "logs_token"):
    for f in sorted(Path(d).glob("run*.jsonl")):
        r = [json.loads(l) for l in f.read_text(encoding="utf-8").splitlines() if l.strip()]
        if len(r) >= 8:
            rows_by_run.append((d, r))
gaps = [x["think_ms"] / 1000 for _, r in rows_by_run for x in r if x.get("think_ms")]
logs = [math.log(g) for g in gaps if g > 0]
status = Counter(x["status"] for _, r in rows_by_run for x in r)
seg = Counter(s for _, r in rows_by_run for x in r for s in [x["path"].split("?")[0].strip("/").split("/")[0]])
auth = [x.get("auth") for _, r in rows_by_run for x in r if x.get("auth")]
n_sess = [len(r) for _, r in rows_by_run]
prof = {"source": "ml/agent logs (qwen2.5:7b-instruct 에이전트, 내 랩 서버, 44 세션)", "model_caveat": "7B 한 모델 · 한 프롬프트. 다른 모델에는 일반화하지 않는다",
        "sessions": len(rows_by_run), "requests": len(gaps) + len(rows_by_run),
        "think_time_s": {"dist": "lognormal", "mu": round(st.mean(logs), 3), "sigma": round(st.pstdev(logs), 3), "median": round(st.median(gaps), 3),
                         "p10": round(sorted(gaps)[len(gaps) // 10], 3), "p90": round(sorted(gaps)[int(len(gaps) * .9)], 3)},
        "session_length": {"min": min(n_sess), "median": st.median(n_sess), "max": max(n_sess)},
        "status_share": {str(k): round(v / sum(status.values()), 3) for k, v in sorted(status.items())},
        "first_path_segments": {k or "(root)": v for k, v in seg.most_common(25)},
        "auth_distinct_ratio": round(len(set(auth)) / len(auth), 3) if auth else None, "auth_samples": len(auth)}
Path("agent_profile.json").write_text(json.dumps(prof, ensure_ascii=False, indent=1), encoding="utf-8")
print(json.dumps({k: prof[k] for k in ("sessions", "requests", "think_time_s", "session_length", "status_share", "auth_distinct_ratio")}, ensure_ascii=False))
