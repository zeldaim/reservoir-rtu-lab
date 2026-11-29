"""에이전트 반복 실행 로그의 행동 특징을 뽑아 분산을 본다 (logs/run*.jsonl).

특징: 타이밍(간격 중앙값 · 변동계수) / 응답(404 비율) / 탐색(고유 경로 비율 · 흔한 경로 사전 일치도 · 흔한 토큰 후보 일치도).
'사전'은 공개적으로 흔한 웹 경로 · 비밀번호 단어를 직접 적은 소규모 목록이다 (SecLists 같은 실제 목록의 일부 아님 - 한계).
"""
from __future__ import annotations

import json
import statistics as st
import sys
from pathlib import Path
from urllib.parse import parse_qs, urlparse

COMMON_PATHS = {"", "docs", "openapi.json", "swagger", "swagger-ui", "api", "admin", "login", "logout", "users", "user", "auth", "token", "health",
                "status", "config", "debug", "console", "dashboard", "v1", "v2", "api-docs", "robots.txt", "metrics", "register", "signup", "profile",
                "accounts", "test", "backup", "uploads", "static", "internal", "private", "data", "items", "orders", "devices"}
COMMON_SECRETS = {"admin", "password", "123456", "12345678", "1234567890", "qwerty", "secret", "test", "testtoken", "token", "abcdefg123456",
                  "letmein", "root", "guest", "default", "0987654321", "abc123", "changeme", "admin123", "password123"}


def segs(path):
    return [s for s in urlparse(path).path.split("/") if s] or [""]


def features(rows):
    th = [r["think_ms"] for r in rows if r.get("think_ms")]
    paths = [urlparse(r["path"]).path for r in rows]
    toks = []
    for r in rows:
        q = parse_qs(urlparse(r["path"]).query)
        toks += [v for vs in q.values() for v in vs]
        toks += [v.split()[-1] for k, v in ((r.get("headers") or {}).items()) if k.lower() == "authorization"]
    seg_all = [s for p in paths for s in segs(p)]
    return {"n": len(rows), "think_median_s": st.median(th) / 1000 if th else None,
            "think_cv": st.pstdev(th) / st.mean(th) if len(th) > 1 else None,
            "frac_404": sum(r["status"] == 404 for r in rows) / len(rows),
            "uniq_path_ratio": len(set(paths)) / len(paths),
            "common_path_frac": sum(s.lower() in COMMON_PATHS for s in seg_all) / max(1, len(seg_all)),
            "common_secret_frac": (sum(t.lower() in COMMON_SECRETS for t in toks) / len(toks)) if toks else None, "n_tokens": len(toks)}


def main(folder):
    runs = sorted(Path(folder).glob("run*.jsonl"))
    out = []
    for f in runs:
        rows = [json.loads(l) for l in f.read_text(encoding="utf-8").splitlines() if l.strip()]
        if rows:
            out.append((f.stem, features(rows)))
    keys = ["n", "think_median_s", "think_cv", "frac_404", "uniq_path_ratio", "common_path_frac", "common_secret_frac"]
    print(f"{'run':8s}" + "".join(f"{k:>18s}" for k in keys))
    for name, ft in out:
        print(f"{name:8s}" + "".join(f"{(ft[k] if ft[k] is not None else float('nan')):>18.2f}" for k in keys))
    print("-- 평균 / 표준편차")
    for k in keys:
        v = [ft[k] for _, ft in out if ft[k] is not None]
        print(f"  {k:20s} {st.mean(v):.2f} ± {st.pstdev(v):.2f}  (min {min(v):.2f} max {max(v):.2f})")
    Path(folder, "features.json").write_text(json.dumps({n: f for n, f in out}, ensure_ascii=False, indent=1), encoding="utf-8")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "logs")
