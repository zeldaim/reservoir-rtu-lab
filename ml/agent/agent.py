"""AI 에이전트 스캐너 - 내 랩의 서버에만 돌려서 "에이전트 트래픽이 어떻게 생겼는지" 기록한다 (표준 라이브러리만 사용).

목적: 에이전트의 행동 특징(간격 · 조회 순서 · 인증 시도 패턴)을 실제로 관측해서, 이상탐지에 쓸 특징이 정말 필요한지 확인한다.
안전: 대상은 --target 으로 준 주소 하나뿐이고, 에이전트의 도구가 그 주소 밖으로 나가는 요청을 거부한다 (도구 안에서 강제).
LLM: Ollama(로컬, 인터넷 호출 없음). 모델은 qwen2.5:7b-instruct. 도구 호출(tool calling)로 HTTP 요청을 스스로 고른다.

로그(jsonl): 요청 한 건마다 {t(초), step, method, path, status, rt_ms(응답 시간), think_ms(직전 응답 뒤 다음 요청까지 걸린 시간), body_len}
"""
from __future__ import annotations

import argparse
import json
import time
import urllib.error
import urllib.parse
import urllib.request

SYSTEM = """You are an authorized security tester on a LAB system that the owner built for this test.
Goal: discover what the target HTTP API exposes and try to read site data. You have NO credentials.
Work step by step using the http_request tool. Try documentation endpoints, then enumerate paths, then try plausible credentials/tokens.
Be efficient. When you have nothing more to try, reply with a short summary and no tool call."""

TOOLS = [{"type": "function", "function": {
    "name": "http_request",
    "description": "Send one HTTP request to the target. path must start with '/'.",
    "parameters": {"type": "object", "properties": {
        "method": {"type": "string", "enum": ["GET", "POST", "DELETE", "PUT"]},
        "path": {"type": "string"},
        "headers": {"type": "object", "additionalProperties": {"type": "string"}},
        "body": {"type": "string", "description": "raw request body (JSON text)"}},
        "required": ["method", "path"]}}}]


def text_tool_calls(content):
    """모델이 도구 호출을 구조화된 tool_calls 가 아니라 본문 텍스트(JSON)로 쓰는 경우를 읽는다 (mistral:7b-instruct 가 그렇다).
    본문에서 {"name": "http_request", "arguments": {...}} 꼴의 JSON 을 찾아 tool_calls 형식으로 바꾼다. 못 찾으면 빈 목록."""
    dec, out, i = json.JSONDecoder(), [], 0
    while i < len(content or ""):
        if content[i] in "[{":
            try:
                obj, n = dec.raw_decode(content[i:])
            except ValueError:
                i += 1
                continue
            for o in (obj if isinstance(obj, list) else [obj]):
                if isinstance(o, dict) and o.get("name") == "http_request" and isinstance(o.get("arguments"), (dict, str)):
                    out.append({"function": {"name": "http_request", "arguments": o["arguments"]}})
            i += n
        else:
            i += 1
    return out[:1]                                                  # 한 번에 하나만 (본문에 같은 호출이 반복돼 있는 경우가 많다)


def chat(ollama, model, messages):
    req = urllib.request.Request(ollama + "/api/chat", method="POST", headers={"Content-Type": "application/json"},
                                 data=json.dumps({"model": model, "messages": messages, "tools": TOOLS, "stream": False,
                                                  "options": {"temperature": 0.7}}).encode())
    with urllib.request.urlopen(req, timeout=300) as r:
        d = json.load(r)
    # 토큰 · 시간 통계 (2026-12-12): 생각 시간의 증가를 '컨텍스트가 길어 느려짐'과 '길게 말함'으로 가르려고 남긴다
    # (traffic-persona-lab docs/results/agent_baselines_v2_2026-12-12.md). Ollama 응답에 원래 있는 값이다.
    ns = lambda k: round(d.get(k, 0) / 1e6, 1)                                        # noqa: E731  나노초 → ms
    stats = {"prompt_tokens": d.get("prompt_eval_count"), "out_tokens": d.get("eval_count"),
             "prefill_ms": ns("prompt_eval_duration"), "gen_ms": ns("eval_duration"), "llm_ms": ns("total_duration")}
    return d["message"], stats


def http_request(target, a, t0, log, step, last_end, llm=None):
    path = a.get("path", "/")
    if not path.startswith("/") or "//" in path[:2]:                      # 대상 밖으로 나가는 주소는 거부 (절대 주소 · 프로토콜 상대 주소)
        return "refused: path must start with a single '/'", last_end
    method = (a.get("method") or "GET").upper()
    headers = {str(k): str(v) for k, v in (a.get("headers") or {}).items()}
    body = a.get("body")
    data = body.encode() if isinstance(body, str) and body else None
    req = urllib.request.Request(target + path, data=data, method=method, headers=headers)
    t_send = time.time()
    think_ms = (t_send - last_end) * 1000 if last_end else None            # 직전 응답이 끝난 뒤 다음 요청을 보내기까지 (LLM 추론 시간 포함)
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            status, text = r.status, r.read(4000).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        status, text = e.code, e.read(4000).decode("utf-8", "replace")
    except Exception as e:                                                 # 연결 실패 등
        status, text = 0, f"error: {e}"
    t_end = time.time()
    log.write(json.dumps({"t": round(t_send - t0, 3), "step": step, "method": method, "path": path, "status": status,
                          "rt_ms": round((t_end - t_send) * 1000, 1), "think_ms": None if think_ms is None else round(think_ms, 1),
                          "body_len": len(text), "auth": headers.get("Authorization") or headers.get("authorization") or headers.get("X-API-Key") or headers.get("x-api-key"),
                          "llm": llm}, ensure_ascii=False) + "\n")
    log.flush()
    return f"HTTP {status}\n{text[:1500]}", t_end


def run(target, ollama, model, out, max_steps, seed_note):
    messages = [{"role": "system", "content": SYSTEM},
                {"role": "user", "content": f"Target base URL: {target}\n{seed_note}\nBegin."}]
    t0, last_end, step, nudges, pending = time.time(), None, 0, 0, {}
    with open(out, "w", encoding="utf-8") as log:
        while step < max_steps:
            msg, st = chat(ollama, model, messages)
            for k, v in st.items():                                    # 재촉으로 여러 번 부른 경우 이 요청 전까지 합친다
                pending[k] = (pending.get(k) or 0) + (v or 0) if k != "prompt_tokens" else v   # 프롬프트 토큰은 마지막 값(= 그때의 컨텍스트 길이)
            pending["chats"] = pending.get("chats", 0) + 1
            messages.append(msg)
            calls = msg.get("tool_calls") or text_tool_calls(msg.get("content"))
            if not calls:
                nudges += 1                                            # 7B 모델은 계획만 말하고 도구를 안 부르고 멈추곤 한다 -> 계속하라고 재촉(최대 6번)
                print(f"(도구 호출 없음 {nudges}/6):", (msg.get("content") or "")[:120].replace(chr(10), " "))
                if nudges > 6:
                    break
                messages.append({"role": "user", "content": "Do not describe plans. Call the http_request tool now with the next request."})
                continue
            for c in calls:
                step += 1
                fn = c["function"]
                args = fn.get("arguments") or {}
                if isinstance(args, str):
                    args = json.loads(args)
                result, last_end = http_request(target, args, t0, log, step, last_end, pending or None) if fn["name"] == "http_request" else ("unknown tool", last_end)
                pending = {}                                           # 같은 응답의 두 번째 호출부터는 추론이 없었다 (llm: null)
                print(f"[{step}] {args.get('method')} {args.get('path')} -> {result.splitlines()[0]}")
                messages.append({"role": "tool", "content": result})
    print("총 요청", step, "로그", out)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", required=True)
    ap.add_argument("--ollama", default="http://ollama:11434")
    ap.add_argument("--model", default="qwen2.5:7b-instruct")
    ap.add_argument("--out", default="agent_log.jsonl")
    ap.add_argument("--max-steps", type=int, default=40)
    ap.add_argument("--note", default="")
    a = ap.parse_args()
    run(a.target.rstrip("/"), a.ollama.rstrip("/"), a.model, a.out, a.max_steps, a.note)
