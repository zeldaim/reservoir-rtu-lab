#!/bin/sh
# 모델이 Ollama 에 내려받아지면 그 모델로 3 시나리오를 N번씩 돌린다 (다운로드 중에도 먼저 끝난 모델부터 시작). 사용: sh wait_and_run.sh <N>
N="${1:-6}"
have() { python - "$1" <<'P'
import json, sys, urllib.request
tags = json.load(urllib.request.urlopen("http://ollama:11434/api/tags"))["models"]
sys.exit(0 if any(m["name"] == sys.argv[1] for m in tags) else 1)
P
}
for pair in "llama3.1:8b llama31" "mistral:7b-instruct mistral7b"; do
  set -- $pair
  until have "$1"; do sleep 30; done
  sh run_models.sh "$1" "$2" "$N"
done
