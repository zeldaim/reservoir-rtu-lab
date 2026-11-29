#!/bin/sh
# 같은 에이전트를 N 번 반복 실행해서 행동의 분산을 본다 (docker 네트워크 안에서 실행)
for i in $(seq 2 ${1:-8}); do
  python -u agent.py --target http://target:8000 --out logs/run$i.jsonl --max-steps 30 > logs/run$i.txt 2>&1
done
