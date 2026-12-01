#!/usr/bin/env bash
# 매일 한 번 (문서 3.52): 로컬 LLM 켜기 → 일일 보고서 → 일요일이면 지난 7일 종합보고서 → LLM 끄기.
#   bash reports/run_daily.sh
# 보고서 위치: RTU_REPORT_DIR (기본 ~/rtu_reports). 서버 운영 근거까지 넣으려면 ~/.rtu_reports.env 에
#   RTU_SERVER_URL=http://127.0.0.1:8090  RTU_OPERATOR_TOKEN=...  RTU_SITE=site-a   (레포에 두지 않는다)
# Ollama 가 안 뜨면 규칙 기반 보고서로 그대로 나온다 (보고서가 빠지는 날이 없게).
set -u
cd "$(dirname "$0")/.."
export RTU_REPORT_DIR=${RTU_REPORT_DIR:-$HOME/rtu_reports}
ENV_FILE=${RTU_REPORT_ENV:-$HOME/.rtu_reports.env}
if [ -f "$ENV_FILE" ]; then set -a; . "$ENV_FILE"; set +a; fi
PY=${PYTHON:-python}

echo "== $(date '+%F %T') 시작 · 보고서 $RTU_REPORT_DIR"
docker compose -f reports/ollama.compose.yml up -d >/dev/null 2>&1 || echo "Ollama 를 못 띄움 - 규칙 기반으로 계속"
for _ in $(seq 1 60); do curl -sf http://127.0.0.1:11434/api/tags >/dev/null && break; sleep 2; done

$PY reports/daily.py
if [ "$(date +%u)" = 7 ]; then
  $PY reports/comprehensive.py --from "$(date -d '6 days ago' +%F)"
fi
$PY reports/dashboard.py                        # $RTU_REPORT_DIR/index.html - 더블클릭으로 연다

docker compose -f reports/ollama.compose.yml stop >/dev/null 2>&1    # GPU · 메모리를 하루 종일 잡고 있지 않게
echo "== $(date '+%F %T') 끝"
