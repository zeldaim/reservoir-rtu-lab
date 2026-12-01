#!/usr/bin/env bash
# 매일 한 번 (문서 3.52): 로컬 LLM 켜기 → 일일 보고서 → 일요일이면 지난 7일 종합보고서 → LLM 끄기.
#   bash reports/run_daily.sh
# 보고서 위치: RTU_REPORT_DIR (기본 ~/rtu_reports, 이 PC 에서는 별도 공개 레포 D:/rtu-reports = github.com/zeldaim/rtu-reports). RTU_REPORT_COMMIT=1 이면 그 폴더가 속한 레포에 커밋 · push. 서버 운영 근거까지 넣으려면 ~/.rtu_reports.env 에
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

# 대시보드 캡처 (rtu-shot 이미지가 있을 때만 - 만들기: docker build -t rtu-shot:1.49.1 reports/shot). 네트워크 없이 로컬 파일만 찍는다
TODAY=$(date +%F)
if docker image inspect rtu-shot:1.49.1 >/dev/null 2>&1; then
  mkdir -p "$RTU_REPORT_DIR/screenshots"
  W=$(cd "$RTU_REPORT_DIR" && (pwd -W 2>/dev/null || pwd))
  MSYS_NO_PATHCONV=1 docker run --rm --network none --memory 1g --shm-size=512m -v "$W:/r" rtu-shot:1.49.1 /r/index.html "/r/screenshots/$TODAY.png" >/dev/null \
    && cp "$RTU_REPORT_DIR/screenshots/$TODAY.png" "$RTU_REPORT_DIR/screenshots/latest.png" && echo "캡처: screenshots/$TODAY.png"
fi

# 레포에 커밋 · push (RTU_REPORT_COMMIT=1 일 때만). 안전장치:
#   - 보고서 폴더만 커밋한다 (그 시각에 작업 중이던 다른 파일은 섞지 않는다 - pathspec 커밋)
#   - main 브랜치일 때만 (다른 브랜치에서 작업 중이면 그날은 건너뛰고 로그만)
#   - 실행마다 새 커밋 → 같은 날 다시 돌려 파일이 덮어써져도 이전 버전은 git 이력에 남는다
if [ "${RTU_REPORT_COMMIT:-0}" = 1 ]; then
  REPO=$(git -C "$RTU_REPORT_DIR" rev-parse --show-toplevel 2>/dev/null)
  BR=$(git -C "$REPO" rev-parse --abbrev-ref HEAD 2>/dev/null)
  REL=$(cd "$RTU_REPORT_DIR" && git rev-parse --show-prefix)
  REL=${REL:-.}                                   # 보고서 폴더가 레포 최상위면 빈 문자열 - git 은 빈 pathspec 을 거부한다 (2026-12-02 실측)
  if [ -z "$REPO" ] || [ "$BR" != main ]; then
    echo "커밋 건너뜀: 레포가 아니거나 main 이 아님 (현재 ${BR:-없음})"
  else
    ST=$(python -c "import json,sys;r=json.load(open(sys.argv[1],encoding='utf-8'));print(r['status'],r['engine'])" "$RTU_REPORT_DIR/daily/$TODAY/report.json" 2>/dev/null)
    git -C "$REPO" add -- "$REL"
    if git -C "$REPO" diff --cached --quiet -- "$REL"; then
      echo "바뀐 보고서 없음"
    else
      if git -C "$REPO" commit -q -m "report: $TODAY $(date +%H:%M) ($ST)" -- "$REL"; then
        echo "커밋: $(git -C "$REPO" log -1 --format=%h)"
        # 커밋이 됐을 때만 push (예전엔 커밋이 실패해도 'push 완료'를 찍었다). 실패하면 커밋은 남고 다음 실행의 push 가 함께 올린다
        if git -C "$REPO" push -q 2>/dev/null || { git -C "$REPO" pull -q --rebase --autostash && git -C "$REPO" push -q; }; then
          echo "push 완료"
        else
          echo "push 실패 - 커밋은 로컬에 남음, 다음 실행 때 함께 올라간다"
        fi
      else
        echo "커밋 실패"
      fi
    fi
  fi
fi

docker compose -f reports/ollama.compose.yml stop >/dev/null 2>&1    # GPU · 메모리를 하루 종일 잡고 있지 않게
echo "== $(date '+%F %T') 끝"
