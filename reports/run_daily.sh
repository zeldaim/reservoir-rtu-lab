#!/usr/bin/env bash
# 매일 한 번 (문서 3.52): 로컬 LLM 켜기 → 일일 보고서 → 일요일이면 지난 7일 종합보고서 → LLM 끄기.
#   bash reports/run_daily.sh
# 보고서 위치: RTU_REPORT_DIR (기본 ~/rtu_reports, 이 PC 에서는 별도 공개 레포 D:/rtu-reports = github.com/zeldaim/rtu-reports). RTU_REPORT_COMMIT=1 이면 그 폴더가 속한 레포에 커밋 · push. 서버 운영 근거까지 넣으려면 ~/.rtu_reports.env 에
#   RTU_SERVER_URL=http://127.0.0.1:8090  RTU_OPERATOR_TOKEN=...  RTU_SITE=site-a   (레포에 두지 않는다)
#   또는 RTU_SERVER=kind - WSL 의 kind 실습 클러스터에서 토큰을 그때그때 읽어 연결한다 (아래 '서버 근거', reports/kind_server.sh)
# Ollama 가 안 뜨면 규칙 기반 보고서로 그대로 나온다 (보고서가 빠지는 날이 없게).
set -u
cd "$(dirname "$0")/.."
export RTU_REPORT_DIR=${RTU_REPORT_DIR:-$HOME/rtu_reports}
ENV_FILE=${RTU_REPORT_ENV:-$HOME/.rtu_reports.env}
if [ -f "$ENV_FILE" ]; then set -a; . "$ENV_FILE"; set +a; fi
PY=${PYTHON:-python}
# 2026-12-03~06: 예약 작업이 매일 시작만 하고 30분 제한에 걸려 죽었다(끝 줄 없음, 0xC000013A). 어느 단계인지 로그로 알 수 없었다.
# 그래서 외부 명령(docker · git push)마다 시간 제한을 두고, 단계마다 시각을 남긴다. 제한에 걸린 단계는 그 이름과 함께 기록된다.
export GIT_TERMINAL_PROMPT=0 GCM_INTERACTIVE=never        # 예약 실행에서 자격 증명 창을 띄우고 기다리지 않게
step() { echo "-- $(date +%T) $*"; }
lim() { local s=$1; shift; timeout -k 10 "$s" "$@"; local rc=$?; [ $rc = 124 ] || [ $rc = 137 ] && echo "   시간 제한 ${s}s 초과: $*"; return $rc; }

echo "== $(date '+%F %T') 시작 · 보고서 $RTU_REPORT_DIR"
# 2026-12-11~12: 재부팅 뒤 Docker Desktop 이 꺼져 있어 Ollama 가 못 떠 규칙 기반으로만 나왔다(Docker 가 지워진 게 아님).
# 엔진이 꺼져 있으면 켜고, 이 스크립트가 켠 경우에만 끝에서 다시 끈다. 단 C: 여유가 RTU_DOCKER_MIN_FREE_GB(기본 5) 미만이면
# 켜지 않는다 - Docker 가상 디스크가 C: 에 있고 여유가 없을 때 켜면 저장소가 깨졌다(2026-11-23 · 12-10 사고).
DOCKER_STARTED=
step "Docker 확인"
if ! lim 20 docker info >/dev/null 2>&1; then
  FREE_GB=$(df -Pk /c 2>/dev/null | awk 'NR==2{print int($4/1048576)}')
  if [ -n "$FREE_GB" ] && [ "$FREE_GB" -lt "${RTU_DOCKER_MIN_FREE_GB:-5}" ]; then
    echo "Docker 꺼짐 · C: 여유 ${FREE_GB}GB < ${RTU_DOCKER_MIN_FREE_GB:-5}GB - 켜지 않음"
  elif lim 240 docker desktop start --timeout 200 >/dev/null 2>&1 && lim 20 docker info >/dev/null 2>&1; then
    DOCKER_STARTED=1; echo "Docker Desktop 을 켰다 (C: 여유 ${FREE_GB:-?}GB)"
  else
    echo "Docker 를 켜지 못함"
  fi
fi
step "Ollama 켜기"
if lim 240 docker compose -f reports/ollama.compose.yml up -d >/dev/null 2>&1; then
  # 켜졌을 때만 준비를 기다린다 (못 켰는데 기다리면 4분을 버린다 - 12-07 추적에서 확인). curl 도 시간 제한
  for _ in $(seq 1 60); do curl -sf --connect-timeout 2 -m 5 http://127.0.0.1:11434/api/tags >/dev/null && break; sleep 2; done
else
  echo "Ollama 를 못 띄움 - 규칙 기반으로 계속"
fi

# 서버 근거: RTU_SERVER=kind 이면 WSL 의 kind 클러스터(실습) 게이트웨이에 잠깐 연결해서 읽는다 (reports/kind_server.sh).
# 클러스터가 꺼져 있으면 연결하지 않고, 보고서에는 그대로 '근거 없음(M-SERVER)' 으로 남는다 - 없는 근거를 만들지 않는다.
PF=
wslk() { MSYS_NO_PATHCONV=1 lim "$1" wsl -d Ubuntu -u root -e bash "/mnt$(pwd)/reports/kind_server.sh" "${@:2}"; }
kind_stop() { if [ -n "$PF" ]; then wslk 30 stop; kill "$PF" 2>/dev/null; PF=; fi; true; }
trap kind_stop EXIT
if [ "${RTU_SERVER:-}" = kind ] && [ -z "${RTU_SERVER_URL:-}" ]; then
  step "서버 근거 (kind)"
  if wslk 30 check; then
    MSYS_NO_PATHCONV=1 wsl -d Ubuntu -u root -e bash "/mnt$(pwd)/reports/kind_server.sh" forward >/dev/null 2>&1 &
    PF=$!
    for _ in $(seq 1 30); do curl -sf --connect-timeout 2 -m 5 "http://127.0.0.1:${RTU_KIND_PORT:-18090}/healthz" >/dev/null && break; sleep 1; done
    RTU_OPERATOR_TOKEN=$(wslk 30 token 2>/dev/null)          # 변수로만 - 화면 · 로그에 찍지 않는다
    export RTU_SERVER_URL="http://127.0.0.1:${RTU_KIND_PORT:-18090}" RTU_OPERATOR_TOKEN RTU_SITE=${RTU_SITE:-site-a} RTU_SERVER_KIND="kind 실습 클러스터"
  else
    echo "kind 클러스터 · 게이트웨이가 준비되지 않음 - 서버 근거 없이 계속"
  fi
fi

step "일일 보고서"
lim 900 $PY reports/daily.py
kind_stop
if [ "$(date +%u)" = 7 ]; then
  step "종합 보고서"
  lim 900 $PY reports/comprehensive.py --from "$(date -d '6 days ago' +%F)"
fi
step "대시보드"
lim 120 $PY reports/dashboard.py                # $RTU_REPORT_DIR/index.html - 더블클릭으로 연다

# 대시보드 캡처 (rtu-shot 이미지가 있을 때만 - 만들기: docker build -t rtu-shot:1.49.1 reports/shot). 네트워크 없이 로컬 파일만 찍는다
TODAY=$(date +%F)
step "캡처"
if lim 60 docker image inspect rtu-shot:1.49.1 >/dev/null 2>&1; then
  mkdir -p "$RTU_REPORT_DIR/screenshots"
  W=$(cd "$RTU_REPORT_DIR" && (pwd -W 2>/dev/null || pwd))
  MSYS_NO_PATHCONV=1 lim 300 docker run --rm --network none --memory 1g --shm-size=512m -v "$W:/r" rtu-shot:1.49.1 /r/index.html "/r/screenshots/$TODAY.png" >/dev/null \
    && cp "$RTU_REPORT_DIR/screenshots/$TODAY.png" "$RTU_REPORT_DIR/screenshots/latest.png" && echo "캡처: screenshots/$TODAY.png"
fi

# 레포에 커밋 · push (RTU_REPORT_COMMIT=1 일 때만). 안전장치:
#   - 보고서 폴더만 커밋한다 (그 시각에 작업 중이던 다른 파일은 섞지 않는다 - pathspec 커밋)
#   - main 브랜치일 때만 (다른 브랜치에서 작업 중이면 그날은 건너뛰고 로그만)
#   - 실행마다 새 커밋 → 같은 날 다시 돌려 파일이 덮어써져도 이전 버전은 git 이력에 남는다
if [ "${RTU_REPORT_COMMIT:-0}" = 1 ]; then
  step "커밋 · push"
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
        if lim 120 git -C "$REPO" push -q 2>/dev/null || { lim 120 git -C "$REPO" pull -q --rebase --autostash && lim 120 git -C "$REPO" push -q; }; then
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

step "Ollama 끄기"
lim 120 docker compose -f reports/ollama.compose.yml stop >/dev/null 2>&1    # GPU · 메모리를 하루 종일 잡고 있지 않게
if [ -n "$DOCKER_STARTED" ]; then step "Docker Desktop 끄기 (이 실행이 켠 것)"; lim 120 docker desktop stop >/dev/null 2>&1; fi
echo "== $(date '+%F %T') 끝"
