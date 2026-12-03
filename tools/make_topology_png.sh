#!/usr/bin/env bash
# docs/img/topology.svg → topology.png (Edge 헤드리스). 제출용 PDF 에는 PNG 를 쓴다.
set -euo pipefail
cd "$(dirname "$0")/.."
EDGE="/c/Program Files (x86)/Microsoft/Edge/Application/msedge.exe"
[ -f "$EDGE" ] || EDGE="/c/Program Files/Google/Chrome/Application/chrome.exe"
SVG="$(cygpath -m "$PWD/docs/img/topology.svg")"
OUT="$(cygpath -w "$PWD/docs/img/topology.png")"
"$EDGE" --headless --disable-gpu --hide-scrollbars --force-device-scale-factor=1.5 --window-size=1500,1345 \
  --screenshot="$OUT" "file:///$SVG" >/dev/null 2>&1 || true
ls -l docs/img/topology.png
