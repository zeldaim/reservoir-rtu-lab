#!/usr/bin/env bash
# docs/img/<이름>.svg → <이름>.png (Edge 헤드리스). 제출용 PDF 에는 PNG 를 쓴다.
#   tools/make_topology_png.sh                              topology (1500x1965)
#   tools/make_topology_png.sh topology_k8s 1480 900
#   tools/make_topology_png.sh topology_device_tls 1480 860
set -euo pipefail
cd "$(dirname "$0")/.."
NAME="${1:-topology}"
W="${2:-1500}"
H="${3:-1965}"
EDGE="/c/Program Files (x86)/Microsoft/Edge/Application/msedge.exe"
[ -f "$EDGE" ] || EDGE="/c/Program Files/Google/Chrome/Application/chrome.exe"
SVG="$(cygpath -m "$PWD/docs/img/$NAME.svg")"
OUT="$(cygpath -w "$PWD/docs/img/$NAME.png")"
"$EDGE" --headless --disable-gpu --hide-scrollbars --force-device-scale-factor=1.5 --window-size="$W,$H" \
  --screenshot="$OUT" "file:///$SVG" >/dev/null 2>&1 || true
ls -l "docs/img/$NAME.png"
