#!/usr/bin/env bash
# docs/img/<이름>.svg → <이름>.png (Edge 헤드리스). 제출용 PDF 에는 PNG 를 쓴다.
#   tools/make_topology_png.sh                              topology (1500x2405)
#   tools/make_topology_png.sh topology_testbed 1480 1040
#   tools/make_topology_png.sh topology_k8s 1480 900
#   tools/make_topology_png.sh topology_device_tls 1480 860
set -euo pipefail
cd "$(dirname "$0")/.."
NAME="${1:-topology}"
W="${2:-1500}"
H="${3:-2405}"
EDGE="/c/Program Files (x86)/Microsoft/Edge/Application/msedge.exe"
[ -f "$EDGE" ] || EDGE="/c/Program Files/Google/Chrome/Application/chrome.exe"
SVG="$(cygpath -m "$PWD/docs/img/$NAME.svg")"
OUT="$(cygpath -w "$PWD/docs/img/$NAME.png")"
# 2026-12-10: 새 Edge 는 옛 --headless 로는 파일을 저장하지 않거나(오류도 없음) 이미 떠 있는 Edge 에 붙어 버리고, 저장도 명령이 끝난 뒤에 늦게 일어난다.
# --headless=new + 전용 프로필로 띄우고, 이번에 새로 만들어진 PNG 가 생길 때까지 기다린다(이전 PNG 가 남아 있어 성공으로 착각하는 것을 막는다).
PROFILE="${TMPDIR:-/tmp}/rtu-edge-profile"
rm -f "docs/img/$NAME.png"
("$EDGE" --headless=new --disable-gpu --hide-scrollbars --force-device-scale-factor=1.5 --window-size="$W,$H"   --user-data-dir="$(cygpath -w "$PROFILE")" --screenshot="$OUT" "file:///$SVG" >/dev/null 2>&1 &)
for _ in $(seq 1 60); do [ -s "docs/img/$NAME.png" ] && break; sleep 1; done
sleep 1   # 쓰기가 끝나길 잠깐 더 기다린다
[ -s "docs/img/$NAME.png" ] || { echo "PNG 를 만들지 못했다: $NAME" >&2; exit 1; }
ls -l "docs/img/$NAME.png"
if [ "$NAME" = topology ]; then      # 슬라이드용: ①~⑥ 구역만 (SVG y 0~935, 배율 1.5)
  python -c "from PIL import Image; Image.open('docs/img/topology.png').crop((0, 0, 2250, 1403)).save('docs/img/topology_core.png')"
  ls -l docs/img/topology_core.png
fi
