#!/bin/sh
# embedded-security 전체 시험 한 번에 (리눅스 / WSL Ubuntu). 필요: cmake, gcc 또는 clang, python3 (+ pytest).
#   sh embedded-security/tools/run_all.sh
# 1) 일반 빌드 + ctest   2) 새니타이저(ASan+UBSan) 빌드 + ctest   3) Python/C 동등성 + 고장 낸 C 감지 (pytest)
set -e
cd "$(dirname "$0")/../.."
PY=${PYTHON:-python3}
for MODE in plain sanitize; do
  B=${TMPDIR:-/tmp}/ecu_build_$MODE
  rm -rf "$B"
  if [ "$MODE" = sanitize ]; then OPT="-DECU_SANITIZE=ON"; else OPT=""; fi
  cmake -S embedded-security -B "$B" $OPT -DCMAKE_BUILD_TYPE=Debug >/dev/null
  cmake --build "$B" -j4 >/dev/null
  echo "=== ctest ($MODE) ==="
  (cd "$B" && ctest --output-on-failure | tail -9)
done
echo "=== Python/C 동등성 (공통 벡터) · 고장 낸 C 감지 · 펌웨어 연결 ==="
REQUIRE_C=1 $PY -m pytest embedded-security/tests -q -p no:cacheprovider | tail -4
