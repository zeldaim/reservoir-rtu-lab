#!/bin/sh
# 잠금 파일이 해시 · 바이너리 전용으로 설치되는지 확인 (compile.sh 뒤에). python:3.12-slim 안에서 레포 루트로 실행.
fail=0
try() {  # 이름, 잠금 파일들...
  name=$1; shift
  rm -rf /tmp/v && python -m venv /tmp/v
  for f in "$@"; do
    if ! /tmp/v/bin/pip install -q --disable-pip-version-check --require-hashes --only-binary=:all: -r "$f" >/tmp/log 2>&1; then
      echo "FAIL $name ($f)"; tail -4 /tmp/log; fail=1; return
    fi
  done
  echo "OK   $name"
}
try dev requirements-dev.lock
try dev+cyclonedx requirements-dev.lock ci/requirements/cyclonedx.lock
try hw ci/requirements/hw.lock
try socketcan ci/requirements/socketcan.lock
try zizmor ci/requirements/zizmor.lock
try testbed testbed/requirements.lock
try server server/requirements.lock
exit $fail
