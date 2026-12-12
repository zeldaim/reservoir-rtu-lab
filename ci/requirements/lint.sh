#!/bin/sh
# 워크플로 보안 검사(zizmor, 오프라인) - python:3.12-slim 안에서 레포 루트로 실행
pip install -q --disable-pip-version-check --root-user-action=ignore --require-hashes --only-binary=:all: -r ci/requirements/zizmor.lock
zizmor --offline --min-severity low .github/workflows
