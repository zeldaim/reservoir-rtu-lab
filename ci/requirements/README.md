# CI 도구 의존성 잠금

워크플로가 `pip install` 하는 것은 전부 이 폴더(또는 `requirements-dev.lock`)의 해시 고정 잠금 파일로 설치한다 (`--require-hashes --only-binary=:all:`).
`.in` 이 사람이 고치는 목록, `.lock` 이 생성물이다. 다시 만들기 (레포 루트에서):

    docker run --rm -v "$PWD:/r" -w /r python:3.12-slim sh ci/requirements/compile.sh

`--only-binary=:all:` 는 소스 배포본(sdist)을 받아 빌드하는 길을 막는다 - 빌드는 패키지의 설치 코드를 실행하기 때문이다.
