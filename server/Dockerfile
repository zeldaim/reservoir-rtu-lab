# 태그가 아니라 다이제스트로 고정 (python:3.12-slim, 2026-11-26 기준)
FROM python:3.12-slim@sha256:191083cdf6c7bda8c76158983163ead5d5cf7b77cf3033e805bb0f5296f51b4b
# 베이스 이미지(2026-11-24 빌드)에 수정 가능한 High 가 남아 있다: openssl 3.5.9(2026-12-07 게이트 차단), 그리고 2026-12-10 에 수정본이 나온
# libzstd1(CVE-2026-124851) · glibc libc6/libc-bin(CVE-2026-136270), 2026-12-16 shadow login.defs/passwd(CVE-2026-150246). 고친 베이스가 아직 없다 - python:3.12-slim 의 최신 다이제스트가 위 고정본과
# 같은 이미지라서 다이제스트를 올려도 안 풀린다(2026-12-10 레지스트리에서 레이어까지 같음을 확인). 그래서 그 패키지만 고친 버전으로 올린다.
# 버전을 고정해 두어 무엇이 바뀌는지 보인다 - 베이스가 이 버전 이상을 담으면 해당 패키지를 이 줄에서 지운다.
RUN apt-get update \
 && apt-get install -y --no-install-recommends --only-upgrade \
      openssl=3.5.10-1~deb13u1 libssl3t64=3.5.10-1~deb13u1 openssl-provider-legacy=3.5.10-1~deb13u1 \
      libzstd1=1.5.7+dfsg-1+deb13u1 libc6=2.41-12+deb13u6 libc-bin=2.41-12+deb13u6 \
      login.defs=1:4.17.5-0+deb13u1 passwd=1:4.17.5-0+deb13u1 \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /srv
COPY requirements.lock .
# requirements.txt → pip-compile --generate-hashes → requirements.lock. 해시가 하나라도 다르면 설치가 실패한다
RUN pip install --no-cache-dir --require-hashes --only-binary=:all: -r requirements.lock
COPY app ./app
# 시험(tests/)과 시험 도구(pytest · httpx)는 운영 이미지에 넣지 않는다 (requirements-test.txt, 문서 3.51)
RUN useradd -m rtu && mkdir -p /data && chown rtu /data
USER rtu
ENV PYTHONUNBUFFERED=1
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--forwarded-allow-ips", "*"]
