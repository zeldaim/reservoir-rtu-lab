# 태그가 아니라 다이제스트로 고정 (python:3.12-slim, 2026-11-26 기준)
FROM python:3.12-slim@sha256:191083cdf6c7bda8c76158983163ead5d5cf7b77cf3033e805bb0f5296f51b4b
# 베이스 이미지의 openssl 3.5.9 에 수정 가능한 High 9건(3개 패키지, 2026-12-07 게이트 차단). 아직 고친 베이스가 없어서
# 그 패키지만 고친 버전으로 올린다. 버전을 고정해 두어 무엇이 바뀌는지 보이게 한다 - 베이스가 3.5.10 이상을 담으면 이 줄을 지운다
RUN apt-get update \
 && apt-get install -y --no-install-recommends --only-upgrade \
      openssl=3.5.10-1~deb13u1 libssl3t64=3.5.10-1~deb13u1 openssl-provider-legacy=3.5.10-1~deb13u1 \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /srv
COPY requirements.lock .
# requirements.txt → pip-compile --generate-hashes → requirements.lock. 해시가 하나라도 다르면 설치가 실패한다
RUN pip install --no-cache-dir --require-hashes -r requirements.lock
COPY app ./app
# 시험(tests/)과 시험 도구(pytest · httpx)는 운영 이미지에 넣지 않는다 (requirements-test.txt, 문서 3.51)
RUN useradd -m rtu && mkdir -p /data && chown rtu /data
USER rtu
ENV PYTHONUNBUFFERED=1
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--forwarded-allow-ips", "*"]
