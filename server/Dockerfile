# 태그가 아니라 다이제스트로 고정 (python:3.12-slim, 2026-11-26 기준)
FROM python:3.15-slim@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e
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
