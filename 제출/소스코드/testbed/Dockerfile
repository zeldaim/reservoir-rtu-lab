# 테스트베드 공용 이미지 - 라우터(방화벽 + 센서) · RTU 에뮬레이터 · SCADA 화면 · 공격자 · 침해된 PC 가 모두 이 이미지를 쓴다.
# 코드는 이미지에 넣지 않고 레포를 /repo 로 마운트한다 (코드를 고치면 이미지를 다시 만들 필요가 없다).
# 서버(server/Dockerfile)와 같은 고정본
FROM python:3.12-slim@sha256:191083cdf6c7bda8c76158983163ead5d5cf7b77cf3033e805bb0f5296f51b4b
RUN apt-get update \
 && apt-get install -y --no-install-recommends iproute2 nftables nmap iputils-ping procps \
 && rm -rf /var/lib/apt/lists/*
COPY requirements.lock /tmp/requirements.lock
RUN pip install --no-cache-dir --require-hashes --only-binary=:all: -r /tmp/requirements.lock   # 해시 고정 (ci/requirements/compile.sh 로 다시 만든다)
ENV PYTHONUNBUFFERED=1
WORKDIR /repo
