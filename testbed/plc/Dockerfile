# OpenPLC v3 런타임 (IEC 61131-3) - 테스트베드의 실제 PLC. 레포의 ST 프로그램을 빌드 때 컴파일해 둔다.
#   docker build -t otlab-openplc testbed/plc
FROM debian:bookworm-slim AS base
ARG OPENPLC_REF=master
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates sudo python3 iproute2 sqlite3 \
 && git clone --depth 1 --branch ${OPENPLC_REF} https://github.com/thiagoralves/OpenPLC_v3.git /openplc \
 && cd /openplc && git rev-parse HEAD > /openplc/COMMIT \
 && ./install.sh docker \
 && rm -rf /var/lib/apt/lists/* /root/.cache
WORKDIR /openplc

FROM base
COPY reservoir.st plc_start.sh /plc/
RUN chmod +x /plc/plc_start.sh && /plc/plc_start.sh --build-only
ENTRYPOINT ["/plc/plc_start.sh"]
