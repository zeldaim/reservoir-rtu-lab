# OpenPLC v3 런타임 (IEC 61131-3) - 테스트베드의 실제 PLC. 레포의 ST 프로그램을 빌드 때 컴파일해 둔다.
#   docker build -t otlab-openplc testbed/plc
# 2026-12-16 다이제스트
FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e AS base
# 커밋 고정 (12-12 보고서의 b5d4135 = 당시 master). 브랜치 이름은 pin_check 가 막는다
ARG OPENPLC_REF=b5d41356dab4aeadca0dd7ca64ba542f870b595d
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates sudo python3 iproute2 sqlite3 \
 && git init -q /openplc && cd /openplc \
 && git fetch -q --depth 1 https://github.com/thiagoralves/OpenPLC_v3.git ${OPENPLC_REF} && git checkout -q FETCH_HEAD \
 && test "$(git rev-parse HEAD)" = "${OPENPLC_REF}" \
 && git rev-parse HEAD > /openplc/COMMIT \
 && ./install.sh docker \
 && rm -rf /var/lib/apt/lists/* /root/.cache
WORKDIR /openplc

FROM base
COPY reservoir.st plc_start.sh /plc/
RUN chmod +x /plc/plc_start.sh && /plc/plc_start.sh --build-only
ENTRYPOINT ["/plc/plc_start.sh"]
