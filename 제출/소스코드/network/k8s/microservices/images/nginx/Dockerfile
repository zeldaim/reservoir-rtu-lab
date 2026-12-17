# 외부 이미지 nginx:1.29-alpine (1.29.8) 를 다이제스트로 고정하고 OS 패키지만 최신 수정판으로 올린 파생 이미지 (문서 3.56.16).
# 고정본 그대로는 수정 가능한 Critical/High 가 남아 공급망 게이트(supply-chain/gate.py)에 막혔다 - 대부분 베이스 OS 의 openssl · curl · libxml2 등.
# apk upgrade 는 빌드 시점의 Alpine 저장소를 따르므로 재현 빌드가 아니다: 빌드 때마다 SBOM · 게이트를 다시 돌린다 (CI security.yml 의 third-party 작업, 주 1회).
FROM nginx@sha256:5616878291a2eed594aee8db4dade5878cf7edcb475e59193904b198d9b830de
RUN apk upgrade --no-cache
