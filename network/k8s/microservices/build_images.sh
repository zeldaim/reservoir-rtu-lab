#!/bin/sh
# 서비스 이미지를 만들어 kind 클러스터에 넣는다 (WSL Ubuntu 의 docker + kind-rtu).
#   sh network/k8s/microservices/build_images.sh
# 외부 이미지(redis · postgres · nginx)는 images/*/Dockerfile 로 만든다: 다이제스트로 고정한 공식 이미지 + OS 패키지 최신 수정판(apk upgrade).
# 고정본 그대로는 공급망 게이트에 막혔다(수정 가능한 Critical/High 50~204건, 2026-12-07). 빌드 뒤 게이트까지 돌리려면 GATE=1.
set -e
cd "$(dirname "$0")/../../.."
CLUSTER="${KIND_CLUSTER:-rtu}"

docker build -t rtu-api:dev server

IMAGES="redis=rtu/redis:8.2.12-up postgres=rtu/postgres:18.7-up nginx=rtu/nginx:1.29.8-up"     # gen.py 의 이미지 이름과 같게
for spec in $IMAGES; do
  docker build --pull -q -t "${spec#*=}" "network/k8s/microservices/images/${spec%%=*}" >/dev/null
done
if [ "${GATE:-0}" = 1 ]; then                 # 넣기 전에 공급망 게이트 (supply-chain/run.sh 와 같은 도구 다이제스트)
  SYFT=anchore/syft@sha256:e97e20b6e6d1699c60296b66ab337941724f9bd06ac279d893eda89601fc4b2a
  GRYPE=anchore/grype@sha256:661583704a253c0448ed63998b5ea2cd9d5a76ee71eedc4aed439b8ce3e93a1c
  out=$(mktemp -d)
  for spec in $IMAGES; do
    img=${spec#*=}
    docker run --rm -v /var/run/docker.sock:/var/run/docker.sock "$SYFT" "docker:$img" -o cyclonedx-json > "$out/sbom.json" 2>/dev/null
    docker run --rm -v "$out:/w" "$GRYPE" sbom:/w/sbom.json -o json > "$out/vulns.json" 2>/dev/null
    echo "[$img]"; python3 supply-chain/gate.py "$out/vulns.json" --waivers supply-chain/waivers.json --image "${img%%:*}"
  done
  rm -rf "$out"
fi

kind load docker-image rtu-api:dev --name "$CLUSTER"
# 다이제스트로 받은 외부 이미지는 멀티 플랫폼 인덱스라 kind load docker-image 가 "content digest not found" 로 실패한다 →
# linux/amd64 만 저장해서 image-archive 로 넣는다.
for img in $(for spec in $IMAGES; do echo "${spec#*=}"; done); do
  f="/tmp/$(echo "$img" | tr '/:' '__').tar"
  docker save --platform linux/amd64 -o "$f" "$img"
  kind load image-archive "$f" --name "$CLUSTER"
  rm -f "$f"
done
docker images --format '{{.Repository}}:{{.Tag}} {{.Size}}' | grep -E '^rtu'
