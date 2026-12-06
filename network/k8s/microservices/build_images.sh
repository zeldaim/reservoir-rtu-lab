#!/bin/sh
# 서비스 이미지를 만들어 kind 클러스터에 넣는다 (WSL Ubuntu 의 docker + kind-rtu).
#   sh network/k8s/microservices/build_images.sh
# 외부 이미지는 다이제스트로 받아 로컬 태그를 붙여서 넣는다 (kind 는 다이제스트만 있는 이미지를 로드하기 어렵다).
set -e
cd "$(dirname "$0")/../../.."
CLUSTER="${KIND_CLUSTER:-rtu}"

docker build -t rtu-api:dev server

pull() {  # 이름@다이제스트 → 로컬 태그
  docker pull -q "$1" >/dev/null
  docker tag "$1" "$2"
}
pull redis@sha256:6c8e66693fa71bad36ae06c75c990446ad01dbd4b081dd847eb9869f20d7c6ee rtu/redis:8.0.5-alpine
pull postgres@sha256:aa6eb304ddb6dd26df23d05db4e5cb05af8951cda3e0dc57731b771e0ef4ab29 rtu/postgres:18.1-alpine
pull nginx@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10 rtu/nginx:1.27-alpine

kind load docker-image rtu-api:dev --name "$CLUSTER"
# 다이제스트로 받은 외부 이미지는 멀티 플랫폼 인덱스라 kind load docker-image 가 "content digest not found" 로 실패한다 →
# linux/amd64 만 저장해서 image-archive 로 넣는다.
for img in rtu/redis:8.0.5-alpine rtu/postgres:18.1-alpine rtu/nginx:1.27-alpine; do
  f="/tmp/$(echo "$img" | tr '/:' '__').tar"
  docker save --platform linux/amd64 -o "$f" "$img"
  kind load image-archive "$f" --name "$CLUSTER"
  rm -f "$f"
done
docker images --format '{{.Repository}}:{{.Tag}} {{.Size}}' | grep -E '^rtu'
