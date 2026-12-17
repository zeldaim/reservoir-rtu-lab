#!/usr/bin/env bash
# 구역 분리를 실제 컨테이너로 확인한다 (3.22).   bash network/verify_zones.sh
#
# 오버레이(docker-compose.zones.yml)로 api + nginx 를 띄우고, DMZ 에만 걸린 "터널 대역" 컨테이너(probe)에서 닿는지 본다.
# 진짜 cloudflared 는 인터넷이 필요해서 쓰지 않았다 - 같은 dmz 망에 있는 임시 컨테이너가 터널의 위치를 대신한다.
# 기대:  probe -> nginx 닿음 · probe -> api 안 닿음 · nginx -> api 닿음 · api -> 인터넷/호스트 안 닿음
# 프로젝트 이름(rtuzones)을 따로 써서 평소 서버(rtu · 127.0.0.1:8090)와 충돌하지 않는다. 끝나면 전부 지운다.
set -uo pipefail
cd "$(dirname "$0")/.."
export MSYS_NO_PATHCONV=1
P=rtuzones
TMP=$(mktemp -d)
trap 'docker compose -p $P -f server/docker-compose.yml -f network/docker-compose.zones.yml -f "$W/o.yml" down -v >/dev/null 2>&1; rm -rf "$TMP"' EXIT
W=$(cd "$TMP" && pwd -W 2>/dev/null || pwd)

# 시험용 덮어쓰기: 이미 만들어 둔 이미지를 쓰고(다시 빌드 안 함), 호스트 포트는 게시하지 않는다.
cat > "$TMP/o.yml" <<'YML'
services:
  api:
    image: rtu-api:latest
    build: !reset null
  nginx:
    ports: !reset []
YML
[ -f server/.env ] || { echo "server/.env 없음 - python server/tools/provision.py 먼저"; exit 2; }
docker image inspect rtu-api:latest >/dev/null 2>&1 || { echo "rtu-api:latest 이미지 없음 - docker compose -f server/docker-compose.yml build"; exit 2; }

docker compose -p $P -f server/docker-compose.yml -f network/docker-compose.zones.yml -f "$W/o.yml" up -d api nginx >/dev/null 2>&1 || { echo "compose up 실패"; exit 2; }
for i in $(seq 1 30); do
  docker run --rm --network ${P}_dmz nginx:1.27-alpine wget -q -T 2 -O- http://nginx/healthz >/dev/null 2>&1 && break
  sleep 1
done

fail=0
check() {   # check <기대: 닿음|막힘> <설명> <명령...>
  want=$1; desc=$2; shift 2
  if "$@" >/dev/null 2>&1; then got=닿음; else got=막힘; fi
  if [ "$got" = "$want" ]; then echo "  OK    $desc -> $got"; else echo "  FAIL  $desc -> $got (기대 $want)"; fail=1; fi
}
probe() { docker run --rm --network ${P}_dmz nginx:1.27-alpine wget -q -T 3 -O- "$1"; }
probe_code() { docker run --rm --network ${P}_dmz nginx:1.27-alpine sh -c "wget -S -q -T 3 -O- $1 2>&1 | grep -q 'HTTP/1.1 404'"; }

echo "[구역 분리 확인] 프로젝트 $P"
check 닿음 "DMZ(터널 대역) -> nginx /healthz (C2)" probe http://nginx/healthz
check 닿음 "DMZ -> nginx -> api 프록시 (C3)" probe http://nginx/healthz
check 막힘 "DMZ(터널 대역) -> api:8000 직접 (must_deny tunnel->api)" probe http://api:8000/healthz
check 닿음 "DMZ -> nginx / 는 404 (그 밖은 아무것도 없다)" probe_code http://nginx/
DC="docker compose -p $P -f server/docker-compose.yml -f network/docker-compose.zones.yml -f $W/o.yml"
# 대조군: "막힘" 이 컨테이너가 죽었거나 이 PC 가 오프라인이라서 나온 결과가 아님을 보인다
check 닿음 "[대조] api 컨테이너는 실행 중 (exec 가능)" $DC exec -T api python -c "print(1)"
check 닿음 "[대조] 일반 도커 망의 컨테이너는 인터넷(1.1.1.1:443)에 닿는다" docker run --rm nginx:1.27-alpine sh -c "nc -z -w 3 1.1.1.1 443"
check 막힘 "api(it_core, internal) -> 인터넷 1.1.1.1:443 (클라우드 AI C9 차단)" $DC exec -T api python -c "import socket;socket.create_connection(('1.1.1.1',443),timeout=3)"
check 닿음 "[대조] api -> nginx (같은 it_core, C3 의 반대 방향 응답 경로)" $DC exec -T api python -c "import socket;socket.create_connection(('nginx',80),timeout=3)"
[ $fail -eq 0 ] && echo "결과: 전부 기대대로" || echo "결과: 기대와 다른 항목 있음"
exit $fail
