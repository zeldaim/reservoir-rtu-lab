#!/usr/bin/env bash
# 일일 보고서의 서버 근거(M-SERVER)를 WSL 의 kind 클러스터(kind-rtu, 네임스페이스 rtu)에서 읽기 위한 도우미. WSL 안에서 돈다.
#   wsl -d Ubuntu -u root -e bash reports/kind_server.sh check     클러스터 · 게이트웨이가 살아 있으면 0
#   wsl -d Ubuntu -u root -e bash reports/kind_server.sh token     운전원 토큰을 표준 출력으로 (호출한 쪽이 변수로만 받는다. 화면 · 로그에 찍지 않는다)
#   wsl -d Ubuntu -u root -e bash reports/kind_server.sh forward   게이트웨이를 127.0.0.1:$RTU_KIND_PORT 로 연결 (끝날 때까지 붙어 있다)
#   wsl -d Ubuntu -u root -e bash reports/kind_server.sh stop      forward 를 끈다
# 실습 클러스터라 탐지 · 대응 수는 시연 · 시험 트래픽이다. 보고서에서도 "실습 클러스터" 로 표시한다 (collect.py RTU_SERVER_KIND).
set -u
KC="kubectl --context kind-rtu -n rtu --request-timeout=10s"
PORT=${RTU_KIND_PORT:-18090}

case "${1:-}" in
  check)
    [ "$($KC get deploy gateway operator -o jsonpath='{.items[*].status.readyReplicas}' 2>/dev/null | wc -w)" = 2 ]
    ;;
  token)
    $KC get secret rtu-secrets -o jsonpath='{.data.OPERATORS}' | base64 -d | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["token"])'
    ;;
  forward)
    exec $KC port-forward --address 127.0.0.1 svc/gateway "$PORT:80"
    ;;
  stop)
    pkill -f "port-forward --address 127.0.0.1 svc/gateway $PORT:80" || true
    ;;
  *)
    echo "사용법: $0 check|token|forward|stop" >&2; exit 2
    ;;
esac
