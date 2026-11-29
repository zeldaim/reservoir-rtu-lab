# Prometheus 실제 수집 시험용: 사이드카와 같은 Metrics 를 /metrics 로 내보낸다 (수위 195 · 안전 모드 · 안전 범위 위반 1건)
import sys, time
sys.path.insert(0, ".")
from sidecar import Metrics
from sidecar_proxy import serve_metrics
m = Metrics(); m.level = 195.0; m.safe_mode = 1; m.blocked = 1
m.requests[4] += 120; m.requests[5] += 3; m.denied["unsafe:valve_close_at_overflow"] += 1
serve_metrics(m, "127.0.0.1", 9102)
while True:
    m.requests[4] += 5; time.sleep(2)
