#!/usr/bin/env python3
"""추가 토폴로지 그림 2개 (2026-12-08). PNG 는 tools/make_topology_png.sh 가 Edge 로 만든다.

  docs/img/topology_k8s.svg         쿠버네티스 마이크로서비스 (kind-rtu). 서비스 · 허용 경로는 network/k8s/microservices/gen.py 의
                                    SERVICES · FLOWS · MTLS_SERVERS 를 그대로 읽어 그린다 - 표가 바뀌면 그림도 바뀐다.
                                    표에 있는데 그림에 자리가 없는 서비스 · 경로가 생기면 멈춘다 (그림이 조용히 낡지 않게).
  docs/img/topology_device_tls.svg  장치 → 서버 전송 경로와 2026-12-08 트러블슈팅 지점 (docs/archive/트러블슈팅_2026-12-08.md).
  docs/img/topology_testbed.svg     도커 테스트베드의 탐지 층: 패킷 센서 · 탱크 물리 · 고장 주입 · 장애/공격 시나리오 S1~S6 · T · F1
                                    (docs/런북_장애_공격.md). 탐지 지연은 docs/data/testbed_scenarios.json 에서 읽는다.

그리는 기준은 tools/gen_topology.py 와 같다: 실제로 만들고 실행해 본 것만, 확인 못 한 것은 회색 점선.
"""
import sys
from pathlib import Path
from xml.sax.saxutils import escape

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "network" / "k8s" / "microservices"))
import gen  # noqa: E402  (서비스 표 · 허용 호출 표의 원본)

IMG = ROOT / "docs" / "img"
C = {"ok": "#1a7f37", "bad": "#cf222e", "off": "#8c959f", "warn": "#9a6700", "ink": "#1f2328",
     "sub": "#57606a", "zone": "#f6f8fa", "zoneb": "#d0d7de"}
FONT = "'Malgun Gothic','Apple SD Gothic Neo','Noto Sans KR',sans-serif"


class Svg:
    def __init__(self, w, h):
        self.w, self.h, self.parts = w, h, []

    def add(self, s):
        self.parts.append(s)

    def text(self, x, y, s, size=12.5, weight=400, fill=None, anchor="start", halo=False):
        h = ' stroke="#fff" stroke-width="4" paint-order="stroke"' if halo else ""
        self.add(f'<text x="{x}" y="{y}" font-size="{size}" font-weight="{weight}" text-anchor="{anchor}" '
                 f'fill="{fill or C["sub"]}"{h}>{escape(s)}</text>')

    def zone(self, x, y, w, h, title):
        self.add(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="14" fill="{C["zone"]}" stroke="{C["zoneb"]}" stroke-width="1.5"/>')
        self.text(x + 16, y + 26, title, 16, 700)

    def box(self, x, y, w, h, title, lines=(), kind="ok"):
        dash = ' stroke-dasharray="7 5"' if kind != "ok" else ""
        self.add(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="10" fill="#fff" stroke="{C[kind]}" stroke-width="2.2"{dash}/>')
        self.text(x + w / 2, y + 25, title, 15, 700, C["ink"], "middle")
        for i, ln in enumerate(lines):
            self.text(x + w / 2, y + 47 + i * 18, ln, 12.5, 400, None, "middle")

    def arrow(self, pts, label="", kind="ok", lx=None, ly=None, both=False, anchor="middle", halo_line=False):
        dash = ' stroke-dasharray="8 6"' if kind != "ok" else ""
        d = "M " + " L ".join(f"{x},{y}" for x, y in pts)
        if halo_line:                                   # 다른 선을 가로지를 때 흰 테두리로 '다리'처럼 보이게
            self.add(f'<path d="{d}" fill="none" stroke="#fff" stroke-width="7"/>')
        self.add(f'<path d="{d}" fill="none" stroke="{C[kind]}" stroke-width="2.2"{dash} marker-end="url(#a-{kind})"'
                 + (f' marker-start="url(#s-{kind})"' if both else "") + "/>")
        if label:
            mx = lx if lx is not None else (pts[0][0] + pts[-1][0]) / 2
            my = ly if ly is not None else (pts[0][1] + pts[-1][1]) / 2 - 8
            for j, t in enumerate(label.split("|")):
                self.text(mx, my + j * 15, t, 12, 600, C[kind], anchor, halo=True)

    def marker(self, x, y, n, col=None):
        col = col or C["bad"]
        self.add(f'<circle cx="{x}" cy="{y}" r="13" fill="{col}"/>')
        self.text(x, y + 5, str(n), 14, 800, "#fff", "middle")

    def save(self, path, title, subtitle, legend=True):
        defs = "".join(f'<marker id="a-{k}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="8" markerHeight="8" orient="auto">'
                       f'<path d="M0,0 L10,5 L0,10 z" fill="{C[k]}"/></marker>'
                       f'<marker id="s-{k}" viewBox="0 0 10 10" refX="1" refY="5" markerWidth="8" markerHeight="8" orient="auto">'
                       f'<path d="M10,0 L0,5 L10,10 z" fill="{C[k]}"/></marker>' for k in ("ok", "bad", "off", "warn"))
        head = (f'<text x="20" y="34" font-size="22" font-weight="800" fill="{C["ink"]}">{escape(title)}</text>'
                f'<text x="20" y="56" font-size="13" fill="{C["sub"]}">{escape(subtitle)}</text>')
        leg = ""
        if legend:
            items = [("ok", "", "인증서 · 서명 확인"), ("warn", ' stroke-dasharray="8 6"', "평문 (앱 계층 서명만)"),
                     ("bad", ' stroke-dasharray="8 6"', "실패 · 인증 없음"), ("off", ' stroke-dasharray="8 6"', "미확인 · 미연결")]
            g = []
            for i, (k, dash, t) in enumerate(items):
                x = i * 190
                g.append(f'<line x1="{x}" y1="-4" x2="{x + 40}" y2="-4" stroke="{C[k]}" stroke-width="2.2"{dash}/>'
                         f'<text x="{x + 48}" y="0" font-size="12" fill="{C["sub"]}">{escape(t)}</text>')
            leg = f'<g transform="translate(20,{self.h - 14})">{"".join(g)}</g>'
        svg = (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {self.w} {self.h}" width="{self.w}" height="{self.h}" '
               f'font-family="{FONT}"><defs>{defs}</defs><rect width="{self.w}" height="{self.h}" fill="#ffffff"/>'
               f'{head}{"".join(self.parts)}{leg}</svg>')
        path.write_text(svg, encoding="utf-8", newline="\n")
        print("wrote", path.relative_to(ROOT), len(svg), "bytes")


# ── 1. 쿠버네티스 마이크로서비스 ──
def k8s():
    W, H = 1640, 930
    s = Svg(W, H)
    S, FLOWS = gen.SERVICES, gen.FLOWS
    stores = ("redis", "postgres")
    apps = ["ingest", "operator", "report", "detection", "response", "alert"]      # 한 줄로 놓는 순서
    known = set(apps) | set(stores) | {"gateway"}
    missing = set(S) - known
    assert not missing, f"그림에 자리가 없는 서비스: {missing} - gen_topology_extra.py 의 배치에 넣을 것"

    s.zone(20, 70, 230, 330, "밖 (클러스터 바깥)")
    s.box(40, 110, 190, 96, "장치 · 운전원", ["ESP32 (Wokwi) · 운전원 PC", "HMAC 서명 · 토큰"])
    s.box(40, 250, 190, 110, "Cloudflare 터널", ["TLS 는 여기서 끝난다", "→ 게이트웨이 :8080", "(kind 시험에서는 port-forward)"], "warn")
    s.arrow([(135, 206), (135, 250)], "HTTPS", "ok", lx=145, ly=232, anchor="start")

    s.zone(270, 70, W - 290, 820, "kind-rtu (WSL · Calico) · namespace rtu — NetworkPolicy 기본 거부 + 허용 경로만 (화살표 = FLOWS 의 전부)")
    BW, GAP, X0, Y_APP = 175, 18, 460, 330
    pos = {name: (X0 + i * (BW + GAP), Y_APP) for i, name in enumerate(apps)}
    pos["gateway"] = (X0 + (BW + GAP) // 2, 130)

    def sub(name):
        sp = S[name]
        lines = []
        if name in gen.MTLS_SERVERS:
            lines.append("mTLS · 받는 CN: " + ", ".join(gen.callers(name)))
        if sp.get("port") and name not in stores:
            lines.append(f":{sp['port']}")
        role = {"ingest": "장치 인증 · 일련번호 · 저장", "operator": "운전원 API", "report": "보고서 (내부 전용)",
                "detection": "events → 탐지", "response": "탐지 → 차단 · 안전 모드", "alert": "alerts → Slack",
                "gateway": "nginx · /internal 은 404"}[name]
        return [role] + lines

    for name, (x, y) in pos.items():
        rep = S[name]["replicas"]
        s.box(x, y, BW if name != "gateway" else 360, 100, f"{name} ×{rep}" if rep > 1 else name, sub(name))

    # 밖 → gateway
    ext = [f for f in FLOWS if f[0] == "EXTERNAL"]
    assert len(ext) == 1 and ext[0][1] == "gateway"
    gx, gy = pos["gateway"]
    s.arrow([(230, 305), (250, 305), (250, 180), (gx, 180)], f"평문 HTTP :{ext[0][2]}", "warn", lx=258, ly=170, anchor="start")

    drawn = 1
    # HTTP 서비스 사이 (mTLS)
    for src, dst, port, why in FLOWS:
        if src == "EXTERNAL" or dst in stores:
            continue
        assert src in pos and dst in pos, (src, dst)
        sx, sy = pos[src]
        dx, dy = pos[dst]
        if src == "gateway":
            px = dx + BW / 2
            s.arrow([(px, gy + 100), (px, dy)], f"mTLS :{port}", "ok", lx=px + 6, ly=(gy + 100 + dy) / 2 + 4, anchor="start")
        else:                                   # 같은 줄의 옆 칸 (operator → report)
            assert dy == sy, (src, dst)
            s.arrow([(sx + BW, sy + 50), (dx, dy + 50)], "", "ok")
            s.text((sx + BW + dx) / 2, sy - 8, f"mTLS :{port} + 내부 토큰", 12, 600, C["ok"], "middle", halo=True)
        drawn += 1

    # 저장소 버스 2줄
    bus = {"redis": 560, "postgres": 680}
    blabel = {"redis": ("Redis :6379", "TLS 전용 · 인증서 필수"), "postgres": ("PostgreSQL :5432", "hostssl · clientcert")}
    for st, y in bus.items():
        s.add(f'<rect x="{X0}" y="{y}" width="{6 * BW + 5 * GAP}" height="44" rx="8" fill="#e9f5ec" stroke="{C["ok"]}" stroke-width="2.2"/>')
        s.text(290, y + 19, blabel[st][0], 14, 800, C["ink"])
        s.text(290, y + 37, blabel[st][1], 12, 400)
    for src, dst, port, why in FLOWS:
        if dst not in stores:
            continue
        assert src in pos, src
        x, y = pos[src]
        off = -30 if dst == "redis" else 30
        s.arrow([(x + BW / 2 + off, y + 100), (x + BW / 2 + off, bus[dst])], "", "ok", halo_line=(dst == "postgres"))
        drawn += 1
    assert drawn == len(FLOWS), (drawn, len(FLOWS))
    s.text(290, 455, "아래 선: 왼쪽 = Redis,", 12, 600)
    s.text(290, 472, "오른쪽 = PostgreSQL", 12, 600)
    s.text(290, 489, "(모두 mTLS)", 12, 600)

    s.text(290, 762, "Redis: TLS 전용 포트(평문 포트 끔) · 클라이언트 인증서 필수 · 공유 상태(일련번호 · 레이트 리밋) + Streams.   PostgreSQL: hostssl 만 · clientcert=verify-ca + 비밀번호 · hostnossl 은 reject", 12.5)
    s.text(290, 790, "Redis Streams: events (ingest → detection) · detections (detection → response) · alerts (response → alert → Slack)", 13, 600, C["ink"])
    s.text(290, 815, f"허용 경로 {len(FLOWS)}개 (밖 → gateway 포함). 실측: 정책 없음 54/54 열림(양성 대조) → 적용 후 허용 14개만 열림 · 어긋남 0 · Terraform 72개 리소스", 13)
    s.text(290, 840, "호출자 CN 확인(12-08): 같은 CA 인증서라도 허용 목록 밖 서비스면 연결 단계에서 끊김 — e2e ⑦ 에서 report · ingest 거부 기록 확인", 13)
    s.text(290, 865, "한계: 한 PC 의 kind 클러스터(운영 환경 아님) · 내부 CA 키는 deploy.py 를 돌린 PC 에 있음 · 저장소 구간은 CN 확인 없이 CA 검증만", 13)
    s.save(IMG / "topology_k8s.svg", "쿠버네티스 마이크로서비스 토폴로지 (kind-rtu)",
           "원본: network/k8s/microservices/gen.py 의 SERVICES · FLOWS 에서 생성 (tools/gen_topology_extra.py). 문서: docs/마이크로서비스_분리.md · 개발 문서 3.56. 2026-12-08")


# ── 2. 장치 → 서버 전송 경로 + 12-08 트러블슈팅 지점 ──
def device_tls():
    W, H = 1480, 860
    s = Svg(W, H)
    s.zone(20, 70, 330, 430, "① Wokwi 시뮬레이터 (ESP32)")
    s.box(40, 110, 290, 150, "MicroPython 펌웨어", ["파이썬 힙 남은 약 90KB", "TLS(ESP-IDF 힙) 가장 큰 연속 32KB", "신뢰 인증서: 1개(WE1) — 12-08", "서버 전송: 11-29 만 성공", "12-08: 실패 (원인 미확정)"], "bad")
    s.box(40, 290, 290, 110, "C++ 펌웨어 (rtu.ino)", ["같은 Wokwi · 서버 · 터널", "11-30 status=200 확인", "서버 전송 시연의 근거 (3.39)"])
    s.box(40, 420, 290, 60, "Wokwi-GUEST 가상 Wi-Fi", ["인터넷으로만 나갈 수 있다"])

    s.zone(370, 70, 400, 430, "② 인터넷 — Cloudflare 빠른 터널")
    s.box(390, 110, 360, 110, "*.trycloudflare.com", ["주소는 터널을 띄울 때마다 바뀐다", "터널을 내리면 주소가 사라진다 (DNS 없음)", "/ = 404 · /healthz = 200"], "warn")
    s.box(390, 250, 360, 150, "서버 인증서 체인 (클라이언트마다 다름)", ["ECDSA 를 원하면: 잎 ← WE1 ← GTS Root R4", "RSA 만 되면: 잎 ← WR1 ← GTS Root R1", "openssl s_client 로 둘 다 확인 (12-08)", "MicroPython unix(mbedTLS): WE1 체인 →", "WE1 하나 신뢰로 200"])

    s.zone(790, 70, 670, 430, "③ 이 PC — Docker (server/docker-compose.yml)")
    s.box(810, 110, 200, 100, "cloudflared", ["profile tunnel", "로그에 새 주소", "(docker compose logs)"])
    s.box(1040, 110, 190, 100, "nginx :80", ["front 망", "요청 기록"])
    s.box(1260, 110, 180, 100, "api (FastAPI)", ["backend 망 (internal)", "밖으로 못 나감"])
    s.box(1040, 250, 400, 110, "장치 요청 검증", ["토큰 · HMAC 서명 · 시각 · 일련번호", "어긋나면 400/401 (bad_ts_or_seq 등)", "사건 저장 → 탐지 · 대응"])
    s.box(810, 390, 630, 90, "MicroPython unix 로 실제 transport.py 실행 (12-08, Wi-Fi 만 건너뜀)", ["부팅 연결 355~1282ms → 같은 연결로 서명 사건 POST = 200 (conn_new 1)", "WR1 부터 시작하면 첫 요청 실패 → WE1 로 교체 → 성공"])
    s.arrow([(1010, 160), (1040, 160)])
    s.arrow([(1230, 160), (1260, 160)])
    s.arrow([(1350, 210), (1350, 250)])

    # 경로
    s.arrow([(330, 185), (390, 165)], "HTTPS", "bad", lx=360, ly=160)
    s.arrow([(330, 345), (360, 345), (360, 200), (390, 200)], "HTTPS 200", "ok", lx=338, ly=330, anchor="start")
    s.arrow([(750, 165), (810, 165)], "터널", "ok", lx=780, ly=155)
    s.arrow([(570, 220), (570, 250)], "", "off")

    # 트러블슈팅 지점
    s.marker(370, 120, 1)
    s.marker(755, 120, 2, C["warn"])
    s.marker(390, 285, 3)
    s.marker(330, 230, 4)
    s.marker(330, 140, 5)

    s.zone(20, 520, 1440, 300, "2026-12-08 트러블슈팅 — 번호는 위 그림의 위치 (자세히: docs/archive/트러블슈팅_2026-12-08.md)")
    rows = [
        (1, "OSError -202", "장치의 SERVER_URL 이 11-30 터널 주소 → 이름 풀이(DNS) 실패. 이 PC 에서도 같은 이름이 안 풀림", "새 터널 주소로 rtu_secrets.py 교체"),
        (2, "주소에 접속이 안 됨", "주소만 열면 / = 404 (서버에 첫 화면 없음). /healthz = 200, 컨테이너 3개 정상", "/healthz 로 확인"),
        (3, "not correctly signed", "옛 파일(인증서 1개, 어느 것인지 미상) · 고친 뒤 WR1 하나 · WE1 하나 → 모두 실패 (ESP32 에서 #0 · #1 번갈아)", "unix 에서는 WE1 로 200 → ESP32 빌드 쪽"),
        (4, "X509_ALLOC_FAILED", "WE1 + WR1 두 개 → 메모리 할당 실패. TLS 연속 공간 32KB → 29 → 25KB 로 줄어듦", "인증서 하나만 + 부팅 때 먼저 연결"),
        (5, "'부팅 연결 성공' 이 가짜", "MicroPython 은 핸드셰이크를 첫 요청 때 한다 → 연결만 맺고 성공 처리, 교체 코드도 안 돎", "/healthz 200 까지 확인 · 요청 단계에서 교체"),
    ]
    y = 578
    s.text(70, y, "증상", 13, 800, C["ink"])
    s.text(270, y, "원인 · 근거", 13, 800, C["ink"])
    s.text(1110, y, "조치 · 결과", 13, 800, C["ink"])
    for i, (n, sym, why, fix) in enumerate(rows):
        yy = y + 30 + i * 40
        s.marker(48, yy - 5, n, C["warn"] if n == 2 else C["bad"])
        s.text(70, yy, sym, 13, 700, C["ink"])
        s.text(270, yy, why, 12.5)
        s.text(1110, yy, fix, 12.5)
    s.text(40, 804, "남은 가설(미확인): 11-29 이후 펌웨어가 약 600줄 커져 TLS 쪽 메모리가 줄었고, mbedTLS 는 서명 확인 중 할당 실패도 '서명이 틀림'으로 보고한다. "
                    "확인 방법: 11-29 펌웨어를 지금 터널로 돌려 보기.", 12.5, 600, C["bad"])
    s.save(IMG / "topology_device_tls.svg", "장치 → 서버 전송 경로와 12-08 트러블슈팅",
           "Wokwi ESP32 → Cloudflare 빠른 터널 → 이 PC 의 cloudflared · nginx · FastAPI. 실제로 실행한 것만 그림. 2026-12-08")


def testbed():
    """도커 테스트베드(otlab): 세 망 · 라우터의 패킷 센서 · RTU 물리 모델 · 시나리오 주입 지점. 측정값은 결과 파일에서 읽는다."""
    import json
    res = json.loads((ROOT / "docs" / "data" / "testbed_scenarios.json").read_text(encoding="utf-8"))
    ev = {r["step"]: r["evidence"] for r in res["results"]}
    for k in ("C1", "P", "2", "I", "T", "F1", "F2"):
        assert k in ev, f"결과 파일에 {k} 단계가 없다 - run_scenarios.py 를 먼저 돌릴 것"
    s = Svg(1480, 1040)
    s.zone(20, 75, 290, 400, "공격망 192.168.30.0/24")
    s.zone(330, 75, 400, 400, "IT 망 192.168.20.0/24")
    s.zone(750, 75, 300, 400, "라우터 (세 망의 .254)")
    s.zone(1070, 75, 390, 400, "OT 망 192.168.10.0/24")

    s.box(40, 120, 250, 100, "공격자 .30.10", ["nmap · 고속 폴링 (S2) · 형식 위반 (S4)", "무인증 설정값 쓰기 (S3)", "기본 차단 (위 점선) · 시나리오 때만 노출"], "off")
    s.box(350, 120, 360, 118, "SCADA 콘솔 .20.20", ["1초마다 FC04 0~4 · FC01 읽기", "(--poll-s 1, 12-08 - 예전엔 화면 열 때만)", "쓰기 허용 출발지 · 침해 가정 (T · S4 범위 밖 값)"])
    s.box(350, 262, 360, 118, "관제 서버 .20.10", ["규칙 RTU-001~023 (12-08 +7)", "탐지 → 차단 · 안전 모드 · 센서 격리", "운전원 API · 차단 목록 · heartbeat"])
    s.box(350, 400, 360, 60, "침해된 PC .20.66", ["OT 이동 시도 (E1) · 재전송 (E2)"], "off")

    s.box(770, 120, 260, 82, "nftables 기본 거부", ["허용: SCADA → RTU :502 (평문)", "RTU 사건 → 서버 (서명)"])
    s.box(770, 222, 260, 190, "패킷 센서 ids.py", ["NET_SCAN · NET_LATERAL · MB_WRITE",
          "NET_POLL · MB_RATE · MB_BAD (형식)", "MB_RESP_SLOW · MB_NO_RESP (거래 번호)",
          "PROC_BALANCE 수위 ↔ 유량 적분",
          "PROC_MODEL 펌프 · 밸브 → 예측 수위", "(유량계와 독립 · 시간 배율 ×3)", "→ events.json · modbus.pcap"])
    s.box(770, 425, 260, 40, "tc netem (OT 쪽) - S5 · S6", [], "off")

    s.box(1090, 120, 350, 100, "RTU 에뮬레이터 .10.10", ["판단 로직 = 펌웨어 logic.py 그대로", "Modbus TCP :502 - 인증 없음", "TIME_SCALE 3 (공정 3배속)"])
    s.box(1090, 238, 350, 118, "탱크 물리 physics.py (12-08)", ["A·dh/dt = Q_in - Q_out (1 m²)", "펌프 곡선 · 밸브 토리첼리 √h · 수요", "IR3 유입 · IR4 유출 (×10 L/s)", "넘침 = 별도 고수위 스위치(참 수위)"])
    s.box(1090, 374, 350, 90, "고장 주입 · 조작반", ["rtu_fault: level_stuck (F1) · level_replay (S1)", "heartbeat 10초 끊김 → 독립 안전 제어 (S6)", "래치는 조작반 확인(rtu_ack)으로만"])

    s.arrow([(710, 170), (770, 170)], "", "bad")
    s.arrow([(1030, 160), (1090, 160)], "Modbus 평문", "bad", lx=1060, ly=150)
    s.arrow([(275, 120), (275, 67), (1005, 67), (1005, 120)], "", "off")      # 구역 제목 위로 지나간다 (기본 차단 · P 때만 노출)
    s.arrow([(770, 300), (710, 300)], "서명 보고", "ok", lx=740, ly=290)
    s.arrow([(710, 340), (770, 340)], "차단 목록", "ok", lx=740, ly=332)
    s.arrow([(1090, 190), (1030, 190)], "", "ok")                            # RTU 사건 (서명) → 라우터 → 서버

    s.marker(310, 145, "S2")
    s.marker(730, 145, "T")
    s.marker(1070, 400, "S1")
    s.marker(1070, 440, "F1")
    s.marker(750, 445, "S6", C["warn"])

    s.zone(20, 495, 1440, 495, f"장애 · 공격 시나리오 - 재현 → 탐지 → 복구 → 복구 확인 자동 ({res['passed']}/{res['total']} 통과 · {res['seconds']}초 · {res['measured_at']})")
    hdr = [(70, "재현"), (420, "센서 사건 → 서버 탐지 (규칙 · Wazuh)"), (930, "탐지까지"), (1060, "복구 (런북)")]
    for x, t in hdr:
        s.text(x, 550, t, 13, 800, C["ink"])
    rows = [
        ("S1", C["bad"], "센서 위조: 직전 30초 재생 (범위 안 · 급변 없음)", "PROC_MODEL → MODEL_MISMATCH (021 · 100120) → 안전 모드 + 센서 격리",
         f"{ev['C1'].get('detect_after_s')}초", "위조 해제 → 안전 모드 해제 → 조작반 확인"),
        ("S2", None, "허용 밖 출발지가 120회 고속 읽기", "NET_POLL · MB_RATE → UNKNOWN_POLLER (017 · 100116) → 출발지 차단", f"{ev['P'].get('unknown_poller_detected_after_s')}초",
         "출발지 확인 → 차단 해제 · 노출 닫기"),
        ("S3", None, "공격자가 수위 상한 170 → 60 (무인증 쓰기)", "MB_WRITE → UNAUTH_WRITE (001) → 차단 + 안전 모드", f"{ev['2'].get('detect_latency_s')}초",
         "안전 모드가 기본값 복원 → 운전원 해제"),
        ("S4", None, "형식 위반 Modbus 3개 · 콘솔이 상한 999", "MB_BAD · CFG_REJECT → INJECTION (022 · 100121) → 차단 · 콘솔은 기록만",
         f"{ev['I'].get('attacker_detected_after_s')}초", "장치가 이미 거부 · 차단 해제"),
        ("T", None, "침해된 콘솔이 수위 상한 170 → 189", "MB_WRITE → SETPOINT_RISK (020 · 100119), IP 허용 목록 규칙은 못 봄", f"{ev['T'].get('detect_after_s')}초",
         "기본값 170 으로 · 콘솔 계정 확인"),
        ("F1", None, "수위 센서 값이 멈춤 (참 수위는 변함)", "PROC_BALANCE → MASS_BALANCE (019 · 100118)", f"{ev['F1'].get('detect_after_s')}초",
         "센서 교체 → 래치면 조작반 확인 → 유량과 일치"),
        ("S5", C["warn"], "OT 링크 지연 800ms", "MB_RESP_SLOW → COMM_DEGRADED (018 · 100117) · RTU 로컬 제어 유지",
         f"{ev['F2'].get('delay_detect_after_s')}초", "링크 복구"),
        ("S6", C["warn"], "OT 링크 손실 100%", f"MB_NO_RESP → COMM_DEGRADED · RTU {ev['F2'].get('rtu_isolated_after_s')}초 뒤 독립 안전 (023)",
         f"{ev['F2'].get('loss_detect_after_s')}초", f"링크 복구, SCADA {ev['F2'].get('hmi_recovered_after_s')}초 뒤 · 보고 큐 전송"),
    ]
    for i, (m, col, what, det, t, fix) in enumerate(rows):
        y = 590 + i * 40
        s.marker(45, y - 5, m, col)
        s.text(70, y, what, 13, 700, C["ink"])
        s.text(420, y, det, 12.5)
        s.text(930, y, t, 13, 700, C["ok"])
        s.text(1060, y, fix, 12.5)
    s.text(40, 920, "증거 묶음: 시나리오마다 공격 전 상태 · 입력 · pcap(sha256) · 룰 번호 · 탐지 · 대응 · 복구 (docs/data/evidence/), 전부 합친 사고 타임라인 timeline.md. "
                    "실제 Wazuh 4.14.10 wazuh-logtest: 실제 로그 40줄 + 샘플 39개 일치.", 12.5, 600, C["ink"])
    s.text(40, 946, "만들며 찾은 문제: 시간 배율(×3) 누락 · 화면 열 때만 폴링 · 고장 뒤 래치로 탱크가 빔 · E2 가 보고를 83분 막음 · 공정 탐지 10분 중복 제거가 다음 사고를 가림(→ 60초)",
           12.5, 600, C["bad"])
    s.text(40, 972, "한계: 물리 · 기준값은 가정 · 펌프와 밸브가 모두 멈춘 구간의 센서 고장은 못 잡음 · 지연은 한 방향만 · 위조는 RTU 안에서 모의 · 같은 PC 반복 측정", 12.5)
    s.save(IMG / "topology_testbed.svg", "도커 테스트베드 - 패킷 탐지 · 탱크 물리 · 장애/공격 시나리오",
           "한 PC 안의 Docker 망 세 개 (otlab). 실제 설비 아님. 측정값은 docs/data/testbed_scenarios.json 에서 읽음. 2026-12-08")


if __name__ == "__main__":
    k8s()
    device_tls()
    testbed()
