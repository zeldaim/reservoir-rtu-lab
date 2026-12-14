"""최종 토폴로지 (2026-12-14, 제출용) - 운영 경로 · 필드버스 · 쿠버네티스 배치 · 도커 테스트베드 · 보증을 한 장에.

사용: python tools/gen_final_topology.py docs/img   -> topology_final.svg (1920x1280)
PNG: Edge 헤드리스로 변환 (tools/make_topology_png.sh topology_final 1920 1280).
주소 · 포트는 testbed compose · network/k8s/microservices/gen.py · fieldbus/live 기준. 그린 것은 모두 실제로 만들고 실행한 것이다.
"""
import sys
from pathlib import Path

OUT = Path(sys.argv[1] if len(sys.argv) > 1 else "docs/img"); OUT.mkdir(parents=True, exist_ok=True)
W, H = 1920, 1280
BG, INK, MUTED = "#F5F8FA", "#0B1F2E", "#4A6072"
TEAL, TEALD, RED, GREEN, AMBER = "#1C7293", "#0E4F66", "#D6143A", "#1E8A5A", "#B7791F"
PANEL, LINE = "#FFFFFF", "#B9CAD6"
FONT = "'Malgun Gothic','Noto Sans KR',sans-serif"
P, WARN = [], []


def tw(s, size):
    return sum(size * (1.0 if ord(ch) > 0x2E80 else 0.3 if ch == " " else 0.58) for ch in s)


def wrap(s, size, width):
    lines, cur = [], ""
    for tok in s.split(" "):
        t = (cur + " " + tok).strip()
        if tw(t, size) <= width or not cur:
            cur = t
        else:
            lines.append(cur); cur = tok
    lines.append(cur)
    return lines


def esc(s):
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def text(x, y, s, size=16, fill=INK, weight=400, anchor="start"):
    P.append(f'<text x="{x}" y="{y}" font-size="{size}" fill="{fill}" font-weight="{weight}" text-anchor="{anchor}">{esc(s)}</text>')


def box(x, y, w, h, title, lines=(), kind="ok", dash=False, size=15, tsize=17):
    stroke = {"ok": TEAL, "bad": RED, "plain": LINE, "warn": AMBER}[kind]
    d = ' stroke-dasharray="7 5"' if dash else ""
    P.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="10" fill="{PANEL}" stroke="{stroke}" stroke-width="2.2"{d}/>')
    ty = y + 7 + tsize
    for t in wrap(title, tsize, w - 20):
        text(x + 11, ty, t, tsize, RED if kind == "bad" else TEALD, 800); ty += tsize + 4
    ty += 2
    for ln in lines:
        for t in wrap(ln, size, w - 22):
            text(x + 11, ty, t, size, INK); ty += size + 5
    if ty - 5 > y + h - 3:
        WARN.append(f"OVERFLOW {title}: need {ty - 5 - y} have {h}")


def zone(x, y, w, h, title, fill, stroke):
    P.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="14" fill="{fill}" stroke="{stroke}" stroke-width="2"/>')
    text(x + 14, y + 25, title, 18, stroke, 800)


def arrow(pts, color=GREEN, dash=False, label=None, lx=None, ly=None, anchor="middle", both=False):
    d = "M" + " L".join(f"{a},{b}" for a, b in pts)
    m = {GREEN: "ag", RED: "ar", AMBER: "aa"}.get(color, "at")
    ms = f' marker-start="url(#{m})"' if both else ""
    da = ' stroke-dasharray="9 6"' if dash else ""
    P.append(f'<path d="{d}" fill="none" stroke="{color}" stroke-width="3"{da} marker-end="url(#{m})"{ms}/>')
    if label:
        text(lx, ly, label, 14, color, 700, anchor)


def section(y, s):
    text(50, y, s, 20, TEAL, 800)


# ── 머리말 ──
text(50, 50, "최종 토폴로지 - 무인 배수지 원격감시 장치(RTU)와 보안 관제", 34, INK, 800)
text(50, 80, "실제로 만들고 실행한 구성만 그렸다. 모두 Wokwi 시뮬레이터 · 한 PC 의 Docker / WSL 안이며 실제 시설이 아니다. 주소 · 포트는 설정 파일 기준 (2026-12-14).", 17, MUTED)

# ── A. 운영 경로 ──
section(118, "A  운영 경로 : 현장 장치 → 인터넷 → 관제 서버 → 연계 · 관측")
box(50, 132, 380, 318, "① 현장 장치 · ESP32 RTU (Wokwi)", [
    "입력: 초음파 수위 · PIR 침입 · DHT22 온습도 · LM35 모터 온도 · 버튼 4 · ADC 3 (pH · 탁도 · 염소)",
    "출력: 서보 2 (출입문 · 유출 밸브) · 유입 펌프 · 부저 · LCD",
    "장치 방어: PIN 레이트 리밋 · 센서 위조 래치 · 모터 과열 인터록 · 서명된 사건",
    "작업 분리 (C++ FreeRTOS 7개 · MicroPython asyncio 8개), 제어 주기 200ms",
    "펌웨어: MicroPython (제출 기준) · C++ 원형 · C 안전 라이브러리",
    "시리얼 115200: EVENT 한 줄 JSON · log / stat"], size=15, tsize=18)
arrow([(430, 262), (520, 262)], GREEN, label="HTTPS", lx=475, ly=244)
for i, s in enumerate(("TLS · 토큰", "HMAC 서명", "시각 · 일련번호")):
    text(475, 288 + i * 18, s, 13, GREEN, 700, "middle")
box(520, 196, 170, 150, "② 인터넷", ["Cloudflare 터널", "HTTP(S)만 통과", "PC 로 들어오는 포트 없음"], size=14, tsize=17)
arrow([(690, 262), (734, 262)], GREEN)

zone(734, 132, 830, 318, "③ 관제 서버 (이 PC, 127.0.0.1)", "#EAF3F8", TEAL)
box(748, 166, 196, 124, "nginx :8090", ["보안 헤더 · 레이트 리밋", "/api · /healthz 만 전달"], size=14)
box(958, 166, 262, 124, "FastAPI (사건 수신)", ["서명 · 시각 · 일련번호 검증", "사이트별 권한 (BOLA 차단)"], size=14)
box(1234, 166, 316, 124, "저장소", ["사건 · 탐지 · 차단 · 안전 모드 · 대응 · 보고서", "(단일 서버 SQLite / 쿠버네티스 Postgres)"], size=14)
arrow([(944, 228), (958, 228)], GREEN); arrow([(1220, 228), (1234, 228)], GREEN)
box(748, 312, 296, 130, "탐지 규칙 (RTU-001~023)", ["느린 PIN 대입 · BOLA · 숨은 API", "Modbus 비인가 쓰기 · 폴링", "물질수지 · 예측 모델 · 센서 관계"], size=14)
box(1060, 312, 230, 130, "자동 대응", ["출발지 차단 + 안전 모드", "15분 TTL · 운전원 해제", "알림 전송"], size=14)
box(1306, 312, 244, 130, "AI 사고 보고서", ["로컬 LLM (Ollama qwen2.5 7B)", "위험도 하한은 코드가 강제", "키 없으면 규칙 보고서"], size=14)
arrow([(1088, 290), (1088, 302), (896, 302), (896, 312)], GREEN)
arrow([(1044, 376), (1060, 376)], GREEN); arrow([(1290, 376), (1306, 376)], GREEN)

text(1588, 118, "④ 연계 · 관측", 20, TEAL, 800)
box(1588, 132, 292, 60, "Modbus 게이트웨이 :5020", ["SCADA 로 상태 공개 · 허니팟"], size=13, tsize=15)
box(1588, 196, 292, 60, "스마트그리드 원본 (인증 없음)", ["Flask :5000 · Mosquitto :1883"], kind="bad", size=13, tsize=15)
box(1588, 260, 292, 60, "mqtt-plant TLS :8883", ["인증 · ACL · 지표 exporter"], size=13, tsize=15)
box(1588, 324, 292, 60, "Prometheus :9090 · Grafana :3000", ["지표 · 배수지 · 필드버스 대시보드"], size=13, tsize=15)
box(1588, 388, 292, 62, "Wazuh 매니저 → Slack", ["룰 39개 · 레벨 7 이상만 알림"], size=13, tsize=15)
arrow([(1564, 200), (1588, 160)], GREEN)
arrow([(1564, 400), (1588, 418)], GREEN)

# ── A2. 필드버스 + 쿠버네티스 ──
section(484, "A2  장치 안쪽 : 필드버스 (가상 CAN)")
zone(50, 496, 860, 214, "센서 ECU ↔ CAN 버스 ↔ 구동 ECU (프레임 수준 시뮬레이션 · 리눅스 vcan0)", "#FFF8EC", AMBER)
box(66, 534, 170, 92, "센서 ECU", ["수위 · 모터 값", "MAC 4B + 카운터"], kind="warn", size=14, tsize=16)
box(256, 534, 236, 92, "CAN 버스 (bus.py)", ["오류 카운터 TEC · 버스오프", "SocketCAN vcan0 어댑터"], kind="warn", size=14, tsize=16)
box(512, 534, 170, 92, "구동 ECU", ["펌프 · 밸브", "인증 실패 프레임 무시"], kind="warn", size=14, tsize=16)
box(702, 534, 192, 92, "게이트웨이 · CAN-IDS", ["모르는 ID · 폭주 · 재전송", "물질수지 검사"], kind="warn", size=14, tsize=16)
arrow([(236, 580), (256, 580)], AMBER, both=True); arrow([(492, 580), (512, 580)], AMBER, both=True)
arrow([(682, 580), (702, 580)], AMBER)
box(66, 640, 400, 62, "ECU 별 키 (Keyring) · 동기화 모드", ["털린 센서 ECU 의 명령 위조 차단"], kind="warn", size=13, tsize=15)
box(482, 640, 412, 62, "하드웨어 IDS (Verilog) · 실시간 관제 :9106", ["Yosys 합성 · cocotb 시험 · Prometheus 지표"], kind="warn", size=13, tsize=15)
arrow([(240, 450), (240, 496)], AMBER, dash=True)

text(940, 484, "A3  서버를 서비스 9개로 나눈 배치 (쿠버네티스)", 20, TEAL, 800)
zone(940, 496, 940, 214, "kind (k8s 1.33) + Calico · 같은 서버 코드, SERVICE_ROLE 로 역할만 다름", "#EAF3F8", TEAL)
box(956, 534, 150, 76, "gateway", ["nginx · 유일한 입구"], size=13, tsize=15)
box(1122, 534, 150, 76, "ingest ×2", ["수신 · 일련번호"], size=13, tsize=15)
box(1288, 534, 150, 76, "operator", ["운전원 API"], size=13, tsize=15)
box(1454, 534, 140, 76, "report", ["보고서 (내부)"], size=13, tsize=15)
box(1610, 534, 254, 76, "redis · postgres", ["공유 상태 · Redis Streams · 저장"], size=13, tsize=15)
box(1122, 624, 150, 76, "detection ×2", ["탐지 워커"], size=13, tsize=15)
box(1288, 624, 150, 76, "response", ["차단 · 안전 모드"], size=13, tsize=15)
box(1454, 624, 140, 76, "alert", ["Slack 전송"], size=13, tsize=15)
box(1610, 624, 254, 80, "격리", ["NetworkPolicy 54 경로 중 14개만 · mTLS · Terraform 72"], size=13, tsize=15)
arrow([(1106, 572), (1122, 572)], GREEN); arrow([(1438, 572), (1454, 572)], GREEN)
arrow([(1272, 662), (1288, 662)], GREEN); arrow([(1438, 662), (1454, 662)], GREEN)
arrow([(1197, 610), (1197, 624)], GREEN)
arrow([(1440, 450), (1440, 496)], TEAL, dash=True, label="같은 서버의 다른 배치", lx=1560, ly=482)

# ── B. 도커 테스트베드 ──
section(740, "B  Docker 테스트베드 (otlab) : 망 3개 + 방화벽 라우터")
zone(50, 760, 300, 316, "공격망 192.168.30.0/24", "#FDECEF", RED)
box(68, 806, 264, 104, "공격자 .10", ["nmap · Modbus 쓰기", "고속 폴링 · 형식 위반"], kind="bad")
zone(378, 760, 512, 316, "IT 192.168.20.0/24", "#EAF3F8", TEAL)
box(394, 800, 232, 112, "정수장 화면 .21 :8110 *", ["읽기 전용 SCADA 화면"], dash=True)
box(642, 800, 232, 112, "관제 서버 .10 :8000", ["탐지 · 대응 · 차단 목록", "(위 ③ 과 같은 코드)"])
box(394, 924, 232, 112, "침해 가정 PC .66", ["IT → OT 이동 시험"], kind="bad")
box(642, 924, 232, 112, "SCADA 화면 .20 :8095", ["1초마다 FC04 · FC01 읽기"])
zone(918, 760, 330, 316, "라우터 .254 (세 망을 잇는다)", "#FFFFFF", INK)
box(934, 800, 298, 236, "nftables 기본 거부", [
    "허용은 둘뿐:", "SCADA → RTU :502", "RTU → 서버 :8000",
    "ids.py 패킷 센서: 스캔 · 쓰기 · 이동 · 폴링 · 지연 · 물질수지 · 모델",
    "서버 차단 목록을 1초마다 방화벽에 반영"])
zone(1276, 760, 604, 316, "OT 192.168.10.0/24", "#EEF6F1", GREEN)
box(1292, 796, 280, 92, "RTU 에뮬레이터 .10 :502", ["장치 logic.py 그대로 · 탱크 물리"], size=14, tsize=16)
box(1588, 796, 276, 92, "사이드카 .11 :5021 *", ["신원 · 역할 · 값 범위 · 분당 횟수"], dash=True, size=14, tsize=16)
box(1292, 898, 280, 82, "정수장 에뮬레이터 .12 *", ["센서 19개 · 공정 10단계"], dash=True, size=14, tsize=16)
box(1588, 898, 276, 82, "사이드카 .13 :5022 *", ["센서 관계 R1~R4"], dash=True, size=14, tsize=16)
box(1292, 990, 572, 76, "현장 PLC .14 :502 + 원격 I/O .15 *", ["OpenPLC v3 · ST 수위 제어 100ms · HH 인터록 · 의심 래치"], dash=True, size=14, tsize=16)
arrow([(874, 980), (934, 980)], GREEN, label=":502", lx=904, ly=970)
arrow([(934, 856), (874, 856)], GREEN, label=":8000", lx=904, ly=846)
arrow([(1232, 842), (1292, 842)], GREEN, label=":502", lx=1262, ly=832)
arrow([(1292, 872), (1232, 872)], GREEN, label="사건", lx=1262, ly=894)
arrow([(332, 858), (360, 858), (360, 752), (1100, 752), (1100, 800)], RED, dash=True, label="공격망 → IT · OT : 기본 거부 (공격 · 방어를 실제 패킷으로 재현)", lx=1112, ly=757, anchor="start")
arrow([(510, 1036), (510, 1062), (1000, 1062), (1000, 1036)], RED, dash=True, label="침해 PC → OT : 기본 거부", lx=760, ly=1056)

# ── C. 보증 ──
section(1110, "C  보증과 정책 확인")
box(50, 1122, 600, 112, "자동 시험 (GitHub Actions CI)", [
    "시험 1,022개 · 17묶음 통과 (main 5d2c22a)", "CodeQL · gitleaks · zizmor · Scorecard · SBOM · 취약점 게이트 · PyPI 출처 감사"], size=14)
box(668, 1122, 560, 112, "12-14 재검증", [
    "워크플로 7개 수동 실행 전부 통과 · Python/C 동등성 273 통과", "자동 뮤테이션 151/165 · 공격 묶음 51개 중 49개 기대대로"], size=14)
box(1246, 1122, 634, 112, "구역 정책을 세 기반에서 집행 확인", [
    "도커 라우터 시나리오 · OPNsense VM 10/10", "쿠버네티스 NetworkPolicy 924 프로브 (기대와 다른 열림 0)"], size=14)

# 범례
y = 1258
P.append(f'<path d="M50,{y - 6} h52" stroke="{GREEN}" stroke-width="3" marker-end="url(#ag)"/>'); text(110, y, "허용 통로 · 인증됨", 14, MUTED)
P.append(f'<path d="M280,{y - 6} h52" stroke="{RED}" stroke-width="3" stroke-dasharray="9 6" marker-end="url(#ar)"/>'); text(340, y, "기본 거부 · 인증 없음", 14, MUTED)
P.append(f'<path d="M530,{y - 6} h52" stroke="{AMBER}" stroke-width="3" marker-end="url(#aa)"/>'); text(590, y, "필드버스 (CAN 프레임)", 14, MUTED)
P.append(f'<rect x="780" y="{y - 17}" width="40" height="20" rx="5" fill="#fff" stroke="{TEAL}" stroke-width="2" stroke-dasharray="6 4"/>')
text(828, y, "* 사이드카 · 정수장 · PLC 구성에서만 켜짐 (덮어쓰기 compose 파일)", 14, MUTED)

defs = ('<defs>' + "".join(
    f'<marker id="{i}" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,0L10,5L0,10z" fill="{c}"/></marker>'
    for i, c in (("ag", GREEN), ("ar", RED), ("at", TEAL), ("aa", AMBER))) + '</defs>')
svg = (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" height="{H}" font-family="{FONT}" '
       f'role="img" aria-label="무인 배수지 RTU 보안 관제의 최종 토폴로지">{defs}<rect width="{W}" height="{H}" fill="{BG}"/>' + "".join(P) + "</svg>")
(OUT / "topology_final.svg").write_text(svg, encoding="utf-8", newline="\n")
print("wrote", OUT / "topology_final.svg")
for w in WARN:
    print(w)
