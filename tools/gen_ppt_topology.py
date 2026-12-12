"""PPT 2장: 한 화면 실제 토폴로지 (1920x1080). 사용: python tools/gen_ppt_topology.py docs/ppt/img. 주소 · 포트는 testbed compose 기준."""
import sys
from pathlib import Path

OUT = Path(sys.argv[1]); OUT.mkdir(parents=True, exist_ok=True)
BG, INK, MUTED = "#F5F8FA", "#0B1F2E", "#4A6072"
TEAL, TEALD, RED, GREEN = "#1C7293", "#0E4F66", "#D6143A", "#1E8A5A"
PANEL, LINE = "#FFFFFF", "#B9CAD6"
FONT = "'Malgun Gothic','Noto Sans KR',sans-serif"
P, WARN = [], []


def tw(s, size):
    w = 0.0
    for ch in s:
        o = ord(ch)
        w += size * (1.0 if o > 0x2E80 else 0.3 if ch == " " else 0.58)
    return w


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


def text(x, y, s, size=16, fill=INK, weight=400, anchor="start", mono=False):
    ff = ' font-family="Consolas,monospace"' if mono else ""
    P.append(f'<text x="{x}" y="{y}" font-size="{size}" fill="{fill}" font-weight="{weight}" text-anchor="{anchor}"{ff}>{s}</text>')


def box(x, y, w, h, title, lines=(), kind="ok", dash=False, size=16, tsize=19):
    stroke = {"ok": TEAL, "bad": RED, "plain": LINE}[kind]
    d = ' stroke-dasharray="7 5"' if dash else ""
    P.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="10" fill="{PANEL}" stroke="{stroke}" stroke-width="2.2"{d}/>')
    ty = y + 8 + tsize
    tl = wrap(title, tsize, w - 20)
    for t in tl:
        text(x + 12, ty, t, tsize, RED if kind == "bad" else TEALD, 800); ty += tsize + 4
    ty += 2
    for ln in lines:
        for t in wrap(ln, size, w - 22):
            text(x + 12, ty, t, size, INK); ty += size + 5
    if ty - 5 > y + h - 4:
        WARN.append(f"OVERFLOW {title}: need {ty-5-y} have {h}")


def zone(x, y, w, h, title, fill, stroke):
    P.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="14" fill="{fill}" stroke="{stroke}" stroke-width="2"/>')
    text(x + 14, y + 26, title, 19, stroke, 800)


def arrow(pts, color=GREEN, dash=False, label=None, lx=None, ly=None, anchor="middle", both=False):
    d = "M" + " L".join(f"{a},{b}" for a, b in pts)
    m = "ag" if color == GREEN else "ar" if color == RED else "at"
    ms = f' marker-start="url(#{m}s)"' if both else ""
    da = ' stroke-dasharray="9 6"' if dash else ""
    P.append(f'<path d="{d}" fill="none" stroke="{color}" stroke-width="3"{da} marker-end="url(#{m})"{ms}/>')
    if label:
        text(lx, ly, label, 15, color, 700, anchor)


# ── 머리말 ──
text(50, 52, "인프라 토폴로지 - 실제로 만들고 실행한 구성 전체", 36, INK, 800)
text(50, 82, "모든 구간이 한 PC 안(127.0.0.1 · Docker)이거나 Wokwi 시뮬레이터이며 실제 시설이 아니다. 주소 · 포트는 compose · 설정 파일 기준.", 18, MUTED)

# ── A. 운영 경로 ──
text(50, 124, "A  운영 경로 : 장치 → 인터넷 → 관제 서버", 21, TEAL, 800)
box(50, 138, 400, 330, "① 현장 · ESP32 RTU (Wokwi)", [
    "입력: 초음파 수위 · PIR 침입 · DHT22 · LM35(모터 온도) · 버튼 4 · ADC 3(pH · 탁도 · 염소)",
    "출력: 서보 2(출입문 · 유출 밸브) · 유입 펌프 LED · 부저 · LCD",
    "장치 방어: PIN 레이트 리밋 · 센서 위조 래치 · 모터 과열 인터록 · 서명된 사건 기록",
    "필드버스: 센서 ECU ↔ 구동 ECU (가상 CAN)",
    "시리얼 115200: 사건 로그 EVENT(JSON 한 줄) · 링 버퍼 50건 · log/stat 명령(읽기 전용) · 패리티 옵션(8E1)",
    "MicroPython · C++ 두 판"], size=17)
arrow([(450, 270), (560, 270)], GREEN, label="HTTPS", lx=505, ly=250)
text(505, 296, "TLS · 토큰", 14, GREEN, 700, "middle"); text(505, 314, "HMAC", 14, GREEN, 700, "middle"); text(505, 332, "일련번호", 14, GREEN, 700, "middle")
box(560, 200, 190, 150, "② 인터넷", ["Cloudflare 터널", "HTTP(S)만 통과", "PC 로 들어오는 포트 없음"])
arrow([(750, 270), (800, 270)], GREEN)

zone(800, 138, 790, 330, "③ 관제 서버 (이 PC · 127.0.0.1)", "#EAF3F8", TEAL)
box(814, 172, 190, 130, "nginx :8090", ["보안 헤더 · 레이트 리밋", "/api · /healthz 만 전달"], size=15, tsize=18)
box(1018, 172, 232, 130, "FastAPI", ["서명(HMAC) · 시각 · 일련번호 검증", "사이트별 권한 · 숨은 API 기록"], size=15, tsize=18)
box(1264, 172, 312, 130, "SQLite", ["사건 · 탐지 · 차단 · 안전 모드 · 대응 · 보고서 저장"], size=15, tsize=18)
arrow([(1004, 235), (1018, 235)], GREEN); arrow([(1250, 235), (1264, 235)], GREEN)
box(814, 330, 280, 134, "탐지 (규칙 RTU-001~023)", ["느린 PIN 대입 · 숨은 API", "Modbus 비인가 쓰기 · 폴링", "물질수지 · 모델 불일치", "발전 계량 · 정수장 센서 관계"], size=15, tsize=18)
box(1112, 330, 220, 128, "자동 대응", ["출발지 차단 + 안전 모드", "15분 TTL · 운전원 해제"], size=15, tsize=18)
box(1350, 330, 226, 128, "AI 사고 보고서", ["로컬 LLM: Ollama", "qwen2.5 7B", "키 없으면 규칙 보고서"], size=15, tsize=18)
arrow([(1130, 302), (1130, 316), (954, 316), (954, 330)], GREEN)
arrow([(1094, 394), (1112, 394)], GREEN); arrow([(1332, 394), (1350, 394)], GREEN)

# 연계 · 관측 열
text(1618, 124, "④ 연계 · 관측", 21, TEAL, 800)
box(1618, 138, 262, 76, "Modbus 게이트웨이 :5020", ["허니팟 · 127.0.0.1 만 열림"], size=14, tsize=16)
box(1618, 224, 262, 84, "스마트그리드 (원본 · 인증 없음)", ["Flask :5000 · MongoDB", "Mosquitto :1883"], kind="bad", size=14, tsize=16)
box(1618, 318, 262, 72, "mqtt-plant TLS :8883", ["인증 · ACL · exporter"], size=14, tsize=16)
box(1618, 400, 262, 68, "Prometheus · Grafana", [":9090 · :3000 지표 · 대시보드"], size=14, tsize=16)
arrow([(1590, 235), (1618, 176)], GREEN, both=False)
arrow([(1590, 260), (1618, 262)], GREEN)

# ── B. 도커 테스트베드 ──
text(50, 506, "B  Docker 테스트베드 (otlab) : 망 3개 + 방화벽 라우터 - 공격 · 방어를 실제 패킷으로 재현", 21, TEAL, 800)
zone(50, 530, 300, 330, "공격망 192.168.30.0/24", "#FDECEF", RED)
box(70, 580, 260, 110, "공격자 .10", ["nmap · Modbus 쓰기", "고속 폴링 · 형식 위반"], kind="bad", size=15, tsize=18)

zone(380, 530, 510, 330, "IT 192.168.20.0/24", "#EAF3F8", TEAL)
box(396, 576, 230, 112, "정수장 화면 .21 :8110 *", ["읽기 전용 SCADA 화면"], dash=True, size=15, tsize=17)
box(644, 576, 226, 112, "관제 서버 .10 :8000", ["탐지 · 대응 · 차단 목록", "(위 ③ 의 서버 코드)"], size=15, tsize=17)
box(396, 706, 230, 112, "침해 가정 PC .66", ["IT → OT 이동 시험"], kind="bad", size=15, tsize=17)
box(644, 706, 226, 112, "SCADA 화면 .20 :8095", ["1초마다 FC04 · FC01 읽기", "(mgmt 망 → 127.0.0.1)"], size=15, tsize=17)

zone(940, 530, 300, 330, "라우터 .254 (세 망)", "#FFFFFF", INK)
box(956, 576, 268, 240, "nftables 기본 거부", [
    "허용은 둘뿐:",
    "SCADA → RTU :502",
    "RTU → 서버 :8000 (NAT)",
    "ids.py 패킷 센서:",
    "스캔 · 쓰기 · 이동 · 폴링 · 지연 · 물질수지 · 모델",
    "서버 차단 목록을 1초마다 방화벽에 반영"], size=15, tsize=18)

zone(1290, 530, 590, 330, "OT 192.168.10.0/24", "#EEF6F1", GREEN)
box(1306, 566, 270, 96, "RTU 에뮬레이터 .10 :502", ["인증 없음 · 장치 logic.py 그대로", "탱크 물리 · 시간 배율 3"], size=15, tsize=17)
box(1592, 566, 272, 96, "사이드카 .11 :5021 *", ["신원 · 역할 · 값 범위 · 분당 횟수 정책"], dash=True, size=15, tsize=17)
box(1306, 674, 270, 96, "정수장 에뮬레이터 .12 :502 *", ["센서 19개 · 공정 10단계"], dash=True, size=15, tsize=17)
box(1592, 674, 272, 96, "사이드카 .13 :5022 *", ["정수장 앞 · 센서 관계 R1~R4"], dash=True, size=15, tsize=17)

box(1306, 782, 558, 70, "PLC .14 :502 + 원격 I/O .15 *", ["OpenPLC v3 · ST 수위 제어 100ms · 공격·방어 7/7"], dash=True, size=15, tsize=17)

# 화살표 (라우터 중심)
arrow([(870, 740), (956, 740)], GREEN, label=":502", lx=913, ly=730)                 # SCADA -> 라우터
arrow([(956, 640), (870, 640)], GREEN, label=":8000", lx=913, ly=630)                # 라우터 -> 서버
arrow([(1224, 628), (1306, 628)], GREEN, label=":502", lx=1265, ly=618)              # 라우터 -> RTU
arrow([(1306, 668), (1224, 668)], GREEN, label="사건", lx=1265, ly=690)              # RTU -> 라우터
arrow([(340, 640), (340, 522), (1180, 522), (1180, 576)], RED, dash=True, label="공격망 → OT · IT : 기본 거부", lx=1050, ly=514)
arrow([(526, 818), (526, 840), (1000, 840), (1000, 816)], RED, dash=True, label="침해 PC → OT : 기본 거부", lx=760, ly=834)

# ── C. 보증 ──
text(50, 892, "C  보증과 정책 확인", 21, TEAL, 800)
box(50, 906, 600, 128, "GitHub CI · 공개 레포 reservoir-rtu-lab", [
    "시험 724개 통과 (이 PC, 12-10) · SBOM · grype · KEV · Nuclei · CodeQL · gitleaks · Dependabot",
    "악성 목록 대조 · PURL · VEX · 교차검증 · 설치 해시 고정 · PyPI 감사 매일"], size=15, tsize=18)
box(672, 906, 560, 128, "매일 보고서 (작업 스케줄러 08:00)", [
    "코드 규칙이 상태 판단, 로컬 LLM 은 서술만 → 검증기가 없는 근거 · 숫자 거부 → 공개 레포 rtu-reports"], size=15, tsize=18)
box(1254, 906, 626, 128, "구역 정책을 세 기반에서 집행 확인", [
    "도커 라우터 시나리오 17/17 · OPNsense VM 10/10 · 쿠버네티스 924 프로브(기대와 다른 열림 0)"], size=15, tsize=18)

# 범례
P.append(f'<path d="M50,1052 h56" stroke="{GREEN}" stroke-width="3" marker-end="url(#ag)"/>')
text(116, 1058, "허용 통로 · 인증됨", 15, MUTED)
P.append(f'<path d="M300,1052 h56" stroke="{RED}" stroke-width="3" stroke-dasharray="9 6" marker-end="url(#ar)"/>')
text(366, 1058, "기본 거부 · 인증 없음", 15, MUTED)
P.append(f'<rect x="560" y="1040" width="44" height="22" rx="5" fill="#fff" stroke="{TEAL}" stroke-width="2" stroke-dasharray="6 4"/>')
text(614, 1058, "* 사이드카 구성 · 정수장 구성에서만 존재 (덮어쓰기 파일, 함께 켜지 않음)", 15, MUTED)

defs = (f'<defs>'
        + "".join(f'<marker id="{i}" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,0L10,5L0,10z" fill="{c}"/></marker>'
                  for i, c in (("ag", GREEN), ("ar", RED), ("at", TEAL)))
        + '</defs>')
svg = (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1920 1080" width="1920" height="1080" font-family="{FONT}" '
       f'role="img" aria-label="무인 배수지 RTU 보안 관제의 전체 인프라 토폴로지">{defs}<rect width="1920" height="1080" fill="{BG}"/>' + "".join(P) + "</svg>")
(OUT / "topology_onepage.svg").write_text(svg, encoding="utf-8", newline="\n")
print("wrote", OUT / "topology_onepage.svg")
for w in WARN:
    print(w)
