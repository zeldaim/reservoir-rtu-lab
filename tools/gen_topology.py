#!/usr/bin/env python3
"""인프라 토폴로지 그림 생성 — docs/img/topology.svg (그림 원본). PNG 는 Edge 로 변환한다 (tools/make_topology_png.sh).

그림에 넣는 기준: 이 저장소에서 **실제로 만들고 실행해 본 것만** 그린다. 만들었지만 연결하지 못한 것은 회색 점선으로 표시한다.
색 = 신뢰 수준:  초록 실선 = 인증 · 서명이 있는 구간 / 빨강 점선 = 인증이 없는 구간 / 회색 점선 = 만들지 않았거나 연결하지 않음.
"""
from pathlib import Path
from xml.sax.saxutils import escape

OUT = Path(__file__).resolve().parents[1] / "docs" / "img" / "topology.svg"
W, H = 1500, 2405
C = {"ok": "#1a7f37", "bad": "#cf222e", "off": "#8c959f", "ink": "#1f2328", "zone": "#f6f8fa", "zoneb": "#d0d7de"}

parts: list[str] = []


def zone(x, y, w, h, title, right=False):
    parts.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="14" fill="{C["zone"]}" stroke="{C["zoneb"]}" stroke-width="1.5"/>')
    tx, anchor = (x + w - 16, "end") if right else (x + 16, "start")      # right=True: 제목을 오른쪽 끝에 (왼쪽을 지나는 화살표와 안 겹치게)
    parts.append(f'<text x="{tx}" y="{y + 26}" font-size="16" font-weight="700" text-anchor="{anchor}" fill="#57606a">{escape(title)}</text>')


def box(x, y, w, h, title, lines=(), kind="ok"):
    col = C[kind]
    dash = ' stroke-dasharray="7 5"' if kind != "ok" else ""
    parts.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="10" fill="#fff" stroke="{col}" stroke-width="2.2"{dash}/>')
    parts.append(f'<text x="{x + w / 2}" y="{y + 25}" font-size="15" font-weight="700" text-anchor="middle" fill="{C["ink"]}">{escape(title)}</text>')
    for i, ln in enumerate(lines):
        parts.append(f'<text x="{x + w / 2}" y="{y + 47 + i * 18}" font-size="12.5" text-anchor="middle" fill="#57606a">{escape(ln)}</text>')


def arrow(pts, label="", kind="ok", lx=None, ly=None, both=False, anchor="middle"):
    col = C[kind]
    dash = ' stroke-dasharray="8 6"' if kind != "ok" else ""
    d = "M " + " L ".join(f"{x},{y}" for x, y in pts)
    parts.append(f'<path d="{d}" fill="none" stroke="{col}" stroke-width="2.2"{dash} marker-end="url(#a-{kind})"'
                 + (f' marker-start="url(#s-{kind})"' if both else "") + "/>")
    if label:
        mx = lx if lx is not None else (pts[0][0] + pts[-1][0]) / 2
        my = ly if ly is not None else (pts[0][1] + pts[-1][1]) / 2 - 8
        for j, t in enumerate(label.split("|")):          # 줄바꿈은 | 로 쓴다
            parts.append(f'<text x="{mx}" y="{my + j * 15}" font-size="12" font-weight="600" text-anchor="{anchor}" fill="{col}" '
                         f'stroke="#fff" stroke-width="4" paint-order="stroke">{escape(t)}</text>')


# ── 구역 ──
zone(20, 70, 330, 640, "① 현장 (Wokwi 시뮬레이터 — 실물 아님)")
zone(390, 70, 160, 640, "② 인터넷")
zone(590, 70, 440, 640, "③ RTU 관제 서버 (이 PC)")
zone(1070, 70, 410, 360, "④ SCADA 구간 (이 PC 127.0.0.1)")
zone(1070, 450, 410, 260, "⑥ 정수장 관제 (시뮬레이션 · 이 PC)")
zone(590, 730, 890, 190, "⑤ 스마트그리드 스택 (Docker Hub: siuj/smartgrid-flask 등 — 인증 없음)", right=True)

# ① ESP32
box(45, 110, 280, 130, "ESP32 RTU (MicroPython · C++ 원형)", ["asyncio 작업 7개: process · input · sound", "sensor · env · net · console", "사건 기록 · HMAC 서명 · TLS 전송", "서버 전송: C++ · MicroPython 은 11-29 만"])
box(45, 270, 280, 118, "입력 (센서)", ["초음파=수위 · PIR=침입", "DHT22=설비실 온습도", "LM35(가변저항)=모터 온도 · 버튼 4개", "ADC 3개(가변저항)=pH · 탁도 · 염소 (정수장)"])
box(45, 400, 280, 100, "출력 (장치)", ["서보 2개=출입문 · 유출 밸브", "LED=유입 펌프 · 부저", "LCD 2줄 · 모터 과열 인터록"])
box(45, 530, 280, 150, "현장 방어 (장치 안)", ["PIN 레이트 리밋 (60초 5회 → 30초 잠금,", "반복 시 2배, 최대 16배)", "수위 급변 · 넘침 · 고갈 경보", "인증 없는 움직임 = INTRUSION", "서명된 업데이트 적용은 미구현"])
arrow([(185, 240), (185, 270)])
arrow([(185, 388), (185, 400)])

# ② 터널
box(405, 250, 130, 120, "Cloudflare 터널", ["HTTP(S)만 통과", "Wokwi Wi-Fi 는", "인터넷으로만 나감"])

# ③ 서버
box(615, 110, 390, 110, "RTU 관제 서버 (FastAPI :8090)", ["토큰 + HMAC 서명 + 시각 + 일련번호 검증", "사이트별 권한 (남의 사이트 403) · 숨은 API 호출 기록", "SQLite 저장: 사건 · 탐지 · 차단 · 안전 모드 · 대응 · 보고서"])
box(615, 250, 390, 118, "탐지 (규칙 기반 — ML 아님)", ["느린 PIN 무차별 대입 (30분 10회) · 숨은 API", "발전 계량 불일치 (수위·밸브 ↔ 계량 kW)", "비인가 Modbus 쓰기 (허용 목록 밖 출발지)", "정수장 센서 이상 반복 · 센서 관계 깨짐 (3.39)"])
box(615, 380, 390, 100, "자동 대응 (7단계 — Modbus 구간만 집행)", ["출발지 차단 + 안전 모드, 15분 TTL", "운전원이 즉시 해제 · 차단 제외 목록", "첫 쓰기는 못 막음 (탐지 뒤 집행)"])
box(615, 510, 390, 100, "AI 사고 보고서 (API 키는 서버에만)", ["로컬 LLM(Ollama Qwen2.5 7B)으로 확인함", "Claude API 는 키가 없어 미확인", "규칙 기반으로 대체 · risk_floor 로 위험도 하한 강제"])
box(615, 635, 390, 60, "조회 API (운전원 토큰 — 자기 사이트만)", ["운전원 · 브리지 · 게이트웨이가 사용"])
arrow([(810, 220), (810, 250)])
arrow([(810, 368), (810, 380)])
arrow([(810, 480), (810, 510)])

# ④ SCADA
box(1120, 110, 340, 140, "Modbus TCP 게이트웨이 (:5020)", ["pymodbus 3.7.4 · 127.0.0.1 에만 열림", "입력 레지스터: 수위 · 발전 kW · 양수 kW", "코일: 밸브 · 펌프", "읽기 밖 요청은 서버에 서명 보고", "차단 · 안전 모드면 쓰기 거부 (읽기 허용)"])
box(1120, 320, 340, 90, "SCADA · 공격 도구 (scada_demo.py)", ["read = 정상 읽기 / attack = 인증 없는 FC05 쓰기", "Modbus 에는 로그인이 없다"], "bad")

# ⑤ 스마트그리드
box(615, 775, 200, 90, "브리지 (bridge.py)", ["서버 상태를 읽어", "Flask 로 전달 (읽기 전용)", "plant_bridge: MQTT TLS plant/*"])
box(870, 775, 180, 90, "Flask :5000", ["POST /publish · GET /logs", "인증 · 입력 검증 없음"], "bad")
box(1100, 765, 170, 55, "MongoDB", ["smartgrid.logs"], "bad")
box(1100, 835, 170, 60, "MQTT 브로커", ["mosquitto :1883 · grid/data"], "bad")
box(1300, 765, 160, 130, "Grafana", ["이미지만 있고", "연결하지 않음"], "off")

# ⑥ 정수장
box(1090, 485, 370, 62, "정수장 에뮬레이터 (Modbus :5030)", ["10단계 공정 모델 · 센서 19개 · 3개는 RTU 가 잰 값"])
box(1090, 560, 370, 62, "보안 사이드카 + 센서 관계 모니터", ["신원 · 역할 · 값 범위 정책 / 관계 R1~R4 실시간 탐지"])
box(1090, 635, 178, 62, "정수장 SCADA 화면", ["읽기 전용 :8110"])
box(1282, 635, 178, 62, "Prometheus + Grafana", ["지표 :9102~:9105 · ⑬ 참고"])

# ── 연결 ──
arrow([(325, 145), (365, 145), (365, 280), (405, 280)])                                      # ESP32 → 터널
arrow([(535, 300), (575, 300), (575, 165), (615, 165)], "HTTPS (TLS 인증서 확인)|토큰 · HMAC 서명 ·|시각 · 일련번호", "ok", lx=470, ly=200)
# 게이트웨이 ↔ 서버
arrow([(1120, 150), (1005, 150)], "조회·폴링", "ok", lx=1062, ly=142)
arrow([(1120, 200), (1005, 200)], "서명 보고", "ok", lx=1062, ly=192)
# SCADA ↔ 게이트웨이
arrow([(1290, 320), (1290, 250)], "", "bad", both=True)
parts.append(f'<text x="1302" y="283" font-size="12" font-weight="600" fill="{C["bad"]}" stroke="#fff" stroke-width="4" paint-order="stroke">Modbus TCP · 인증 없음</text>')
parts.append(f'<text x="1302" y="299" font-size="12" font-weight="600" fill="{C["bad"]}" stroke="#fff" stroke-width="4" paint-order="stroke">(FC01~04 읽기 / FC05 쓰기)</text>')
# 서버 <-> 정수장 관제
arrow([(1005, 665), (1046, 665), (1046, 516), (1090, 516)], "PLANT_TEL|조회", "ok", lx=1052, ly=560, anchor="end")
arrow([(1090, 591), (1062, 591), (1062, 300), (1005, 300)], "PLANT_REL|서명 보고", "ok", lx=1056, ly=420, anchor="end")
arrow([(1275, 560), (1275, 547)], "", "ok")
# 브리지 / 스택
arrow([(715, 695), (715, 775)], "서버 상태 조회", "ok", lx=724, ly=723, anchor="start")
arrow([(815, 820), (870, 820)], "HTTP", "bad", lx=842, ly=812)
arrow([(1050, 792), (1100, 792)], "저장", "bad", lx=1075, ly=784)
arrow([(1050, 850), (1100, 862)], "발행", "bad", lx=1075, ly=840)


# ⑦ 필드버스 · ⑧ C 안전 라이브러리와 동등성 검증 (2026-12-03 추가: 문서 3.55)
zone(20, 950, 700, 355, "⑦ 필드버스 (가상 CAN · 리눅스 SocketCAN vcan0 — 시뮬레이션, 실물 CAN 아님)")
zone(740, 950, 740, 355, "⑧ C 안전 라이브러리 · Python/C 동등성 검증 (embedded-security/)")
box(45, 990, 200, 112, "센서 ECU", ["수위·유량·압력 12비트 ADC", "펌프 전압·전류·전력 모델", "100·200ms 주기 발행"])
box(260, 990, 200, 112, "액추에이터 ECU", ["안전 로직(IDS 와 독립)", "와치독 · 인터락 · 비상정지", "과전류·과압·고수위 래치"])
box(475, 990, 220, 112, "게이트웨이 (RTU 에뮬레이터)", ["FIELD_TEL · 경보 → RTU 보고 경로", "→ ③ 서버 (사건 저장, 단위 시험)", "메시지 인증(카운터+MAC 4B)"])
box(45, 1130, 650, 56, "가상 CAN 버스 — 메모리 버스 / SocketCAN vcan0 (candump · cansend · cangen)", ["공격 주입 5종: 위조·재전송·플러딩·모르는 ID·위조 명령 (인증 켬/끔 비교)"], "bad")
box(45, 1205, 316, 76, "CAN-IDS 소프트웨어 (Python, 수동 탭)", ["경보 5종 → rules/catalog.json → Wazuh 룰 자동 생성"])
box(380, 1205, 315, 76, "CAN-IDS · 인터락 하드웨어 (Verilog)", ["Yosys 합성 넷리스트 + cocotb(CI) 공통 벡터 대조"])
arrow([(145, 1102), (145, 1130)])
arrow([(360, 1102), (360, 1130)], "", "ok", both=True)
arrow([(585, 1102), (585, 1130)], "", "ok", both=True)
arrow([(203, 1186), (203, 1205)])
arrow([(537, 1186), (537, 1205)])
arrow([(475, 1046), (460, 1046)], "", "ok")

box(765, 990, 330, 112, "C 라이브러리 (호스트 · 동적 할당 없음)", ["센서 가드 · 안전 인터락 · 프레임 검증", "SHA-256/HMAC (NIST·RFC 4231 값 확인)", "이벤트 로그 · gcc/clang -Wall -Werror"])
box(1115, 990, 345, 112, "Python 기준 구현 (제출 펌웨어와 같은 파일)", ["logic.Process · ecu_safety · ecu_secoc", "MicroPython 호환(mpy-cross 컴파일)", "장치용 자가시험 32개(Wokwi MicroPython 32/32 확인)"])
box(765, 1130, 695, 70, "공통 벡터 58개(5,200줄) — 출력이 글자 단위로 같아야 통과", ["일반 + AddressSanitizer/UBSan 빌드 · 고장 낸 C 7종을 벡터가 잡는지 시험 · CI(Ubuntu)에서 자동"])
box(765, 1215, 330, 76, "rtu.ino (C++ 원형) 연결", ["→ ① ESP32 펌웨어 · 복사본 일치 · 컴파일 확인", "Wokwi 실행 확인(사용자 보고, 래치 로그 없음)"], "off")
box(1115, 1215, 345, 76, "SBOM · 서명 · 롤백 · Secure Boot 모델", ["펌웨어 SBOM 게이트(3종 통과)", "전원 차단 시험 (동작 모델, 실물 아님)"])
arrow([(930, 1102), (930, 1130)], "", "ok", both=True)
arrow([(1287, 1102), (1287, 1130)], "", "ok", both=True)
arrow([(930, 1200), (930, 1215)], "", "off")

# ⑨ 탐지 연동 · 공급망 CI (2026-12-04 추가: 고도화 기록 4 · 6 · 8번 항목, CI 서명은 main)
zone(20, 1335, 1460, 300, "⑨ 탐지 연동 · 공급망 CI (2026-12-04 · 12-10 보강 — Wazuh 는 매니저 안의 로그 수집까지, 에이전트 전송은 안 함)")
box(45, 1375, 300, 100, "서버 컨테이너 (③ 과 같은 코드)", ["격리 · 가짜 장치 · 볼륨 없음", "HTTP 요청 20개로 탐지 16종 발생", "DETECTION_LOG → JSON 한 줄"])
box(400, 1375, 290, 100, "탐지 로그 파일", ["/var/log/rtu/detections.json", "룰 XML 은 rules/catalog.json 에서 생성", "(코드와 어긋나면 시험 실패)"])
box(745, 1375, 330, 100, "Wazuh 매니저 (Docker 4.9.2 · 4.14.10)", ["localfile 수집 → alerts.json (RTU-001~016)", "12-08 테스트베드 실제 로그 40줄 일치", "wazuh-logtest 합계 79/79 (4.14.10)"])
box(1130, 1375, 330, 100, "Slack 알림 (ZenSOC 봇 · 웹훅)", ["레벨 7 이상 알럿 → 메시지 (25 → 23)", "실제 Slack 채널 수신 확인 (12-05)", "indexer · dashboard 는 연결 안 함"])
arrow([(345, 1425), (400, 1425)], "쓰기", "ok", lx=372, ly=1417)
arrow([(690, 1425), (745, 1425)], "읽기", "ok", lx=717, ly=1417)
arrow([(1075, 1425), (1130, 1425)], "", "ok")
box(745, 1500, 330, 60, "에이전트 → 매니저 전송", ["별도 에이전트 등록 · 암호화 전송은 안 함"], "off")
arrow([(910, 1500), (910, 1475)], "", "off")
box(45, 1500, 640, 110, "GitHub Actions 서명 (cosign keyless · OIDC) — main", ["SBOM · 취약점 결과 · 펌웨어 manifest 를 서명하고 바로 검증 (개인키 없음)", "서명자 신원 = 이 저장소의 security.yml@main · 투명성 로그(Rekor)에 시각이 남음", "장치는 이 서명을 검증하지 않는다 (장치 신뢰 기준 = 펌웨어에 박힌 ECDSA 공개키)"])
box(1095, 1500, 365, 110, "공급망 검사 보강 (12-10)", ["설치 전 악성 목록 대조 (pre-block)", "PURL · grype↔Trivy · VEX · 변화 비교", "Actions 실행 확인 · VEX 를 Trivy · grype 가 수용"])

# ⑩ 쿠버네티스 마이크로서비스 · ⑪ OPNsense 실측 (2026-12-05~08 추가: 문서 3.56 · network/opnsense/RESULT.md). 자세한 그림 = topology_k8s.svg
zone(20, 1665, 900, 265, "⑩ 마이크로서비스 분리 (WSL kind-rtu · Calico — 한 PC 안의 클러스터, ③ 과 같은 코드)")
zone(940, 1665, 540, 265, "⑪ 망분리 실측 (Hyper-V · OPNsense 26.7 VM)")
box(45, 1705, 190, 82, "gateway (nginx)", ["유일한 입구 :8080", "/internal 은 404"])
box(265, 1705, 190, 82, "ingest ×2 · operator", ["mTLS + 호출자 CN 확인", "(gateway 인증서만, 12-08)"])
box(485, 1705, 190, 82, "report", ["mTLS · CN = operator 만", "+ 내부 토큰"])
box(705, 1705, 190, 82, "탐지 · 대응 · 알림 워커", ["detection ×2 · response · alert", "Redis Streams 로 이어짐"])
arrow([(235, 1746), (265, 1746)])
arrow([(455, 1746), (485, 1746)])
box(45, 1810, 850, 100, "공유 저장소 + 망 정책 (자세한 그림: docs/img/topology_k8s.png)", ["Redis (TLS 전용 포트 · 클라이언트 인증서) · PostgreSQL (hostssl + clientcert) — 모두 mTLS",
    "NetworkPolicy 기본 거부: 정책 없음 54/54 열림(양성 대조) → 허용 14개만 · 어긋남 0 · Terraform 72개 리소스",
    "한계: 운영 환경 아님 · 저장소 구간은 CN 확인 없이 CA 검증만"])
box(965, 1705, 490, 82, "OPNsense 26.7 VM", ["IT 10.20.0.1 · OT 10.10.0.1 · DMZ 10.30.0.1", "규칙 = network/policy.json 에서 생성 (API)"])
box(965, 1810, 490, 100, "probe VM (Alpine) 로 실측", ["규칙 전 양성 대조: IT→OT 3건이 열려 있었음", "규칙 후 10경로 10/10 일치 (허용 4 · 차단 6)", "한계: 구역당 IP 여러 개를 probe 한 대에 단 시험"])
arrow([(1210, 1787), (1210, 1810)], "", "ok", both=True)

# ⑫ 도커 테스트베드 (Virtual OT) - 탐지 층 · 장애/공격 런북 (2026-12-08 추가: 문서 3.57 · docs/런북_장애_공격.md). 자세한 그림 = topology_testbed.svg
zone(20, 1960, 1460, 190, "⑫ 도커 테스트베드 otlab (IT · OT · 공격망 3개 + 라우터 — 한 PC 안, 실제 설비 아님) · S1~S6 증거 묶음 17/17 · 5회 반복 측정")
box(45, 2000, 255, 120, "SCADA 콘솔 .20.20 · 서버 .20.10", ["1초마다 Modbus 폴링 (--poll-s 1)", "서버 규칙 RTU-001~023", "차단 · 안전 모드 · 센서 격리"])
box(370, 2000, 330, 120, "라우터: nftables + 패킷 센서", ["폴링 · 응답 지연/무응답 · 형식 위반", "물질수지 · 예측 모델 (펌프 · 밸브 → 수위)", "events.json → Wazuh 룰 · modbus.pcap"])
box(770, 2000, 310, 120, "RTU 에뮬레이터 .10.10", ["펌웨어 logic.py + 탱크 물질수지 모델", "Modbus 인증 없음 · 고장/위조 주입", "heartbeat 10초 끊김 → 독립 안전 제어"])
box(1105, 2000, 350, 120, "시나리오 (자동: 재현 → 탐지 → 복구)", ["5회 반복: S1~S6 탐지 5/5 · 정상 10분 오탐 0", "중앙값 S1 위조 2.1초 · S4 주입 0.6초 · S6 13초", "증거 · 타임라인: docs/data/evidence/"])
arrow([(300, 2060), (370, 2060)], "Modbus", "bad", both=True)
arrow([(700, 2060), (770, 2060)], "평문", "bad", both=True)

# ⑬ 장치 → 서버 → 배수지 상태 대시보드 (2026-12-08 밤 추가: 문서 3.59). 테스트베드(⑫)는 공정이 시뮬레이션 - 여기는 Wokwi 회로 위 펌웨어가 보낸 사건
zone(20, 2180, 1460, 190, "⑬ 배수지 상태 관제 연동 (장치 서명 사건 → 서버 → Grafana · 2026-12-08) — 수위는 제어 전환 · 경보 · 급변 때만 보고 (연속값 아님)")
box(45, 2220, 250, 120, "Wokwi C++ 장치 (rtu.ino)", ["CONTROL L173 valve open ...", "LOCKOUT · INTRUSION · ALARM", "MicroPython 은 TLS 실패 (A)"])
box(345, 2220, 250, 120, "RTU 관제 서버 :8090", ["서명 · 시각 · 일련번호 확인 뒤", "사건 저장 (SQLite)", "규칙 탐지 · 대응"])
box(645, 2220, 250, 120, "detections_exporter :9105", ["운전원 토큰으로 읽기 전용", "사건 → 수위 · 밸브 · 펌프 ·", "인터록 · 마지막 수신 · 경보 수"])
box(945, 2220, 200, 120, "Prometheus :9090", ["5초마다 수집", "127.0.0.1 에만 열림"])
box(1195, 2220, 260, 120, "Grafana rtu-reservoir :3000", ["패널 12개: 수위 게이지 · 계단 추이", "장치 경보 ↔ 서버 탐지 분리", "가짜 장치로 확인 · 실기 미확인"])
arrow([(295, 2280), (345, 2280)], "HTTPS 터널|서명", "ok", lx=320, ly=2262)
arrow([(595, 2280), (645, 2280)], "토큰", "ok", lx=620, ly=2270)
arrow([(895, 2280), (945, 2280)], "평문", "bad", lx=920, ly=2270)
arrow([(1145, 2280), (1195, 2280)], "", "ok")

# 슬라이드 4 용: ①~⑥ 구역 + 오른쪽에 ⑭ 현장 PLC (2026-12-12 추가: docs/보고서_2026-12-12_PLC_공급망.md · testbed/docker-compose.plc.yml). 문서용 topology.svg 에는 넣지 않는다(폭 1500 유지).
n_core = len(parts)
zone(1500, 70, 340, 640, "⑭ 현장 PLC (도커 테스트베드 구성 · 12-12)")
box(1520, 110, 300, 118, "OpenPLC v3 (.14 :502)", ["IEC 61131-3 ST 수위 제어 100ms", "Modbus 서버 + 원격 I/O 마스터", "웹 화면 8080 은 게시하지 않음"], "bad")
box(1520, 268, 300, 100, "원격 I/O (.15 :502)", ["탱크 · 모터 · 유량계 물리 모델", "판단 없음 · PLC 만 폴링"], "bad")
arrow([(1670, 228), (1670, 268)], "Modbus 폴링", "bad", both=True, lx=1682, ly=252, anchor="start")
box(1520, 408, 300, 120, "공격 · 방어 측정 7/7", ["같은 공격 재생기(attack.py)로 측정", "run_plc.py · 도커 시험망 안에서만"], "ok")
box(1520, 568, 300, 120, "한계", ["관제 서버와 미연동", "OpenPLC 웹은 기본 계정", "설치 스크립트 의존성은 해시 고정 아님"], "off")
core_parts = parts[:]            # ①~⑥ + ⑭ 외에 아래 구역도 들어 있지만 viewBox 가 935 까지만 보여 준다
del parts[n_core:]

# 제목 · 범례 · 정직한 표시
header = (f'<text x="20" y="34" font-size="22" font-weight="800" fill="{C["ink"]}">무인 배수지 RTU 보안 관제 — 인프라 토폴로지</text>'
          f'<text x="20" y="56" font-size="13" fill="#57606a">실제로 만들고 실행해 본 구성만 그림. 모든 구간이 이 PC 안(127.0.0.1)이거나 Wokwi 시뮬레이터 — 실제 시설 아님. 2026-12-08 갱신 (⑩ 쿠버네티스 · ⑪ OPNsense 실측 · ⑫ 도커 테스트베드 탐지 층 · ⑬ 배수지 상태 대시보드 · Slack 알림 · 장치 전송 상태)</text>')
legend = (f'<g transform="translate(20,{H - 14})"><line x1="0" y1="-4" x2="40" y2="-4" stroke="{C["ok"]}" stroke-width="2.2"/><text x="48" y="0" font-size="12" fill="#57606a">인증 · 서명 있음</text>'
          f'<line x1="170" y1="-4" x2="210" y2="-4" stroke="{C["bad"]}" stroke-width="2.2" stroke-dasharray="8 6"/><text x="218" y="0" font-size="12" fill="#57606a">인증 없음 (공격 표면)</text>'
          f'<line x1="370" y1="-4" x2="410" y2="-4" stroke="{C["off"]}" stroke-width="2.2" stroke-dasharray="8 6"/><text x="418" y="0" font-size="12" fill="#57606a">미연결 · 미구현</text></g>')
defs = "".join(f'<marker id="a-{k}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="8" markerHeight="8" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="{C[k]}"/></marker>'
               f'<marker id="s-{k}" viewBox="0 0 10 10" refX="1" refY="5" markerWidth="8" markerHeight="8" orient="auto"><path d="M10,0 L0,5 L10,10 z" fill="{C[k]}"/></marker>'
               for k in ("ok", "bad", "off"))
svg = (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" height="{H}" font-family="\'Malgun Gothic\',\'Apple SD Gothic Neo\',\'Noto Sans KR\',sans-serif">'
       f'<defs>{defs}</defs><rect width="{W}" height="{H}" fill="#ffffff"/>{header}{"".join(parts)}{legend}</svg>')
OUT.parent.mkdir(parents=True, exist_ok=True)
with open(OUT, "w", encoding="utf-8") as f:
    f.write(svg)
print("wrote", OUT, len(svg), "bytes")
core_svg = (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1860 935" width="1860" height="935" font-family="Malgun Gothic, Apple SD Gothic Neo, Noto Sans KR, sans-serif">'
            f'<defs>{defs}</defs><rect width="1860" height="935" fill="#ffffff"/>{header}{"".join(core_parts)}</svg>')
with open(OUT.with_name("topology_core.svg"), "w", encoding="utf-8") as f:
    f.write(core_svg)
print("wrote topology_core.svg")
