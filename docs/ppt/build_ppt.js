// 무인 배수지 RTU 포트폴리오 PPT (pptxgenjs, 구조화 덱: 테마 + 레이아웃 + 플레이스홀더)
const pptxgen = require("pptxgenjs");
const fs = require("fs"), path = require("path");
// apply_theme.js 위치: 환경변수 PPTX_SKILL_DIR 또는 알려진 skills 폴더 중 있는 것
const SKILL_DIR = [process.env.PPTX_SKILL_DIR,
  "C:/Users/zeldaim/.claude/skills/synced/b6dad297-a64c-4ca1-b0c2-b336466ffb29_028dbd67-72e7-42a9-8ecf-544eb58389e9/pptx",
  "C:/Users/siuj0/.claude/skills/synced/b6dad297-a64c-4ca1-b0c2-b336466ffb29_028dbd67-72e7-42a9-8ecf-544eb58389e9/pptx",
].filter(Boolean).find((d) => fs.existsSync(d + "/scripts/apply_theme.js"));
const { applyTheme } = require(SKILL_DIR + "/scripts/apply_theme.js");

const THEME = {
  name: "RTU Water",
  headFontFace: "Malgun Gothic",
  bodyFontFace: "Malgun Gothic",
  colors: { dk1: "13242E", lt1: "FFFFFF", dk2: "0B2A3B", lt2: "EAF4F4", accent1: "0E7C86", accent2: "F2A33A",
            accent3: "5B8DB8", accent4: "C8553D", accent5: "7A9E7E", accent6: "8A94A0", hlink: "0E7C86", folHlink: "5B8DB8" },
};
const HEX = { deep: "0B2A3B", teal: "0E7C86", pale: "EAF4F4", amber: "F2A33A", red: "C8553D", gray: "5B6670", mid: "5B8DB8", white: "FFFFFF", ink: "13242E" };

const pres = new pptxgen();
pres.layout = "LAYOUT_16x9"; // 10 x 5.625
pres.theme = { headFontFace: THEME.headFontFace, bodyFontFace: THEME.bodyFontFace };
pres.title = "무인 배수지 원격감시 장치(RTU) - 포트폴리오";
const C = pres.SchemeColor;
const REPO = path.join(__dirname, "..", "img") + "/";      // docs/img (이 파일 기준 상대 경로)
const PPT_IMG = path.join(__dirname, "img") + "/";           // docs/ppt/img: 표지 · 한 화면 토폴로지 (tools/gen_ppt_*.py 가 만든다)
// 자동 시험 수: GitHub Actions tests 워크플로의 묶음별 합계 (run_all_tests.py --strict). 바뀌면 여기만 고친다
const CI_TOTAL = 1022, CI_RUN = "5d2c22a";

// ---- 레이아웃 ----
pres.defineSlideMaster({
  title: "TITLE", background: { color: HEX.deep },
  objects: [
    { placeholder: { options: { name: "title", type: "title", x: 0.6, y: 1.3, w: 6.0, h: 1.7, fontSize: 34, bold: true, color: C.background1, valign: "top", align: "left", margin: 0 }, text: "" } },
    { placeholder: { options: { name: "body", type: "body", x: 0.6, y: 3.15, w: 6.0, h: 1.0, fontSize: 18, align: "left", color: C.background2, valign: "top", margin: 0 }, text: "" } },
  ],
});
pres.defineSlideMaster({
  title: "CONTENT", background: { color: "FFFFFF" }, slideNumber: { x: 9.2, y: 5.25, w: 0.5, h: 0.3, fontSize: 10, color: HEX.gray },
  objects: [
    { placeholder: { options: { name: "title", type: "title", x: 0.5, y: 0.3, w: 9.0, h: 0.7, fontSize: 28, bold: true, color: C.text2, valign: "middle", margin: 0 }, text: "" } },
  ],
});

const card = (s, x, y, w, h, name) => s.addShape(pres.ShapeType.roundRect, { x, y, w, h, rectRadius: 0.08, fill: { color: HEX.pale }, line: { color: HEX.pale, width: 0 }, objectName: name });
const T = (s, text, o) => s.addText(text, Object.assign({ isTextBox: true, margin: 0, fontFace: "Malgun Gothic", color: HEX.ink, valign: "top" }, o));
const stat = (s, x, y, w, big, label, color) => {
  card(s, x, y, w, 1.7, "stat-card");
  T(s, big, { x: x + 0.15, y: y + 0.1, w: w - 0.3, h: 0.6, fontSize: 22, bold: true, color: color || HEX.teal, valign: "middle", fit: "shrink", objectName: "stat-number" });
  T(s, label, { x: x + 0.15, y: y + 0.78, w: w - 0.3, h: 0.85, fontSize: 12, color: HEX.gray, objectName: "stat-label" });
};
// 시연 파일(전체판 12:40, docs/video/clips/RTU_시연_전체판.mp4) 장면 - 시작 시각은 docs/video/edit/build_editions.py full 의 조각 길이 합 (2026-12-14, 실제 길이 12:40.7 과 일치)
// [장면, 내용, 시작, 관련 슬라이드 제목들]
const VIDEO = [
  ["1", "회로 · 부품", "0:06", ["장치: 회로 구성 (Wokwi 시뮬레이터)"]],
  ["2~4", "정상 운전 · PIN 잠금 · 침입 · 수위 급변", "0:14", ["장치가 지키는 것을 측정했다"]],
  ["5", "작업 분리 전 · 후 (제어 주기 2~4초 → 0.2초)", "1:44", ["코드 해설 ②: 한 코어에서 200ms 를 지키는 법", "장치가 지키는 것을 측정했다"]],
  ["6", "Modbus 무인증 쓰기 → 자동 차단", "3:55", ["탐지에서 차단까지"]],
  ["7", "보안 사이드카 (SCADA 화면)", "4:07", ["보안 사이드카", "SCADA 화면"]],
  ["7b", "센서 위조 · 명령 주입 · 통신 단절 · 증거", "4:58", ["탐지에서 차단까지"]],
  ["7c", "장치 → 서버 → 배수지 대시보드", "7:11", ["보안 대시보드 (Grafana, 코드로 구성)"]],
  ["7d", "필드버스 실시간 관제 화면: 버스오프 · 사칭 · 털린 센서 · 명령 위조", "9:18", ["필드버스 공격 3가지 더 · 한 번에 돌리기"]],
  ["7e", "같은 공격을 Grafana 대시보드로", "9:51", ["같은 공격, 세 가지 화면 (시연 파일 7e · 7f)"]],
  ["7f", "공격자 터미널 + 관제 화면, 같은 리눅스 vcan0", "10:14", ["같은 공격, 세 가지 화면 (시연 파일 7e · 7f)", "필드버스 공격 3가지 더 · 한 번에 돌리기"]],
  ["8", "서버 탐지 · 사고 보고서", "10:48", ["서버: 인증과 API 보안"]],
  ["9", "ML: 규칙이 못 잡는 자리", "10:58", ["공정 관계: 규칙이 못 잡는 이상", "AI 에이전트 · 이상행위 두 층"]],
  ["9b", "생성형 AI 보고서", "11:18", ["생성형 AI 보고서: 쓰게 하고, 믿지는 않는다"]],
  ["10", "정리 (토폴로지 · 요약)", "12:13", ["최종 토폴로지"]],
];
const vtag = (s, title) => {
  const hits = VIDEO.filter((v) => v[3].includes(title));
  if (!hits.length) return;
  const label = "▶ 시연 파일 " + hits.map((v) => `장면 ${v[0]} (${v[2]})`).join(" · ");
  const right = ["장치: 회로 구성 (Wokwi 시뮬레이터)", "SCADA 화면"].includes(title);     // 왼쪽 그림이 아래 끝까지 내려오는 슬라이드는 오른쪽 칸 아래에
  s.addText(label, { x: right ? 6.9 : 0.5, y: right ? 4.95 : 5.27, w: right ? 2.6 : 6.5, h: 0.26, fontSize: 9.5, bold: true, color: HEX.teal, fontFace: "Malgun Gothic", margin: 0, valign: "middle", objectName: "video-tag" });
};
const slide = (title, notes) => { const s = pres.addSlide({ masterName: "CONTENT" }); s.addText(title, { placeholder: "title" }); if (notes) s.addNotes(notes); vtag(s, title); return s; };

// ---- 1. 표지 (디자인용 이미지) ----
{
  const s = pres.addSlide();
  s.background = { color: "0B1F2E" };
  s.addImage({ path: PPT_IMG + "cover.png", x: 0, y: 0, w: 10, h: 5.625, altText: "표지: 무인 배수지 RTU 보안 관제. 배수지 탱크의 수위 센서 · 펌프 · 밸브가 ESP32 RTU 에 연결된 그림과 현장 장치, 구역 분리, 탐지 · 대응, 사고 보고, 검증 · 공급망의 다섯 단계" });
  T(s, "임베디드프로그래밍 · MicroPython(ESP32) · Wokwi 시뮬레이터", { x: 0.52, y: 2.95, w: 4.7, h: 0.3, fontSize: 11, color: "A8C4CC" });
  T(s, "작성자: 이현정", { x: 0.52, y: 3.35, w: 4.7, h: 0.3, fontSize: 11, color: "A8C4CC" });
  s.addNotes("한 문장: 수업 부품으로 무인 배수지 장치를 만들고, 공격을 재현해 방어가 동작하는지 측정했습니다. 실제 시설이 아닌 시뮬레이터 결과입니다.");
}

// ---- 1b. 최종 토폴로지 (tools/gen_final_topology.py → docs/img/topology_final.png, 1920x1280, 2026-12-14) ----
{
  const s = pres.addSlide();
  s.background = { color: "F5F8FA" };
  const h = 5.22, w = h * 1920 / 1280;
  s.addImage({ path: REPO + "topology_final.png", x: (10 - w) / 2, y: 0.02, w, h, altText: "최종 토폴로지: 현장 ESP32 RTU 에서 Cloudflare 터널을 거쳐 관제 서버(nginx, FastAPI, 탐지, 자동 대응, AI 보고서)로 가는 운영 경로, 장치 안쪽 필드버스(가상 CAN), 같은 서버를 서비스 9개로 나눈 쿠버네티스 배치, 공격망 · IT · OT 세 망과 nftables 라우터로 된 도커 테스트베드, 자동 시험과 망분리 집행 확인" });
  s.addNotes("최종 토폴로지입니다. A 는 평소 사건이 흐르는 길로, 장치가 서명한 사건이 터널을 거쳐 서버에 도착하고 탐지 · 대응 · 보고서 · 알림으로 이어집니다. A2 는 장치 안쪽의 필드버스(센서 ECU 와 구동 ECU 사이 CAN), A3 은 같은 서버 코드를 서비스 9개로 나눈 쿠버네티스 배치입니다. B 는 공격 · 방어를 실제 패킷으로 재현하는 도커 실험장으로, 세 망을 라우터 하나가 잇고 기본 거부이며 허용 통로는 SCADA→RTU:502 와 RTU→서버:8000 둘뿐입니다. C 는 자동 시험 1,022개와 12-14 재검증, 망분리를 세 기반에서 확인한 결과입니다. 모두 시뮬레이터 · 한 PC 안의 구성입니다.");
  vtag(s, "최종 토폴로지");
}

// ---- 2. 문제와 목표 ----
{
  const s = slide("왜 만들었나", "올즈마 사건은 보고된 사건으로만 인용합니다.");
  T(s, [
    { text: "배수지 같은 소규모 시설은 무인으로 운영되고 현장 장치(RTU)가 밸브·펌프를 제어한다", options: { bullet: true, breakLine: true } },
    { text: "물리 침입과 원격 조작, 두 방향으로 공격받는다", options: { bullet: true, breakLine: true } },
    { text: "목표: 수업 부품만으로 출입통제 + 공정 제어 + 보안 감시를 만들고 공격을 재현해 방어를 측정", options: { bullet: true } },
  ], { x: 0.5, y: 1.3, w: 5.2, h: 3.4, fontSize: 16, paraSpaceAfter: 10 });
  card(s, 6.0, 1.3, 3.5, 3.4, "callout-card");
  T(s, "약 100배", { x: 6.2, y: 1.5, w: 3.1, h: 0.9, fontSize: 40, bold: true, color: HEX.red, valign: "middle" });
  T(s, "2021 미국 올즈마 정수장: 원격 접속으로 수산화나트륨 투입량을 약 100배로 바꾸려 한 보고된 사건", { x: 6.2, y: 2.5, w: 3.1, h: 1.6, fontSize: 14, color: HEX.gray });
}

// ---- 3. 구조 ----
{
  const s = slide("시스템 구성", "초록 = 인증·서명 구간, 빨강 점선 = 인증 없는 구간(공격 표면). 모두 이 PC 안과 시뮬레이터입니다.");
  const w = 6.3, h = w * 935 / 1860;      // topology_core.png = ①~⑥ 구역 + 오른쪽 ⑭ 현장 PLC (gen_topology.py 가 topology_core.svg 로 따로 만든다, 1860x935)
  s.addImage({ path: REPO + "topology_core.png", x: 0.4, y: 1.15 + (3.85 - h) / 2, w, h, altText: "인프라 토폴로지: 장치, 터널, 관제 서버, Modbus 게이트웨이, SCADA, 스마트그리드 스택, 정수장 관제, 도커 테스트베드의 현장 PLC(OpenPLC)와 원격 I/O" });
  T(s, "초록: 인증·서명이 있는 구간", { x: 6.9, y: 1.4, w: 2.7, h: 0.5, fontSize: 14, color: HEX.teal, bold: true });
  T(s, "빨강 점선: 인증이 없는 구간 (Modbus, 스마트그리드 스택) = 공격 표면", { x: 6.9, y: 2.0, w: 2.7, h: 1.0, fontSize: 14, color: HEX.red });
  T(s, "이 대비가 프로젝트의 보안 주제", { x: 6.9, y: 3.3, w: 2.7, h: 0.8, fontSize: 14, color: HEX.gray });
}

// ---- 3b. 시연 파일 구성 (전체판 12:40, 2026-12-14) ----
{
  const s = slide("시연 파일 구성 (전체판 12:40)", "시연 파일은 이 순서로 진행됩니다. 각 장면과 관련된 슬라이드 왼쪽 아래에 '시연 파일 장면 번호 (시작 시각)' 를 달아 발표와 시연을 맞췄습니다. 7d~7f 는 필드버스(가상 CAN) 공격을 관제 화면 · Grafana · 리눅스 CAN 도구 세 가지로 보여 줍니다. 모든 장면은 시뮬레이터 · 도커 · 합성 사건입니다.");
  const hd = (t) => ({ text: t, options: { bold: true, color: "FFFFFF", fill: { color: HEX.teal }, fontSize: 10, valign: "middle" } });
  const c = (t, o) => ({ text: t, options: Object.assign({ fontSize: 9, valign: "middle" }, o || {}) });
  const rows = VIDEO.map((v, i) => [v[2], v[0], v[1], v[3].join(" / ")].map((t, j) =>
    c(t, { bold: j < 2, color: j === 1 ? HEX.teal : HEX.ink, fill: { color: v[0] === "7d" ? "FFF4E0" : (i % 2 ? "FFFFFF" : HEX.pale) } })));
  s.addTable([[hd("시작"), hd("장면"), hd("내용"), hd("관련 슬라이드")], ...rows],
    { x: 0.5, y: 1.05, w: 9.0, colW: [0.95, 0.45, 3.1, 4.5], rowH: 0.27, border: { type: "solid", pt: 0.5, color: "D0D7DE" }, fontFace: "Malgun Gothic", margin: [0.01, 0.06, 0.01, 0.06] });
  T(s, "시연 파일 (12분 40초) · 모두 이 PC 안의 시뮬레이션 · 합성 사건 (실제 시설 아님)", { x: 0.5, y: 5.27, w: 8.5, h: 0.25, fontSize: 9, color: HEX.gray });
}

// ---- 4. 장치 (회로 그림 + 제품명 라벨) ----
{
  const s = slide("장치: 회로 구성 (Wokwi 시뮬레이터)", "Wokwi 회로 화면에 부품 이름 · 제품명 · 핀 번호를 붙인 그림입니다(tools/annotate_circuit.py). 포텐셔미터 4개는 LM35(모터 온도)와 정수장 센서 3종(pH · 탁도 · 염소)의 아날로그 출력을 대신합니다.");
  const w = 6.3, h = w * 1220 / 1790;
  s.addImage({ path: REPO + "circuit_labeled.png", x: 0.35, y: 1.1, w, h, altText: "Wokwi 회로 그림에 부품 이름 · 제품명 · 핀 번호를 붙인 것: ESP32, 버튼 4, 초음파, PIR, DHT22, LCD, 서보 2, LED 3, 저항, 부저, 포텐셔미터 4" });
  T(s, [
    { text: "수업 부품 + 정수장 센서용 포텐셔미터 3개", options: { bullet: true, breakLine: true } },
    { text: "핀은 ADC1 만 (Wi-Fi 충돌 피함)", options: { bullet: true, breakLine: true } },
    { text: "펌웨어: MicroPython(제출) + C++(원형)", options: { bullet: true, breakLine: true } },
    { text: "판단 로직과 하드웨어를 나눠 PC 에서 시험", options: { bullet: true } },
  ], { x: 6.9, y: 1.3, w: 2.7, h: 2.6, fontSize: 13, paraSpaceAfter: 8 });
  T(s, "다음 쪽: 부품 · 제품명 · 핀 표", { x: 6.9, y: 4.4, w: 2.7, h: 0.4, fontSize: 11, color: HEX.gray });
}

// ---- 4b. 부품 · 제품명 표 ----
{
  const s = slide("회로 부품 · 제품명 · 핀", "제품명은 시뮬레이터 부품이 모델로 삼은 실물의 예시이며 구매하거나 시험한 제품은 아닙니다. 정수장 센서 3종과 LM35 는 시뮬레이터에서 10kΩ 포텐셔미터가 0~3.3V 출력을 대신합니다.");
  const hd = (t) => ({ text: t, options: { bold: true, color: "FFFFFF", fill: { color: HEX.teal }, fontSize: 9.5, valign: "middle" } });
  const c = (t, o) => ({ text: t, options: Object.assign({ fontSize: 8.5, valign: "middle" }, o || {}) });
  const rows = [
    ["제어 보드", "board-esp32-devkit-c-v4", "ESP32-DevKitC V4 (ESP32-WROOM-32, Espressif)", "—"],
    ["조작 버튼 ×4 (PIN)", "wokwi-pushbutton", "6mm 택트 스위치", "13 · 12 · 14 · 27"],
    ["수위계", "wokwi-hc-sr04", "HC-SR04 초음파 거리 센서", "TRIG 5 · ECHO 17"],
    ["침입 감지", "wokwi-pir-motion-sensor", "HC-SR501 계열 PIR 모션 센서", "33"],
    ["설비실 온습도", "wokwi-dht22", "DHT22 (AM2302) · 실물 계획은 DHT11", "16"],
    ["LCD (상태 2줄)", "wokwi-lcd1602 (I2C)", "LCD1602 (HD44780) + I2C 백팩 PCF8574, 주소 0x27", "SDA 21 · SCL 22"],
    ["출입문 · 유출 밸브", "wokwi-servo ×2", "마이크로 서보 (SG90 계열)", "18 · 23"],
    ["상태 LED ×3", "wokwi-led ×3 · wokwi-resistor", "5mm LED (초록 · 빨강 · 파랑) + 220Ω 저항", "25 · 26 · 32"],
    ["경보 부저", "wokwi-buzzer", "피에조 부저", "19"],
    ["펌프 모터 온도", "wokwi-potentiometer", "LM35 온도 센서 (가변저항으로 대체)", "34"],
    ["정수 pH", "wokwi-potentiometer", "예: DFRobot Gravity 아날로그 pH 센서 (SEN0161)", "35"],
    ["여과수 탁도", "wokwi-potentiometer", "예: DFRobot Gravity 탁도 센서 (SEN0189)", "36 (VP)"],
    ["잔류염소", "wokwi-potentiometer", "산업용 잔류염소 전극 센서 (제품 미선정)", "39 (VN)"],
  ].map((r, i) => r.map((t, j) => c(t, { bold: j === 0, color: j === 0 ? HEX.teal : HEX.ink, fill: { color: i % 2 ? "FFFFFF" : HEX.pale } })));
  s.addTable([[hd("부품 (역할)"), hd("Wokwi 부품"), hd("제품명 (모델로 삼은 실물, 예시)"), hd("ESP32 핀")], ...rows],
    { x: 0.3, y: 1.05, w: 9.4, colW: [1.85, 2.15, 3.95, 1.45], rowH: 0.27, border: { type: "solid", pt: 0.5, color: "D0D7DE" }, fontFace: "Malgun Gothic", margin: [0.01, 0.06, 0.01, 0.06] });
  T(s, "제품명은 부품이 모델로 삼은 실물의 예시이며 구매 · 시험한 제품이 아니다. pH · 탁도 · 염소와 LM35 는 시뮬레이터에서 10kΩ 포텐셔미터가 0~3.3V 출력을 대신한다.", { x: 0.3, y: 4.98, w: 9.0, h: 0.3, fontSize: 9, color: HEX.gray });
}

// ---- 4c~4f. 파이썬 임베디드 코드 해설과 고찰 (2026-12-11, 개발문서 3.63) ----
const codeBox = (s, x, y, w, h, lines, size) => {
  s.addShape(pres.ShapeType.roundRect, { x, y, w, h, rectRadius: 0.06, fill: { color: HEX.deep }, line: { color: HEX.deep, width: 0 }, objectName: "code-box" });
  T(s, lines.map((t, i) => ({ text: t, options: { breakLine: i < lines.length - 1 } })),
    { x: x + 0.15, y: y + 0.12, w: w - 0.3, h: h - 0.24, fontSize: size || 10, fontFace: "Consolas", color: "EAF4F4", objectName: "code-text" });
};
const bullets = (s, items, o) => T(s, items.map((t, i) => ({ text: t, options: { bullet: true, breakLine: i < items.length - 1 } })),
  Object.assign({ fontSize: 12, paraSpaceAfter: 7 }, o));

{
  const s = slide("파이썬 임베디드 코드: 6묶음 2,271줄", "장치 안에서 도는 코드는 모두 MicroPython 입니다. 핀을 만지는 파일은 hal.py 하나뿐이고, 판단 로직(logic.py)은 핀도 시계도 직접 만지지 않아서 PC 의 일반 파이썬에서 시험이 돕니다. 시험 146개는 2026-12-11 에 이 PC 에서 직접 실행한 결과입니다. 개발 문서 3.63.1.");
  const hd = (t) => ({ text: t, options: { bold: true, color: "FFFFFF", fill: { color: HEX.teal }, fontSize: 11, valign: "middle" } });
  const c = (t, o) => ({ text: t, options: Object.assign({ fontSize: 11, valign: "middle" }, o || {}) });
  const rows = [
    ["hal.py", "132", "핀을 만지는 유일한 파일 (초음파 · LM35 · 서보 PWM · 부저 · LCD)"],
    ["logic.py", "550", "판단 로직: 출입통제 · 수위 제어 · 인터록 · 위조 의심 래치"],
    ["main.py", "268", "asyncio 작업 7개 + 로직이 시킨 일을 하드웨어에 연결"],
    ["sign.py", "46", "HMAC-SHA256 서명 (표준 hmac 모듈이 없어 정의대로 구현)"],
    ["netclient · transport", "387", "사건 큐 · 재시도 · 실제 HTTPS (Wi-Fi · NTP · TLS)"],
    ["updater · ecdsa_p256", "348", "서명된 업데이트만 적용 (롤백 · 전원 차단 복구)"],
  ].map((r, i) => r.map((t, j) => c(t, { bold: j === 0, color: j === 0 ? HEX.teal : HEX.ink, align: j === 1 ? "right" : "left", fill: { color: i % 2 ? "FFFFFF" : HEX.pale } })));
  s.addTable([[hd("파일"), hd("줄"), hd("역할")], ...rows],
    { x: 0.4, y: 1.15, w: 6.3, colW: [1.7, 0.6, 4.0], rowH: 0.42, border: { type: "solid", pt: 0.5, color: "D0D7DE" }, fontFace: "Malgun Gothic", margin: 0.05 });
  stat(s, 7.0, 1.15, 2.6, "146 passed", "장치 없이 PC 에서 도는 펌웨어 시험 (2026-12-11 실행, 45초)");
  T(s, "logic.py 는 Effects 통로로만 바깥에 일을 시킨다 → 시험에서는 가짜, 장치에서는 main.py 가 hal.py 에 연결", { x: 7.0, y: 3.0, w: 2.6, h: 1.4, fontSize: 11, color: HEX.gray });
  T(s, "원문 코드 전체: 개발 문서 부록 F.1 · 해설: 3.63", { x: 0.4, y: 4.4, w: 6.3, h: 0.3, fontSize: 11, color: HEX.gray });
}

{
  const s = slide("코드 해설 ①: 초음파 → 수위, 각도 → PWM", "hal.py 의 두 곳입니다. 초음파는 트리거에 10마이크로초 펄스를 주면 echo 가 HIGH 인 시간이 소리의 왕복 시간이고, 약 58마이크로초가 1cm 라서 58 로 나눕니다. 응답이 없으면 -1 을 돌려주고, 이 -1 이 로직에서 펌프를 끄는 조건이 됩니다. 서보는 50Hz 주기 20ms 중 펄스 폭이 각도를 정하고, 90도는 1,472마이크로초(듀티 약 4,823/65535)입니다. 개발 문서 3.63.2.");
  codeBox(s, 0.4, 1.15, 5.4, 3.3, [
    "# hal.py - 초음파 수위계",
    "self.trig.value(1)",
    "time.sleep_us(10)",
    "self.trig.value(0)",
    "us = time_pulse_us(self.echo, 1, 30000)",
    "return -1 if us < 0 else us // 58",
    "",
    "# hal.py - 서보 각도 → PWM 듀티",
    "pulse_us = 544 + angle * (2400 - 544) // 180",
    "self.pwm.duty_u16(pulse_us * 65535 // 20000)",
  ], 13);
  bullets(s, [
    "10us 펄스 → echo HIGH 시간 = 소리 왕복 시간. 약 58us 가 1cm 라 us // 58 = 거리(cm)",
    "30ms 안에 응답이 없으면 -1: 센서 오류를 값으로 올려 보낸다",
    "서보: 20ms 주기 중 0.544~2.4ms 펄스가 0~180도. 90도 = 1,472us ≈ 듀티 4,823",
    "하드웨어 계층은 판단하지 않고 값만 돌려준다",
  ], { x: 6.0, y: 1.2, w: 3.6, h: 3.8, fontSize: 14 });
}

{
  const s = slide("코드 해설 ②: 한 코어에서 200ms 를 지키는 법", "main.py 의 공정 작업입니다. 일한 뒤 200ms 를 쉬면 주기가 200ms 에 일한 시간을 더한 값이 되므로, 다음에 깨어날 시각을 미리 200ms 씩 더해 정하고 남은 시간만 잡니다. FreeRTOS 의 vTaskDelayUntil 과 같은 생각입니다. 너무 밀리면 따라잡으려고 연달아 돌지 않고 지금부터 다시 셉니다. await sleep_ms 가 양보 지점이라, 양보 없이 오래 도는 코드가 있으면 다른 작업이 멈춥니다. 측정값은 개발 문서 3.15 의 표(233~250ms 대 2,291~6,103ms)입니다. 개발 문서 3.63.3.");
  codeBox(s, 0.4, 1.15, 5.4, 1.85, [
    "next_t = ticks_add(next_t, self.c.PROCESS_MS)",
    "wait = ticks_diff(next_t, ticks_ms())",
    "if wait < -self.c.PROCESS_MS:",
    "    next_t, wait = ticks_ms(), 0",
    "await sleep_ms(wait if wait > 0 else 0)",
  ], 12.5);
  stat(s, 0.4, 3.2, 2.6, "233~250 ms", "분리 후 공정 간격 (목표 200ms)");
  stat(s, 3.2, 3.2, 2.6, "2.3~6.1 초", "분리 전, 사건이 있던 창: 2,291~6,103ms (NET_IN_LOOP)", HEX.red);
  bullets(s, [
    "다음 깨어날 시각을 미리 정한다 (일한 뒤 쉬면 주기가 늘어난다)",
    "너무 밀리면 따라잡지 않고 다시 센다 (제어 폭주 방지)",
    "await 가 곧 양보 지점: 양보 없이 오래 도는 코드는 다른 작업을 멈춘다",
    "gap_max_ms 로 각 작업의 최대 간격을 10초마다 재서 확인한다",
  ], { x: 6.0, y: 1.2, w: 3.6, h: 3.8, fontSize: 14 });
}

{
  const s = slide("코드 해설 ③: 안전한 쪽으로 실패하기", "logic.py 의 세 곳입니다. 센서가 응답이 없으면 수위를 모르므로 펌프를 끕니다. 일반 제어가 켜라고 해도 모터 과열 인터록, 센서 위조 의심 래치, 넘침 경보 수위 중 하나라도 있으면 forced_off 가 이깁니다. 잠금 시간은 30초에서 시작해 반복할수록 2배로 늘어 16배(480초)에서 멈춥니다. 4버튼 4자리 PIN 은 256 가지뿐이라 방어의 본체는 PIN 이 아니라 이 잠금 정책입니다. 위조 의심 래치는 현장 운전원이 조작반에 PIN 을 입력해야만 풀립니다. 개발 문서 3.63.4.");
  codeBox(s, 0.4, 1.15, 5.7, 3.7, [
    "if dist_cm < 0:        # 센서가 응답이 없다",
    "    ...",
    "    fx.pump(False)     # 수위를 모르면 펌프를 끈다",
    "    return",
    "",
    "forced_off = (self.interlock",
    "              or self.suspect is not None",
    "              or level >= c.LEVEL_HH)",
    "fx.pump(self._pump_guard(self.pump_on,",
    "                         forced_off, level, now))",
    "",
    "dur = c.LOCKOUT_BASE << min(self.lockout_count, 4)",
    "# 30초 -> 60 -> 120 -> 240 -> 480초",
  ], 12);
  bullets(s, [
    "인터록 · 위조 의심 · 넘침이 하나라도 있으면 일반 제어보다 먼저 펌프를 끈다",
    "위조 의심은 현장 PIN 확인으로만 해제, 값이 계속 위조면 다시 걸린다",
    "잠금은 반복할수록 2배 (최대 16배)",
    "4버튼 4자리 = 4⁴ = 256 가지: 방어의 본체는 PIN 이 아니라 잠금 정책",
  ], { x: 6.3, y: 1.2, w: 3.3, h: 3.8, fontSize: 13 });
}

{
  const s = slide("시리얼 통신과 사건 로그 (수업 10주차)", "수업에서 배운 시리얼 통신과 이벤트 로그가 이 장치에서 쓰인 곳입니다. 사건 하나는 시리얼 한 줄 · 장치 안 링 버퍼 · 서버 전송, 세 곳으로 동시에 갑니다. 시리얼 입력은 읽기 전용 명령 세 개뿐이라 시리얼로 장치를 조작할 수는 없습니다. 영상의 작업 간격 수치도 시리얼 STAT 줄에서 읽었습니다. 패리티 수치는 256글자 × 모든 비트 뒤집기를 전수로 센 PC 시험(tools/serial_frame.py)이며 Wokwi 에서 패리티 오류를 넣어 본 것은 아닙니다. 개발 문서 3.11(제출본) · 3.64(원본).");
  codeBox(s, 0.4, 1.15, 5.7, 3.85, [
    "void logEvent(const char* type, const char* detail) {",
    "  e.ms = millis();                 // 부팅 후 시각",
    "  logBuf[logHead] = e;             // 링 버퍼 50건",
    "  logHead = (logHead + 1) % LOG_MAX; // 차면 덮어씀",
    "  Serial.printf(\"EVENT {\\\"t\\\":%lu,\\\"type\\\":...}\\n\");",
    "  xQueueSend(eventQ, &e, 0);       // 서버 전송 작업으로 (안 기다림)",
    "}",
    "",
    "void consoleTask(void*) {           // 시리얼 입력 전용 작업",
    "  while (Serial.available()) {",
    "    char c = Serial.read();        // 한 글자씩, 최대 32자",
    "    if (c == '\\n') { /* log · stat · plant */ }",
    "  }",
    "  vTaskDelay(pdMS_TO_TICKS(20));   // 20ms 마다 양보",
    "}",
  ], 10.5);
  bullets(s, [
    "115200 baud · 8N1. 출력 3종: EVENT(사건, JSON 한 줄) · STAT(10초마다 측정값) · 안내",
    "패리티(8E1 선택): 1비트 오류 2,304건 전부 검출, 2비트 9,216건 하나도 못 잡음 → 사건 무결성은 HMAC 이 맡는다",
    "사건 하나 → 시리얼 · 링 버퍼 · 서버(HMAC 서명) 세 곳. 서버에서 탐지 · Wazuh · Grafana 로",
    "입력은 읽기 전용 명령 3개(log · stat · plant) - 시리얼로 장치를 조작할 수 없다",
    "STAT 의 gap_max_ms 가 '통신이 제어를 멈추지 않는다'의 측정 근거",
    "한계: 기록은 RAM 이라 재부팅하면 사라지고, 시각은 부팅 후 경과 ms",
  ], { x: 6.3, y: 1.15, w: 3.3, h: 3.95, fontSize: 11 });
}

{
  const s = slide("고찰: 파이썬 펌웨어에서 배운 것", "12-10 영상의 장치→서버→대시보드 연동은 C++ 펌웨어로 촬영했고, MicroPython 판의 서버 전송은 11-29 에 Wokwi 에서 확인했지만 첫 TLS 연결에서 약 7초 정지가 있었습니다. 모든 동작은 Wokwi 시뮬레이터이고 실물 보드는 아닙니다. 개발 문서 3.63.6.");
  const tile = (x, y, title, body, color) => {
    card(s, x, y, 4.55, 1.8, "insight-card");
    T(s, title, { x: x + 0.2, y: y + 0.12, w: 4.15, h: 0.4, fontSize: 15, bold: true, color: color || HEX.teal });
    T(s, body, { x: x + 0.2, y: y + 0.58, w: 4.15, h: 1.15, fontSize: 13.5, color: HEX.ink });
  };
  tile(0.4, 1.15, "얻은 것: 시험 용이성", "로직과 하드웨어를 나눠 146개 시험이 장치 없이 돈다. 이식하면서 버그 2개를 찾았다 (15초 간격 PIN 경계, 사건 이름 잘림).");
  tile(5.05, 1.15, "치른 값: 양보 없는 구간", "첫 TLS 연결 약 7초 정지, DHT22 읽기 0.3초 정지. 우선순위가 없어서 안전은 \"양보 지점 설계\" + gap_max_ms 측정으로 지킨다.", HEX.amber);
  tile(0.4, 3.1, "시험의 함정", "시험이 잘린 길이 11 을 정답으로 고정해 버그가 통과했다. 시험이 코드를 베끼면 버그를 굳힌다 → 두 구현을 대조하는 시험으로 교체.", HEX.mid);
  tile(5.05, 3.1, "못 한 것", "서버 연동 영상(클립 J)은 C++ 로 촬영 · LCD/서보/부저 화면 미확인 · 실물 보드가 아닌 Wokwi 시뮬레이터 결과.", HEX.red);
}

// ---- 5. 장치 결과 ----
{
  const s = slide("장치가 지키는 것을 측정했다", "C++ 원형 실측. MicroPython은 우선순위가 없어 입력 간격이 더 깁니다.");
  stat(s, 0.5, 1.3, 2.9, "5회 → 30초", "무차별 대입: 60초 안에 5번 틀리면 잠금, 반복하면 2배");
  stat(s, 3.55, 1.3, 2.9, "2~4초 → 0.2초", "통신 중 공정 주기: 작업 분리 전 2,062~4,067ms, 후 200~203ms", HEX.amber);
  stat(s, 6.6, 1.3, 2.9, "70°C", "모터 과열 인터록: 제어 판단과 무관하게 펌프 강제 정지, 60°C 아래서 해제", HEX.red);
  T(s, [
    { text: "분리 전에는 밸브 열기가 4초 지연: 통신이 제어까지 멈춘다", options: { bullet: true, breakLine: true } },
    { text: "센서 위조: 물리적으로 불가능한 변화는 펌프를 끄고 래치", options: { bullet: true } },
  ], { x: 0.5, y: 3.25, w: 9.0, h: 1.4, fontSize: 15, paraSpaceAfter: 8 });
}

// ---- 6. 서버·API ----
{
  const s = slide("서버: 인증과 API 보안", "BOLA는 OWASP API Security Top 10의 1번입니다.");
  stat(s, 0.5, 1.3, 2.9, "81건 → 403", "BOLA: 다른 사이트 운전원이 사건 81건 조회 → 수정 후 403", HEX.red);
  stat(s, 3.55, 1.3, 2.9, "HMAC", "토큰 + 서명 + 시각 + 일련번호: 변조·재사용 거부");
  stat(s, 6.6, 1.3, 2.9, "숨은 API", "명세 밖 호출을 404·405에서 SHADOW_API_PROBE로 기록", HEX.amber);
  T(s, [
    { text: "API-BOM: 명세 = 라우트 자체라 문서와 코드가 어긋나지 않음", options: { bullet: true, breakLine: true } },
    { text: "AI 사고 리포트는 서버에서만 생성(키는 장치에 두지 않음), 로컬 LLM이 인젝션을 따르는 것을 실측해 위험도 하한을 강제", options: { bullet: true } },
  ], { x: 0.5, y: 3.25, w: 9.0, h: 1.6, fontSize: 15, paraSpaceAfter: 8 });
}

// ---- 7. 탐지·대응 ----
{
  const s = slide("탐지에서 차단까지", "수치는 한 PC의 합성 시나리오 측정값입니다.");
  stat(s, 0.5, 1.3, 2.9, "10/10 → 0/10", "인증 없는 Modbus 쓰기 성공: 기본 거부 적용 전 → 후", HEX.red);
  const steps = [["탐지", "비인가 쓰기 · 읽기 정찰 · 허니팟"], ["대응", "출발지 차단 + 안전 모드 15분"], ["해제", "운전원이 확인 후 해제"]];
  steps.forEach((st, i) => {
    const x = 3.7 + i * 2.0;
    card(s, x, 1.3, 1.8, 1.7, "step-card");
    T(s, st[0], { x: x + 0.12, y: 1.4, w: 1.56, h: 0.45, fontSize: 18, bold: true, color: HEX.teal });
    T(s, st[1], { x: x + 0.12, y: 1.9, w: 1.56, h: 0.9, fontSize: 13, color: HEX.gray });
  });
  T(s, [
    { text: "허니팟: 공격자가 스캔하다 미끼를 건드리면 실제 공격 전에 선제 차단", options: { bullet: true, breakLine: true } },
    { text: "IP 위조로 허용 목록을 흉내 내는 우회를 직접 시험했고, 안전 모드가 막는 것을 확인", options: { bullet: true } },
  ], { x: 0.5, y: 3.25, w: 9.0, h: 1.5, fontSize: 15, paraSpaceAfter: 8 });
}

// ---- 7b. SCADA 화면 ----
{
  const s = slide("SCADA 화면", "실제 테스트베드(도커 망 + 방화벽)에서 촬영한 화면입니다. 오른쪽 열의 보안 사이드카 카드는 실제 사이드카 지표입니다.");
  const w = 6.2, h = w * 900 / 1280;
  s.addImage({ path: REPO + "testbed_sidecar_hmi.png", x: 0.5, y: 1.15, w, h, altText: "어두운 계기판 스타일 SCADA 화면: P&ID, 수위·모터 게이지, 사이드카 카드, 최근 탐지" });
  T(s, [
    { text: "어두운 계기판: 공정도, 반원 게이지, 발광 LED", options: { bullet: true, breakLine: true } },
    { text: "SCADA 값과 서버가 아는 RTU 상태를 1초마다 비교", options: { bullet: true, breakLine: true } },
    { text: "상태 5종 확인: 정상, 방어, 불일치, 연결 끊김, 게이트웨이 지도", options: { bullet: true, breakLine: true } },
    { text: "읽기 전용, 외부 라이브러리 없는 한 파일", options: { bullet: true } },
  ], { x: 6.95, y: 1.3, w: 2.6, h: 3.6, fontSize: 13, paraSpaceAfter: 8 });
}

// ---- 7c. 보안 사이드카 ----
{
  const s = slide("보안 사이드카", "RTU 앞의 프록시. 도커 망 + nftables + Modbus TCP 위에서 시나리오 6개를 실행했습니다.");
  const rows = [["IP 위조에 약함", "mTLS 신원으로 판단 (프록시 단독 시험)"], ["Modbus 에 권한 없음", "역할별 함수 · 쓰기 주소 · 분당 횟수"], ["요청만으로 못 보는 위험", "수위와 안 맞는 명령은 거부 (단위 시험)"], ["접속 로그 밖의 입력", "/metrics → Prometheus 경보 9개"]];
  rows.forEach((r, i) => {
    const y = 1.3 + i * 0.86;
    card(s, 0.5, y, 5.9, 0.74, "limit-row");
    T(s, r[0], { x: 0.65, y, w: 2.3, h: 0.74, fontSize: 13, bold: true, color: HEX.red, valign: "middle" });
    T(s, r[1], { x: 2.95, y, w: 3.35, h: 0.74, fontSize: 13, valign: "middle" });
  });
  stat(s, 6.6, 1.3, 2.9, "6/6 통과", "실제 망 시나리오: 최소 권한, 방화벽 오설정에도 쓰기 거부", HEX.teal);
  card(s, 6.6, 3.15, 2.9, 1.7, "callout-card");
  T(s, "알려진 한계", { x: 6.75, y: 3.22, w: 2.6, h: 0.35, fontSize: 13, bold: true, color: HEX.red });
  T(s, "RTU 502 를 방화벽이 직접 열면 사이드카를 우회한다. 유일한 경로일 때만 보호한다", { x: 6.75, y: 3.6, w: 2.6, h: 1.2, fontSize: 12, color: HEX.gray });
}

// ---- 7d. 정수장 측정 사슬 ----
{
  const s = slide("정수장: 센서에서 화면까지", "센서 값이 만들어지는 사슬을 끝까지 이었습니다. 모든 값은 시뮬레이션이고 실제 정수장이 아닙니다. Wokwi 에서 서버까지 확인한 것은 C++ 장치이고, MicroPython 장치는 TLS 메모리 한계로 확인하지 못했습니다.");
  const w = 4.0, h = w * 972 / 1280;
  s.addImage({ path: REPO + "plant_normal.png", x: 0.5, y: 1.15, w, h, altText: "정수장 10단계 처리공정도 SCADA 화면 (시뮬레이션)" });
  const steps = ["가변저항 (pH · 탁도 · 염소)", "ESP32 ADC + 단선 · 급변 판정", "서명한 사건 PLANT_TEL → 서버", "정수장 에뮬레이터 → Modbus", "SCADA 화면"];
  steps.forEach((t, i) => {
    const y = 1.15 + i * 0.62;
    card(s, 4.9, y, 4.6, 0.52, "chain-step");
    T(s, (i + 1) + "  " + t, { x: 5.05, y, w: 4.35, h: 0.52, fontSize: 12, valign: "middle", bold: i === 0 || i === 4 });
  });
  T(s, [
    { text: "10단계 공정 모델: 석회 과투입 → 정수 pH 9.0 (올즈마형 시나리오)", options: { bullet: true, breakLine: true } },
    { text: "확인: Wokwi C++ 장치 → 서버 → 화면 (MicroPython 장치는 서버 전송을 TLS 메모리 한계로 확인하지 못함)", options: { bullet: true, breakLine: true } },
    { text: "한계: 선형 근사, 센서 교정 없음, 모든 값 시뮬레이션", options: { bullet: true } },
  ], { x: 0.5, y: 4.3, w: 9.0, h: 0.95, fontSize: 12, color: HEX.gray, paraSpaceAfter: 3 });
}

// ---- 7e. 정수장 보안 관제 ----
{
  const s = slide("운전 화면과 보안 관제를 나눴다", "SCADA 화면은 값을 보여 줍니다. 값을 믿어도 되는지는 별도 계층입니다. 실제 Wokwi 값과 가짜 pH 조작으로 확인했고, 관계는 시뮬레이션에서 배운 선형 근사입니다.");
  stat(s, 0.5, 1.3, 2.9, "R2 z=-89.8", "pH 한 센서만 속이자 정수 pH ↔ 혼화 후 pH 관계가 정확히 지목됨", HEX.red);
  stat(s, 3.55, 1.3, 2.9, "2분 안", "탁도 값을 얼린 조작을 탐지. 같은 시점 임계값 규칙은 한 번도 안 울림", HEX.teal);
  stat(s, 6.6, 1.3, 2.9, "안전 모드", "관계 깨짐 → 쓰기 거부 15분 + 운전원 알림. 센서 이상 반복은 알림만 (고장일 수 있음)", HEX.amber);
  T(s, [
    { text: "탐지 2종: 센서 이상 반복 규칙(서버) + 센서 관계 실시간 모니터(별도 신원 plant-mon)", options: { bullet: true, breakLine: true } },
    { text: "대응은 코드에 박힌 플레이북 매핑이며 선언형 엔진이 아니다", options: { bullet: true, breakLine: true } },
    { text: "한계: 센서 두 개를 관계를 지키며 속이면 못 잡고, 임의로 돌린 정상 조작은 오탐과 구분되지 않는다", options: { bullet: true } },
  ], { x: 0.5, y: 3.25, w: 9.0, h: 1.8, fontSize: 14, paraSpaceAfter: 8 });
}

// ---- 7f. 실제 공공데이터 시험 ----
{
  const s = slide("실제 공공데이터(K-water)로 시험했다", "정수장 36곳의 실제 수질(시간 단위, 15일 · 11-22~12-07). 앞 70% 로 학습하고 뒤 30% 로만 평가했습니다. 위조는 규정 범위 안의 크기로 주입한 것이고 실제 공격 데이터가 아닙니다. 센서 분해능 가정을 2배로 하면 pH -0.3 탐지율이 86% 에서 3% 로 떨어집니다.");
  const hd = (t) => ({ text: t, options: { bold: true, color: "FFFFFF", fill: { color: HEX.teal }, fontSize: 10, valign: "middle", align: "center" } });
  const c = (t, o) => ({ text: t, options: Object.assign({ fontSize: 10, valign: "middle", align: "center" }, o || {}) });
  const data = [["pH -0.3", "0%", "72%", "78%"], ["pH -0.5", "0%", "94%", "100%"], ["탁도 +0.1", "0%", "94%", "94%"], ["염소 -0.3", "0%", "75%", "78%"], ["염소 -0.5", "0%", "89%", "92%"], ["정상 오탐 평균 (9일 → 15일)", "0%", "0.05→3.7%", "0.05→4.0%"], ["정상 오탐 최악 시설 (15일)", "0%", "49.5%", "55.1%"]];
  const rows = data.map((r, i) => r.map((t, j) => c(t, { bold: j === 0 || (j === 2 && i < 5) || (i >= 5 && j > 1), color: j === 2 && i < 5 ? HEX.teal : (j === 1 && i < 5 ? HEX.red : (i >= 5 && j > 1 ? HEX.red : HEX.ink)), fill: { color: i % 2 ? "FFFFFF" : HEX.pale }, align: j === 0 ? "left" : "center" })));
  s.addTable([[hd("규정 범위 안의 위조"), hd("고정 임계값 규칙"), hd("시설별 기준선"), hd("센서 간 관계")], ...rows],
    { x: 0.4, y: 1.15, w: 5.6, colW: [1.9, 1.3, 1.2, 1.2], rowH: 0.34, border: { type: "solid", pt: 0.5, color: "D0D7DE" }, fontFace: "Malgun Gothic", margin: [0.02, 0.08, 0.02, 0.08] });
  T(s, [
    { text: "임계값 규칙은 규정 범위 안의 위조를 거의 못 본다", options: { bullet: true, breakLine: true } },
    { text: "15일: 여러 시설 pH 의 느린 실제 변화(원인 미확인)를 위조와 구분 못 함", options: { bullet: true, breakLine: true } },
    { text: "센서 간 관계는 상관이 약해 기준선보다 나을 게 없었다", options: { bullet: true, breakLine: true } },
    { text: "교차 확인: 이웃 2곳이 같이 움직이면 '공통 변화'로 낮춤(끄지 않음) → 최악 49.5% → 29%", options: { bullet: true } },
  ], { x: 6.2, y: 1.15, w: 3.4, h: 2.6, fontSize: 12, paraSpaceAfter: 6 });
  card(s, 0.4, 3.95, 9.2, 1.2, "caveat-card");
  T(s, "한계", { x: 0.55, y: 4.0, w: 3, h: 0.3, fontSize: 12, bold: true, color: HEX.red });
  T(s, "주입한 위조이지 실제 공격이 아니다 · 시간 단위 · 9일 때 낮던 오탐은 평온한 구간에서만 맞았다 · 센서 분해능 가정에 크게 의존(9일 기준 가정 2배면 pH -0.3 탐지율 86% → 3%) · 센서 두 개를 같이 속이면 못 잡는다 · 이웃 = K-water 수계(대권역, 같은 취수원 아님) · 약품 투입량 없음", { x: 0.55, y: 4.3, w: 8.9, h: 0.8, fontSize: 12, color: HEX.gray });
}

// ---- 7g. MQTT 취약 → 수정 ----
{
  const s = slide("MQTT: 위조가 통하던 것을 인증 + TLS 로 막았다", "구독자가 실제로 받았는가로 판정했습니다. MQTT 3.1.1 은 ACL 로 거부한 발행에도 PUBACK 을 주기 때문에 발행 성공은 증거가 아닙니다. grid/data 는 원본 Flask 가 익명으로 쓰는 곳이라 일부러 열어 두었고 그 위조는 여전히 통합니다.");
  const hd = (t) => ({ text: t, options: { bold: true, color: "FFFFFF", fill: { color: HEX.teal }, fontSize: 10, valign: "middle", align: "center" } });
  const c = (t, o) => ({ text: t, options: Object.assign({ fontSize: 10, valign: "middle", align: "center" }, o || {}) });
  const bad = { color: HEX.red, bold: true }, good = { color: HEX.teal, bold: true };
  const data = [
    [c("A  인증 없는 브로커", { align: "left", bold: true }), c("도달 (뚫림)", bad), c("도달", good), c("—")],
    [c("B  인증 + ACL", { align: "left", bold: true }), c("막힘", good), c("도달", good), c("틀린 비밀번호 거절")],
    [c("C  TLS 포트 + 포트별 정책", { align: "left", bold: true }), c("막힘", good), c("도달 (TLS+인증)", good), c("익명 · CA 불신 클라이언트 거절")],
  ].map((r, i) => r.map((x) => { x.options.fill = { color: i % 2 ? "FFFFFF" : HEX.pale }; return x; }));
  s.addTable([[hd("브로커 설정"), hd("위조 plant/sensors"), hd("진짜 브리지 값"), hd("그 밖")], ...data],
    { x: 0.4, y: 1.2, w: 9.2, colW: [2.8, 1.9, 1.9, 2.6], rowH: 0.5, border: { type: "solid", pt: 0.5, color: "D0D7DE" }, fontFace: "Malgun Gothic", margin: [0.02, 0.08, 0.02, 0.08] });
  T(s, [
    { text: "평문 포트에서는 진짜 자격증명을 보내도 plant/# 에 못 쓴다 (인증은 TLS 포트에서만)", options: { bullet: true, breakLine: true } },
    { text: "서버 → 브리지 → 보안 브로커 → 구독자 → Grafana 까지 끝까지 확인", options: { bullet: true } },
  ], { x: 0.4, y: 3.3, w: 9.2, h: 0.9, fontSize: 13, paraSpaceAfter: 6 });
  card(s, 0.4, 4.2, 9.2, 0.95, "caveat-card");
  T(s, "한계: grid/data 위조는 원본 Flask 호환 때문에 여전히 통한다 · 자체 CA 는 시험용(갱신 · 폐기 없음) · 브로커 이미지 공급망 검증 안 함", { x: 0.55, y: 4.3, w: 8.9, h: 0.75, fontSize: 12, color: HEX.gray });
}

// ---- 7h. 보안 대시보드 (Grafana) ----
{
  const s = slide("보안 대시보드 (Grafana, 코드로 구성)", "Grafana 한 화면에 센서 값 · 값 출처 · 탐지 점수 · 사이드카 지표 · MQTT 로 받은 값 · 서버 탐지 · 대응 기록을 모았습니다. 로그인하면 첫 화면입니다. 모든 값은 시뮬레이션이거나 공개 데이터 재생입니다.");
  const h = 4.1, w = h * 1500 / 1731;
  s.addImage({ path: REPO + "grafana_dashboard.png", x: 0.4, y: 1.1, w, h, altText: "Grafana 보안 대시보드: 센서 값, 값 출처(실제 데이터), 탐지 점수, 사이드카, MQTT, 서버 탐지 표, 대응 표" });
  T(s, [
    { text: "값 출처: 시뮬레이션 / 실제 데이터 / ESP32", options: { bullet: true, breakLine: true } },
    { text: "탐지 점수와 문턱, 관제 모니터 보고 횟수", options: { bullet: true, breakLine: true } },
    { text: "사이드카 지표와 경보 룰 9개 (Prometheus)", options: { bullet: true, breakLine: true } },
    { text: "MQTT 로 받은 값 · 탐지", options: { bullet: true, breakLine: true } },
    { text: "서버 탐지 목록 · 대응(안전 모드 · 알림) 기록", options: { bullet: true } },
  ], { x: 4.9, y: 1.2, w: 4.7, h: 2.6, fontSize: 13, paraSpaceAfter: 7 });
  T(s, "127.0.0.1:3000 (이 PC 에서만) · 룰은 127.0.0.1:9090/alerts", { x: 4.9, y: 4.3, w: 4.7, h: 0.5, fontSize: 11, color: HEX.gray });
}

// ---- 7i. 생성형 AI 보고서 (3.52) ----
{
  const s = slide("생성형 AI 보고서: 쓰게 하고, 믿지는 않는다", "로컬 LLM(Qwen2.5 7B, GPU)이 매일 일일 보고서를 쓰고 일요일마다 종합보고서를 씁니다. 망분리를 가정해 외부 API 를 쓰지 않습니다. 상태와 숫자는 코드가 정하고, LLM 은 근거 ID 를 단 문장만 씁니다. 근거가 없는 문장은 검증기가 버립니다.");
  const w = 5.5, h = w * 818 / 1280;
  s.addImage({ path: REPO + "report_dashboard.png", x: 0.35, y: 1.1, w, h, altText: "일일 보고서 대시보드: 상태 주의, 날짜별 상태 띠, 핵심 지표 추세, 오늘 상태 이유, 검증을 통과한 서술, 확인하지 못한 것" });
  T(s, [
    { text: "매일 근거 수집: 시험 · 취약점 · API-BOM · 커널 · Nuclei · 서버 탐지", options: { bullet: true, breakLine: true } },
    { text: "상태(위험 · 주의 · 정상)와 숫자는 코드 규칙 - LLM 이 못 바꾼다", options: { bullet: true, breakLine: true } },
    { text: "문장마다 근거 ID. 없는 ID · 근거에 없는 숫자는 거부", options: { bullet: true, breakLine: true } },
    { text: "LLM 이 꺼져도 규칙 기반 보고서가 나온다", options: { bullet: true } },
  ], { x: 6.05, y: 1.15, w: 3.65, h: 2.4, fontSize: 12, paraSpaceAfter: 6 });
  s.addShape(pres.shapes.RECTANGLE, { x: 6.05, y: 3.6, w: 3.65, h: 1.05, fill: { color: HEX.pale }, line: { color: HEX.red, width: 1 } });
  T(s, [
    { text: "실제로 거부한 문장", options: { bold: true, color: HEX.red, breakLine: true } },
    { text: "LLM 이 없는 근거 'E-S-2026-12-01' 을 지어내 인용 → 검증기가 거부", options: {} },
  ], { x: 6.15, y: 3.65, w: 3.45, h: 0.95, fontSize: 11 });
  T(s, "로컬 GPU(매일) + GitHub Actions(규칙 기반) · 개발 문서 3.52", { x: 0.35, y: 4.75, w: 9.3, h: 0.35, fontSize: 10, color: HEX.gray });
}

// ---- 7j. 서버를 서비스 9개로 나누기 (feat/microservices, 문서 3.56) ----
{
  const s = slide("서버를 서비스 9개로 나눴다", "한 프로세스였던 서버를 역할별로 나눴습니다. 같은 이미지가 SERVICE_ROLE 로 역할별 경로만 엽니다. 수신 평균 8.0→2.5ms 는 작은 규모의 값이라 성능 보증이 아닙니다. 나누면 장애 지점과 설정이 늘어난다는 값을 치렀고, 그 문제들은 다음 두 슬라이드에 있습니다. 한 PC 의 kind(Calico) 위 실측입니다.");
  const box = (x, y, w, h, label, fill, fs) => s.addText(label, { shape: pres.ShapeType.roundRect, rectRadius: 0.06, x, y, w, h, fill: { color: fill }, color: "FFFFFF", fontSize: fs || 11, bold: true, align: "center", valign: "middle", fontFace: "Malgun Gothic", margin: 0.03 });
  const arrow = (x1, y1, x2, y2, color) => s.addShape(pres.ShapeType.line, { x: x1, y: Math.min(y1, y2), w: x2 - x1, h: Math.abs(y2 - y1), flipV: y2 < y1, line: { color: color || HEX.gray, width: 1.5, endArrowType: "triangle" } });
  const lab = (x, y, w, t) => T(s, t, { x, y, w, h: 0.25, fontSize: 9, color: HEX.gray, align: "center" });
  // 동기 호출(위): 외부 → gateway → ingest · operator → report
  box(0.35, 1.5, 1.1, 0.55, "외부\n(터널)", HEX.gray, 10);
  box(1.85, 1.5, 1.25, 0.55, "gateway\n(nginx)", HEX.deep, 10);
  box(3.55, 1.15, 1.4, 0.5, "ingest ×2", HEX.teal);
  box(3.55, 1.95, 1.4, 0.5, "operator", HEX.teal);
  box(5.4, 1.95, 1.2, 0.5, "report", HEX.teal);
  arrow(1.45, 1.775, 1.85, 1.775);
  arrow(3.1, 1.65, 3.55, 1.4);
  arrow(3.1, 1.9, 3.55, 2.2);
  arrow(4.95, 2.2, 5.4, 2.2);
  lab(3.1, 2.55, 3.6, "동기 호출 (서버·클라이언트 모두 인증서)");
  // 비동기(아래): Redis Streams
  T(s, "비동기: Redis Streams", { x: 0.35, y: 2.95, w: 3.0, h: 0.28, fontSize: 11, bold: true, color: HEX.teal });
  box(0.35, 3.3, 1.5, 0.5, "detection ×2", HEX.mid);
  box(2.75, 3.3, 1.5, 0.5, "response", HEX.mid);
  box(5.15, 3.3, 1.5, 0.5, "alert", HEX.mid);
  arrow(1.85, 3.55, 2.75, 3.55);
  arrow(4.25, 3.55, 5.15, 3.55);
  lab(1.85, 3.25, 0.9, "detections");
  lab(4.25, 3.25, 0.9, "alerts");
  T(s, "ingest 가 events 를 발행 → detection", { x: 0.35, y: 3.85, w: 3.5, h: 0.25, fontSize: 9, color: HEX.gray });
  // 저장소
  box(0.35, 4.3, 4.3, 0.55, "Redis · 일련번호·레이트 리밋 공유 + 스트림", HEX.amber, 10);
  box(4.85, 4.3, 3.0, 0.55, "PostgreSQL · 사건·탐지·대응", HEX.amber, 10);
  T(s, "모든 서비스 → 저장소: TLS 전용 + 클라이언트 인증서", { x: 0.35, y: 4.9, w: 7.5, h: 0.25, fontSize: 10, color: HEX.red, bold: true });
  // 오른쪽 설명
  card(s, 7.0, 1.15, 2.6, 3.0, "why-card");
  T(s, [
    { text: "왜", options: { bold: true, color: HEX.teal, breakLine: true } },
    { text: "일련번호·레이트 리밋이 프로세스 메모리라 워커를 늘리면 재전송 방어가 뚫렸다 (3.47)", options: { breakLine: true } },
    { text: "결과", options: { bold: true, color: HEX.teal, breakLine: true } },
    { text: "워커 2개에서 같은 요청: 메모리 2번 통과 → Redis 1번", options: { breakLine: true } },
    { text: "수신 평균 8.0→2.5ms (작은 규모)", options: {} },
  ], { x: 7.15, y: 1.25, w: 2.3, h: 2.8, fontSize: 11, paraSpaceAfter: 4 });
}

// ---- 7k. NetworkPolicy 실측 - 측정이 틀렸던 것까지 ----
{
  const s = slide("서비스 사이를 막고 측정했다 - 첫 측정은 틀렸다", "서비스마다 프로브 파드를 두고 54개 경로(출발 10 x 도착 6 서비스 중 자기 자신 제외)를 접속해 봤습니다. 정책이 없을 때 전부 열리는지 먼저 보는 것이 양성 대조입니다. 처음엔 27/54 만 열렸는데, 프로브 파드가 서비스 이름 라벨을 달아 Service 엔드포인트에 섞인 측정 결함이었습니다. 셀렉터를 고쳐 54/54 로 확인했습니다. 두 번째 정정은 허용표에 operator→redis 가 빠진 것인데, 파드가 정책 적용 전에 떠 있어 e2e 가 통과했다가 재시작하자 드러났습니다. 한 PC 의 kind + Calico 실측입니다.");
  stat(s, 0.5, 1.2, 2.9, "54 → 14", "열린 경로: 정책 없음(양성 대조 54/54) → 적용 후 14개만, 표와 어긋난 것 0", HEX.teal);
  stat(s, 3.55, 1.2, 2.9, "27 / 54", "처음 측정 결과. 정책이 없는데 절반이 막힘 = 정책이 아니라 측정이 틀렸다는 신호", HEX.red);
  stat(s, 6.6, 1.2, 2.9, "재시작 후에야", "허용표 누락(operator→redis)은 파드를 다시 띄우자 타임아웃으로 드러났다", HEX.amber);
  T(s, [
    { text: "기본 거부 + 서비스마다 받는 곳·거는 곳을 표(FLOWS) 하나에서 생성, CI 가 표와 YAML 의 어긋남을 검사", options: { bullet: true, breakLine: true } },
    { text: "교훈: 막힘 결과는 양성 대조가 먼저 있어야 믿을 수 있고, 정책 검증은 파드를 재시작한 뒤에 해야 한다", options: { bullet: true, breakLine: true } },
    { text: "한계: 한 PC(kind + Calico), 소규모 서비스 9개의 측정이다", options: { bullet: true } },
  ], { x: 0.5, y: 3.2, w: 9.0, h: 1.8, fontSize: 14, paraSpaceAfter: 8 });
}

// ---- 7k2. 클러스터에서 실제로 돌린 결과 (화면) ----
{
  const s = slide("클러스터에서 실제로 돌린 결과", "WSL 의 kind 클러스터(kind-rtu)에서 게이트웨이를 거쳐 7가지를 확인한 터미널 화면입니다 (2026-12-08 실행). 터미널 출력을 글자 그대로 옮겨 찍은 것입니다. 노란 줄 7번은 12-08 에 더한 호출자 신원 검사입니다. alert 파드의 재시작 2번은 파드를 한꺼번에 다시 띄울 때 DB 보다 먼저 떠서 접속 시간 초과로 죽은 것입니다.");
  const w = 9.2, h = w * 628 / 1600;
  s.addImage({ path: REPO + "k8s_microservices_e2e.png", x: 0.4, y: 1.05, w, h, altText: "kubectl get pods 로 본 파드 11개와 deploy.py e2e 7항목 결과, 모두 통과" });
  T(s, [
    { text: "① 차단이 운전원 화면에 보이기까지 127ms  ② 같은 요청 40번 → 통과 1번  ④ 바깥에서 /internal 은 404", options: { breakLine: true } },
    { text: "⑤⑥ 평문 · 인증서 없는 연결은 끊김   ⑦ 같은 CA 라도 허용 표에 없는 서비스 인증서는 끊김 (서버 기록으로 확인)", options: { color: HEX.teal, bold: true } },
  ], { x: 0.4, y: 4.75, w: 9.2, h: 0.6, fontSize: 11, paraSpaceAfter: 3 });
}

// ---- 7l. 서비스 사이 mTLS + Terraform ----
{
  const s = slide("서비스 사이 mTLS 와 Terraform", "각 구간에서 평문 접속과 인증서 없는 TLS 접속이 거부되고 올바른 인증서만 통과하는 것을 operator 파드 안에서 확인했습니다. 처음에는 CA 가 하나라 같은 CA 의 어느 서비스 인증서든 받아들였습니다. 12-08 에 받는 쪽이 호출자 인증서 이름(CN)을 허용 호출 표와 비교하게 했습니다 - 망 정책과 같은 표에서 만듭니다. 저장소(Redis · Postgres) 구간은 아직 CA 만 봅니다. Terraform 은 기존 kind 클러스터 안의 리소스만 다루고, state 에 키와 비밀이 들어가 레포에 올리지 않습니다. 상태 저장소는 emptyDir 이라 파드가 죽으면 데이터가 사라지는 실습 구성입니다.");
  const hd = (t) => ({ text: t, options: { bold: true, color: "FFFFFF", fill: { color: HEX.teal }, fontSize: 10, valign: "middle", align: "center" } });
  const c = (t, o) => ({ text: t, options: Object.assign({ fontSize: 10, valign: "middle", align: "center" }, o || {}) });
  const good = { color: HEX.teal, bold: true }, warn = { color: HEX.red, bold: true };
  const data = [
    [c("gateway → ingest · operator", { align: "left", bold: true }), c("nginx 가 인증서 제시 · 서버 검증, TLS 1.3"), c("TLS 만 받는 서버로 e2e 통과", good)],
    [c("operator → report", { align: "left", bold: true }), c("mTLS + 호출자 CN 검사 + 내부 토큰"), c("평문 · 무인증서 · 다른 서비스 인증서 거부", good)],
    [c("앱·워커 → Redis", { align: "left", bold: true }), c("TLS 전용 포트, 클라이언트 인증서 필수"), c("평문 · 무인증서 거부, mTLS PONG", good)],
    [c("앱·워커 → Postgres", { align: "left", bold: true }), c("hostssl + 인증서 검증 + 비밀번호, 평문 reject"), c("평문 · 무인증서 거부, mTLS 쿼리", good)],
    [c("외부 → gateway", { align: "left", bold: true }), c("평문 (터널이 TLS 를 끝냄)"), c("보호하지 않는 구간", warn)],
  ].map((r, i) => r.map((x) => { x.options.fill = { color: i % 2 ? "FFFFFF" : HEX.pale }; return x; }));
  s.addTable([[hd("구간"), hd("방식"), hd("음성 시험")], ...data],
    { x: 0.4, y: 1.1, w: 9.2, colW: [2.5, 3.6, 3.1], rowH: 0.4, border: { type: "solid", pt: 0.5, color: "D0D7DE" }, fontFace: "Malgun Gothic", margin: [0.02, 0.08, 0.02, 0.08] });
  card(s, 0.5, 3.95, 2.9, 1.2, "stat-card");
  T(s, "72개", { x: 0.65, y: 4.0, w: 2.6, h: 0.5, fontSize: 22, bold: true, color: HEX.teal, valign: "middle" });
  T(s, "Terraform 으로 처음부터 만든 리소스, 다시 plan 하면 변경 없음", { x: 0.65, y: 4.52, w: 2.6, h: 0.6, fontSize: 11, color: HEX.gray });
  card(s, 3.55, 3.95, 5.95, 1.2, "limit-card");
  T(s, "한계", { x: 3.7, y: 4.0, w: 5.6, h: 0.28, fontSize: 13, bold: true, color: HEX.red });
  T(s, [
    { text: "CA 가 하나(키가 새면 아무 이름 발급), 저장소 구간은 CN 검사 없음", options: { bullet: true, breakLine: true } },
    { text: "저장소는 emptyDir(실습용), 인증서 자동 갱신 없음", options: { bullet: true, breakLine: true } },
    { text: "Terraform 은 기존 클러스터 안만, state 에 비밀이 들어가 레포 제외", options: { bullet: true } },
  ], { x: 3.7, y: 4.3, w: 5.6, h: 0.85, fontSize: 11, color: HEX.gray, paraSpaceAfter: 2 });
}

// ---- 7m. 쿠버네티스 토폴로지 (gen.py 에서 생성한 그림) ----
{
  const s = slide("쿠버네티스 토폴로지 - 허용 경로 14개가 전부", "그림은 network/k8s/microservices/gen.py 의 서비스 표 · 허용 호출 표에서 자동으로 그립니다(tools/gen_topology_extra.py). 표가 바뀌면 그림도 바뀌고, 그림에 자리가 없는 서비스가 생기면 생성이 멈춥니다. 화살표 14개가 NetworkPolicy 로 열린 경로 전부입니다.");
  const h = 4.05, w = h * 1640 / 930;
  s.addImage({ path: REPO + "topology_k8s.png", x: (10 - w) / 2, y: 1.1, w, h, altText: "쿠버네티스 토폴로지: 밖 → gateway → ingest · operator → report, 워커 3종, 모든 서비스가 Redis · PostgreSQL 에 mTLS 로 연결" });
}

// ---- 8. ML 접근 ----
{
  const s = slide("ML은 어디에 쓰나", "핵심 메시지: 규칙과 경쟁하지 않고, 규칙이 못 보는 자리를 채운다. 이기는지 증명하는 것이 목적이 아니다.");
  const rows = [
    ["요청·수위 통계", "규칙이 이겨서 쓰지 않음. 정상이 바뀌면 기존 ML 오탐 17~47%", HEX.gray],
    ["공정 관계", "펌프·밸브·수위·모터의 관계를 정상에서 학습", HEX.teal],
    ["에이전트 · 이상행위", "규칙 + 학습(차단) · 이상탐지(경고) 두 층", HEX.teal],
  ];
  rows.forEach((r, i) => {
    const y = 1.3 + i * 1.05;
    card(s, 0.5, y, 9.0, 0.9, "ml-row");
    T(s, String(i + 1), { x: 0.7, y, w: 0.5, h: 0.9, fontSize: 30, bold: true, color: r[2], valign: "middle" });
    T(s, r[0], { x: 1.3, y, w: 2.6, h: 0.9, fontSize: 17, bold: true, valign: "middle" });
    T(s, r[1], { x: 4.0, y, w: 5.3, h: 0.9, fontSize: 14, color: HEX.gray, valign: "middle" });
  });
  T(s, "ML 의 자리는 규칙과 경쟁하는 곳이 아니라 규칙이 비어 있는 곳. 합성 데이터이고 못 이긴 결과도 한계로 기록", { x: 0.5, y: 4.55, w: 9.0, h: 0.5, fontSize: 14, color: HEX.red, bold: true });
}

// ---- 9. 공정 관계 ML ----
{
  const s = slide("공정 관계: 규칙이 못 잡는 이상", "실제 K-water 하루 수요 모양(120개 탱크, 15일)으로 재시험. 이벤트 탐지율은 우연 경보를 뺀 값, 3 시드 평균, 정상 오탐 0.8%. 이상 종류당 10번이라 소수점 둘째 자리는 의미가 없음.");
  const labels = ["펌프 약화", "모터 센서 위조", "설정값 조작", "밸브 고장"];
  s.addChart(pres.charts.BAR, [
    { name: "장치 기존 규칙", labels, values: [0, 0, 0, 0.77] },
    { name: "수위만 보는 ML", labels, values: [0, 0.13, 0.80, 0.37] },
    { name: "공정 관계 ML", labels, values: [0.70, 0.93, 0.77, 0.27] },
  ], {
    x: 0.5, y: 1.2, w: 6.0, h: 3.9, barDir: "col", barGrouping: "clustered", chartColors: [HEX.gray, HEX.mid, HEX.teal],
    showLegend: true, legendPos: "b", legendFontSize: 11, legendFontFace: "+mn-lt", showValue: true, dataLabelFormatCode: "0.00;;;", dataLabelFontSize: 10, dataLabelFontFace: "+mn-lt", dataLabelPosition: "outEnd",
    catAxisLabelFontSize: 11, catAxisLabelFontFace: "+mn-lt", catAxisLabelColor: HEX.ink, valAxisLabelFontSize: 10, valAxisLabelFontFace: "+mn-lt", valAxisLabelColor: HEX.gray,
    valAxisMaxVal: 1.0, valAxisMinVal: 0, valGridLine: { color: "D6E2E2", size: 0.5 }, catGridLine: { style: "none" },
    showTitle: true, title: "탐지율 (우연 보정)", titleFontSize: 12, titleFontFace: "+mn-lt", titleColor: HEX.ink,
  });
  T(s, [
    { text: "관계가 깨지는 이상(모터 위조, 펌프 약화)은 규칙이 0, 관계 ML이 70~93%", options: { bullet: true, breakLine: true } },
    { text: "밸브 고장은 규칙이 더 잘 잡음 (0.77 대 0.27): 보완이지 대체가 아님", options: { bullet: true, breakLine: true } },
    { text: "1시간 간격 실데이터라 하루 수요 주기만 맞춤. 1초 단위 동특성은 검증 못 함", options: { bullet: true } },
  ], { x: 6.7, y: 1.3, w: 2.8, h: 3.6, fontSize: 13, paraSpaceAfter: 8 });
}

// ---- 10. 에이전트 두 층 ----
{
  const s = slide("AI 에이전트 · 이상행위 두 층", "에이전트: 로컬 LLM(Qwen2.5 7B, Llama3.1 8B)이 도구 호출로 내 랩 서버만 스캔한 실로그. 사람 200세션(합성), 스크립트 이상 4종. 사람 오탐 약 5%.");
  const labels = ["토큰 목록·사전 스캔", "유효 토큰 규칙적 수집", "평소 안 보던 화면 훑기"];
  s.addChart(pres.charts.BAR, [
    { name: "규칙", labels, values: [1.0, 0, 0] },
    { name: "이상탐지 (경고)", labels, values: [1.0, 0.48, 0.05] },
    { name: "에이전트 특성 학습 (차단)", labels, values: [1.0, 0, 0.52] },
  ], {
    x: 0.5, y: 1.2, w: 6.0, h: 3.9, barDir: "col", barGrouping: "clustered", chartColors: [HEX.gray, HEX.amber, HEX.teal],
    showLegend: true, legendPos: "b", legendFontSize: 11, legendFontFace: "+mn-lt", showValue: true, dataLabelFormatCode: "0.00;;;", dataLabelFontSize: 10, dataLabelFontFace: "+mn-lt", dataLabelPosition: "outEnd",
    catAxisLabelFontSize: 11, catAxisLabelFontFace: "+mn-lt", catAxisLabelColor: HEX.ink, valAxisLabelFontSize: 10, valAxisLabelFontFace: "+mn-lt", valAxisLabelColor: HEX.gray,
    valAxisMaxVal: 1.2, valAxisMinVal: 0, valGridLine: { color: "D6E2E2", size: 0.5 }, catGridLine: { style: "none" },
    showTitle: true, title: "재현율 (사람 오탐 약 5%)", titleFontSize: 12, titleFontFace: "+mn-lt", titleColor: HEX.ink,
  });
  T(s, [
    { text: "자격 증명이 없다는 흔적은 못 숨겨 규칙이 대부분 잡음", options: { bullet: true, breakLine: true } },
    { text: "오류 없는 유효 토큰 이상행위: 규칙 0, 두 방식이 서로 다른 것을 잡음", options: { bullet: true, breakLine: true } },
    { text: "모델을 빼고 시험: Llama 는 규칙 0.82, 학습 층 1.00. Qwen 을 빼면 학습 층 0.79", options: { bullet: true, breakLine: true } },
    { text: "Mistral 은 도구 호출 불안정으로 제외", options: { bullet: true } },
  ], { x: 6.7, y: 1.3, w: 2.8, h: 3.6, fontSize: 13, paraSpaceAfter: 8 });
}

// ---- 10b. 스스로 찾아 고친 오류 (12-07 ~ 12-08) ----
{
  const s = slide("다시 재 보고 찾은 오류 - 고친 것", "결과가 좋게 나온 것도 다시 의심했습니다. 네 가지 모두 '통과'로 보이던 것이 실제로는 틀렸던 경우입니다. 각각 고치기 전에 실패하는 시험을 먼저 만들어 확인했습니다. 자세한 것은 개발 문서 3.16 · 3.50 · 3.46 · 3.15 끝의 정정 항목에 있습니다.");
  const items = [
    ["ML 결과가 운이었다", "8일 데이터 ML 의 센서 멈춤 탐지 21% 는 탱크 분할 하나(시드 0)의 값. 시드 10개로는 대부분 0~2% → 평가를 여러 시드 범위로 바꿈 (3.16 · 3.18)"],
    ["CI 게이트가 막지 않았다", "출력을 tee 로 받으며 pipefail 이 없어 '차단'을 출력해도 단계는 통과 (12-01 ~ 12-07). 고친 뒤 실제로 막힘을 확인 (3.50)"],
    ["검사기의 사각지대", "비밀번호 명령줄 전달 검사가 감싸는 함수(docker(*args))를 못 봐 데모 1곳이 남아 있었다. 검사기를 고치자 그 줄을 잡음 (3.46)"],
    ["시험이 버그를 굳혔다", "MicroPython 펌웨어가 SENSOR_SUSPECT 를 11자로 잘라 보냈고, 기존 시험이 그 11 을 정답으로 고정. 두 펌웨어 크기를 서로 대조하는 시험 추가 (3.15)"],
  ];
  items.forEach((it, i) => {
    const y = 1.15 + i * 0.95;
    card(s, 0.5, y, 9.0, 0.85, "fix-row");
    T(s, it[0], { x: 0.7, y, w: 2.3, h: 0.85, fontSize: 14, bold: true, color: HEX.red, valign: "middle" });
    T(s, it[1], { x: 3.05, y, w: 6.3, h: 0.85, fontSize: 11.5, valign: "middle" });
  });
}

// ---- 10c. 장치 → 서버 전송 트러블슈팅 (12-08) ----
{
  const s = slide("장치 → 서버 전송: 오늘 막힌 것 (12-08)", "MicroPython 장치에서 서버 전송을 다시 시도했습니다. 같은 펌웨어 코드가 PC 의 MicroPython(같은 mbedTLS 계열)에서는 터널에 서명 사건을 보내 200 을 받았지만, Wokwi ESP32 에서는 인증서 확인이 계속 실패했습니다. 원인은 확정하지 못했고(메모리 가설), 서버 전송 시연은 C++ 장치로 합니다. 자세한 것은 docs/archive/트러블슈팅_2026-12-08.md.");
  const h = 4.05, w = h * 1480 / 860;
  s.addImage({ path: REPO + "topology_device_tls.png", x: (10 - w) / 2, y: 1.1, w, h, altText: "장치에서 Cloudflare 터널을 거쳐 서버로 가는 경로와 12-08 트러블슈팅 다섯 지점" });
}

// ---- 11. 공급망 · 안전성 ----
{
  const s = slide("공급망과 안전성", `자동 시험 수는 GitHub Actions 의 main ${CI_RUN} 실행 기준(17묶음 전부 통과). 외부 이미지 게이트는 12-07, 취약점 DB 날짜에 따라 결과가 바뀔 수 있어 게이트 출력에 DB 시각을 남깁니다. postgres 의 gosu 35건은 이 배포에서 실행되지 않는다는 근거로 예외 처리했고 2027-03-07 에 만료됩니다. 12-10 보강: 설치 전 악성 패키지 대조(OpenSSF 목록 12,144개 파일, 고정 의존성 73개 통과), PURL 검사(서버 SBOM 라이브러리 116/116), 검토한 예외를 OpenVEX 로 내보내면 실제 Trivy 와 grype 가 받아들임(grype: Critical/High 35 → 0), 같은 날 grype↔Trivy 교차검증(수정 가능한 Critical/High 를 한쪽만 찾은 것 0건). 한계: grype 에만 있는 발견(서버 이미지 167건)이 Trivy 에 없는 이유는 확인하지 않았고, 설치 전 차단은 이미 알려진 악성 패키지만 막습니다. 12-10 에 CI 게이트가 막혔던 원인은 12-09~10 에 수정본이 나온 libzstd1 · glibc 였고 베이스 이미지 패키지 고정 업그레이드로 풀었습니다.`);
  stat(s, 0.5, 1.3, 2.9, "SBOM · 서명", "펌웨어 SBOM, 빌드 서명, 서명된 업데이트만 적용", HEX.teal);
  stat(s, 3.55, 1.3, 2.9, "외부 이미지 게이트", "redis · nginx: 수정 가능한 Critical/High 50 · 121건 → 0. postgres 35건(gosu)은 근거 · 만료일 있는 예외", HEX.amber);
  stat(s, 6.6, 1.3, 2.9, `${CI_TOTAL}개`, "자동 시험 통과 (CI 17묶음: 펌웨어 · 서버 · Modbus · 정수장 · ML · 필드버스 · 공급망 …)", HEX.teal);
  T(s, [
    { text: "통신이 끊기고 서버가 죽고 센서가 위조돼도 로컬 인터록이 유지되는지 시험", options: { bullet: true, breakLine: true } },
    { text: "서버 · 외부 이미지: 다이제스트 고정, SBOM, 취약점 게이트로 배포를 막음, cosign 서명", options: { bullet: true, breakLine: true } },
    { text: "12-10 보강: 설치 전 악성 목록 대조 · PURL 검사 · OpenVEX(Trivy · grype 수용 확인) · grype↔Trivy 교차검증 · 기준선 대비 재검증", options: { bullet: true } },
  ], { x: 0.5, y: 3.25, w: 9.0, h: 1.8, fontSize: 15, paraSpaceAfter: 8 });
}

// ---- 11b. 현장 PLC + 공급망 해시 고정 (2026-12-12) ----
{
  const s = slide("현장 PLC 를 더했다 + 공급망 해시 고정 (12-12)", "지금까지 '흉내'였던 PLC 자리에 실제 OpenPLC v3 런타임을 넣고, 같은 공격 재생기(attack.py)로 때려 7/7 을 측정했습니다. 공격 도구·대상은 모두 이 PC 안 도커 시험망입니다. 오른쪽은 설치 전 공급망 보강입니다.");
  stat(s, 0.5, 1.3, 2.9, "7/7 → 6/7", "OpenPLC 공격·방어 측정 (12-12 7/7, 12-14 재실행 6/7: 3단계 최고 수위 191cm)", HEX.teal);
  T(s, [
    { text: "IEC 61131-3 구조화 텍스트(reservoir.st)가 OpenPLC 안에서 100ms 주기로 제어, 원격 I/O 는 탱크 물리", options: { bullet: true, breakLine: true } },
    { text: "기존 공격 재생기 attack.py 로 넘침 명령 → HH 인터록이 190cm 에서 펌프 정지(탱크 꼭대기 200 못 감)", options: { bullet: true, breakLine: true } },
    { text: "모터 과열·센서 위조는 수동 모드 명령보다 우선, Modbus 로 못 끔. 범위 밖 설정값은 되돌림", options: { bullet: true, breakLine: true } },
    { text: "한계: 관제 서버 미연동, OpenPLC 웹은 기본 계정, 설치 스크립트 의존성은 해시 고정 아님", options: { bullet: true } },
  ], { x: 3.7, y: 1.3, w: 5.8, h: 2.0, fontSize: 13, paraSpaceAfter: 7 });
  card(s, 0.5, 3.5, 9.0, 1.55, "pypi-card");
  T(s, "공급망: 해시 고정 누락 제거 + PyPI 소스 감사 매일", { x: 0.7, y: 3.6, w: 8.6, h: 0.4, fontSize: 15, bold: true, color: HEX.teal });
  T(s, [
    { text: "해시 없이 설치하던 CI·Dockerfile(cocotb · python-can · cyclonedx · zizmor · pymodbus)을 해시 고정 잠금으로, 모든 설치에 --only-binary(sdist 빌드=설치 코드 실행 차단)", options: { bullet: true, breakLine: true } },
    { text: "pypi_audit.py: 휠을 실행 없이 검사 - RECORD 해시 · import 든 .pth · 휠↔공개 소스(sdist) 대조 · 발행 증명 변화. 매일 06:41 KST. 첫 실행 83개 차단 0 · sdist 같음 67/67", options: { bullet: true } },
  ], { x: 0.7, y: 4.02, w: 8.6, h: 1.0, fontSize: 12, color: HEX.gray, paraSpaceAfter: 6 });
}

// ---- 11c. OpenPLC 공격 · 방어 7단계 (2026-12-12, docs/data/testbed_plc.json) ----
{
  const s = slide("OpenPLC 공격·방어 7단계", "12-12 에는 7/7, 12-14 재실행에서는 6/7 이었습니다. 3단계는 쓰기 3건이 모두 들어가고 인터록이 유입을 끊었지만 최고 수위가 191cm 로 기준(190cm 이하)을 1cm 넘었습니다. PLC 가 190cm 를 보고 펌프를 끄기까지 시뮬레이터 한 걸음만큼 물이 더 들어온 것이고 넘침(200cm)은 없었습니다. 새 공격 코드를 쓰지 않고 기존 공격 재생기(attack.py)를 그대로 호출했습니다. PLC 는 관제 서버에 보고하지 않으므로 방어는 서버 탐지가 아니라 PLC 가 실제로 한 행동(펌프 강제 정지 · 값 되돌리기 · 망분리 거부)으로 판정했습니다. 7번은 방어가 아니라 알려진 취약점(기본 계정)을 확인한 것이고 로그인 · 업로드 · STOP 은 실행하지 않았습니다. 모두 이 PC 의 도커 시험망 안입니다.");
  const hd = (t) => ({ text: t, options: { bold: true, color: "FFFFFF", fill: { color: HEX.teal }, fontSize: 10.5, valign: "middle" } });
  const c = (t, o) => ({ text: t, options: Object.assign({ fontSize: 10.5, valign: "middle" }, o || {}) });
  const rows = [
    ["1", "운전원이 SCADA 로 읽기", "히스테리시스 자동 제어", "수위 52→169cm, 밸브·펌프 전환"],
    ["2", "공격망 · 침해된 IT PC → PLC 502·8080", "방화벽 기본 거부", "502 · 8080 · 경유 502 모두 닿지 않음"],
    ["3", "노출된 PLC 에 write-coil (수동 · 펌프 ON · 밸브 닫힘)", "프로그램 안 HH 인터록", "쓰기 3건 성공 · 인터록이 유입 차단. 최고 190cm(12-12) / 191cm(12-14, 기준 1cm 초과)"],
    ["4", "write-reg 설정값 250 · 40 · 160", "입력 검증", "250→170, 40→170 되돌림, 160 만 받아들임"],
    ["5", "모터 과열 85℃ 주입 + 수동 펌프 ON", "인터록 우선", "표본 7/7 인터록, 유입 0 (수동 명령 무시)"],
    ["6", "수위 센서 위조 +120cm", "타당성 검사 · 래치", "의심 래치, 유입 0, 확인 코일로만 해제"],
    ["7", "웹 화면(8080) 노출 후 접속", "방어 아님", "기본 계정 openplc/openplc 로 교체 · STOP 가능 (알려진 취약점, 실행은 안 함)"],
  ].map((r, i) => r.map((t, j) => c(t, { bold: j === 0, color: j === 0 ? HEX.teal : HEX.ink, fill: { color: i % 2 ? "FFFFFF" : HEX.pale } })));
  s.addTable([[hd("#"), hd("공격 (기존 attack.py 재생)"), hd("PLC 의 방어"), hd("측정값")], ...rows],
    { x: 0.5, y: 1.15, w: 9.0, colW: [0.4, 3.0, 1.9, 3.7], rowH: 0.4, border: { type: "solid", pt: 0.5, color: "D0D7DE" }, fontFace: "Malgun Gothic", margin: [0.02, 0.07, 0.02, 0.07] });
  T(s, "모두 이 PC 의 도커 시험망 안이며 실제 설비가 아님. PLC 는 관제 서버에 보고하지 않아, 방어는 서버 탐지가 아니라 PLC 가 한 행동으로 판정함. (docs/data/testbed_plc.json)", { x: 0.5, y: 4.75, w: 9.0, h: 0.4, fontSize: 9, color: HEX.gray });
}

// ---- 11e. 필드버스 공격 확장 · ECU 별 키 · 공격 한 번에 돌리기 (2026-12-13, docs/data/attack_suite.json) ----
{
  const s = slide("필드버스 공격 3가지 더 · 한 번에 돌리기", "가상 CAN 버스에 오류 격리 모델(TEC +8, 256 이면 버스오프)을 넣어 버스오프 공격을 재현했습니다. 버스오프 뒤 센서 자리를 사칭해 수위를 천천히 낮추면, 인증이 없을 때 안전 로직은 속지만 오류 집중(CAN_BUS_ERROR)과 물질수지(FIELD_MASS_BALANCE)가 잡습니다. 털린 센서 ECU 가 자기 키로 천천히 낮추는 경우는 인증으로는 못 막고 물질수지만 잡습니다. ECU 별 키로 바꾸면 털린 센서 ECU 가 밸브 명령은 못 만듭니다. 한계: 수위와 송수 유량을 물리에 맞게 함께 바꾸면 물질수지도 못 잡고, 게이트웨이 · 액추에이터는 확인용으로 다른 ECU 키를 가져 털리면 위조할 수 있습니다. 전부 시뮬레이션입니다.");
  stat(s, 0.5, 1.15, 2.2, "15/15", "필드버스 공격 기대대로 (12-14 재실행, 전체 51개 중 50개)", HEX.teal);
  const hd = (t) => ({ text: t, options: { bold: true, color: "FFFFFF", fill: { color: HEX.teal }, fontSize: 10, valign: "middle" } });
  const c = (t, o) => ({ text: t, options: Object.assign({ fontSize: 10, valign: "middle" }, o || {}) });
  const rows = [
    ["버스오프 (센서 ECU 를 버스에서 떨어뜨림)", "오류 집중 경보 + 센서 끊김", "안전 정지"],
    ["버스오프 뒤 사칭 + 천천히 낮춤, 인증 없음", "오류 집중 + 물질수지", "탐지 (값은 들어감)"],
    ["버스오프 뒤 사칭, ECU 별 키", "MAC 거부 → 센서 끊김", "차단 + 안전 정지"],
    ["털린 센서 ECU 가 자기 키로 천천히 낮춤", "물질수지만", "탐지 (인증은 못 막음)"],
    ["털린 센서 ECU 가 밸브 명령 위조", "공유키: 통함 / ECU 별 키: 거부", "ECU 별 키로 차단"],
  ].map((r, i) => r.map((t, j) => c(t, { color: HEX.ink, fill: { color: i % 2 ? "FFFFFF" : HEX.pale } })));
  s.addTable([[hd("공격 (시뮬레이션)"), hd("방어 · 탐지"), hd("결과")], ...rows],
    { x: 2.95, y: 1.15, w: 6.55, colW: [3.0, 2.0, 1.55], rowH: 0.42, border: { type: "solid", pt: 0.5, color: "D0D7DE" }, fontFace: "Malgun Gothic", margin: [0.02, 0.07, 0.02, 0.07] });
  T(s, [
    { text: "공격 실행기 5곳(필드버스 · RTU · 사이드카 · 정수장 · PLC)을 tools/attack_suite.py 하나로: 시나리오 S1~S8 · ATT&CK 번호로 한 표, 필드버스 15개는 CI 에서 매번. 보안 스캔(SBOM · grype · Nuclei)은 매주 → 매일 07:20", options: { bullet: true, breakLine: true } },
    { text: "한계: 수위 · 유량을 함께 맞춰 위조하면 물질수지도 못 봄 · 수신 ECU 는 확인용 키를 가짐(대칭키) · 오류 격리는 단순화 모델", options: { bullet: true } },
  ], { x: 0.5, y: 3.95, w: 9.0, h: 1.0, fontSize: 11.5, color: HEX.gray, paraSpaceAfter: 5 });
}

// ---- 11f. 같은 공격을 세 가지 화면으로 (전체판 7e · 7f, 2026-12-13) ----
{
  const s = slide("같은 공격, 세 가지 화면 (시연 파일 7e · 7f)", "7d 의 관제 화면에 이어, 같은 필드버스 공격을 관제실 대시보드(Grafana)와 리눅스 CAN 스택에서 보여 줍니다. 7f 는 왼쪽 관제 화면과 오른쪽 공격자 터미널이 같은 vcan0 버스에 붙어 있고 한 번에 녹화했습니다 - 따로 찍은 화면을 붙인 것이 아닙니다. vcan 은 물리 계층이 없어 버스오프는 7d 가상 버스에서만 보여 줍니다.");
  s.addImage({ path: PPT_IMG + "video_7e_grafana.png", x: 0.5, y: 1.1, w: 4.4, h: 2.06, altText: "Grafana 필드버스 실시간 대시보드: 방어 모드 ECU 별 키, 센서 정상, 펌프 허용, MAC 거부 708, 버스오프 174, 수위 실제와 보고 값이 벌어지는 구간, 물질수지 잔차가 한계 아래로, 경보 종류별 막대, 센서 오류 카운터가 256 까지" });
  s.addImage({ path: PPT_IMG + "video_7f_combo.png", x: 5.1, y: 1.1, w: 4.4, h: 2.475, altText: "왼쪽 관제 화면(리눅스 vcan0): 보고 수위 2.50 m 실제 3.60 m, 위조 프레임 빨강, 펌프 정지. 오른쪽 공격자 터미널: candump 출력과 cansend 로 수위 프레임 위조" });
  T(s, "7e · Grafana: 수위 실제 vs 보고 · 물질수지 잔차 · 경보 종류별 · 센서 TEC", { x: 0.5, y: 3.2, w: 4.4, h: 0.3, fontSize: 10.5, bold: true, color: HEX.teal });
  T(s, "7f · 공격자 터미널(오른쪽) → 관제 화면(왼쪽), 같은 vcan0", { x: 5.1, y: 3.6, w: 4.4, h: 0.3, fontSize: 10.5, bold: true, color: HEX.teal });
  T(s, [
    { text: "지표: fieldbus/live/server.py --metrics-port 9106 → Prometheus → Grafana (대시보드도 코드로 생성 · 시험)", options: { bullet: true, breakLine: true } },
    { text: "리눅스 vcan0 + candump · cansend · cangen: 모르는 ID · 수위 위조 · 플러딩 → CAN-IDS, 인증 켜면 위조 거부", options: { bullet: true, breakLine: true } },
    { text: "한계: vcan 은 물리 계층이 없어 버스오프는 여기서 못 함 · 5초 수집이라 그래프가 거침 · 모두 시뮬레이션", options: { bullet: true } },
  ], { x: 0.5, y: 4.0, w: 9.0, h: 1.1, fontSize: 11.5, color: HEX.gray, paraSpaceAfter: 4 });
}

// ---- 11d. 알림 전달: 탐지에서 Slack 까지 (2026-12-05 측정, 캡처는 진짜 채널) ----
{
  const s = slide("탐지에서 사람의 Slack 까지", "탐지가 로그에만 남으면 아무도 못 봅니다. 탐지 로그 → Wazuh 매니저(우리 룰 39개) → ZenSOC 알림 봇 → Slack 웹훅 끝단을 측정했습니다. 봇은 따로 만든 알림 봇(ZenSOC)을 그대로 썼고, 컨테이너 3개(매니저 · 봇 · 가짜 웹훅)로 12-12 에 다시 돌려 같은 결과를 확인했습니다(룰이 12-05 의 25개에서 39개로 늘어 숫자 갱신). 진짜 Slack 채널 수신은 12-05 에 확인했습니다. 한계: 매니저 안 localfile 수집(에이전트 전송 아님), 봇의 엔트로피 ML 은 SSH 경보용이라 RTU 알럿에는 쓰지 않았습니다.");
  stat(s, 0.5, 1.2, 2.9, "39 → 34", "알럿 39개 중 레벨 7 이상 34개가 메시지로 (룰 번호 일치, 12-12 재측정)", HEX.teal);
  stat(s, 3.55, 1.2, 2.9, "5 → 1 + 1", "같은 룰 5번: 즉시 1개 + 60초 뒤 요약 1개 (알림 피로 억제)", HEX.teal);
  stat(s, 6.6, 1.2, 2.9, "2 / 2", "진짜 채널 전송 2개 수신 확인, 전송 실패 0", HEX.teal);
  const w = 5.9, h = w * 325 / 1015;
  s.addImage({ path: REPO + "slack_real_channel.png", x: (10 - w) / 2, y: 3.0, w, h, altText: "Slack 채널에 도착한 알림 2개: RTU-002 레벨 12, RTU-001 레벨 10" });
  T(s, "진짜 Slack 채널 수신 화면 (2026-12-05, 주소창 · 이름 줄 제거). 탐지 → Wazuh → 봇 → 웹훅. 레벨 7 미만 룰은 보내지 않음.", { x: 0.5, y: 5.05, w: 9.0, h: 0.3, fontSize: 10, color: HEX.gray, align: "center" });
}

// ---- 11g. 12-14 재검증: 제출 전에 다시 돌린 결과 (제출/구현설명서.md 4.3 · 5.2) - 12-14 이후 결과보고서.pptx 는 직접 편집본이 원본 ----
{
  const s = slide("제출 전 재검증 (12-14)", "제출 직전에 보안 워크플로와 CI 밖의 무거운 검사를 다시 돌렸습니다. 워크플로 7개는 모두 통과했고, 자동 뮤테이션은 12-13 과 같은 151/165 로 재현됐습니다. 공격 묶음에서는 처음에 rtu:P 가 실패했습니다. 증거 캡처를 세어 보니 공격자가 0.02초에 보낸 120개 요청 가운데 센서가 받은 것은 54개였습니다. 탐지 규칙이 아니라 센서가 패킷을 흘린 것이었고, 서버 보고를 기다리는 동안 캡처가 멈추고 수신 버퍼가 작았던 것이 원인이었습니다. 보고를 별도 스레드로 옮기고 버퍼를 4MB 로 늘린 뒤 같은 조건으로 다섯 번 재니 모두 120개를 받고 탐지했으며, 17단계 전체도 17/17 이었습니다. 남은 1개인 plc:3 은 인터록은 작동했지만 최고 수위가 191cm 로 기준을 1cm 넘었고, 기준은 바꾸지 않고 그대로 기록했습니다.");
  stat(s, 0.5, 1.15, 2.85, `${CI_TOTAL.toLocaleString()}개`, "자동 시험 통과 (17묶음, main " + CI_RUN + ")", HEX.teal);
  stat(s, 3.575, 1.15, 2.85, "151/165", "자동 뮤테이션 검출 91.5% (12-13 과 같음)", HEX.teal);
  stat(s, 6.65, 1.15, 2.85, "50/51", "공격 재현 기대대로 (도커 테스트베드 새로 띄움)", HEX.teal);
  const hd = (t) => ({ text: t, options: { bold: true, color: "FFFFFF", fill: { color: HEX.teal }, fontSize: 10, valign: "middle" } });
  const c = (t, o) => ({ text: t, options: Object.assign({ fontSize: 10, valign: "middle" }, o || {}) });
  const rows = [
    ["보안 워크플로 7개", "CodeQL · gitleaks · SBOM/취약점 게이트 · PyPI 감사 · Scorecard · zizmor · 매일 보고서", "7/7 통과"],
    ["Python · C 동등성", "공통 입력 83개, 깨끗한 리눅스 복사본에서", "273 통과"],
    ["공격 묶음 (묶음별)", "필드버스 15/15 · 사이드카 6/6 · 정수장 6/6 · RTU 17/17 · PLC 6/7", "50/51"],
    ["고쳐서 통과 rtu:P", "센서가 0.02초 폭주에서 패킷을 흘림(120개 중 54~107개) → 보고 스레드 분리 · 버퍼 4MB → 5회 모두 120개 받고 탐지", "17/17"],
    ["기대와 다름 plc:3", "인터록 작동 · 넘침 없음, 최고 191cm 로 기준 190cm 를 1cm 초과", "기준 그대로 기록"],
  ].map((r, i) => r.map((t, j) => c(t, { bold: j === 0, color: j === 2 && i === 4 ? HEX.red : HEX.ink, fill: { color: i % 2 ? "FFFFFF" : HEX.pale } })));
  s.addTable([[hd("검사"), hd("내용"), hd("결과")], ...rows],
    { x: 0.5, y: 3.0, w: 9.0, colW: [1.8, 5.5, 1.7], rowH: 0.36, border: { type: "solid", pt: 0.5, color: "D0D7DE" }, fontFace: "Malgun Gothic", margin: [0.02, 0.07, 0.02, 0.07] });
}

// ---- 12. 한계 ----
{
  const s = slide("한계", "");
  const items = [
    ["시뮬레이터", "Wokwi와 한 PC 안의 측정이다. 실제 시설이 아니고 수치 기준은 시연용 가정값"],
    ["합성 데이터", "ML의 정상·공격이 합성이다. 현장 성능이 아니라 이 가정 안의 비교"],
    ["소형 에이전트", "로컬 모델 2종만 쓸 만했다(Mistral 제외). 더 영리한 에이전트의 위장은 시험하지 않았다"],
    ["오탐", "두 층을 합치면 사람 오탐 10%. 그래서 이상탐지는 경고 전용"],
    ["사이드카 우회", "RTU 를 방화벽이 직접 열면 우회된다. mTLS 신원은 프록시 단독 시험까지"],
    ["오류도 기록", "가짜 401 · 시드 운 · 막지 않던 게이트 · 시험이 굳힌 버그를 찾아 고치고 다시 측정 (앞 슬라이드)"],
  ];
  items.forEach((it, i) => {
    const y = 1.15 + i * 0.66;
    card(s, 0.5, y, 9.0, 0.58, "limit-row");
    T(s, it[0], { x: 0.7, y, w: 1.8, h: 0.58, fontSize: 14, bold: true, color: HEX.red, valign: "middle" });
    T(s, it[1], { x: 2.5, y, w: 6.9, h: 0.58, fontSize: 12.5, valign: "middle" });
  });
}

// ---- 13. 개선 방향 · 자료 ----
{
  const s = slide("개선 방향과 자료", "생성형 AI 활용은 문서 1.3에 명시했습니다.");
  T(s, [
    { text: "구조화 도구 호출이 안정적인 상위 모델 에이전트로 규칙이 무너지는 지점 시험", options: { bullet: true, breakLine: true } },
    { text: "실제 설비 데이터로 정상 기준선 재학습, 서버 탐지에 섀도 모드로 연결", options: { bullet: true, breakLine: true } },
    { text: "독립 두 번째 수위 센서로 상수 편향 위조 교차 확인", options: { bullet: true, breakLine: true } },
    { text: "사이드카 이중화, 공정 ML 점수를 Prometheus 지표로", options: { bullet: true, breakLine: true } },
    { text: "서비스 신원: 저장소 구간도 인증서 이름으로, 인증서 자동 갱신 · 폐기", options: { bullet: true, breakLine: true } },
    { text: "실물 ESP32, 장치까지 Modbus, 실제 방화벽 장비", options: { bullet: true } },
  ], { x: 0.5, y: 1.3, w: 5.2, h: 3.6, fontSize: 14, paraSpaceAfter: 8 });
  card(s, 6.0, 1.3, 3.5, 3.5, "links-card");
  T(s, "자료", { x: 6.2, y: 1.45, w: 3.1, h: 0.4, fontSize: 16, bold: true, color: HEX.teal });
  T(s, [
    { text: "제출물: 구현 설명서(PDF) · 발표 자료 · 시연 파일 · 소스코드 모음(임베디드 · 인프라)", options: { breakLine: true } },
    { text: "구현 설명서: 1 인프라 · 2 네트워크 · 3 보안 · 4 동작 확인 · 보안 체크 · 5 결과 · 6 결론 · 7 트러블슈팅, 부록 A 용어", options: { breakLine: true } },
    { text: "보안 3원칙(기밀성 · 무결성 · 가용성) 정리: 구현 설명서 3.6", options: { breakLine: true } },
    { text: "생성형 AI: 사고 리포트, 룰 초안 제안, 점검 보고서, 개발 도구(Claude Code)", options: {} },
  ], { x: 6.2, y: 1.95, w: 3.1, h: 3.0, fontSize: 11, color: HEX.gray, paraSpaceAfter: 6 });
}

// ---- 마지막: 감사합니다 (PWM LED 매트릭스 디자인, 2026-12-10) ----
// 그림은 D:\pwm-photo\tools\make_ppt_closing.py 가 만든다: ESP32 + 32x32 WS2812B 에 띄운 교표 · 배수지 그림의 듀티 값을 LED 점으로
{
  const s = pres.addSlide();
  s.background = { color: "0B1F2E" };
  s.addImage({ path: PPT_IMG + "closing_led.png", x: 0, y: 0, w: 10, h: 5.625, altText: "감사합니다. 32x32 LED 매트릭스 두 개: 왼쪽 학교 교표, 오른쪽 무인 배수지 탱크 그림. ESP32 와 WS2812B 1,024개에 픽셀마다 PWM 듀티 0~255, 감마 2.2 보정으로 띄운 것" });
  s.addNotes("마지막 장 그림은 이 과제에서 배운 PWM 밝기 조절을 1,024개 LED 로 늘린 토이 프로젝트입니다. 사진 값을 감마 2.2 로 바꿔 듀티로 넣었습니다.");
}

(async () => {
  await pres.writeFile({ fileName: "rtu-portfolio.pptx" });
  await applyTheme("rtu-portfolio.pptx", THEME);
  console.log("written");
})();
