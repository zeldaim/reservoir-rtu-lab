// 배수지 RTU 관제 앱. 왼쪽 메뉴: 관제(개요 · 사건 · 규칙별 오탐률) · 점검 · 보고서 · 대시보드 플러그인(iframe).
// 탐지 · 보고서 내용에는 공격자나 외부 도구가 만든 문자열이 들어 있으므로 화면은 textContent 로만 그린다
// (HTML 로 해석하는 속성 · 함수는 쓰지 않는다 - tests/test_console.py 가 소스에서 확인).
"use strict";

const REFRESH_MS = 10000;
const KIND_KO = {
  DEVICE_AUTH_REJECT: "장치 인증 거부", SHADOW_API_PROBE: "숨은 API 탐색", CROSS_SITE_DENIED: "다른 사이트 접근 차단",
  BOLA_LEAK: "다른 사이트 정보 유출", SLOW_BRUTEFORCE: "느린 무차별 대입", LOCKOUT: "장치 잠금",
  AGENT_FAST_RETRY: "에이전트 빠른 재시도", CREDENTIAL_SPRAY: "자격 증명 살포", MACHINE_TEMPO: "기계 박자 요청",
  NEW_CREDENTIAL_FAST_USE: "새 자격 증명 즉시 사용", PORT_SCAN: "포트 스캔", LATERAL_MOVE: "내부 이동", HONEYPOT_HIT: "허니팟 접근",
  MODBUS_UNKNOWN_POLLER: "Modbus 허용 밖 폴링", MODBUS_UNAUTH_WRITE: "Modbus 무단 쓰기", MODBUS_SETPOINT_RISK: "위험 설정값",
  MODBUS_OFFHOURS: "근무 외 Modbus 조작", MODBUS_INJECTION: "Modbus 명령 주입",
  PLANT_SENSOR_TAMPER: "센서 위조 의심", PLANT_RELATION_BREAK: "공정 관계 깨짐", PLANT_BASELINE_DEVIATION: "공정 기준선 이탈",
  PROCESS_MODEL_MISMATCH: "예측 모델 불일치", PROCESS_MASS_BALANCE: "물질수지 어긋남", POWER_MISMATCH: "전력 불일치",
  RTU_COMM_LOSS: "RTU 통신 끊김", COMM_DEGRADED: "통신 품질 저하",
};
const STATUS_KO = { new: "새 사건", ack: "확인됨", closed: "종결" };
const STATUS_CLS = { new: "b-bad", ack: "b-warn", closed: "b-muted" };
const RES_KO = { true_positive: "진짜 공격", false_positive: "오탐", benign: "정상 작업", test: "시험" };
const RISK_CLS = { critical: "b-bad", high: "b-bad", medium: "b-warn", low: "b-ok" };
const RISK_KO = { critical: "심각", high: "높음", medium: "보통", low: "낮음" };
const DAY_KO = { red: "위험", amber: "주의", green: "정상" };
const DAY_CLS = { red: "b-bad", amber: "b-warn", green: "b-ok" };
const SOURCE_KO = { ci: "CI · 보안 파이프라인", repo: "저장소", deps: "의존성", server: "관제 서버", daily: "일일 보고서" };

const $ = (id) => document.getElementById(id);
let me = null, timer = null, kindFilter = null, route = { view: "overview" }, newCount = 0;
let reportsIndex = null, checksData = null;

// el("tag", {class, text, on:{click}}, ...children) — 문자열 자식은 텍스트 노드로만 들어간다
function el(tag, attrs, ...kids) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === "text") n.textContent = v;
    else if (k === "class") n.className = v;
    else if (k === "on") for (const [ev, fn] of Object.entries(v)) n.addEventListener(ev, fn);
    else n.setAttribute(k, v === true ? "" : v);
  }
  for (const c of kids.flat()) if (c != null) n.append(c instanceof Node ? c : document.createTextNode(String(c)));
  return n;
}
const badge = (text, cls) => el("span", { class: "badge " + cls, text });
const risk = (lv) => (lv ? badge(`위험 ${RISK_KO[lv] || lv}`, RISK_CLS[lv] || "b-info") : null);
const dayBadge = (st) => (st ? badge(DAY_KO[st] || st, DAY_CLS[st] || "b-info") : badge("상태 없음", "b-muted"));
const fmt = (t) => (t ? new Date(t * 1000).toLocaleString("ko-KR", { hour12: false }) : "-");
const pct = (x) => (x == null ? "-" : `${Math.round(x * 100)}%`);
const ago = (t) => {
  if (!t) return "기록 없음";
  const s = Math.max(0, Date.now() / 1000 - t);
  return s < 60 ? `${Math.round(s)}초 전` : s < 3600 ? `${Math.round(s / 60)}분 전` : s < 86400 ? `${Math.round(s / 3600)}시간 전` : `${Math.round(s / 86400)}일 전`;
};
const show = (v) => (v == null || v === "" ? "-" : String(v));
// replaceChildren 는 배열을 펴지 않는다 - 섹션 함수가 [제목, 목록] 배열을 돌려주므로 펴고 빈 칸은 뺀 뒤 넣는다
const fill = (node, ...parts) => node.replaceChildren(...parts.flat(2).filter((x) => x != null));

class ApiError extends Error { constructor(status, detail, data) { super(detail || String(status)); this.status = status; this.data = data; } }

async function api(method, path, body) {
  const opt = { method, credentials: "same-origin", headers: { "X-RTU-Console": "1" } };
  if (body !== undefined) { opt.headers["Content-Type"] = "application/json"; opt.body = JSON.stringify(body); }
  const r = await fetch(path, opt);
  let data = null;
  try { data = await r.json(); } catch (_) { /* 본문 없음 */ }
  if (r.status === 401 && path !== "/api/v1/console/login") { showLogin(); throw new ApiError(401, "로그인이 필요합니다"); }
  if (r.status === 403 && data && data.detail === "role") throw new ApiError(403, "조회 전용 계정이라 바꿀 수 없습니다");
  if (!r.ok) throw new ApiError(r.status, (data && (data.detail || data.error)) || `HTTP ${r.status}`, data);
  return data;
}

// ── 로그인 ──
function showLogin(msg) {
  clearInterval(timer); timer = null; me = null;
  $("app").hidden = true; $("login").hidden = false; $("panel").hidden = true;
  $("plugin-frames").replaceChildren();                 // 로그아웃하면 띄워 둔 대시보드도 닫는다
  $("login-err").textContent = msg || "";
  hideEnroll();
  $("token").focus();
}

// 첫 로그인 인증 앱 등록: 서버가 준 QR 행("1" = 검은 칸)을 캔버스에 그린다 (외부 그림 · 스크립트 없이 - CSP 그대로)
function drawQr(rows) {
  const cv = $("enroll-qr"), n = rows.length, quiet = 4, px = Math.max(4, Math.floor(220 / (n + quiet * 2)));
  cv.width = cv.height = (n + quiet * 2) * px;
  const g = cv.getContext("2d");
  g.fillStyle = "#fff"; g.fillRect(0, 0, cv.width, cv.height);
  g.fillStyle = "#000";
  rows.forEach((row, y) => [...row].forEach((c, x) => { if (c === "1") g.fillRect((x + quiet) * px, (y + quiet) * px, px, px); }));
}
function hideEnroll() {
  $("enroll").hidden = true; $("enroll-key").textContent = "";
  const cv = $("enroll-qr"); cv.width = cv.height = 1;          // 비밀이 담긴 그림을 화면에 남기지 않는다
}

$("login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const user = $("user").value.trim(), tok = $("token").value, otp = $("otp").value.trim();
  $("otp").value = "";
  try {
    await api("POST", "/api/v1/console/login", user ? { user, password: tok, otp } : { token: tok });
    $("token").value = "";
    hideEnroll();
    await start();
  } catch (err) {
    if (err.status === 401 && err.data && err.data.detail === "enroll") {
      hideEnroll();
      if (Array.isArray(err.data.qr)) drawQr(err.data.qr);       // 비밀번호는 칸에 남겨 둔다 - 6자리만 넣고 다시 로그인
      $("enroll-key").textContent = err.data.secret || "";
      $("enroll").hidden = false;
      $("login-err").textContent = "인증 앱을 등록한 뒤 6자리를 넣고 다시 로그인하세요.";
      $("otp").focus();
      return;
    }
    $("token").value = "";
    hideEnroll();                                                 // 실패하면 등록 QR · 키도 화면에서 지운다
    $("login-err").textContent = err.status === 429 ? "시도가 너무 많습니다. 잠시 뒤 다시."
      : (user ? "계정 · 비밀번호 · 인증 코드 중 맞지 않는 것이 있습니다." : "토큰이 맞지 않습니다.");
  }
});

$("logout").addEventListener("click", async () => {
  try { await api("POST", "/api/v1/console/logout"); } catch (_) { /* 이미 끝난 세션 */ }
  showLogin("로그아웃했습니다.");
});

async function start() {
  me = await api("GET", "/api/v1/console/me");
  $("login").hidden = true; $("app").hidden = false;
  $("who").textContent = me.role === "viewer" ? `${me.operator} (조회 전용)` : me.operator;
  buildNav();
  await go();
  clearInterval(timer);
  timer = setInterval(() => tick().catch(() => {}), REFRESH_MS);
}

// ── 메뉴 · 화면 전환 (주소 #/…) ──
const NAV = [
  { group: "관제", items: [{ view: "overview", name: "개요" }, { view: "cases", name: "사건", count: true }, { view: "rules", name: "규칙별 오탐률" }] },
  { group: "점검 · 보고서", items: [{ view: "checks", name: "점검 항목" }, { view: "reports", name: "보고서" }] },
];

function buildNav() {
  const groups = NAV.map((g) => ({ group: g.group, items: g.items.map((i) => ({ ...i, href: `#/${i.view}` })) }));
  // 관제 앱과 같은 출처의 플러그인은 넣지 않는다 - sandbox 가 allow-scripts + allow-same-origin 이라 같은 출처면 sandbox 를 스스로 풀 수 있다
  me.plugins = me.plugins.filter((p) => p.origin !== location.origin);
  const byGroup = {};
  for (const p of me.plugins) (byGroup[p.group] = byGroup[p.group] || []).push({ view: "plugin", id: p.id, name: p.name, href: `#/plugin/${p.id}` });
  for (const [g, items] of Object.entries(byGroup)) groups.push({ group: `대시보드 · ${g}`, items });
  $("nav").replaceChildren(...groups.map((g) => el("div", { class: "nav-group" },
    el("div", { class: "nav-head", text: g.group }),
    ...g.items.map((i) => el("a", { class: "nav-item", href: i.href, "data-key": i.id ? `plugin/${i.id}` : i.view },
      el("span", { text: i.name }), i.count ? el("span", { class: "nav-count", id: "nav-count", hidden: true }) : null)))));
}

function parseRoute() {
  const parts = location.hash.replace(/^#\/?/, "").split("/").map(decodeURIComponent);
  const v = parts[0] || "overview";
  if (v === "plugin") return { view: "plugin", id: parts[1] };
  if (v === "reports") return { view: "reports", kind: parts[1], name: parts[2] };
  return { view: ["overview", "cases", "rules", "checks"].includes(v) ? v : "overview" };
}

async function go() {
  route = parseRoute();
  const key = route.view === "plugin" ? `plugin/${route.id}` : route.view;
  for (const a of document.querySelectorAll(".nav-item")) a.classList.toggle("active", a.dataset.key === key);
  for (const s of document.querySelectorAll(".view")) s.hidden = s.dataset.view !== route.view;
  $("nav").classList.remove("open"); $("nav-toggle").setAttribute("aria-expanded", "false");
  $("panel").hidden = true;
  await refresh().catch(() => {});
}
window.addEventListener("hashchange", () => { if (me) go(); });
$("nav-toggle").addEventListener("click", () => {
  const open = !$("nav").classList.contains("open");
  $("nav").classList.toggle("open", open); $("nav-toggle").setAttribute("aria-expanded", String(open));
});

// 10초마다: 머리글(새 사건 수 · 오늘 상태)은 항상, 본문은 실시간 화면(개요 · 사건 · 오탐률)일 때만.
// 보고서 · 점검 · 대시보드는 다시 그리지 않는다 - 읽는 중에 화면이 바뀌거나 iframe 이 다시 뜨지 않게.
async function tick() {
  if (["overview", "cases", "rules"].includes(route.view)) await refresh();
  else await refreshHeader();
}

async function refreshHeader(ov) {
  ov = ov || await api("GET", "/api/v1/console/overview");
  newCount = ov.sites.reduce((a, s) => a + s.new_cases, 0);
  document.title = (newCount ? `(${newCount}) ` : "") + "배수지 RTU 관제";
  const c = $("nav-count");
  if (c) { c.hidden = !newCount; c.textContent = newCount; }
  $("refreshed").textContent = "갱신 " + new Date().toLocaleTimeString("ko-KR", { hour12: false });
  if (me.reports && !reportsIndex) reportsIndex = await api("GET", "/api/v1/console/reports").catch(() => null);
  const t = reportsIndex && reportsIndex.daily[0];
  $("today").replaceChildren(...(t ? [el("a", { href: `#/reports/daily/${t.date}`, class: "today-link" }, `점검 ${t.date} `, dayBadge(t.status))] : []));
  return ov;
}

async function refresh() {
  if (route.view === "overview") {
    const ov = await refreshHeader();
    renderSites(ov);
    renderTodayCard();
  } else if (route.view === "cases") {
    const kq = kindFilter ? `&kind=${encodeURIComponent(kindFilter)}` : "";
    const [, cs] = await Promise.all([refreshHeader(),
      api("GET", `/api/v1/console/cases?status=${encodeURIComponent($("filter").value)}&minutes=${encodeURIComponent($("window").value)}${kq}`)]);
    renderCases(cs.cases);
  } else if (route.view === "rules") {
    const [, rq] = await Promise.all([refreshHeader(), api("GET", `/api/v1/console/rule_quality?days=${encodeURIComponent($("rq-days").value)}`)]);
    renderRules(rq);
  } else if (route.view === "checks") {
    await refreshHeader();
    await loadChecks();
  } else if (route.view === "reports") {
    reportsIndex = null;                                  // 보고서 화면에 들어올 때마다 목록을 새로
    await refreshHeader();
    await loadReports();
  } else if (route.view === "plugin") {
    await refreshHeader();
    showPlugin(route.id);
  }
}

// ── 개요 ──
function siteLevel(s) {
  if (s.safe_mode || s.devices.some((d) => d.state === "stale") || ["high", "critical"].includes(s.risk_level)) return "bad";
  if (s.new_cases > 0 || s.devices.some((d) => d.state !== "ok")) return "warn";
  return "";
}

function renderSites(ov) {
  $("sites").replaceChildren(...ov.sites.map((s) => {
    const devs = s.devices.length ? s.devices.map((d) => badge(`${d.device_id} · ${d.state === "never" ? "수신 없음" : ago(d.last_seen)}${d.state === "stale" ? " · 끊김 의심" : ""}`,
      d.state === "ok" ? "b-ok" : d.state === "stale" ? "b-bad" : "b-muted")) : [el("span", { class: "muted", text: "등록된 장치 없음" })];
    return el("article", { class: `card site ${siteLevel(s)}`, tabindex: "0", on: { click: () => openSite(s.site_id), keydown: (e) => e.key === "Enter" && openSite(s.site_id) } },
      el("div", { class: "row" }, el("h3", { text: s.site_id }), el("span", { class: "spacer" }),
        s.safe_mode ? badge("안전 모드", "b-bad") : null, risk(s.risk_level)),
      el("div", { class: "stats" },
        el("div", {}, el("b", { text: s.new_cases }), el("span", { text: "새 사건" })),
        el("div", {}, el("b", { text: s.open_cases }), el("span", { text: "열린 사건" })),
        el("div", {}, el("b", { text: s.blocked }), el("span", { text: "차단 중" }))),
      el("div", { class: "devs" }, devs));
  }));
}

function renderTodayCard() {
  const box = $("today-card");
  if (!me.reports) { box.replaceChildren(el("p", { class: "muted", text: "보고서 폴더가 연결되지 않았습니다 (CONSOLE_REPORT_DIR)." })); return; }
  const t = reportsIndex && reportsIndex.daily[0];
  if (!t) { box.replaceChildren(el("p", { class: "muted", text: "아직 일일 보고서가 없습니다." })); return; }
  const recent = reportsIndex.daily.slice(0, 14).reverse();
  box.replaceChildren(el("a", { class: "card today-card", href: `#/reports/daily/${t.date}` },
    el("div", { class: "row" }, dayBadge(t.status), el("b", { text: t.headline || "" }), el("span", { class: "spacer" }), el("span", { class: "muted", text: t.date })),
    el("div", { class: "strip", "aria-label": "최근 14일 상태" }, recent.map((d) => el("span", { class: `strip-day s-${d.status || "none"}`, title: `${d.date} ${DAY_KO[d.status] || "상태 없음"}` }))),
    el("div", { class: "muted small", text: "최근 14일 (왼쪽이 오래된 날) · 눌러서 보고서 보기" })));
}

// ── 사건 ──
function renderCases(rows) {
  $("cases-empty").hidden = rows.length > 0;
  $("cases").tBodies[0].replaceChildren(...rows.map((c) => el("tr", { class: c.case.status === "new" ? "new" : "", tabindex: "0",
    on: { click: () => openCase(c.site_id, c.id), keydown: (e) => e.key === "Enter" && openCase(c.site_id, c.id) } },
    el("td", { class: "time", text: fmt(c.created_at) }),
    el("td", { text: c.site_id }),
    el("td", { text: KIND_KO[c.det.kind] || c.det.kind, title: c.det.kind }),
    el("td", { class: "detail", text: c.det.detail || "" }),
    el("td", {}, badge(STATUS_KO[c.case.status] || c.case.status, STATUS_CLS[c.case.status] || "b-info"),
      c.case.resolution ? " " : null, c.case.resolution ? badge(RES_KO[c.case.resolution] || c.case.resolution, "b-info") : null),
    el("td", { text: c.case.assignee || "-" }))));
}

$("filter").addEventListener("change", () => refresh().catch(() => {}));
$("window").addEventListener("change", () => refresh().catch(() => {}));
$("rq-days").addEventListener("change", () => refresh().catch(() => {}));
$("kind-clear").addEventListener("click", () => setKind(null));

// ── 규칙별 오탐률 ──
function setKind(kind) {
  kindFilter = kind;
  $("kind-chip").hidden = !kind;
  $("kind-chip-text").textContent = kind ? `규칙: ${KIND_KO[kind] || kind}` : "";
  if (kind && route.view !== "cases") location.hash = "#/cases";
  else refresh().catch(() => {});
}

// 오탐률 막대: 한 계열이라 색 하나(강조색) · 범례 없음. 값은 글자(본문 색)로 따로 적고, 가는 선이 95% 구간.
function fpMeter(r) {
  if (r.fp_rate == null) return el("span", { class: "muted", text: r.open ? "판정 없음" : "-" });
  const [lo, hi] = r.fp_ci;
  const tip = `오탐 ${r.false_positive} / 판정 ${r.judged} = ${pct(r.fp_rate)} · 95% 구간 ${pct(lo)}~${pct(hi)}`;
  const fill = el("span", { class: "fill" });
  fill.style.width = `${Math.max(r.fp_rate * 100, r.fp_rate > 0 ? 2 : 0).toFixed(1)}%`;
  const ci = el("span", { class: "ci" });
  ci.style.left = `${(lo * 100).toFixed(1)}%`;
  ci.style.width = `${((hi - lo) * 100).toFixed(1)}%`;
  return el("div", { class: "meter-cell", title: tip },
    el("div", { class: "meter", role: "img", "aria-label": tip }, fill, ci),
    el("span", { class: "meter-val", text: pct(r.fp_rate) }),
    r.small_sample ? badge("표본 적음", "b-muted") : null);
}

function renderRules(rq) {
  $("rules-empty").hidden = rq.rules.length > 0;
  $("rules").tBodies[0].replaceChildren(...rq.rules.map((r) => {
    const toggle = () => setKind(kindFilter === r.kind ? null : r.kind);
    return el("tr", { class: kindFilter === r.kind ? "selected" : "", tabindex: "0",
      on: { click: toggle, keydown: (e) => e.key === "Enter" && toggle() } },
      el("td", {}, el("div", { text: KIND_KO[r.kind] || r.kind }), el("div", { class: "muted small", text: r.kind })),
      el("td", { class: "num", text: r.total }),
      el("td", { class: "num", title: r.judged_ratio == null ? "" : `운영 탐지 중 판정한 비율 ${pct(r.judged_ratio)}` },
        String(r.judged), r.judged_ratio == null ? null : el("span", { class: "muted small", text: ` (${pct(r.judged_ratio)})` })),
      el("td", { class: "num", text: r.true_positive }),
      el("td", { class: "num", text: r.false_positive }),
      el("td", { class: "num", text: r.benign }),
      el("td", {}, fpMeter(r)),
      el("td", { class: "num", text: pct(r.noise_rate) }));
  }));
}

// ── 점검 항목 ──
async function loadChecks() {
  const empty = $("checks-empty");
  if (!me.reports) { empty.hidden = false; empty.textContent = "보고서 폴더가 연결되지 않았습니다 (CONSOLE_REPORT_DIR)."; $("checks").tBodies[0].replaceChildren(); return; }
  checksData = await api("GET", "/api/v1/console/checks?days=30");
  const sel = $("checks-source"), cur = sel.value;
  const sources = [...new Set(checksData.items.map((i) => i.source || "기타"))];
  sel.replaceChildren(el("option", { value: "", text: "전체" }), ...sources.map((s) => el("option", { value: s, text: SOURCE_KO[s] || s })));
  sel.value = sources.includes(cur) ? cur : "";
  $("checks-date").replaceChildren(...(checksData.latest ? [`${checksData.latest} 기준 `, dayBadge(checksData.status)] : []));
  renderChecks();
}
$("checks-source").addEventListener("change", () => renderChecks());

function renderChecks() {
  const src = $("checks-source").value;
  const rows = checksData.items.filter((i) => !src || (i.source || "기타") === src);
  $("checks-empty").hidden = rows.length > 0;
  $("checks-empty").textContent = checksData.latest ? "해당하는 항목이 없습니다." : "아직 점검 기록이 없습니다.";
  $("checks").tBodies[0].replaceChildren(...rows.map((i) => {
    const changed = i.prev != null && String(i.prev) !== String(i.value);
    return el("tr", { class: i.flagged ? "flagged" : "", tabindex: "0",
      on: { click: () => openCheck(i), keydown: (e) => e.key === "Enter" && openCheck(i) } },
      el("td", { class: "muted small", text: SOURCE_KO[i.source] || i.source || "-" }),
      el("td", {}, i.flagged ? el("span", { class: "flag", title: "오늘 상태를 정한 항목", text: "● " }) : null,
        el("span", { text: i.label }), el("div", { class: "muted small", text: i.id })),
      el("td", { class: "num" }, i.missing ? badge("못 가져옴", "b-warn") : el("b", { text: show(i.value) })),
      el("td", { class: `num ${changed ? "changed" : "muted"}`, text: show(i.prev) }),
      el("td", {}, historyStrip(i.history)));
  }));
}

// 최근 기록: 숫자면 작은 막대(한 계열 · 강조색, 값은 툴팁), 아니면 값이 바뀐 날만 점으로.
function historyStrip(hist) {
  const nums = hist.map((h) => (h.value == null || h.value === "" ? NaN : Number(h.value)));   // 빈 값(못 가져옴)을 0 으로 그리지 않는다
  const numeric = hist.length > 1 && nums.every((n) => Number.isFinite(n));
  const box = el("div", { class: "hist", role: "img", "aria-label": hist.map((h) => `${h.date} ${show(h.value)}`).join(", ") });
  if (numeric) {
    const max = Math.max(...nums), min = Math.min(...nums, 0);
    for (let k = 0; k < hist.length; k++) {
      const b = el("span", { class: "hbar", title: `${hist[k].date}: ${show(hist[k].value)}` });
      b.style.height = `${max === min ? 50 : Math.max(8, ((nums[k] - min) / (max - min)) * 100)}%`;
      box.append(b);
    }
  } else {
    for (let k = 0; k < hist.length; k++) {
      const diff = k > 0 && String(hist[k].value) !== String(hist[k - 1].value);
      box.append(el("span", { class: `hdot ${diff ? "diff" : ""}`, title: `${hist[k].date}: ${show(hist[k].value)}` }));
    }
  }
  return box;
}

function openCheck(i) {
  openPanel(i.label,
    el("div", { class: "row" }, el("code", { text: i.id }), el("span", { class: "muted", text: SOURCE_KO[i.source] || i.source || "" }),
      i.flagged ? badge("오늘 상태를 정함", "b-warn") : null),
    i.missing ? el("p", { class: "err", text: `못 가져옴: ${i.why || "이유 없음"}` }) : null,
    el("h3", { text: `기록 (${i.history.length}일)` }),
    el("table", { class: "mini" }, el("thead", {}, el("tr", {}, el("th", { text: "날짜" }), el("th", { class: "num", text: "값" }))),
      el("tbody", {}, [...i.history].reverse().map((h) => el("tr", {},
        el("td", {}, el("a", { href: `#/reports/daily/${h.date}`, text: h.date })), el("td", { class: "num", text: show(h.value) }))))));
}

// ── 보고서 ──
async function loadReports() {
  const empty = $("reports-empty");
  if (!me.reports) {
    empty.hidden = false; empty.textContent = "보고서 폴더가 연결되지 않았습니다 (CONSOLE_REPORT_DIR).";
    $("daily-list").replaceChildren(); $("comp-list").replaceChildren(); $("report-body").replaceChildren(); return;
  }
  reportsIndex = reportsIndex || await api("GET", "/api/v1/console/reports");
  const { daily, comprehensive } = reportsIndex;
  empty.hidden = daily.length + comprehensive.length > 0;
  empty.textContent = "아직 보고서가 없습니다. reports/run_daily.sh 가 하루 한 번 만든다.";
  const sel = route.kind === "comprehensive" ? `c/${route.name}` : `d/${route.name || (daily[0] && daily[0].date)}`;
  $("daily-list").replaceChildren(...daily.map((d) => el("li", {},
    el("a", { href: `#/reports/daily/${d.date}`, class: sel === `d/${d.date}` ? "active" : "" },
      dayBadge(d.status), el("span", { class: "pick-date", text: d.date }), el("span", { class: "muted small pick-sub", text: d.headline || "" })))));
  $("comp-list").replaceChildren(...comprehensive.map((c) => el("li", {},
    el("a", { href: `#/reports/comprehensive/${c.name}`, class: sel === `c/${c.name}` ? "active" : "" },
      el("span", { class: "pick-date", text: `${c.from || "?"} ~ ${c.to || "?"}` }), el("span", { class: "muted small pick-sub", text: c.engine || "" })))));
  if (comprehensive.length === 0) $("comp-list").replaceChildren(el("li", { class: "muted small", text: "없음" }));
  const body = $("report-body");
  try {
    if (route.kind === "comprehensive" && route.name) renderComprehensive(await api("GET", `/api/v1/console/reports/comprehensive/${encodeURIComponent(route.name)}`));
    else if (route.name || daily[0]) renderDaily(await api("GET", `/api/v1/console/reports/daily/${encodeURIComponent(route.name || daily[0].date)}`));
    else body.replaceChildren();
  } catch (e) {
    body.replaceChildren(el("p", { class: "err", text: `보고서를 읽지 못했습니다: ${e.message}` }));
  }
}

// 근거 번호(E-…) → 그날 점검 값. 서술 · 이유마다 어떤 근거를 썼는지 칩으로 보이고, 툴팁에 값.
function evChips(ids, evIndex) {
  return el("span", { class: "chips" }, (ids || []).map((id) => {
    const e = evIndex[id];
    const tip = e ? (e.missing ? `${e.label || id}: 못 가져옴 (${e.why || ""})` : `${e.label || id}: ${show(e.value)}`) : `${id}: 근거 목록에 없음`;
    return el("span", { class: `ev ${e ? (e.missing ? "missing" : "") : "unknown"}`, title: tip, text: id });
  }));
}

function claimList(title, items, evIndex, cls) {
  if (!items || !items.length) return null;
  return [el("h3", { text: title }), el("ul", { class: `claims ${cls || ""}` }, items.map((c) => el("li", {},
    el("div", { text: c.text || c.why || "" }), evChips(c.evidence, evIndex),
    c.rejected ? el("div", { class: "rejected-why", text: `버린 이유: ${c.rejected}` }) : null)))];
}

function renderDaily(d) {
  const r = d.report || {};
  const evIndex = Object.fromEntries(d.evidence.map((e) => [e.id, e]));
  const keys = Object.entries(r.key || {});
  fill($("report-body"),
    el("div", { class: "row" }, dayBadge(r.status), el("h2", { class: "inline", text: r.headline || d.date }), el("span", { class: "spacer" }),
      el("span", { class: "muted small", text: `${d.date} · ${r.engine || "?"}${r.llm_error ? " (LLM 실패 → 규칙 서술)" : ""}` })),
    claimList("상태를 정한 이유 (코드가 정함)", (r.reasons || []).map((x) => ({ text: `${DAY_KO[x.level] || x.level}: ${x.why}`, evidence: x.evidence })), evIndex),
    claimList("서술 (근거 확인을 통과한 문장)", r.claims, evIndex),
    claimList("다음 할 일", r.next_actions, evIndex),
    claimList("검증에서 버린 문장", r.rejected, evIndex, "rejected"),
    keys.length ? [el("h3", { text: "주요 숫자" }), el("div", { class: "kgrid" }, keys.map(([k, v]) =>
      el("div", { class: "kcell", title: (evIndex[k] && evIndex[k].label) || k }, el("b", { text: show(v) }), el("span", { class: "muted small", text: (evIndex[k] && evIndex[k].label) || k }))))] : null,
    el("details", {}, el("summary", { text: `근거 전체 (${d.evidence.length})` }),
      el("table", { class: "mini" }, el("tbody", {}, d.evidence.map((e) => el("tr", {},
        el("td", {}, el("code", { text: e.id })), el("td", { text: e.label || "" }), el("td", { class: "num", text: e.missing ? `못 가져옴 (${e.why || ""})` : show(e.value) })))))));
}

function renderComprehensive(c) {
  const evIndex = Object.fromEntries((c.evidence || []).map((e) => [e.id, e]));
  fill($("report-body"),
    el("div", { class: "row" }, el("h2", { class: "inline", text: `종합 보고서 ${c.from || "?"} ~ ${c.to || "?"}` }), el("span", { class: "spacer" }),
      el("span", { class: "muted small", text: c.engine || "" })),
    claimList("서술", c.claims, evIndex),
    claimList("다음 할 일", c.next_actions, evIndex),
    claimList("검증에서 버린 문장", c.rejected, evIndex, "rejected"),
    el("h3", { text: `근거 (${(c.evidence || []).length})` }),
    el("table", { class: "mini" }, el("tbody", {}, (c.evidence || []).map((e) => el("tr", {},
      el("td", {}, el("code", { text: e.id })), el("td", { text: e.label || "" }), el("td", { text: show(e.value) }))))));
}

// ── 대시보드 플러그인 (iframe) ──
// 플러그인마다 iframe 하나. 메뉴를 누르면 그 플러그인 주소로 다시 연다(로그인 뒤 엉뚱한 화면에 머물지 않게). sandbox 로 위쪽 페이지 이동(top navigation)은 막는다.
function showPlugin(id) {
  const p = me.plugins.find((x) => x.id === id);
  if (!p) { location.hash = "#/overview"; return; }
  $("plugin-title").textContent = p.name;
  $("plugin-group").textContent = p.group;
  $("plugin-open").setAttribute("href", p.url);
  // 플러그인이 127.0.0.1 주소인데 관제 앱을 다른 주소(터널 등)로 열었으면: 브라우저는 '보는 사람의 PC' 를 연다 → 안 뜨는 게 정상
  const loopback = /^https?:\/\/(127\.0\.0\.1|localhost)(:|$)/.test(p.origin);
  const remote = !["127.0.0.1", "localhost"].includes(location.hostname);
  $("plugin-note").replaceChildren(...[loopback && remote ? el("span", { class: "warn-text", text: "이 대시보드는 관제 PC(127.0.0.1)에서만 열린다 · " }) : null,
    p.note ? el("span", { class: "warn-text", text: `${p.note} · ` }) : null,
    "화면이 비어 있으면 그 서비스가 꺼져 있다", p.start ? [" - 켜기: ", el("code", { text: p.start })] : null].flat().filter((x) => x != null));
  const frames = $("plugin-frames");
  let f = frames.querySelector(`iframe[data-id="${CSS.escape(id)}"]`);
  if (!f) {
    f = el("iframe", { "data-id": id, title: p.name, referrerpolicy: "no-referrer",
      sandbox: "allow-scripts allow-same-origin allow-forms allow-popups allow-popups-to-escape-sandbox allow-downloads" });
    frames.append(f);
  }
  // 메뉴를 누를 때마다 그 플러그인 주소로 다시 보낸다. Grafana 는 iframe 안에서 로그인하면 원래 대시보드가 아니라
  // 홈 대시보드(정수장 보안 관제)로 보내서, 세 Grafana 메뉴가 모두 같은 화면이 됐다(12-16 사용자 발견).
  f.setAttribute("src", p.url);
  for (const x of frames.children) x.hidden = x !== f;
}

// ── 옆 패널 ──
function openPanel(title, ...body) {
  $("panel-title").textContent = title;
  $("panel-body").replaceChildren(...body.flat().filter((x) => x != null));
  $("panel").hidden = false;
}
$("panel-close").addEventListener("click", () => { $("panel").hidden = true; });
document.addEventListener("keydown", (e) => { if (e.key === "Escape") $("panel").hidden = true; });

function kv(obj) {
  return el("dl", { class: "kv" }, Object.entries(obj).flatMap(([k, v]) =>
    [el("dt", { text: k }), el("dd", { text: typeof v === "object" ? JSON.stringify(v) : String(v) })]));
}

function errLine() { return el("p", { class: "err", role: "alert" }); }

async function openCase(site, id) {
  const c = await api("GET", `/api/v1/sites/${encodeURIComponent(site)}/cases/${encodeURIComponent(id)}`);
  const err = errLine();
  const act = async (body) => {
    err.textContent = "";
    try { await api("POST", `/api/v1/sites/${encodeURIComponent(site)}/cases/${encodeURIComponent(id)}`, body); await openCase(site, id); await refresh(); }
    catch (e) { err.textContent = "처리하지 못했습니다: " + e.message; }
  };
  const note = el("textarea", { placeholder: "메모 (최대 500자)", maxlength: "500" });
  const res = el("select", {}, el("option", { value: "", text: "판정 선택" }),
    ...Object.entries(RES_KO).map(([v, t]) => el("option", { value: v, text: t })));
  const who = el("input", { placeholder: "담당자 이름", maxlength: "64" });
  const st = c.case.status;
  const buttons = [];
  if (st === "new") buttons.push(el("button", { text: "확인 (내가 담당)", on: { click: () => act({ action: "ack", note: note.value }) } }));
  if (st !== "closed") {
    buttons.push(el("div", { class: "row" }, who, el("button", { class: "ghost", text: "담당 지정", on: { click: () => act({ action: "assign", assignee: who.value, note: note.value }) } })));
    buttons.push(el("div", { class: "row" }, res, el("button", { class: "danger", text: "종결", on: { click: () => {
      if (!res.value) { err.textContent = "종결하려면 판정을 고르세요."; return; }
      act({ action: "close", resolution: res.value, note: note.value });
    } } })));
  } else {
    buttons.push(el("button", { class: "ghost", text: "다시 열기", on: { click: () => act({ action: "reopen", note: note.value }) } }));
  }
  buttons.push(el("button", { class: "ghost", text: "메모만 남기기", on: { click: () => act({ action: "note", note: note.value }) } }));

  openPanel(`사건 #${c.id} · ${c.site_id}`,
    el("div", { class: "row" }, badge(STATUS_KO[st], STATUS_CLS[st]), c.case.resolution ? badge(RES_KO[c.case.resolution] || c.case.resolution, "b-info") : null,
      el("span", { class: "muted", text: `담당 ${c.case.assignee || "-"} · ${fmt(c.created_at)}` })),
    el("h3", { text: "탐지 내용" }), kv(c.det),
    el("h3", { text: "처리" }), el("div", { class: "actions" }, note, ...buttons, err),
    el("h3", { text: "처리 기록" }),
    c.log.length ? el("ul", { class: "log" }, c.log.map((x) => el("li", {},
      el("div", { class: "muted", text: `${fmt(x.created_at)} · ${x.operator} · ${x.action}` }), x.note ? el("div", { text: x.note }) : null)))
      : el("p", { class: "muted", text: "아직 아무도 처리하지 않았습니다." }));
}

async function openSite(site) {
  const s = encodeURIComponent(site);
  const [bl, rs, ev] = await Promise.all([
    api("GET", `/api/v1/sites/${s}/blocklist`), api("GET", `/api/v1/sites/${s}/responses?minutes=1440`), api("GET", `/api/v1/sites/${s}/events?minutes=60`)]);
  const err = errLine();
  const run = async (fn) => { err.textContent = ""; try { await fn(); await openSite(site); await refresh(); } catch (e) { err.textContent = "실패: " + e.message; } };
  const reportOut = el("div");
  const reportBtn = el("button", { text: "최근 60분 보고서 만들기", on: { click: async () => {
    reportBtn.disabled = true; reportOut.replaceChildren(el("p", { class: "muted", text: "만드는 중… (AI 를 쓰면 수십 초)" }));
    try {
      const r = await api("POST", `/api/v1/sites/${s}/report?minutes=60`);
      const rep = r.report || {};
      reportOut.replaceChildren(
        el("div", { class: "row" }, risk(rep.risk_level), el("b", { text: rep.title || "" }), el("span", { class: "muted", text: `${r.engine} · 사건 ${r.events}건` })),
        el("p", { text: rep.summary || "" }),
        (rep.recommended_actions || []).length ? el("ol", {}, rep.recommended_actions.map((a) => el("li", { text: a }))) : null,
        el("details", {}, el("summary", { text: "전체 보고서" }), el("pre", { class: "report", text: JSON.stringify(rep, null, 2) })));
    } catch (e) { reportOut.replaceChildren(el("p", { class: "err", text: "보고서 실패: " + e.message })); }
    reportBtn.disabled = false;
  } } });

  openPanel(`사이트 ${site}`,
    el("h3", { text: "안전 모드" }),
    bl.safe_mode ? el("div", { class: "row" }, badge("켜짐", "b-bad"), el("span", { text: `${bl.safe_mode.reason} · ${fmt(bl.safe_mode.until)} 까지` }),
      el("button", { class: "danger", text: "해제", on: { click: () => run(() => api("DELETE", `/api/v1/sites/${s}/safe_mode`)) } }))
      : el("p", { class: "muted", text: "꺼짐" }),
    el("h3", { text: `차단 중 (${bl.blocked.length})` }),
    bl.blocked.length ? el("ul", { class: "list" }, bl.blocked.map((b) => el("li", {},
      el("code", { text: b.ip }), el("span", { class: "spacer muted", text: `${b.reason} · ${fmt(b.until)} 까지` }),
      el("button", { class: "ghost", text: "차단 해제", on: { click: () => run(() => api("DELETE", `/api/v1/sites/${s}/blocklist/${encodeURIComponent(b.ip)}`)) } }))))
      : el("p", { class: "muted", text: "없음" }),
    err,
    el("h3", { text: "보고서" }), reportBtn, reportOut,
    el("h3", { text: `자동 대응 기록 (24시간, ${rs.responses.length})` }),
    rs.responses.length ? el("ul", { class: "list" }, rs.responses.slice(-30).reverse().map((r) => el("li", {},
      el("span", { class: "muted", text: fmt(r.created_at) }), badge(r.action, "b-info"), el("span", { text: `${r.target} · ${r.detail}` }))))
      : el("p", { class: "muted", text: "없음" }),
    el("h3", { text: `장치 사건 (60분, ${ev.events.length})` }),
    ev.events.length ? el("ul", { class: "list" }, ev.events.slice(-50).reverse().map((x) => el("li", {},
      el("span", { class: "muted", text: fmt(x.received_at) }), el("code", { text: x.device_id }), badge(x.type, "b-info"), el("span", { text: x.detail }))))
      : el("p", { class: "muted", text: "없음" }));
}

// 첫 화면: 세션이 살아 있으면 바로, 아니면 로그인
start().catch(() => showLogin());
