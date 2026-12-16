// 배수지 RTU 관제 화면. 탐지 내용에는 공격자가 보낸 문자열이 들어 있으므로 화면은 textContent 로만 그린다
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
const risk = (lv) => (lv ? badge(`위험 ${RISK_KO[lv] || lv}`, RISK_CLS[lv] || "b-info") : null);

const $ = (id) => document.getElementById(id);
let me = null, timer = null, kindFilter = null;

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
const fmt = (t) => (t ? new Date(t * 1000).toLocaleString("ko-KR", { hour12: false }) : "-");
const ago = (t) => {
  if (!t) return "기록 없음";
  const s = Math.max(0, Date.now() / 1000 - t);
  return s < 60 ? `${Math.round(s)}초 전` : s < 3600 ? `${Math.round(s / 60)}분 전` : s < 86400 ? `${Math.round(s / 3600)}시간 전` : `${Math.round(s / 86400)}일 전`;
};

class ApiError extends Error { constructor(status, detail) { super(detail || String(status)); this.status = status; } }

async function api(method, path, body) {
  const opt = { method, credentials: "same-origin", headers: { "X-RTU-Console": "1" } };
  if (body !== undefined) { opt.headers["Content-Type"] = "application/json"; opt.body = JSON.stringify(body); }
  const r = await fetch(path, opt);
  let data = null;
  try { data = await r.json(); } catch (_) { /* 본문 없음 */ }
  if (r.status === 401 && path !== "/api/v1/console/login") { showLogin(); throw new ApiError(401, "로그인이 필요합니다"); }
  if (!r.ok) throw new ApiError(r.status, (data && (data.detail || data.error)) || `HTTP ${r.status}`);
  return data;
}

// ── 로그인 ──
function showLogin(msg) {
  clearInterval(timer); timer = null; me = null;
  $("app").hidden = true; $("login").hidden = false; $("panel").hidden = true;
  $("login-err").textContent = msg || "";
  $("token").focus();
}

$("login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const tok = $("token").value;
  $("token").value = "";
  try {
    await api("POST", "/api/v1/console/login", { token: tok });
    await start();
  } catch (err) {
    $("login-err").textContent = err.status === 429 ? "시도가 너무 많습니다. 잠시 뒤 다시." : "토큰이 맞지 않습니다.";
  }
});

$("logout").addEventListener("click", async () => {
  try { await api("POST", "/api/v1/console/logout"); } catch (_) { /* 이미 끝난 세션 */ }
  showLogin("로그아웃했습니다.");
});

async function start() {
  me = await api("GET", "/api/v1/console/me");
  $("login").hidden = true; $("app").hidden = false;
  $("who").textContent = me.operator;
  $("links").replaceChildren(...me.links.map((l) => el("a", { href: l.url, target: "_blank", rel: "noopener noreferrer", text: l.name })));
  await refresh();
  clearInterval(timer);
  timer = setInterval(() => refresh().catch(() => {}), REFRESH_MS);
}

// ── 개요 · 사건 목록 (10초마다) ──
async function refresh() {
  const kq = kindFilter ? `&kind=${encodeURIComponent(kindFilter)}` : "";
  const [ov, cs, rq] = await Promise.all([
    api("GET", "/api/v1/console/overview"),
    api("GET", `/api/v1/console/cases?status=${encodeURIComponent($("filter").value)}&minutes=${encodeURIComponent($("window").value)}${kq}`),
    api("GET", `/api/v1/console/rule_quality?days=${encodeURIComponent($("rq-days").value)}`),
  ]);
  renderSites(ov);
  renderCases(cs.cases);
  renderRules(rq);
  $("refreshed").textContent = "갱신 " + new Date().toLocaleTimeString("ko-KR", { hour12: false });
  const newCount = ov.sites.reduce((a, s) => a + s.new_cases, 0);
  document.title = (newCount ? `(${newCount}) ` : "") + "배수지 RTU 관제";
}

function siteLevel(s) {
  if (s.safe_mode || s.new_cases > 0 || s.devices.some((d) => d.state !== "ok") || ["high", "critical"].includes(s.risk_level)) {
    return s.safe_mode || s.devices.some((d) => d.state === "stale") || ["high", "critical"].includes(s.risk_level) ? "bad" : "warn";
  }
  return "";
}

function renderSites(ov) {
  $("sites").replaceChildren(...ov.sites.map((s) => {
    const devs = s.devices.length ? s.devices.map((d) => badge(`${d.device_id} · ${d.state === "never" ? "수신 없음" : ago(d.last_seen)}`,
      d.state === "ok" ? "b-ok" : d.state === "stale" ? "b-bad" : "b-muted")) : [el("span", { class: "muted", text: "등록된 장치 없음" })];
    return el("article", { class: `card site ${siteLevel(s)}`, tabindex: "0", on: { click: () => openSite(s.site_id), keydown: (e) => e.key === "Enter" && openSite(s.site_id) } },
      el("div", { class: "row" }, el("h3", { text: s.site_id }), el("span", { class: "spacer" }),
        s.safe_mode ? badge("안전 모드", "b-bad") : null,
        risk(s.risk_level)),
      el("div", { class: "stats" },
        el("div", {}, el("b", { text: s.new_cases }), el("span", { text: "새 사건" })),
        el("div", {}, el("b", { text: s.open_cases }), el("span", { text: "열린 사건" })),
        el("div", {}, el("b", { text: s.blocked }), el("span", { text: "차단 중" }))),
      el("div", { class: "devs" }, devs));
  }));
}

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
$("rq-days").addEventListener("change", () => refresh().catch(() => {}));
$("kind-clear").addEventListener("click", () => setKind(null));

// ── 규칙별 오탐률 ──
const pct = (x) => (x == null ? "-" : `${Math.round(x * 100)}%`);

function setKind(kind) {
  kindFilter = kind;
  $("kind-chip").hidden = !kind;
  $("kind-chip-text").textContent = kind ? `규칙: ${KIND_KO[kind] || kind}` : "";
  refresh().catch(() => {});
  if (kind) $("cases").scrollIntoView({ behavior: "smooth", block: "start" });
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
$("window").addEventListener("change", () => refresh().catch(() => {}));

// ── 옆 패널 ──
function openPanel(title, ...body) {
  $("panel-title").textContent = title;
  $("panel-body").replaceChildren(...body);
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
