"""발전 · 양수 연결 (스마트그리드 모사) — 수위 · 밸브로 계산한 전력과, 계량기(METER)가 보고한 전력이 맞는지 검사.

배수지 RTU 의 수위(낙차)와 밸브(유량)는 곧 소규모 수력 발전의 두 변수다.
  - 밸브 열림  = 물이 흘러 터빈을 돈다  → 발전 (kW)
  - 펌프 켜짐  = 낮은 곳의 물을 올린다  → 양수 (전기를 쓰고 위치에너지로 저장)
이 둘의 전력은 수위 · 밸브 · 펌프 상태에서 계산할 수 있다. 그런데 계량기는 따로 전력을 보고한다.
"계산한 값"과 "보고한 값"이 다르면 둘 중 하나가 거짓이다 = 센서값 위조(FDI) 또는 제어 명령 변조의 단서.
ML 이 아니라 물리 식 검사다: 이유를 설명할 수 있고, 학습 데이터가 필요 없다.

한계 (문서에도 적을 것):
  - 실제 스마트그리드가 아니다. IEC 61850 · DNP3 는 쓰지 않고, 식 몇 개로 흉내 낸 것이다.
  - 아래 상수는 전부 시연용 가정값이다. 실제 설비의 효율 · 유량 · 낙차가 아니다.
  - 식은 정상 상태만 본다 (밸브가 열리고 닫히는 과도 구간 · 터빈 관성은 무시).
  - 장치 펌웨어는 아직 METER 사건을 보내지 않는다. 서버 쪽 검사와 가짜 장치(fake_device.py)로 시험한다.

METER 사건 형식 (장치 사건 detail 최대 64자):  "gen=13.4kW pump=0.0kW"
"""
from __future__ import annotations

import re

from .detect import event_time

# ── 시연용 가정값 ──
HEAD_BASE_M = 25.0      # 탱크 바닥에서 발전기까지 낙차 (m). 실제 낙차 = HEAD_BASE_M + 수위
Q_OPEN_M3S = 0.06       # 밸브가 열렸을 때 유량 (m³/s)
ETA = 0.85              # 터빈 · 발전기 합산 효율
PUMP_KW = 5.0           # 펌프가 켜졌을 때 소비 전력 (kW)
G = 9.81                # 중력가속도 (m/s²)

TOL_GEN_FRAC, TOL_GEN_ABS = 0.20, 2.0   # 발전: 계산값의 20% 또는 2 kW 중 큰 쪽까지는 오차로 본다 (수위가 사건 사이에 조금 변함)
TOL_PUMP_ABS = 1.0                      # 양수: 1 kW 까지는 오차
LOOKBACK_S = 600                        # 최근 10분의 계량 사건만 검사 (예전 것을 매번 다시 탐지하지 않게)
DEDUPE_S = 600                          # 같은 종류의 탐지는 10분에 한 번만 남김

CONTROL_RE = re.compile(r"L(\d+) valve (open|shut) pump (on|off)")
INTERLOCK_RE = re.compile(r"pump (forced off|allowed)")
METER_RE = re.compile(r"gen=([\d.]+)kW pump=([\d.]+)kW")


def hydro_kw(level_cm: float, valve_open: bool) -> float:
    """수력 발전 출력 (kW) = 효율 × 중력 × 유량 × 낙차.  (ρ=1000 kg/m³ 과 단위 변환 1/1000 이 서로 상쇄)"""
    if not valve_open:
        return 0.0
    head = HEAD_BASE_M + level_cm / 100.0
    return ETA * G * Q_OPEN_M3S * head


def pump_kw(pump_on: bool, interlock: bool) -> float:
    """양수 펌프 소비 전력 (kW). 모터 과열 인터록이 걸리면 켜짐 명령이어도 실제로는 꺼진다."""
    return PUMP_KW if (pump_on and not interlock) else 0.0


def power_mismatch(events: list[dict], now: float) -> list[dict]:
    """사건을 시간 순으로 훑으며 장치 상태(수위 · 밸브 · 펌프 · 인터록)를 따라가다가,
    METER 사건을 만나면 그 시점 상태로 계산한 전력과 보고된 전력을 비교한다."""
    ordered = sorted(enumerate(events), key=lambda p: (event_time(p[1]), p[0]))   # 시각 같으면 들어온 순서 유지
    level = valve_open = pump_on = None
    interlock = False
    out = []
    for _, e in ordered:
        etype, detail = e.get("type"), str(e.get("detail", ""))
        if etype == "CONTROL" and (m := CONTROL_RE.search(detail)):
            level, valve_open, pump_on = int(m.group(1)), m.group(2) == "open", m.group(3) == "on"
        elif etype == "INTERLOCK" and (m := INTERLOCK_RE.search(detail)):
            interlock = m.group(1) == "forced off"
        elif etype == "METER" and level is not None and now - event_time(e) <= LOOKBACK_S:
            m = METER_RE.search(detail)
            if not m:
                continue                                  # 형식이 틀린 계량 사건은 무시 (탐지 대상이 아니라 입력 오류)
            gen, pmp = float(m.group(1)), float(m.group(2))
            exp_gen, exp_pump = hydro_kw(level, valve_open), pump_kw(pump_on, interlock)
            gen_bad = abs(gen - exp_gen) > max(TOL_GEN_ABS, TOL_GEN_FRAC * exp_gen)
            pump_bad = abs(pmp - exp_pump) > TOL_PUMP_ABS
            if gen_bad or pump_bad:
                out.append({"kind": "POWER_MISMATCH", "window": "즉시",
                            "reported_gen_kw": gen, "expected_gen_kw": round(exp_gen, 1),
                            "reported_pump_kw": pmp, "expected_pump_kw": exp_pump,
                            "detail": (f"계량 불일치: 발전 보고 {gen:.1f}kW ↔ 수위 L{level}·밸브 "
                                       f"{'열림' if valve_open else '닫힘'} 기준 계산 {exp_gen:.1f}kW, "
                                       f"양수 보고 {pmp:.1f}kW ↔ 계산 {exp_pump:.1f}kW")})
    return out[-1:]                                       # 한 번에 하나만 (가장 최근 것) — 같은 사건 폭주 방지


def current_state(events: list[dict]) -> dict:
    """서버 사건 목록 → SCADA 에 보여 줄 값. 수위 · 밸브 · 펌프는 마지막 CONTROL, 전력은 마지막 METER(없으면 계산값)."""
    level = valve = pump = None
    interlock = False
    meter = None
    for e in sorted(events, key=lambda x: float(x.get("device_t") or x.get("received_at") or 0)):
        d = str(e.get("detail", ""))
        if e.get("type") == "CONTROL" and (m := CONTROL_RE.search(d)):
            level, valve, pump = int(m.group(1)), m.group(2) == "open", m.group(3) == "on"
        elif e.get("type") == "INTERLOCK" and (m := INTERLOCK_RE.search(d)):
            interlock = m.group(1) == "forced off"
        elif e.get("type") == "METER" and (m := METER_RE.search(d)):
            meter = (float(m.group(1)), float(m.group(2)))
    if level is None:
        return {"known": False, "level": 0, "valve": False, "pump": False, "gen": 0.0, "pump_kw": 0.0}
    gen, pkw = meter if meter else (hydro_kw(level, valve), pump_kw(pump, interlock))
    return {"known": True, "level": level, "valve": valve, "pump": pump, "gen": gen, "pump_kw": pkw}
