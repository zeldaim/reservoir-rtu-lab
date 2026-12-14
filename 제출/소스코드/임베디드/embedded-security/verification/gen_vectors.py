"""공통 시험 벡터 생성 - Python 기준 구현(ref_runner.py)이 기대 출력(golden)을 만든다.

  python embedded-security/verification/gen_vectors.py          vectors/*.json 쓰기
  python embedded-security/verification/gen_vectors.py --check  저장소 파일이 현재 생성 결과와 같은지 (다르면 종료 코드 1)

벡터 하나 = {"name", "module"(safety|frame|guard), "description", "commands"[...], "expect"[...]}.
네 파일: normal(정상 운전) · sensor_spoof(센서 위조 · 비정상 입력) · overflow(넘침 · 과전류 · 과압 · 비상정지) · malformed_frame(깨진 프레임).
기대값은 C 구현의 출력이 아니라 Python 기준 구현의 출력이다. C 가 다르면 시험이 실패한다. 무작위 벡터는 고정 시드라 매번 같다.
"""
from __future__ import annotations

import json
import random
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from ref_runner import run_lines  # noqa: E402  (펌웨어 경로를 sys.path 에 먼저 등록한다)
import ecu_secoc  # noqa: E402

OUT_DIR = HERE.parent / "vectors"
KEY = b"selftest-key-16b"
KEYHEX = KEY.hex()


def f(x: float) -> str:
    return repr(float(x))


class V:
    def __init__(self, name, module, desc):
        self.name, self.module, self.desc, self.cmds = name, module, desc, []

    def add(self, *lines):
        self.cmds.extend(lines)
        return self

    def done(self):
        return {"name": self.name, "module": self.module, "description": self.desc, "commands": self.cmds, "expect": run_lines(self.cmds)}


# ── 안전 로직 도우미 ──
def healthy(v, t, lv=3.6, pr=3.2, am=10.0):
    v.add(f"S cmd {t}", f"S feed {t} {f(lv)} {f(pr)} -", f"S feed {t} - - {f(am)}")


def safety_vec(name, desc):
    return V(name, "safety", desc).add("S new")


def guard_vec(name, desc, **cfg):
    v = V(name, "guard", desc).add("G new")
    for k, val in cfg.items():
        v.add(f"G set {k} {val}")
    return v.add("G init")


def steps(v, t0, dists, motor=30.0, dt=200):
    t = t0
    for d in dists:
        m = motor if not isinstance(d, tuple) else d[1]
        dist = d if not isinstance(d, tuple) else d[0]
        v.add(f"G step {t} {f(dist)} {f(m)}")
        t += dt
    return t


# ═══ normal ═══
def normal():
    out = []
    v = safety_vec("safety_normal_run", "정상 운전 5초: 트립 없음, 펌프 · 밸브 허용")
    for t in range(0, 5000, 100):
        healthy(v, t)
    v.add("S eval 5000", "S trips")
    out.append(v.done())

    v = safety_vec("safety_watchdog_recovers", "명령이 3초 넘게 끊기면 와치독 정지, 명령이 돌아오면 복구(비래치)")
    for t in range(0, 4000, 100):
        v.add(f"S feed {t} 3.6 3.2 -", f"S feed {t} - - 10.0")
        if t < 1000:
            v.add(f"S cmd {t}")
    v.add("S eval 4000", "S cmd 4000", "S feed 4000 3.6 3.2 -", "S feed 4000 - - 10.0", "S eval 4000")
    out.append(v.done())

    v = safety_vec("safety_stale_recovers", "센서 프레임이 1초 넘게 끊기면 정지, 다시 오면 복구")
    for t in range(0, 2000, 100):
        healthy(v, t)
    v.add("S cmd 3500", "S eval 3500")
    healthy(v, 3600)
    v.add("S eval 3600")
    out.append(v.done())

    v = V("frame_known_answers", "frame", "파이썬 표준 hmac 으로 계산한 알려진 프레임 3개와 왕복").add(f"F rx {KEYHEX}")
    for cid, payload, ctr in ((0x100, b"abcdef", 1), (0x200, b"\x01\x01", 100), (0x110, b"\x01\x90\x04\xb0\x2a\xf8", 65535)):
        fr = ecu_secoc.sign(KEY, cid, payload, ctr)
        v.add(f"F sign {cid} {payload.hex()} {ctr}", f"F macok {cid} {fr.hex()}", f"F macok {cid ^ 1} {fr.hex()}", f"F verify {cid} {fr.hex()}")
    out.append(v.done())

    v = V("frame_roundtrip_sequence", "frame", "송신기 카운터가 올라가며 수신기가 6개를 순서대로 받는다").add(f"F rx {KEYHEX}", f"F tx {KEYHEX}")
    tx = ecu_secoc.Sender(KEY)
    for i in range(6):
        fr = tx.sign(0x100, bytes([i, i + 1]))
        v.add(f"F txsign 256 {bytes([i, i + 1]).hex()}", f"F verify 256 {fr.hex()}")
    out.append(v.done())

    v = V("frame_ids_have_independent_counters", "frame", "ID 마다 카운터가 따로라 같은 카운터 값을 다른 ID 에서 받을 수 있다").add(f"F rx {KEYHEX}")
    for cid in (0x100, 0x110, 0x201, 0x7FF):
        fr = ecu_secoc.sign(KEY, cid, b"a", 7)
        v.add(f"F verify {cid} {fr.hex()}")
    out.append(v.done())

    v = guard_vec("guard_fill_and_drain", "수위가 완만하게 차고 비면서 밸브 · 펌프가 히스테리시스로 전환된다 (급변 없음)")
    t = steps(v, 0, [190 - 5 * i for i in range(0, 34)], dt=200)          # 거리 190 -> 25 (수위 10 -> 175)
    t = steps(v, t, [25 + 5 * i for i in range(0, 34)], dt=200)           # 다시 비운다
    out.append(v.done())

    v = guard_vec("guard_interlock_hysteresis", "모터 70 이상에서 인터락, 60 이하에서 해제 (65 에서는 유지)")
    steps(v, 0, [((190, m)) for m in (30, 60, 69, 70, 65, 61, 60, 59, 30)], dt=200)
    out.append(v.done())

    v = guard_vec("guard_control_hysteresis", "HIGH(170)/LOW(50) 사이에서는 현재 상태 유지", level_high=170, level_low=50)
    steps(v, 0, [100, 100, 40, 40, 80, 80, 28, 28, 80, 80, 150, 150], dt=200)     # 완만하지 않은 구간은 급변을 일으키지 않게 짧게
    out.append(v.done())

    v = guard_vec("guard_median_filter_removes_spike", "중앙값 필터(3): 튀는 에코 한 개는 수위에 반영되지 않는다", level_median_n=3)
    steps(v, 0, [100, 100, 0, 100, 100, 200, 100], dt=200)
    out.append(v.done())
    return out


# ═══ sensor_spoof ═══
def sensor_spoof():
    out = []
    v = guard_vec("guard_level_jump_latches_until_ack", "수위가 0.2초에 110cm 급변 -> 위조 의심 래치, 펌프 정지, 운전원 확인 뒤 해제")
    t = steps(v, 0, [80] * 6)
    t = steps(v, t, [190] * 6)
    v.add("G ack")
    steps(v, t, [190] * 3)
    out.append(v.done())

    v = guard_vec("guard_jump_below_latch_threshold", "80cm 급변: 급변 기록만 남고 위조 의심 래치는 걸리지 않는다")
    steps(v, 0, [100, 20, 20, 20])
    out.append(v.done())

    v = guard_vec("guard_jump_exact_latch_boundary", "정확히 100cm 변화는 래치(경계)")
    steps(v, 0, [150, 50])
    out.append(v.done())

    v = guard_vec("guard_jump_window_summary", "급변이 계속되면 첫 건만 바로 기록하고 이후는 10초 묶음 한 줄로 요약 (12-13: 1초 기준값이라 진폭 50cm 로)")
    t = 0
    for i in range(0, 60):
        t = steps(v, t, [100 if i % 2 == 0 else 50], dt=200)
    out.append(v.done())

    for name, motor, desc in (("guard_motor_out_of_range_high", 200.0, "모터 온도 200C(범위 밖) = 위조 의심"), ("guard_motor_out_of_range_low", -40.0, "모터 온도 -40C(범위 밖) = 위조 의심")):
        v = guard_vec(name, desc)
        steps(v, 0, [(100, motor), (100, 30)])
        out.append(v.done())

    v = guard_vec("guard_motor_rapid_cooling_latches", "인터락 중 모터가 0.2초에 41도 식으면 위조 (>= 40)")
    steps(v, 0, [(100, 90.0), (100, 49.0), (100, 49.0)])
    out.append(v.done())
    v = guard_vec("guard_motor_cooling_exact_40_boundary", "정확히 40도 급냉은 래치 (>=) - 경계값")
    steps(v, 0, [(100, 90.0), (100, 50.0), (100, 50.0)])
    out.append(v.done())
    v = guard_vec("guard_motor_cooling_39_not_latched", "39도 급냉은 래치 아님")
    steps(v, 0, [(100, 90.0), (100, 51.0), (100, 51.0)])
    out.append(v.done())

    v = guard_vec("guard_freeze_detected_while_pumping", "펌프만 켜져 있는데 수위가 2초 넘게 안 오르면 위조(재생) 의심", level_freeze_ms=2000)
    steps(v, 0, [190] * 16)
    out.append(v.done())

    v = guard_vec("guard_freeze_not_triggered_when_level_rises", "수위가 계속 오르면 고정 의심 아님", level_freeze_ms=2000)
    steps(v, 0, [190 - 3 * i for i in range(0, 40)])
    out.append(v.done())

    v = guard_vec("guard_slow_drift_evades_KNOWN_LIMIT", "알려진 한계: 천천히(초당 25cm 이하) 바꾼 위조는 급변 검사를 통과한다 - 수위가 0 쪽으로 속아도 래치가 안 걸리는 것이 기대 결과")
    steps(v, 0, [50 + 4 * i for i in range(0, 38)], dt=200)                   # 초당 20cm: 실제로는 가득 찼는데 점점 비어 보이게
    out.append(v.done())

    v = guard_vec("guard_sensor_error_and_bad_numbers", "무응답 · NaN · 무한대는 센서 무응답, 탱크 깊이를 넘는 큰 거리는 수위 0 (정수 오버플로 없이)")
    v.add("G step 0 -1 30.0", "G step 200 -1 30.0", "G step 400 nan 30.0", "G step 600 inf 30.0", "G step 800 -inf 30.0",
          "G step 1000 1e30 30.0", "G step 1200 200.5 30.0", "G step 1400 201.0 30.0", "G step 1600 80 30.0")
    out.append(v.done())

    v = guard_vec("guard_sensor_latch_disabled", "방어를 끄면(sensor_latch=0) 같은 급변 · 범위 밖에도 래치하지 않는다", sensor_latch=0)
    steps(v, 0, [(190, 30.0), (10, 200.0), (10, 30.0)])
    out.append(v.done())

    # 12-13 외부 검증 2-1 · 2-3: 급변 기준을 ecu_safety 와 같은 '1초 기준값' 방식으로, 수위 센서 무응답 때의 안전 상태를 명시
    v = guard_vec("guard_noise_7cm_no_jump_log", "초음파가 0.2초마다 ±7cm 튐: 1초 기준값과 비교해 7cm/s 라 LEVEL_JUMP 없음 (예전 방식은 35cm/s 로 기록)")
    steps(v, 0, [100, 107, 100, 93, 100, 107, 100, 93, 100, 107, 100, 93, 100, 107, 100, 93])
    out.append(v.done())

    v = guard_vec("guard_rate_window_0_is_old_behaviour", "jump_rate_window_ms=0 이면 예전처럼 직전 샘플과 비교 - 같은 7cm 노이즈가 LEVEL_JUMP", jump_rate_window_ms=0)
    steps(v, 0, [100, 107, 100, 93, 100, 107, 100, 93])
    out.append(v.done())

    v = guard_vec("guard_instant_jump_25cm_not_flagged_KNOWN_LIMIT", "알려진 한계(대가): 1초 안의 30cm 미만 순간 변화는 급변으로 안 본다. 35cm 순간 변화는 바로 기록")
    t = steps(v, 0, [100] * 6)
    t = steps(v, t, [125] * 6)                       # 25cm 순간 점프 -> 기록 없음
    steps(v, t, [160] * 3)                           # 35cm 순간 점프 -> LEVEL_JUMP
    out.append(v.done())

    v = guard_vec("guard_no_echo_keeps_interlock_and_motor_check", "수위 센서 무응답 중에도 모터 과열 인터락과 모터 범위 위조 검사는 돈다, 펌프는 꺼짐")
    t = steps(v, 0, [170, 170])                      # 수위 30cm -> 펌프 켬
    t = steps(v, t, [(-1, 30.0), (-1, 75.0), (-1, 75.0), (-1, 55.0)])      # 무응답 중 과열 -> INTERLOCK, 식으면 해제
    steps(v, t, [(-1, 200.0), (170, 30.0)])         # 무응답 중 모터 범위 밖 -> 위조 의심 래치
    out.append(v.done())

    v = guard_vec("guard_no_echo_holds_valve_state", "수위가 높아 밸브가 열린 뒤 센서 무응답: 밸브 명령은 열림 유지, 펌프 끔. 돌아온 값이 150cm 다르면 위조 의심 래치, 그 뒤 무응답이면 닫힘 유지")
    t = steps(v, 0, [20, 20, -1, -1])                # 수위 180 -> 밸브 열림, 무응답 동안 유지
    steps(v, t, [170, 170, -1, -1])                 # 수위 30 -> 밸브 닫힘 · 펌프 켬, 무응답 -> 밸브 닫힘 유지 · 펌프 끔
    out.append(v.done())

    v = safety_vec("safety_forged_level_jump_is_invalid", "수위 1.3m 가 0.1초에 변함(불가능) -> SENSOR_INVALID, 래치 아님, 다음 정상 값에서 복구")
    healthy(v, 0)
    healthy(v, 100, lv=4.9)
    v.add("S eval 100")
    healthy(v, 200)
    healthy(v, 300)
    v.add("S eval 300", "S trips")
    out.append(v.done())

    v = safety_vec("safety_slow_drift_evades_KNOWN_LIMIT", "알려진 한계: 초당 0.01m 의 느린 위조는 변화율 검사를 통과한다 (트립 0 이 기대 결과)")
    lv, t = 3.6, 0
    for _ in range(300):
        t += 100
        lv -= 0.001
        healthy(v, t, lv=lv)
    v.add(f"S eval {t}", "S trips")
    out.append(v.done())

    v = safety_vec("safety_out_of_range_and_nan_inputs", "범위 밖 · NaN · 무한대 입력은 모두 무효(안전 쪽), 래치는 걸리지 않는다")
    healthy(v, 0)
    v.add("S feed 100 9.0 - -", "S eval 100", "S feed 200 3.6 - -", "S feed 300 nan - -", "S eval 300", "S feed 400 3.6 - -",
          "S feed 500 - inf -", "S eval 500", "S feed 600 - 3.2 -", "S feed 700 - -1.0 -", "S eval 700", "S feed 800 - - nan", "S feed 900 - - inf",
          "S feed 1000 - - 1e308", "S eval 1000", "S trips")
    out.append(v.done())

    v = safety_vec("safety_same_millisecond_frames", "같은 밀리초의 두 프레임은 변화율 검사를 건너뛴다 (0 으로 나누지 않는다)")
    v.add("S feed 500 3.6 - -", "S feed 500 3.7 - -", "S feed 500 5.9 - -", "S eval 500")
    out.append(v.done())
    # 변화율 기준 window (2026-12-13): 1cm 해상도 x 100ms 프레임이면 1cm 바뀔 때마다 0.1 m/s 로 계산돼 오탐이 났다
    v = safety_vec("safety_level_1cm_steps_no_false_trip", "수위가 2초마다 1cm 씩 오름(실제 0.005 m/s): 1초 window 로 보면 변화율 정상, 트립 없음")
    for t in range(0, 6100, 100):
        healthy(v, t, lv=3.6 + 0.01 * (t // 2000))
    v.add("S eval 6000", "S trips")
    out.append(v.done())

    v = safety_vec("safety_level_jump_caught_at_once", "0.1초에 15cm 급변: window 로 나눠도 0.15 m/s > 0.05, 바로 SENSOR_INVALID")
    for t in range(0, 1100, 100):
        healthy(v, t)
    healthy(v, 1100, lv=3.75)
    v.add("S eval 1100")
    out.append(v.done())

    v = safety_vec("safety_level_fast_ramp_trips", "0.1초마다 0.8cm 씩(0.08 m/s) 계속 오름: 1초 기준값과 비교해 트립")
    for k in range(0, 31):
        healthy(v, k * 100, lv=3.6 + 0.008 * k)
    v.add("S eval 3000", "S trips")
    out.append(v.done())

    v = safety_vec("safety_level_window_setting", "window 를 100ms 로 줄이면 예전처럼 1cm 한 번에 0.1 m/s 로 트립")
    v.add("S set level_rate_window_ms 100")
    for t in range(0, 2100, 100):
        healthy(v, t, lv=3.6 + 0.01 * (t // 2000))
    v.add("S eval 2000")
    out.append(v.done())

    return out


# ═══ overflow ═══
def overflow():
    out = []
    v = safety_vec("safety_overcurrent_latch_report_reset", "과전류 20A: 래치, 한 번만 보고, 위험이 사라져도 유지, 위험이 남아 있으면 리셋 거부, 해소 뒤 리셋")
    for t in range(0, 1000, 100):
        healthy(v, t)
    healthy(v, 1000, am=20.0)
    v.add("S eval 1000")
    healthy(v, 1100, am=20.0)
    v.add("S reset")
    for t in range(1200, 3200, 100):
        healthy(v, t)
    v.add("S eval 3200", "S reset", "S eval 3200", "S trips")
    out.append(v.done())

    v = safety_vec("safety_overcurrent_boundary", "14.3A 는 정상(>), 14.4A 는 트립")
    healthy(v, 0, am=14.3)
    v.add("S eval 0")
    healthy(v, 100, am=14.4)
    v.add("S eval 100")
    out.append(v.done())

    v = safety_vec("safety_overpressure_boundary", "6.0bar 는 정상(>), 6.1bar 는 트립")
    healthy(v, 0, pr=6.0)
    v.add("S eval 0")
    healthy(v, 100, pr=6.1)
    v.add("S eval 100")
    out.append(v.done())

    v = safety_vec("safety_level_hh_by_slow_ramp", "완만하게 4.8m 에 닿으면 LEVEL_HH 래치 (한 번에 뛰면 SENSOR_INVALID 가 먼저)")
    for k in range(0, 302):
        healthy(v, k * 100, lv=3.6 + 0.004 * k)
    v.add("S eval 30100", "S trips")
    out.append(v.done())

    v = safety_vec("safety_estop_flow", "비상정지: 펌프 · 밸브 정지, 버튼이 눌려 있으면 리셋 불가, 풀면 리셋")
    healthy(v, 0)
    v.add("S estop", "S eval 100", "S reset", "S release", "S reset", "S eval 100", "S trips")
    out.append(v.done())

    v = safety_vec("safety_reset_refused_while_hazard", "위험(과압)이 지속되는 동안 리셋은 거부된다")
    healthy(v, 0)
    healthy(v, 100, pr=7.0)
    healthy(v, 200, pr=7.0)
    v.add("S reset")
    healthy(v, 300)
    v.add("S reset", "S eval 300")
    out.append(v.done())

    v = safety_vec("safety_custom_limits", "한계값을 바꾸면(HH 4.0m, 압력 5bar, 전류 12A, 와치독 1초) 그 값으로 판정한다")
    v.add("S set level_hh_m 4.0", "S set pressure_max_bar 5.0", "S set current_max_a 12.0", "S set watchdog_ms 1000", "S set stale_ms 500")
    healthy(v, 0)
    healthy(v, 100, pr=5.1)
    healthy(v, 200, am=12.1)
    v.add("S eval 200", "S cmd 200", "S eval 1300")
    out.append(v.done())

    v = guard_vec("guard_level_hh_forces_pump_off", "수위 190cm(HH) 이상이면 제어와 상관없이 펌프 강제 정지")
    steps(v, 0, [60, 55, 50, 45, 40, 30, 20, 10, 5, 5])
    out.append(v.done())

    # 12-13 자동 뮤테이션(embedded-security/tools/auto_mutants.py)이 찾은 빈자리: 정확한 경계값을 아무 벡터도 밟지 않았다
    v = guard_vec("guard_level_hh_exact_190_forces_pump_off", "정확히 190cm(HH)에서 펌프 강제 정지 (>=). HIGH 를 195 로 올려 제어가 먼저 끄지 않게", level_high=195)
    steps(v, 0, [170] + [170 - 5 * k for k in range(1, 33)])          # 수위 30 -> 190 을 초당 25cm 로 (급변 아님), 190 에서 멈춤
    steps(v, 6600, [10, 10, 11])
    out.append(v.done())

    v = guard_vec("guard_motor_range_exact_edges", "모터 정확히 150C · -30C 는 범위 안 (위조 의심 아님), 150.5 · -30.5 는 범위 밖")
    steps(v, 0, [(100, 150.0)])
    v.add("G new", "G init")
    steps(v, 0, [(100, -30.0)])
    v.add("G new", "G init")
    steps(v, 0, [(100, 150.5)])
    v.add("G new", "G init")
    steps(v, 0, [(100, -30.5)])
    out.append(v.done())

    v = V("guard_config_bounds", "guard", "설정 검사 경계: 중앙값 창 1~9 만, 탱크 깊이 1 이상, 변화율 창 0 이상")
    for k, val in (("level_median_n", 9), ("level_median_n", 10), ("level_median_n", 0), ("level_median_n", 1), ("tank_cm", 0), ("tank_cm", 1),
                   ("jump_rate_window_ms", -1), ("jump_rate_window_ms", 0)):
        v.add("G new", f"G set {k} {val}", "G init")
    out.append(v.done())

    v = guard_vec("guard_median_9_full_buffer", "중앙값 창 9 를 꽉 채우고 계속 밀어냄 (버퍼 경계 - 새니타이저 빌드에서 넘침이 없어야 한다)", level_median_n=9)
    steps(v, 0, [100 + (k * 7) % 13 for k in range(30)])
    out.append(v.done())

    v = safety_vec("safety_range_edges_are_valid", "수위 0.0 · 압력 0.0 은 범위 안(무효 아님). 수위 6.0 은 범위 안이지만 HH 위험, 압력 10.0 은 범위 안이라 과압 래치, 전류 40.0 은 범위 안이라 과전류 래치")
    healthy(v, 0, lv=0.0, pr=0.0)
    v.add("S eval 0", "S new")
    healthy(v, 0, lv=6.0)
    v.add("S eval 0", "S trips", "S new")
    healthy(v, 0, pr=10.0)
    v.add("S eval 0", "S trips", "S new")
    healthy(v, 0, am=40.0)
    v.add("S eval 0", "S trips")
    out.append(v.done())

    v = safety_vec("safety_current_range_lower_edge_is_valid", "전류 범위 하한(0.0A) 경계: 과전류 상한을 0 아래(-1A)로 낮추면 정확히 0.0A 는 범위 안이라 과전류 래치, -0.5A 는 범위 밖이라 래치 안 함 (기본 상한 14.3A 에서는 이 경계가 드러나지 않아 따로 고정)")
    v.add("S set current_max_a -1")
    healthy(v, 0, am=-0.5)
    v.add("S eval 0", "S trips", "S new", "S set current_max_a -1")
    healthy(v, 0, am=0.0)
    v.add("S eval 0", "S trips")
    out.append(v.done())

    v = safety_vec("safety_rate_exactly_at_max_is_valid", "변화율이 정확히 상한(0.0625 m/s, 2진수로 정확한 값)이면 무효 아님 (>), 조금 넘으면 무효")
    v.add("S set level_rate_max_m_s 0.0625")
    healthy(v, 0, lv=1.0)
    healthy(v, 1000, lv=1.0625)
    v.add("S eval 1000")
    healthy(v, 2000, lv=1.1875)
    v.add("S eval 2000")
    out.append(v.done())

    v = safety_vec("safety_stale_exact_boundary", "프레임이 한 번도 안 왔을 때 끊김 판정은 stale_ms 를 '넘어야' (정확히 1000ms 는 아직 아님)")
    v.add("S cmd 0", "S eval 1000", "S eval 1001")
    out.append(v.done())

    v = safety_vec("safety_reset_allowed_at_exact_current_max", "과전류 래치 뒤 전류가 정확히 14.3A(상한, 위험 아님)로 돌아오면 리셋 허용")
    healthy(v, 0)
    healthy(v, 100, am=20.0)
    v.add("S eval 100")
    healthy(v, 200, am=14.3)
    v.add("S eval 200", "S reset", "S trips")
    out.append(v.done())

    v = guard_vec("guard_motor_overheat_forces_pump_off", "모터 과열 70C: 수위가 낮아 펌프를 켜야 해도 강제 정지, 식으면 다시 켠다")
    steps(v, 0, [((190, m)) for m in (30, 30, 70, 72, 65, 60, 59, 30)])
    out.append(v.done())
    return out


# ═══ malformed_frame ═══
def malformed_frame():
    out = []
    good = ecu_secoc.sign(KEY, 0x100, b"abcdef", 1)
    v = V("frame_too_short_lengths", "frame", "꼬리표(6바이트)보다 짧은 프레임은 길이 0~5 모두 거부").add(f"F rx {KEYHEX}")
    for n in range(0, 6):
        h = good[:n].hex() or "-"
        v.add(f"F macok 256 {h}", f"F verify 256 {h}")
    h6 = good[:6].hex()
    v.add(f"F macok 256 {h6}", f"F verify 256 {h6}")
    out.append(v.done())

    v = V("frame_too_long", "frame", "64바이트 초과 프레임은 오류(-2), 정확히 64 는 MAC 검사까지 간다").add(f"F rx {KEYHEX}")
    for n in (63, 64, 65, 100, 128):
        v.add(f"F macok 256 {('ab' * n)}", f"F verify 256 {('ab' * n)}")
    out.append(v.done())

    v = V("frame_bad_ids", "frame", "11비트 밖 ID(0x800 이상)는 오류(-3), 0x7FF 는 정상").add(f"F rx {KEYHEX}")
    for cid in (0x7FF, 0x800, 0xFFFF, 65536, 100000):
        v.add(f"F sign {cid} 61 1", f"F macok {cid} {good.hex()}", f"F verify {cid} {good.hex()}")
    out.append(v.done())

    v = V("frame_bad_hex_inputs", "frame", "잘못된 hex(홀수 길이 · 비 hex 문자)는 ERR hex 로 거부").add(f"F rx {KEYHEX}", f"F tx {KEYHEX}")
    for bad in ("abc", "zz", "0g", "1", "abcdefg"):
        v.add(f"F sign 256 {bad} 1", f"F verify 256 {bad}", f"F macok 256 {bad}", f"F txsign 256 {bad}")
    v.add("F rx 0g", "F tx abc")
    out.append(v.done())

    v = V("frame_sign_payload_limits", "frame", "서명 가능한 페이로드는 58바이트까지 (58+6=64), 59 는 오류(-2), 빈 페이로드는 허용").add(f"F rx {KEYHEX}", f"F tx {KEYHEX}")
    for n in (0, 1, 57, 58, 59, 60):
        p = ("cd" * n) or "-"
        v.add(f"F sign 256 {p} 5", f"F txsign 256 {p}")
    out.append(v.done())

    v = V("frame_counter_boundaries", "frame", "카운터 되감김(65535->0) 허용, 점프 1000 허용 · 1001 거부, 같은 값 · 이전 값 거부").add(f"F rx {KEYHEX}")
    seq = [65534, 65535, 0, 1, 1001, 1001, 2001, 3002, 3002, 3001, 3003, 9000]
    for c in seq:
        v.add(f"F verify 256 {ecu_secoc.sign(KEY, 0x100, b'p', c).hex()}")
    out.append(v.done())

    v = V("frame_bitflip_every_position", "frame", "12바이트 프레임의 모든 비트를 하나씩 뒤집어 수신 - 정상 프레임 외에는 모두 거부").add(f"F rx {KEYHEX}")
    base = ecu_secoc.sign(KEY, 0x100, b"abcdef", 5)
    v.add(f"F verify 256 {base.hex()}")
    for i in range(len(base) * 8):
        b = bytearray(base)
        b[i // 8] ^= 1 << (i % 8)
        v.add(f"F verify 256 {bytes(b).hex()}")
    out.append(v.done())

    v = V("frame_replay_variants", "frame", "재전송: 같은 프레임 · 옛 프레임 · 다른 ID 로 옮긴 프레임").add(f"F rx {KEYHEX}")
    a, b = ecu_secoc.sign(KEY, 0x100, b"1", 1), ecu_secoc.sign(KEY, 0x100, b"2", 2)
    v.add(f"F verify 256 {a.hex()}", f"F verify 256 {b.hex()}", f"F verify 256 {a.hex()}", f"F verify 256 {b.hex()}", f"F verify 272 {a.hex()}", f"F verify 272 {b.hex()}")
    out.append(v.done())

    v = V("frame_keys_empty_and_long", "frame", "빈 키 · 64바이트 경계 키 · 긴 키(해시로 줄임)도 같은 답").add()
    for key in (b"", b"k", b"k" * 63, b"k" * 64, b"k" * 65, b"k" * 100):
        kh = key.hex() or "-"
        fr = ecu_secoc.sign(key, 0x123, b"zz", 9)
        v.add(f"F rx {kh}", f"F sign 291 7a7a 9", f"F verify 291 {fr.hex()}", f"F verify 291 {fr.hex()}")
    out.append(v.done())

    # 12-13 외부 검증 2-5: 카운터 동기화 (challenge-response). 기본(TOFU)의 두 약점과 동기화 모드의 동작을 같이 고정한다.
    N1, N2 = "0102030405060708", "1112131415161718"
    old = ecu_secoc.sign(KEY, 0x100, b"old", 5)                       # 공격자가 예전에 녹음한 유효 프레임 (카운터 5)

    v = V("frame_tofu_restart_replay_KNOWN_LIMIT", "frame", "알려진 한계(기본 TOFU): 수신기가 재시작하면 녹음해 둔 예전 유효 프레임 하나가 통과한다")
    v.add(f"F rx {KEYHEX}", f"F verify 256 {old.hex()}")
    out.append(v.done())

    tx = ecu_secoc.Sender(KEY)
    frames = [tx.sign(0x100, b"\x01")]
    tx.ctr[0x100] = 2000
    frames += [tx.sign(0x100, bytes([k])) for k in (2, 3, 4, 5)]
    v = V("frame_tofu_long_gap_rejects_forever_KNOWN_LIMIT", "frame", "알려진 한계(기본 TOFU): 송신기가 1000 넘게 앞서 나가면(긴 단절) 정상 프레임이 계속 replay")
    v.add(f"F rx {KEYHEX}", *[f"F verify 256 {fr.hex()}" for fr in frames])
    out.append(v.done())

    resp = ecu_secoc.sync_response(KEY, 0x100, 40, bytes.fromhex(N1))
    nxt = ecu_secoc.sign(KEY, 0x100, b"new", 41)
    v = V("frame_sync_blocks_restart_replay", "frame", "동기화 모드: 동기화 전 프레임은 unsynced, challenge 전 답은 nochallenge, 송신기 답으로 맞춘 뒤 예전 녹음 프레임은 replay, 새 프레임은 ok")
    v.add(f"F rx {KEYHEX}", "F rxsync 1 3", f"F tx {KEYHEX}", "F txset 256 40",
          f"F verify 256 {old.hex()}", f"F sync 256 {resp.hex()}", f"F challenge {N1}", f"F syncresp 256 {N1}",
          f"F sync 256 {resp.hex()}", f"F verify 256 {old.hex()}", f"F verify 256 {nxt.hex()}", f"F verify 256 {nxt.hex()}")
    out.append(v.done())

    resp_bad = bytearray(resp); resp_bad[-1] ^= 1
    v = V("frame_sync_rejects_forged_or_stale_answer", "frame", "동기화 답 위조(MAC 1비트) · 예전 nonce 에 대한 답 · 다른 ID 로 옮긴 답은 mac, 이미 맞춘 ID 에 온 답은 synced 로 무시(되돌리기 방지)")
    stale = ecu_secoc.sync_response(KEY, 0x100, 7, bytes.fromhex(N1))
    fresh = ecu_secoc.sync_response(KEY, 0x100, 40, bytes.fromhex(N2))
    later = ecu_secoc.sync_response(KEY, 0x100, 3, bytes.fromhex(N2))
    v.add(f"F rx {KEYHEX}", "F rxsync 1 3", f"F challenge {N2}",
          f"F sync 256 {bytes(resp_bad).hex()}", f"F sync 256 {stale.hex()}", f"F sync 272 {fresh.hex()}", "F sync 256 0102",
          f"F sync 256 {fresh.hex()}", f"F sync 256 {later.hex()}", f"F verify 256 {ecu_secoc.sign(KEY, 0x100, b'x', 4).hex()}",
          f"F verify 256 {ecu_secoc.sign(KEY, 0x100, b'y', 41).hex()}", f"F challenge 0102", f"F sync 4096 {fresh.hex()}")
    out.append(v.done())

    v = V("frame_sync_recovers_after_long_gap", "frame", "동기화 모드: 긴 단절 뒤 MAC 이 맞는 replay 가 3번 이어지면 resync, 새 challenge 로 다시 맞추면 정상 프레임을 받는다")
    tx = ecu_secoc.Sender(KEY)
    first = tx.sign(0x100, b"\x01")
    tx.ctr[0x100] = 3000
    gap = [tx.sign(0x100, bytes([k])) for k in (2, 3, 4, 5)]
    resp2 = tx.sync_response(0x100, bytes.fromhex(N2))
    after = tx.sign(0x100, b"\x06")
    v.add(f"F rx {KEYHEX}", "F rxsync 1 3", f"F challenge {N1}", f"F sync 256 {ecu_secoc.sync_response(KEY, 0x100, 0, bytes.fromhex(N1)).hex()}",
          f"F verify 256 {first.hex()}", *[f"F verify 256 {fr.hex()}" for fr in gap],
          f"F challenge {N2}", f"F sync 256 {resp2.hex()}", f"F verify 256 {after.hex()}")
    out.append(v.done())

    v = V("frame_id_2048_is_out_of_range", "frame", "11비트 밖 첫 ID(2048)는 모든 명령에서 오류 - 정확한 경계 (자동 뮤테이션이 찾은 빈자리)")
    v.add(f"F rx {KEYHEX}", f"F tx {KEYHEX}", "F sign 2048 aa 1", "F txsign 2048 aa", f"F macok 2048 {good.hex()}", f"F verify 2048 {good.hex()}",
          f"F syncresp 2048 {N1}", f"F challenge {N1}", "F sync 2048 000102030405", "F sign 2047 aa 1", f"F syncresp 2047 {N1}",
          f"F macok 2048 {ecu_secoc.sign(KEY, 2048, b'aa', 1).hex()}")         # ID 2048 로 계산한 진짜 MAC 이어도 범위 밖이면 0
    out.append(v.done())

    v = V("frame_sync_bad_settings", "frame", "잘못된 설정: resync_after 0 · 256, nonce 길이 7 · 9 는 오류(-1), ID 4096 동기화 답 요청은 -3")
    v.add(f"F rx {KEYHEX}", f"F tx {KEYHEX}", "F rxsync 1 0", "F rxsync 1 256", "F challenge 01020304050607", "F challenge 010203040506070809",
          "F syncresp 256 01020304050607", f"F syncresp 4096 {N1}")
    out.append(v.done())
    return out


# ═══ 무작위(고정 시드) ═══
def fuzz_safety(seed):
    rng = random.Random(seed)
    v = safety_vec(f"safety_fuzz_seed_{seed}", f"무작위 센서 · 명령 · 비상정지 순서 160개 (시드 {seed})")
    t = 0
    lvls = ["3.6", "3.61", "2.0", "4.79", "4.8", "4.9", "5.5", "7.0", "-1.0", "nan", "inf"]
    prs = ["3.2", "6.0", "6.1", "11.0", "-0.5", "nan"]
    ams = ["0.0", "10.0", "14.3", "14.4", "40.0", "50.0", "nan", "inf"]
    for _ in range(160):
        t += rng.choice([0, 20, 50, 100, 100, 100, 500, 1500, 4000])
        op = rng.random()
        if op < 0.45:
            a = [rng.choice(lvls) if rng.random() < 0.8 else "-", rng.choice(prs) if rng.random() < 0.7 else "-", rng.choice(ams) if rng.random() < 0.7 else "-"]
            v.add(f"S feed {t} {a[0]} {a[1]} {a[2]}")
        elif op < 0.60:
            v.add(f"S cmd {t}")
        elif op < 0.65:
            v.add("S estop")
        elif op < 0.70:
            v.add("S release")
        elif op < 0.78:
            v.add("S reset")
        elif op < 0.80:
            v.add(rng.choice(["S set watchdog_ms 1000", "S set stale_ms 500", "S set level_rate_max_m_s 0.02", "S set current_max_a 12.0"]))
        else:
            v.add(f"S eval {t}")
    v.add(f"S eval {t}", "S trips")
    return v.done()


def fuzz_guard(seed):
    rng = random.Random(seed)
    cfg = {"level_median_n": rng.choice([1, 1, 3, 5]), "level_freeze_ms": rng.choice([0, 0, 1500, 3000]), "sensor_latch": rng.choice([1, 1, 1, 0])}
    v = guard_vec(f"guard_fuzz_seed_{seed}", f"무작위 수위 · 모터 순서 220개 (시드 {seed}, 설정 {cfg})", **cfg)
    t, dist, motor = 0, 100.0, 40.0
    for _ in range(220):
        t += rng.choice([0, 100, 200, 200, 200, 400, 1000])
        r = rng.random()
        if r < 0.05:
            dist = -1.0
        elif r < 0.08:
            dist = rng.choice([float("nan"), float("inf"), 1e30, 500.0])
        elif r < 0.15:
            dist = float(rng.randrange(0, 200))
        else:
            dist = min(260.0, max(0.0, dist + rng.uniform(-8, 8)))
        r = rng.random()
        if r < 0.04:
            motor = rng.choice([-50.0, 200.0, 95.0])
        elif r < 0.10:
            motor = rng.uniform(20, 100)
        else:
            motor = min(110.0, max(10.0, motor + rng.uniform(-6, 9)))
        if rng.random() < 0.04:
            v.add("G ack")
        v.add(f"G step {t} {f(dist)} {f(motor)}")
    return v.done()


def fuzz_frame(seed):
    rng = random.Random(seed)
    key = bytes(rng.randrange(256) for _ in range(rng.choice([0, 1, 16, 32, 64, 65, 80])))
    kh = key.hex() or "-"
    v = V(f"frame_fuzz_seed_{seed}", "frame", f"무작위 서명 · 변조 · 재전송 순서 (시드 {seed}, 키 {len(key)}바이트)").add(f"F rx {kh}", f"F tx {kh}")
    tx = ecu_secoc.Sender(key)
    history = []
    for _ in range(120):
        cid = rng.choice([0x100, 0x110, 0x201, 0x7FF, rng.randrange(0x800)])
        payload = bytes(rng.randrange(256) for _ in range(rng.choice([0, 1, 2, 6, 12, 30, 58])))
        r = rng.random()
        if r < 0.30:
            fr = tx.sign(cid, payload)
            history.append((cid, fr))
            v.add(f"F txsign {cid} {payload.hex() or '-'}", f"F verify {cid} {fr.hex()}")
        elif r < 0.45 and history:
            c, fr = rng.choice(history)
            v.add(f"F verify {c} {fr.hex()}")
        elif r < 0.65 and history:
            c, fr = rng.choice(history)
            b = bytearray(fr)
            i = rng.randrange(len(b) * 8)
            b[i // 8] ^= 1 << (i % 8)
            v.add(f"F verify {c} {bytes(b).hex()}")
        elif r < 0.75:
            v.add(f"F sign {cid} {payload.hex() or '-'} {rng.randrange(70000)}")
        elif r < 0.85 and history:
            c, fr = rng.choice(history)
            v.add(f"F macok {c} {fr.hex()}", f"F macok {rng.randrange(0x900)} {fr.hex()}")
        elif r < 0.90:
            n = rng.randrange(70000)
            v.add(f"F txset {cid} {n}")
            if cid <= 0x7FF:
                tx.ctr[cid] = n & 0xFFFF           # 어댑터(C 와 같은 규칙)와 같게 맞춘다
        else:
            n = rng.choice([0, 3, 5, 63, 64, 65, 100])
            v.add(f"F verify {cid} {bytes(rng.randrange(256) for _ in range(n)).hex() or '-'}")
    return v.done()


def build() -> dict[str, list]:
    files = {"normal.json": normal(), "sensor_spoof.json": sensor_spoof(), "overflow.json": overflow(), "malformed_frame.json": malformed_frame()}
    files["normal.json"] += [fuzz_safety(1), fuzz_guard(1), fuzz_frame(1)]
    files["sensor_spoof.json"] += [fuzz_guard(2), fuzz_guard(3), fuzz_safety(2)]
    files["overflow.json"] += [fuzz_safety(3), fuzz_safety(4), fuzz_guard(4)]
    files["malformed_frame.json"] += [fuzz_frame(2), fuzz_frame(3), fuzz_frame(4)]
    return files


def render(vectors: list) -> str:
    return json.dumps(vectors, ensure_ascii=False, indent=1) + "\n"


def main(argv) -> int:
    files = build()
    total = sum(len(v) for v in files.values())
    if "--check" in argv:
        ok = all((OUT_DIR / n).exists() and (OUT_DIR / n).read_text(encoding="utf-8") == render(v) for n, v in files.items())
        print("OK: vectors 최신" if ok else "DIFF: vectors 가 낡았다 - gen_vectors.py 를 다시 실행하라")
        return 0 if ok else 1
    OUT_DIR.mkdir(exist_ok=True)
    for n, v in files.items():
        (OUT_DIR / n).write_text(render(v), encoding="utf-8", newline="\n")
    cmds = sum(len(x["commands"]) for v in files.values() for x in v)
    print(f"벡터 {total}개 · 명령 {cmds}줄 -> {OUT_DIR}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
