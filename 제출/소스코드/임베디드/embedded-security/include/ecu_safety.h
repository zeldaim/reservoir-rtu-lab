/* ecu_safety.h - 안전 인터락 · 와치독 · 입력 타당성 검사 (S1 · E3 · E2 일부).
 *
 * 펌프 허용 = 명령 유효(와치독) AND 입력 타당 AND 수위/압력/전류 정상 AND 비상정지 아님 AND 래치 없음.
 *   래치(자동 복구 안 됨, reset() 으로만 해제): ESTOP · LEVEL_HH · OVERCURRENT · OVERPRESSURE
 *   비래치(조건이 사라지면 복구): SENSOR_INVALID(범위 · 수위 변화율) · SENSOR_STALE(프레임 끊김) · WATCHDOG(명령 끊김)
 * Python 기준 구현: firmware/rtu_py/ecu_safety.py (같은 연산 순서 · 같은 비교 -> 같은 답).
 * 한계: **인터락은 입력의 신뢰도까지만 안전하다.** 입력이 위조되면 속는다. 변화율 검사는 급격한 위조만 잡는다(천천히 바꾸는 위조는 통과).
 * 시간은 호출자가 넣는다(now_ms, 64비트 - 되감김 없음). 이 모듈은 시계 · 하드웨어를 직접 읽지 않는다.
 */
#ifndef ECU_SAFETY_H
#define ECU_SAFETY_H

#include <stdint.h>

#include "safety_types.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    double level_hh_m;
    double pressure_max_bar;
    double current_max_a;
    double level_range[2];
    double pressure_range[2];
    double current_range[2];
    double level_rate_max_m_s;
    int64_t level_rate_window_ms;   /* 변화율 기준값과의 최소 간격 (1cm 해상도 x 100ms 프레임 오탐 방지) */
    int64_t stale_ms;
    int64_t watchdog_ms;
} ecu_limits_t;

typedef struct {
    ecu_limits_t lim;
    ecu_report_fn report;
    void *report_ctx;
    int hz_has[3];          /* 0 수위 · 1 압력 · 2 전류: 지금까지 값이 들어왔나 */
    double hz[3];
    int invalid_level;
    int invalid_press;
    uint32_t latched;       /* ECU_R_* 비트 */
    uint32_t soft;          /* 직전 evaluate 의 비래치 사유 */
    int estop_pressed;
    int has_level_prev;
    double level_prev;
    int64_t level_prev_t;
    int seen_has[2];        /* 0 수위 프레임 · 1 전력 프레임 */
    int64_t seen_t[2];
    int64_t last_cmd_ms;
    uint32_t trips;
} ecu_safety_t;

typedef struct {
    int pump_allowed;
    int valve_allowed;
    uint32_t reasons;       /* ECU_R_* 비트 (비트 순서 = 사유 이름 알파벳 순서) */
} ecu_verdict_t;

void ecu_limits_default(ecu_limits_t *lim);
void ecu_safety_init(ecu_safety_t *s, const ecu_limits_t *lim, ecu_report_fn report, void *report_ctx);

void ecu_safety_command_ok(ecu_safety_t *s, int64_t now_ms);
void ecu_safety_estop(ecu_safety_t *s);          /* 현장 비상정지 버튼(배선 입력) */
void ecu_safety_release_estop(ecu_safety_t *s);
int ecu_safety_reset(ecu_safety_t *s);           /* 래치를 풀면 1. 버튼이 눌려 있거나 위험이 남아 있으면 0 */

/* 센서 값 한 프레임. has_* = 0 이면 그 값은 이번 프레임에 없다 (Python 의 None). */
void ecu_safety_feed(ecu_safety_t *s, int64_t now_ms, int has_level, double level_m, int has_pressure, double pressure_bar, int has_amps, double amps);

void ecu_safety_evaluate(ecu_safety_t *s, int64_t now_ms, ecu_verdict_t *out);

/* 사유 비트를 "A,B" 문자열로 (알파벳 순). 빈 사유면 "-". buf 크기가 모자라면 ECU_ERR_BUF. */
int ecu_reasons_to_string(uint32_t reasons, char *buf, size_t cap);

#ifdef __cplusplus
}
#endif
#endif
