/* 복사본 - 원본: embedded-security/include/sensor_guard.h . 직접 고치지 말고 embedded-security/tools/sync_to_firmware.py 로 다시 복사한다. */
/* sensor_guard.h - 수위 · 모터 센서 위조 탐지 + 자동 제어 + 모터 인터락 (RTU 판단 로직의 안전 핵심).
 *
 * Python 기준 구현: firmware/rtu_py/logic.py 의 Process.step 중 아래 부분 (같은 입력 -> 같은 상태 · 같은 이벤트):
 *   센서 무응답(SENSOR_ERR), 중앙값 필터, 수위 급변(LEVEL_JUMP 묶음 기록 · 위조 의심 래치), 수위 고정(freeze) 의심,
 *   HIGH/LOW 히스테리시스 제어(CONTROL), 모터 범위 · 급냉 의심, 모터 과열 인터락(INTERLOCK), 강제 정지(forced_off).
 * 이 모듈에 없는 것: 펌프 보호 가드(최소 가동 · 건식 운전 등, 기본 꺼짐), HH/LL 경보 이벤트(ALARM), LCD · 소리.
 *   강제 정지 판단에 필요한 HH(넘침) 조건은 포함한다.
 * 한계: 위조 값이 물리적으로 그럴듯하게(천천히) 바뀌면 급변 검사를 통과한다 - 이 모듈은 입력의 신뢰도까지만 안전하다.
 *   변화율은 jump_rate_window_ms(기본 1초) 이상 떨어진 기준값과 비교하므로 1초 안의 30cm 미만 변화는 급변으로 보지 않는다.
 *   모터 급냉 위조 검사는 인터락 중에만 의미가 있다 - 처음부터 범위 안의 낮은 온도를 보내는 위조는 못 본다.
 *   수위 고정(재생) 검사는 기본 꺼짐(level_freeze_ms = 0) - Wokwi 에서는 사람이 슬라이더를 고정하므로 켜면 오탐.
 * 수위 센서 무응답일 때 (12-13): 펌프 끔, 밸브는 마지막 상태 유지(명시적으로 valve_cmd 갱신), 모터 위조 검사 · 인터락은 계속.
 */
#ifndef SENSOR_GUARD_H
#define SENSOR_GUARD_H

#include <stdint.h>

#include "safety_types.h"

#ifdef __cplusplus
extern "C" {
#endif

#define SG_MEDIAN_MAX 9
#define SG_DETAIL_MAX 64

typedef struct {
    int tank_cm;
    int level_high;
    int level_low;
    int level_hh;
    int jump_cm_per_s;
    int64_t jump_window_ms;
    int64_t jump_rate_window_ms; /* 변화율 기준값 간격 · 최소 분모 (12-13). 0 = 직전 샘플과 비교 (예전 방식) */
    int jump_latch_cm;
    int sensor_latch;
    int64_t level_freeze_ms;     /* 0 = 끔 */
    double motor_min_c;
    double motor_max_c;
    double motor_drop_c;
    double motor_hot_c;
    double motor_reset_c;
    int level_median_n;          /* 1 = 끔, 최대 SG_MEDIAN_MAX */
} sg_config_t;

typedef enum { SG_SUSPECT_NONE = 0, SG_SUSPECT_LEVEL = 1, SG_SUSPECT_FREEZE = 2, SG_SUSPECT_MOTOR = 3 } sg_suspect_t;

typedef void (*sg_event_fn)(void *ctx, const char *type, const char *detail);

typedef struct {
    sg_config_t c;
    sg_event_fn ev;
    void *ev_ctx;
    int valve_open;
    int pump_on;            /* 제어가 원하는 상태 (강제 정지 전) */
    int interlock;
    int sensor_err;
    int last_level;
    int64_t last_level_at;
    int jump_active;
    int64_t jump_start;
    int jump_count;
    int jump_max;
    int level_now;
    sg_suspect_t suspect;
    int motor_last_has;
    double motor_last;
    int freeze_has;
    int freeze_ref;
    int64_t freeze_since;
    int valve_cmd;          /* 마지막으로 액추에이터에 시킨 상태 */
    int pump_cmd;           /* 강제 정지를 거친 실제 펌프 출력 */
    double dist_buf[SG_MEDIAN_MAX];
    int dist_n;
} sg_t;

void sg_config_default(sg_config_t *c);                         /* firmware/rtu_py/config.py 의 기본값 */
int sg_init(sg_t *g, const sg_config_t *c, sg_event_fn ev, void *ev_ctx);   /* 설정이 이상하면 ECU_ERR_ARG */

/* dist_cm < 0 이면 센서 무응답. 200ms 마다 부른다. now_ms 는 단조 증가여야 한다. */
void sg_step(sg_t *g, int64_t now_ms, double dist_cm, double motor_c);

/* 현장 운전원 확인(PIN) - 위조 의심 래치를 푼다. 값이 계속 위조면 다시 걸린다. */
void sg_operator_ack(sg_t *g);

const char *sg_suspect_name(sg_suspect_t s);   /* "none" "level" "freeze" "motor" */

#ifdef __cplusplus
}
#endif
#endif
