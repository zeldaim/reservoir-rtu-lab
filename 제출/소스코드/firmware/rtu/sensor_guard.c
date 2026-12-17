/* 복사본 - 원본: embedded-security/src/sensor_guard.c . 직접 고치지 말고 embedded-security/tools/sync_to_firmware.py 로 다시 복사한다. */
#include "sensor_guard.h"

#include <math.h>
#include <stdio.h>
#include <string.h>

void sg_config_default(sg_config_t *c) {
    c->tank_cm = 200;
    c->level_high = 170;
    c->level_low = 50;
    c->level_hh = 190;
    c->jump_cm_per_s = 30;
    c->jump_window_ms = 10000;
    c->jump_rate_window_ms = 1000;
    c->jump_latch_cm = 100;
    c->sensor_latch = 1;
    c->level_freeze_ms = 0;
    c->motor_min_c = -30.0;
    c->motor_max_c = 150.0;
    c->motor_drop_c = 40.0;
    c->motor_hot_c = 70.0;
    c->motor_reset_c = 60.0;
    c->level_median_n = 1;
}

int sg_init(sg_t *g, const sg_config_t *c, sg_event_fn ev, void *ev_ctx) {
    if (!g) return ECU_ERR_ARG;
    memset(g, 0, sizeof *g);
    if (c) g->c = *c; else sg_config_default(&g->c);
    if (g->c.level_median_n < 1 || g->c.level_median_n > SG_MEDIAN_MAX) return ECU_ERR_ARG;
    if (g->c.tank_cm <= 0) return ECU_ERR_ARG;
    if (g->c.jump_rate_window_ms < 0) return ECU_ERR_ARG;
    g->ev = ev;
    g->ev_ctx = ev_ctx;
    g->last_level = -1;
    g->level_now = -1;            /* 아직 읽지 않았다 (Python 의 level_now = -1) */
    g->suspect = SG_SUSPECT_NONE;
    return ECU_OK;
}

const char *sg_suspect_name(sg_suspect_t s) {
    switch (s) {
        case SG_SUSPECT_LEVEL: return "level";
        case SG_SUSPECT_FREEZE: return "freeze";
        case SG_SUSPECT_MOTOR: return "motor";
        default: return "none";
    }
}

static void emit(sg_t *g, const char *type, const char *detail) {
    if (g->ev) g->ev(g->ev_ctx, type, detail);
}

static void set_suspect(sg_t *g, sg_suspect_t why, const char *detail) {
    if (g->suspect == SG_SUSPECT_NONE) {
        g->suspect = why;
        emit(g, "SENSOR_SUSPECT", detail);
    }
}

void sg_operator_ack(sg_t *g) {
    if (g->suspect != SG_SUSPECT_NONE) {
        emit(g, "SUSPECT_CLR", "operator pin ack");
        g->suspect = SG_SUSPECT_NONE;
        g->last_level = -1;          /* 다음 읽기를 새 기준으로 */
        g->freeze_has = 0;
        g->motor_last_has = 0;
    }
}

static int iabs(int v) { return v < 0 ? -v : v; }

/* 중앙값: 최근 n 개 중 가운데 (Python: sorted(buf)[len(buf)//2]) */
static double median_of(const double *buf, int n) {
    double t[SG_MEDIAN_MAX];
    int i, j;
    for (i = 0; i < n; i++) t[i] = buf[i];
    for (i = 1; i < n; i++) {
        double v = t[i];
        j = i - 1;
        while (j >= 0 && t[j] > v) { t[j + 1] = t[j]; j--; }
        t[j + 1] = v;
    }
    return t[n / 2];
}

/* 모터 온도 위조 검사와 과열 인터락. 수위 센서가 죽어도 계속 돈다 (Python: Process._motor) */
static void motor_update(sg_t *g, double motor_c) {
    const sg_config_t *c = &g->c;
    char d[SG_DETAIL_MAX];
    if (c->sensor_latch) {
        if (motor_c < c->motor_min_c || motor_c > c->motor_max_c) {
            snprintf(d, sizeof d, "motor %.0fC out of range", motor_c);
            set_suspect(g, SG_SUSPECT_MOTOR, d);
        } else if (g->interlock && g->motor_last_has && g->motor_last - motor_c >= c->motor_drop_c) {
            snprintf(d, sizeof d, "motor %.0f->%.0fC impossible", g->motor_last, motor_c);
            set_suspect(g, SG_SUSPECT_MOTOR, d);
        }
    }
    g->motor_last_has = 1;
    g->motor_last = motor_c;

    if (!g->interlock && motor_c >= c->motor_hot_c) {
        g->interlock = 1;
        snprintf(d, sizeof d, "motor %.0fC pump forced off", motor_c);
        emit(g, "INTERLOCK", d);
    } else if (g->interlock && motor_c <= c->motor_reset_c) {
        g->interlock = 0;
        snprintf(d, sizeof d, "motor %.0fC pump allowed", motor_c);
        emit(g, "INTERLOCK", d);
    }
}

void sg_step(sg_t *g, int64_t now_ms, double dist_cm, double motor_c) {
    const sg_config_t *c = &g->c;
    char d[SG_DETAIL_MAX];
    int level;
    int forced_off;

    if (dist_cm < 0 || !isfinite(dist_cm)) {             /* 센서 무응답. NaN · 무한대도 무응답으로 본다 (Python 은 int(nan) 에서 예외로 죽는다) */
        if (!g->sensor_err) emit(g, "SENSOR_ERR", "level sensor no echo");
        g->sensor_err = 1;
        motor_update(g, motor_c);                        /* 모터 검사 · 인터락은 수위와 상관없이 계속 (12-13) */
        g->valve_cmd = g->valve_open;                    /* 밸브는 마지막 상태 유지 - 유입이 멈추니 넘치지 않고, 모른 채 열면 탱크를 비울 수 있다 */
        g->pump_cmd = 0;                                 /* 수위를 모르면 펌프를 끈다 (넘침 방지) */
        return;
    }
    g->sensor_err = 0;
    if (c->level_median_n > 1) {
        if (g->dist_n == c->level_median_n) {            /* 가장 오래된 값을 밀어낸다 */
            int i;
            for (i = 1; i < g->dist_n; i++) g->dist_buf[i - 1] = g->dist_buf[i];
            g->dist_n--;
        }
        g->dist_buf[g->dist_n++] = dist_cm;
        dist_cm = median_of(g->dist_buf, g->dist_n);
    }
    if (dist_cm >= (double)c->tank_cm + 1.0) level = 0;  /* 탱크 깊이를 넘는 거리: 정수 변환 전에 막는다 (오버플로 방지). Python 은 max(0, ...) 로 0 이 된다 */
    else level = c->tank_cm - (int)dist_cm;              /* Python: int(dist) 는 0 쪽으로 자른다 - C 캐스트도 같다 */
    if (level > c->tank_cm) level = c->tank_cm;
    if (level < 0) level = 0;
    g->level_now = level;

    /* 수위 변화 속도 */
    if (g->last_level >= 0 && now_ms > g->last_level_at) {
        int64_t dt = now_ms - g->last_level_at;
        int64_t rate;
        if (dt < c->jump_rate_window_ms) dt = c->jump_rate_window_ms;                 /* 짧은 간격도 창으로 나눈다 (Python: max(dt, win)) */
        rate = ((int64_t)iabs(level - g->last_level) * 1000) / dt;             /* 양수끼리라 // 와 같다 */
        if (rate > c->jump_cm_per_s) {
            if (c->sensor_latch && iabs(level - g->last_level) >= c->jump_latch_cm) {
                snprintf(d, sizeof d, "level %d->%dcm impossible", g->last_level, level);
                set_suspect(g, SG_SUSPECT_LEVEL, d);
            }
            if (!g->jump_active) {
                snprintf(d, sizeof d, "%d->%dcm %dcm/s", g->last_level, level, (int)rate);
                emit(g, "LEVEL_JUMP", d);
                g->jump_active = 1;
                g->jump_start = now_ms;
                g->jump_count = 0;
                g->jump_max = 0;
            } else {
                g->jump_count++;
                if ((int)rate > g->jump_max) g->jump_max = (int)rate;
            }
        }
    }
    if (g->jump_active && now_ms - g->jump_start >= c->jump_window_ms) {
        if (g->jump_count > 0) {
            snprintf(d, sizeof d, "+%d in 10s max %dcm/s", g->jump_count, g->jump_max);
            emit(g, "LEVEL_JUMP", d);
        }
        g->jump_active = 0;
    }
    if (g->last_level < 0 || now_ms < g->last_level_at || now_ms - g->last_level_at >= c->jump_rate_window_ms) {
        g->last_level = level;                           /* 기준값은 창이 지났을 때만 바꾼다 */
        g->last_level_at = now_ms;
    }

    /* 수위 고정 (펌프만 켜져 물이 들어오는데 수위가 안 오른다) */
    if (c->level_freeze_ms && g->pump_on && !g->valve_open && !g->interlock) {
        if (!g->freeze_has || level > g->freeze_ref) {
            g->freeze_has = 1;
            g->freeze_ref = level;
            g->freeze_since = now_ms;
        } else if (now_ms - g->freeze_since >= c->level_freeze_ms) {
            snprintf(d, sizeof d, "level frozen %dcm while pumping", level);
            set_suspect(g, SG_SUSPECT_FREEZE, d);
        }
    } else {
        g->freeze_has = 0;
    }

    /* 자동 제어 (히스테리시스) */
    if (level >= c->level_high && (!g->valve_open || g->pump_on)) {
        g->valve_open = 1;
        g->pump_on = 0;
        snprintf(d, sizeof d, "L%d valve open pump off", level);
        emit(g, "CONTROL", d);
    } else if (level <= c->level_low && (g->valve_open || !g->pump_on)) {
        g->valve_open = 0;
        g->pump_on = 1;
        snprintf(d, sizeof d, "L%d valve shut pump on", level);
        emit(g, "CONTROL", d);
    }

    /* 모터 온도 센서 위조 · 고장 + 인터락 */
    motor_update(g, motor_c);

    g->valve_cmd = g->valve_open;
    forced_off = g->interlock || g->suspect != SG_SUSPECT_NONE || level >= c->level_hh;
    g->pump_cmd = (g->pump_on && !forced_off) ? 1 : 0;      /* 펌프 보호 가드는 이 모듈 밖 (기본 꺼짐) */
}
