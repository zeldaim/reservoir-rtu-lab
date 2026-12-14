#include "ecu_safety.h"

#include <stdio.h>
#include <string.h>

static const char *const R_NAME[ECU_R_COUNT] = {"ESTOP", "LEVEL_HH", "OVERCURRENT", "OVERPRESSURE", "SENSOR_INVALID", "SENSOR_STALE", "WATCHDOG"};

void ecu_limits_default(ecu_limits_t *lim) {
    lim->level_hh_m = 4.8;
    lim->pressure_max_bar = 6.0;
    lim->current_max_a = 14.3;
    lim->level_range[0] = 0.0;
    lim->level_range[1] = 6.0;
    lim->pressure_range[0] = 0.0;
    lim->pressure_range[1] = 10.0;
    lim->current_range[0] = 0.0;
    lim->current_range[1] = 40.0;
    lim->level_rate_max_m_s = 0.05;
    lim->level_rate_window_ms = 1000;
    lim->stale_ms = 1000;
    lim->watchdog_ms = 3000;
}

void ecu_safety_init(ecu_safety_t *s, const ecu_limits_t *lim, ecu_report_fn report, void *report_ctx) {
    memset(s, 0, sizeof *s);
    if (lim) s->lim = *lim; else ecu_limits_default(&s->lim);
    s->report = report;
    s->report_ctx = report_ctx;
}

/* dst(cap) 끝에 src 를 붙인다. 넘치면 cap-1 자에서 자른다 (Python: [:31]). 경계를 직접 지켜서 잘림이 코드에 드러난다. */
static void append_trunc(char *dst, size_t cap, size_t *n, const char *src) {
    while (*src && *n + 1 < cap) dst[(*n)++] = *src++;
    dst[*n] = '\0';
}

static void trip_report(ecu_safety_t *s, uint32_t bit, const char *detail) {
    char out[ECU_DETAIL_MAX];
    size_t n = 0;
    unsigned i;
    const char *name = "?";
    for (i = 0; i < ECU_R_COUNT; i++) if (bit == (1u << i)) name = R_NAME[i];
    out[0] = '\0';
    append_trunc(out, sizeof out, &n, name);
    append_trunc(out, sizeof out, &n, " ");
    append_trunc(out, sizeof out, &n, detail);
    if (s->report) s->report(s->report_ctx, "SAFETY_TRIP", out);
}

static void latch(ecu_safety_t *s, uint32_t bit, const char *detail) {
    if (!(s->latched & bit)) {
        s->latched |= bit;
        s->trips++;
        trip_report(s, bit, detail);
    }
}

void ecu_safety_command_ok(ecu_safety_t *s, int64_t now_ms) { s->last_cmd_ms = now_ms; }

void ecu_safety_estop(ecu_safety_t *s) {
    s->estop_pressed = 1;
    latch(s, ECU_R_ESTOP, "button");
}

void ecu_safety_release_estop(ecu_safety_t *s) { s->estop_pressed = 0; }

static int hazard_now(const ecu_safety_t *s) {
    return (s->hz_has[0] && s->hz[0] >= s->lim.level_hh_m) || (s->hz_has[1] && s->hz[1] > s->lim.pressure_max_bar) ||
           (s->hz_has[2] && s->hz[2] > s->lim.current_max_a);
}

int ecu_safety_reset(ecu_safety_t *s) {
    if (s->estop_pressed || hazard_now(s)) return 0;
    s->latched = 0;
    return 1;
}

void ecu_safety_feed(ecu_safety_t *s, int64_t now_ms, int has_level, double level_m, int has_pressure, double pressure_bar, int has_amps, double amps) {
    const ecu_limits_t *l = &s->lim;
    char d[32];
    if (has_level) {
        int bad;
        s->seen_has[0] = 1;
        s->seen_t[0] = now_ms;
        bad = !(l->level_range[0] <= level_m && level_m <= l->level_range[1]);
        if (s->has_level_prev && now_ms > s->level_prev_t) {
            int64_t dt = now_ms - s->level_prev_t;
            double rate = (level_m - s->level_prev) < 0 ? -(level_m - s->level_prev) : (level_m - s->level_prev);
            if (dt < l->level_rate_window_ms) dt = l->level_rate_window_ms;      /* 짧은 간격은 window 로 나눈다 */
            rate = rate / ((double)dt / 1000.0);
            bad = bad || (rate > l->level_rate_max_m_s);
        }
        if (!s->has_level_prev || now_ms < s->level_prev_t || now_ms - s->level_prev_t >= l->level_rate_window_ms) {
            s->has_level_prev = 1;
            s->level_prev = level_m;
            s->level_prev_t = now_ms;
        }
        s->invalid_level = bad;
        s->hz_has[0] = 1;
        s->hz[0] = level_m;
        if (!bad && level_m >= l->level_hh_m) {
            snprintf(d, sizeof d, "%.2fm", level_m);
            latch(s, ECU_R_LEVEL_HH, d);
        }
    }
    if (has_pressure) {
        s->hz_has[1] = 1;
        s->hz[1] = pressure_bar;
        if (!(l->pressure_range[0] <= pressure_bar && pressure_bar <= l->pressure_range[1])) {
            s->invalid_press = 1;
        } else {
            s->invalid_press = 0;
            if (pressure_bar > l->pressure_max_bar) {
                snprintf(d, sizeof d, "%.1fbar", pressure_bar);
                latch(s, ECU_R_OVERPRESSURE, d);
            }
        }
    }
    if (has_amps) {
        s->seen_has[1] = 1;
        s->seen_t[1] = now_ms;
        s->hz_has[2] = 1;
        s->hz[2] = amps;
        if (amps > l->current_max_a && l->current_range[0] <= amps && amps <= l->current_range[1]) {
            snprintf(d, sizeof d, "%.1fA", amps);
            latch(s, ECU_R_OVERCURRENT, d);
        }
    }
}

static void soft_on(ecu_safety_t *s, uint32_t *active, uint32_t bit, int on, const char *detail) {
    if (on && !(s->soft & bit)) {
        s->trips++;
        trip_report(s, bit, detail);
    }
    if (on) *active |= bit;
}

void ecu_safety_evaluate(ecu_safety_t *s, int64_t now_ms, ecu_verdict_t *out) {
    const ecu_limits_t *l = &s->lim;
    uint32_t active = 0;
    int stale = 0;
    int i;
    soft_on(s, &active, ECU_R_WATCHDOG, (now_ms - s->last_cmd_ms) > l->watchdog_ms, "no cmd");
    for (i = 0; i < 2; i++) {
        if (!s->seen_has[i] || (now_ms - s->seen_t[i]) > l->stale_ms) stale = 1;
    }
    soft_on(s, &active, ECU_R_SENSOR_STALE, stale && now_ms > l->stale_ms, "no frames");
    soft_on(s, &active, ECU_R_SENSOR_INVALID, s->invalid_level || s->invalid_press, "range/rate");
    s->soft = active;
    out->reasons = s->latched | active;
    out->pump_allowed = out->reasons == 0;
    out->valve_allowed = !(s->latched & ECU_R_ESTOP);
}

int ecu_reasons_to_string(uint32_t reasons, char *buf, size_t cap) {
    size_t n = 0;
    unsigned i;
    if (!buf || cap == 0) return ECU_ERR_ARG;
    buf[0] = '\0';
    if (reasons == 0) {
        if (cap < 2) return ECU_ERR_BUF;
        buf[0] = '-';
        buf[1] = '\0';
        return ECU_OK;
    }
    for (i = 0; i < ECU_R_COUNT; i++) {
        if (reasons & (1u << i)) {
            size_t len = strlen(R_NAME[i]);
            size_t need = len + (n ? 1u : 0u) + 1u;
            if (n + need > cap) { buf[0] = '\0'; return ECU_ERR_BUF; }
            if (n) buf[n++] = ',';
            memcpy(buf + n, R_NAME[i], len);
            n += len;
            buf[n] = '\0';
        }
    }
    return ECU_OK;
}
