#include <math.h>

#include "sensor_guard.h"
#include "test_util.h"

typedef struct { int n; char type[16][20]; } ev_t;

static void ev(void *ctx, const char *type, const char *detail) {
    ev_t *e = (ev_t *)ctx;
    (void)detail;
    if (e->n < 16) snprintf(e->type[e->n], sizeof e->type[0], "%s", type);
    e->n++;
}

static int has(const ev_t *e, const char *t) {
    int i;
    for (i = 0; i < e->n && i < 16; i++) if (strcmp(e->type[i], t) == 0) return 1;
    return 0;
}

int main(void) {
    sg_t g;
    sg_config_t c;
    ev_t e;
    int64_t t;
    int i;

    /* 설정 검증 */
    sg_config_default(&c);
    c.level_median_n = 0;
    CHECK(sg_init(&g, &c, NULL, NULL) == ECU_ERR_ARG);
    c.level_median_n = SG_MEDIAN_MAX + 1;
    CHECK(sg_init(&g, &c, NULL, NULL) == ECU_ERR_ARG);
    sg_config_default(&c);
    c.tank_cm = 0;
    CHECK(sg_init(&g, &c, NULL, NULL) == ECU_ERR_ARG);
    CHECK(sg_init(NULL, NULL, NULL, NULL) == ECU_ERR_ARG);

    /* 정상: 수위 120cm 에서 시작해 이벤트 없이 안정 */
    memset(&e, 0, sizeof e);
    sg_config_default(&c);
    CHECK(sg_init(&g, &c, ev, &e) == ECU_OK);
    for (t = 0, i = 0; i < 20; i++, t += 200) sg_step(&g, t, 80.0, 30.0);       /* 거리 80 -> 수위 120 */
    CHECK(g.level_now == 120 && g.suspect == SG_SUSPECT_NONE && !g.interlock && g.pump_cmd == 0 && e.n == 0);

    /* 수위 급변: 120 -> 10 (110cm 가 0.2초에) -> 위조 의심 래치, 펌프 꺼짐 */
    sg_step(&g, t, 190.0, 30.0);
    t += 200;
    CHECK(g.suspect == SG_SUSPECT_LEVEL && has(&e, "SENSOR_SUSPECT") && has(&e, "LEVEL_JUMP"));
    CHECK(g.pump_cmd == 0);                                                   /* 수위가 낮아 제어는 펌프를 켜고 싶지만 위조 의심이라 끈다 */
    CHECK(g.pump_on == 1);
    /* 운전원 확인 전에는 계속 꺼져 있다 */
    for (i = 0; i < 5; i++, t += 200) sg_step(&g, t, 190.0, 30.0);
    CHECK(g.pump_cmd == 0 && g.suspect == SG_SUSPECT_LEVEL);
    sg_operator_ack(&g);
    sg_step(&g, t, 190.0, 30.0);
    t += 200;
    CHECK(g.suspect == SG_SUSPECT_NONE && g.pump_cmd == 1);                   /* 확인 뒤 같은 값이 곧바로 다시 걸리지 않는다 */

    /* 래치 한계: 급하지만 100cm 미만이면 기록만 하고 래치하지 않는다 */
    memset(&e, 0, sizeof e);
    sg_config_default(&c);
    sg_init(&g, &c, ev, &e);
    sg_step(&g, 0, 100.0, 30.0);
    sg_step(&g, 200, 20.0, 30.0);        /* 80cm 변화 = 400cm/s */
    CHECK(g.suspect == SG_SUSPECT_NONE && has(&e, "LEVEL_JUMP") && !has(&e, "SENSOR_SUSPECT"));
    /* 정확히 100cm 는 래치 (경계) */
    sg_init(&g, &c, ev, &e);
    sg_step(&g, 0, 150.0, 30.0);
    sg_step(&g, 200, 50.0, 30.0);
    CHECK(g.suspect == SG_SUSPECT_LEVEL);

    /* 센서 무응답 · NaN · 무한대 · 깊이 넘는 거리 */
    memset(&e, 0, sizeof e);
    sg_init(&g, &c, ev, &e);
    sg_step(&g, 0, -1.0, 30.0);
    CHECK(g.sensor_err && g.pump_cmd == 0 && has(&e, "SENSOR_ERR") && e.n == 1);
    sg_step(&g, 200, -1.0, 30.0);
    CHECK(e.n == 1);                                                          /* 들어갈 때 한 번만 */
    sg_step(&g, 400, (double)NAN, 30.0);
    CHECK(g.sensor_err);
    sg_step(&g, 600, (double)INFINITY, 30.0);                                      /* +inf */
    CHECK(g.sensor_err);
    sg_step(&g, 800, 1e30, 30.0);                                              /* 매우 큰 거리: 수위 0 으로 (정수 오버플로 없이) */
    CHECK(!g.sensor_err && g.level_now == 0);
    sg_step(&g, 1000, 200.9, 30.0);
    CHECK(g.level_now == 0);

    /* 모터 인터락: 70 이상이면 펌프 정지, 60 이하로 식어야 해제 (히스테리시스) */
    memset(&e, 0, sizeof e);
    sg_init(&g, &c, ev, &e);
    sg_step(&g, 0, 190.0, 30.0);                                               /* 수위 10: 펌프 켜고 싶음 */
    CHECK(g.pump_cmd == 1);
    sg_step(&g, 200, 190.0, 70.0);
    CHECK(g.interlock && g.pump_cmd == 0 && has(&e, "INTERLOCK"));
    sg_step(&g, 400, 190.0, 65.0);
    CHECK(g.interlock && g.pump_cmd == 0);
    sg_step(&g, 600, 190.0, 60.0);
    CHECK(!g.interlock && g.pump_cmd == 1);

    /* 모터 센서 위조: 범위 밖, 인터락 중 급냉 */
    sg_init(&g, &c, ev, &e);
    sg_step(&g, 0, 100.0, 200.0);
    CHECK(g.suspect == SG_SUSPECT_MOTOR);
    sg_init(&g, &c, ev, &e);
    sg_step(&g, 0, 100.0, 90.0);
    sg_step(&g, 200, 100.0, 49.0);                                             /* 41 도 떨어짐 (>= 40) */
    CHECK(g.suspect == SG_SUSPECT_MOTOR);
    sg_init(&g, &c, ev, &e);
    sg_step(&g, 0, 100.0, 90.0);
    sg_step(&g, 200, 100.0, 51.0);                                             /* 39 도 - 래치 아님 */
    CHECK(g.suspect == SG_SUSPECT_NONE);

    /* 방어를 끄면(sensor_latch = 0) 래치하지 않는다 */
    c.sensor_latch = 0;
    sg_init(&g, &c, ev, &e);
    sg_step(&g, 0, 190.0, 30.0);
    sg_step(&g, 200, 10.0, 200.0);
    CHECK(g.suspect == SG_SUSPECT_NONE);
    sg_config_default(&c);

    /* 넘침(HH 190): 제어와 상관없이 펌프 강제 정지 */
    sg_init(&g, &c, ev, &e);
    for (t = 0, i = 0; i < 4; i++, t += 200) sg_step(&g, t, 60.0 - 5.0 * i, 30.0);
    sg_step(&g, t, 5.0, 30.0);                                                 /* 수위 195 (급변 래치도 걸림) */
    CHECK(g.pump_cmd == 0);

    /* 수위 고정(freeze): 펌프가 켜져 있는데 수위가 안 오르면 의심 */
    c.level_freeze_ms = 2000;
    sg_init(&g, &c, ev, &e);
    sg_step(&g, 0, 190.0, 30.0);                                               /* 수위 10 -> 펌프 on */
    for (t = 200, i = 0; i < 12 && g.suspect == SG_SUSPECT_NONE; i++, t += 200) sg_step(&g, t, 190.0, 30.0);
    CHECK(g.suspect == SG_SUSPECT_FREEZE);
    sg_config_default(&c);

    /* 중앙값 필터: 튀는 값 한 개를 지운다 */
    c.level_median_n = 3;
    sg_init(&g, &c, ev, &e);
    sg_step(&g, 0, 100.0, 30.0);
    sg_step(&g, 200, 100.0, 30.0);
    sg_step(&g, 400, 0.0, 30.0);                                               /* 튀는 에코 */
    CHECK(g.level_now == 100 && g.suspect == SG_SUSPECT_NONE);

    TEST_DONE("test_sensor_guard");
}
