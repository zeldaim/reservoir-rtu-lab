#include <math.h>

#include "ecu_safety.h"
#include "test_util.h"

typedef struct { int n; char kind[8][24]; char detail[8][40]; } rec_t;

static void rep(void *ctx, const char *kind, const char *detail) {
    rec_t *r = (rec_t *)ctx;
    if (r->n < 8) {
        snprintf(r->kind[r->n], sizeof r->kind[0], "%s", kind);
        snprintf(r->detail[r->n], sizeof r->detail[0], "%s", detail);
    }
    r->n++;
}

static void healthy(ecu_safety_t *s, int64_t t, double lv, double pr, double am) {
    ecu_safety_command_ok(s, t);
    ecu_safety_feed(s, t, 1, lv, 1, pr, 0, 0);
    ecu_safety_feed(s, t, 0, 0, 0, 0, 1, am);
}

int main(void) {
    ecu_safety_t s;
    ecu_verdict_t v;
    rec_t rec;
    char buf[160];
    int64_t t;

    /* 정상 운전: 트립 없음 */
    memset(&rec, 0, sizeof rec);
    ecu_safety_init(&s, NULL, rep, &rec);
    for (t = 0; t < 5000; t += 100) healthy(&s, t, 3.6, 3.2, 10.0);
    ecu_safety_evaluate(&s, 5000, &v);
    CHECK(v.pump_allowed && v.valve_allowed && v.reasons == 0 && s.trips == 0 && rec.n == 0);

    /* 과전류: 래치 · 한 번만 보고 · 위험이 사라져도 유지 · 리셋 후 해제 */
    healthy(&s, 5100, 3.6, 3.2, 20.0);
    ecu_safety_evaluate(&s, 5100, &v);
    CHECK(!v.pump_allowed && (v.reasons & ECU_R_OVERCURRENT));
    CHECK(rec.n == 1 && strcmp(rec.kind[0], "SAFETY_TRIP") == 0 && strcmp(rec.detail[0], "OVERCURRENT 20.0A") == 0);
    healthy(&s, 5200, 3.6, 3.2, 20.0);
    CHECK(ecu_safety_reset(&s) == 0);                                  /* 위험이 남아 있으면 리셋 거부 */
    for (t = 5300; t < 7300; t += 100) healthy(&s, t, 3.6, 3.2, 10.0);
    ecu_safety_evaluate(&s, 7300, &v);
    CHECK(!v.pump_allowed && (v.reasons & ECU_R_OVERCURRENT));          /* 래치는 남는다 */
    CHECK(rec.n == 1);                                                  /* 같은 래치를 다시 보고하지 않는다 */
    CHECK(ecu_safety_reset(&s) == 1);
    ecu_safety_evaluate(&s, 7300, &v);
    CHECK(v.pump_allowed);

    /* 경계값: 14.3 은 트립 아님(>), 14.4 는 트립 */
    ecu_safety_init(&s, NULL, NULL, NULL);
    healthy(&s, 0, 3.6, 3.2, 14.3);
    CHECK(s.latched == 0);
    healthy(&s, 100, 3.6, 3.2, 14.4);
    CHECK(s.latched & ECU_R_OVERCURRENT);

    /* 과압 6.0 은 정상, 6.1 은 트립 */
    ecu_safety_init(&s, NULL, NULL, NULL);
    healthy(&s, 0, 3.6, 6.0, 10.0);
    CHECK(s.latched == 0);
    healthy(&s, 100, 3.6, 6.1, 10.0);
    CHECK(s.latched & ECU_R_OVERPRESSURE);

    /* 고수위(HH): 천천히 올라가야 트립 (한 번에 뛰면 변화율 검사에 먼저 걸려 SENSOR_INVALID) */
    ecu_safety_init(&s, NULL, NULL, NULL);
    {
        int k;
        for (k = 0; k <= 299; k++) healthy(&s, (int64_t)k * 100, 3.6 + 0.004 * k, 3.2, 10.0);     /* 3.6 -> 4.796 m, 초당 0.04 m (한계 0.05 아래) */
        CHECK(s.latched == 0);
        healthy(&s, 30000, 3.6 + 0.004 * 300, 3.2, 10.0);                                          /* 4.8 부근 (부동소수 오차 때문에 한 걸음 더) */
        healthy(&s, 30100, 3.6 + 0.004 * 301, 3.2, 10.0);
        CHECK(s.latched & ECU_R_LEVEL_HH);
    }
    ecu_safety_init(&s, NULL, NULL, NULL);
    healthy(&s, 0, 3.6, 3.2, 10.0);
    healthy(&s, 100, 4.9, 3.2, 10.0);                                    /* 1.3 m 가 0.1 초에 - 불가능 */
    ecu_safety_evaluate(&s, 100, &v);
    CHECK((v.reasons & ECU_R_SENSOR_INVALID) && !(s.latched & ECU_R_LEVEL_HH));

    /* 비상정지: 펌프 · 밸브 모두 정지, 버튼이 눌려 있는 동안은 리셋 불가 */
    ecu_safety_init(&s, NULL, NULL, NULL);
    healthy(&s, 0, 3.6, 3.2, 10.0);
    ecu_safety_estop(&s);
    ecu_safety_evaluate(&s, 100, &v);
    CHECK(!v.pump_allowed && !v.valve_allowed);
    CHECK(ecu_safety_reset(&s) == 0);
    ecu_safety_release_estop(&s);
    CHECK(ecu_safety_reset(&s) == 1);

    /* 와치독: 명령이 3 초 넘게 없으면 정지, 돌아오면 복구(비래치) */
    ecu_safety_init(&s, NULL, NULL, NULL);
    for (t = 0; t < 4000; t += 100) {
        ecu_safety_feed(&s, t, 1, 3.6, 1, 3.2, 0, 0);
        ecu_safety_feed(&s, t, 0, 0, 0, 0, 1, 10.0);
        if (t < 1000) ecu_safety_command_ok(&s, t);
    }
    ecu_safety_evaluate(&s, 4000, &v);
    CHECK(v.reasons & ECU_R_WATCHDOG);
    healthy(&s, 4100, 3.6, 3.2, 10.0);
    ecu_safety_evaluate(&s, 4100, &v);
    CHECK(v.pump_allowed);

    /* 센서 프레임이 끊김 */
    ecu_safety_init(&s, NULL, NULL, NULL);
    for (t = 0; t < 2000; t += 100) healthy(&s, t, 3.6, 3.2, 10.0);
    ecu_safety_command_ok(&s, 3500);
    ecu_safety_evaluate(&s, 3500, &v);
    CHECK(v.reasons & ECU_R_SENSOR_STALE);

    /* 범위 밖 입력 · NaN · 무한대는 모두 무효(안전 쪽). 래치는 걸리지 않는다 */
    ecu_safety_init(&s, NULL, NULL, NULL);
    healthy(&s, 0, 3.6, 3.2, 10.0);
    healthy(&s, 100, 9.0, 3.2, 10.0);
    ecu_safety_evaluate(&s, 100, &v);
    CHECK(v.reasons & ECU_R_SENSOR_INVALID);
    ecu_safety_init(&s, NULL, NULL, NULL);
    healthy(&s, 0, 3.6, 3.2, 10.0);
    ecu_safety_feed(&s, 100, 1, (double)NAN, 0, 0, 0, 0);
    ecu_safety_evaluate(&s, 100, &v);
    CHECK(v.reasons & ECU_R_SENSOR_INVALID);
    ecu_safety_init(&s, NULL, NULL, NULL);
    ecu_safety_feed(&s, 0, 0, 0, 1, (double)INFINITY, 0, 0);                 /* 압력 +inf */
    ecu_safety_evaluate(&s, 0, &v);
    CHECK(v.reasons & ECU_R_SENSOR_INVALID);

    /* 같은 밀리초에 두 프레임: 변화율 검사를 건너뛴다 (0 으로 나누지 않는다) */
    ecu_safety_init(&s, NULL, NULL, NULL);
    ecu_safety_feed(&s, 500, 1, 3.6, 0, 0, 0, 0);
    ecu_safety_feed(&s, 500, 1, 3.7, 0, 0, 0, 0);
    ecu_safety_evaluate(&s, 500, &v);
    CHECK(!(v.reasons & ECU_R_SENSOR_INVALID));

    /* 사유 문자열 */
    CHECK(ecu_reasons_to_string(0, buf, sizeof buf) == ECU_OK && strcmp(buf, "-") == 0);
    CHECK(ecu_reasons_to_string(ECU_R_WATCHDOG | ECU_R_ESTOP, buf, sizeof buf) == ECU_OK && strcmp(buf, "ESTOP,WATCHDOG") == 0);
    CHECK(ecu_reasons_to_string(0x7Fu, buf, 10) == ECU_ERR_BUF);         /* 버퍼가 작으면 잘린 채 쓰지 않고 오류 */
    CHECK(ecu_reasons_to_string(1u, NULL, 10) == ECU_ERR_ARG);
    CHECK(ecu_reasons_to_string(1u, buf, 0) == ECU_ERR_ARG);
    /* 12-13 정확한 버퍼 경계 - 자동 뮤테이션이 찾은 빈자리 (NUL 자리까지 딱 맞으면 성공, 1 작으면 오류) */
    CHECK(ecu_reasons_to_string(0, buf, 1) == ECU_ERR_BUF);
    CHECK(ecu_reasons_to_string(0, buf, 2) == ECU_OK && strcmp(buf, "-") == 0);
    CHECK(ecu_reasons_to_string(ECU_R_ESTOP, buf, 5) == ECU_ERR_BUF);
    CHECK(ecu_reasons_to_string(ECU_R_ESTOP, buf, 6) == ECU_OK && strcmp(buf, "ESTOP") == 0);
    CHECK(ecu_reasons_to_string(ECU_R_ESTOP | ECU_R_LEVEL_HH, buf, 14) == ECU_ERR_BUF);
    CHECK(ecu_reasons_to_string(ECU_R_ESTOP | ECU_R_LEVEL_HH, buf, 15) == ECU_OK && strcmp(buf, "ESTOP,LEVEL_HH") == 0);
    CHECK(ecu_reasons_to_string(1u << ECU_R_COUNT, buf, sizeof buf) == ECU_OK && buf[0] == '\0');   /* 모르는 비트는 무시 (이름 표 밖을 읽지 않는다) */

    TEST_DONE("test_ecu_safety");
}
