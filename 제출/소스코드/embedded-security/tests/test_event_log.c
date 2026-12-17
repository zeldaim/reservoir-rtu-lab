#include "event_log.h"
#include "test_util.h"

int main(void) {
    evlog_t l;
    size_t i;
    char d[40];
    evlog_init(&l);
    CHECK(evlog_count(&l) == 0 && evlog_get(&l, 0) == NULL);
    evlog_add(&l, 10, "BOOT", "hello");
    CHECK(evlog_count(&l) == 1 && strcmp(evlog_get(&l, 0)->type, "BOOT") == 0 && evlog_get(&l, 0)->t_ms == 10);
    /* 긴 문자열은 잘린다 (경계 넘어 쓰지 않는다) */
    evlog_add(&l, 11, "THIS_TYPE_NAME_IS_WAY_TOO_LONG", "0123456789012345678901234567890123456789");
    CHECK(strlen(evlog_get(&l, 1)->type) == EVLOG_TYPE_MAX - 1 && strlen(evlog_get(&l, 1)->detail) == ECU_DETAIL_MAX - 1);
    evlog_add(&l, 12, NULL, NULL);                                             /* NULL 도 죽지 않는다 */
    CHECK(strcmp(evlog_get(&l, 2)->type, "") == 0);
    /* 가득 차면 가장 오래된 것부터 덮어쓰고 센다 */
    evlog_init(&l);
    for (i = 0; i < EVLOG_CAP + 7; i++) { snprintf(d, sizeof d, "e%u", (unsigned)i); evlog_add(&l, (int64_t)i, "T", d); }
    CHECK(evlog_count(&l) == EVLOG_CAP && l.dropped == 7);
    CHECK(strcmp(evlog_get(&l, 0)->detail, "e7") == 0);                         /* 가장 오래된 것 = e7 */
    CHECK(strcmp(evlog_get(&l, EVLOG_CAP - 1)->detail, "e56") == 0);
    CHECK(evlog_get(&l, EVLOG_CAP) == NULL);
    TEST_DONE("test_event_log");
}
