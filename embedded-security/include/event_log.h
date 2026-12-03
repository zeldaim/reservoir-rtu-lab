/* event_log.h - 고정 크기 사건 기록 링 버퍼 (동적 할당 없음). 가득 차면 가장 오래된 것부터 덮어쓴다. */
#ifndef EVENT_LOG_H
#define EVENT_LOG_H

#include <stddef.h>
#include <stdint.h>

#include "safety_types.h"

#ifdef __cplusplus
extern "C" {
#endif

#define EVLOG_CAP 50u
#define EVLOG_TYPE_MAX 16u

typedef struct {
    int64_t t_ms;
    char type[EVLOG_TYPE_MAX];
    char detail[ECU_DETAIL_MAX];
} evlog_entry_t;

typedef struct {
    evlog_entry_t e[EVLOG_CAP];
    size_t head;       /* 다음에 쓸 자리 */
    size_t count;      /* 들어 있는 개수 (<= EVLOG_CAP) */
    uint32_t dropped;  /* 덮어써서 잃은 개수 */
} evlog_t;

void evlog_init(evlog_t *l);
void evlog_add(evlog_t *l, int64_t t_ms, const char *type, const char *detail);   /* 긴 문자열은 잘라 넣는다 */
size_t evlog_count(const evlog_t *l);
/* i = 0 이 가장 오래된 항목. 범위 밖이면 NULL */
const evlog_entry_t *evlog_get(const evlog_t *l, size_t i);

#ifdef __cplusplus
}
#endif
#endif
