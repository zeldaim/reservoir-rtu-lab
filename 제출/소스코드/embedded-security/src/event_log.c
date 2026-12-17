#include "event_log.h"

#include <string.h>

static void copy_trunc(char *dst, size_t cap, const char *src) {
    size_t n;
    if (!src) src = "";
    n = strlen(src);
    if (n >= cap) n = cap - 1;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

void evlog_init(evlog_t *l) { memset(l, 0, sizeof *l); }

void evlog_add(evlog_t *l, int64_t t_ms, const char *type, const char *detail) {
    evlog_entry_t *e = &l->e[l->head];
    e->t_ms = t_ms;
    copy_trunc(e->type, EVLOG_TYPE_MAX, type);
    copy_trunc(e->detail, ECU_DETAIL_MAX, detail);
    l->head = (l->head + 1u) % EVLOG_CAP;
    if (l->count < EVLOG_CAP) l->count++; else l->dropped++;
}

size_t evlog_count(const evlog_t *l) { return l->count; }

const evlog_entry_t *evlog_get(const evlog_t *l, size_t i) {
    size_t start;
    if (i >= l->count) return NULL;
    start = (l->head + EVLOG_CAP - l->count) % EVLOG_CAP;
    return &l->e[(start + i) % EVLOG_CAP];
}
