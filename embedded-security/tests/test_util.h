/* 아주 작은 시험 틀: CHECK 가 실패하면 줄 번호를 찍고 종료 코드 1. */
#ifndef TEST_UTIL_H
#define TEST_UTIL_H
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;
static int g_failed = 0;

#define CHECK(cond)                                                                    \
    do {                                                                               \
        g_checks++;                                                                    \
        if (!(cond)) {                                                                 \
            g_failed++;                                                                \
            printf("  FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                   \
        }                                                                              \
    } while (0)

#define TEST_DONE(name)                                                                \
    do {                                                                               \
        printf("%s: %d checks, %d failed\n", name, g_checks, g_failed);                \
        return g_failed ? 1 : 0;                                                       \
    } while (0)

static inline int hex2bin(const char *s, unsigned char *out, size_t cap) {
    size_t n = 0;
    while (s[0] && s[1]) {
        unsigned v;
        if (n >= cap || sscanf(s, "%2x", &v) != 1) return -1;
        out[n++] = (unsigned char)v;
        s += 2;
    }
    return (int)n;
}

static inline void bin2hex(const unsigned char *p, size_t n, char *out) {
    size_t i;
    for (i = 0; i < n; i++) sprintf(out + 2 * i, "%02x", p[i]);
    out[2 * n] = '\0';
}
#endif
