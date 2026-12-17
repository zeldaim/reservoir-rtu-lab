/* sha256_hmac.h - SHA-256 · HMAC-SHA256 (RFC 6234 / RFC 2104). 동적 할당 없음, 시험은 NIST · RFC 4231 알려진 답으로. */
#ifndef SHA256_HMAC_H
#define SHA256_HMAC_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint32_t h[8];
    uint8_t buf[64];
    uint64_t total;   /* 지금까지 넣은 바이트 수 */
    size_t fill;      /* buf 에 차 있는 바이트 수 */
} sha256_ctx;

void sha256_init(sha256_ctx *c);
void sha256_update(sha256_ctx *c, const uint8_t *data, size_t len);
void sha256_final(sha256_ctx *c, uint8_t out[32]);

typedef struct {
    sha256_ctx inner;
    uint8_t opad[64];
} hmac_sha256_ctx;

/* key_len 은 아무 길이나 된다 (64 초과면 해시로 줄인다) */
void hmac_sha256_init(hmac_sha256_ctx *c, const uint8_t *key, size_t key_len);
void hmac_sha256_update(hmac_sha256_ctx *c, const uint8_t *data, size_t len);
void hmac_sha256_final(hmac_sha256_ctx *c, uint8_t out[32]);

/* 상수 시간 비교: 같으면 1, 다르면 0 (길이가 다르면 0) */
int ct_equal(const uint8_t *a, const uint8_t *b, size_t len);

#ifdef __cplusplus
}
#endif
#endif
