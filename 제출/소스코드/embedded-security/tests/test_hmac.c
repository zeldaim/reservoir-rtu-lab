/* SHA-256 (NIST) · HMAC-SHA256 (RFC 4231) 알려진 답 시험 - 기대값은 표준 문서의 값이다 (이 코드에서 계산한 값이 아니다). */
#include "sha256_hmac.h"
#include "test_util.h"

static void sha_hex(const unsigned char *d, size_t n, char *out) {
    sha256_ctx c;
    unsigned char h[32];
    sha256_init(&c);
    sha256_update(&c, d, n);
    sha256_final(&c, h);
    bin2hex(h, 32, out);
}

static void hmac_hex(const unsigned char *key, size_t kl, const unsigned char *msg, size_t ml, char *out) {
    hmac_sha256_ctx c;
    unsigned char h[32];
    hmac_sha256_init(&c, key, kl);
    hmac_sha256_update(&c, msg, ml);
    hmac_sha256_final(&c, h);
    bin2hex(h, 32, out);
}

int main(void) {
    char out[65];
    unsigned char key[200], msg[300];
    int kl, ml;
    size_t i;

    /* SHA-256: NIST FIPS 180-4 예제 */
    sha_hex((const unsigned char *)"", 0, out);
    CHECK(strcmp(out, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") == 0);
    sha_hex((const unsigned char *)"abc", 3, out);
    CHECK(strcmp(out, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0);
    sha_hex((const unsigned char *)"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 56, out);   /* 두 블록에 걸침 */
    CHECK(strcmp(out, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1") == 0);
    {   /* 백만 개의 'a' - 스트리밍 업데이트 */
        sha256_ctx c;
        unsigned char h[32], a[1000];
        memset(a, 'a', sizeof a);
        sha256_init(&c);
        for (i = 0; i < 1000; i++) sha256_update(&c, a, sizeof a);
        sha256_final(&c, h);
        bin2hex(h, 32, out);
        CHECK(strcmp(out, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0") == 0);
    }
    {   /* 조각 크기와 상관없이 같은 해시 (경계: 1바이트씩 · 63 · 64 · 65) */
        const char *m = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
        size_t split[] = {1, 63, 64, 65};
        size_t s;
        for (s = 0; s < 4; s++) {
            sha256_ctx c;
            unsigned char h[32];
            size_t off = 0, len = 56;
            sha256_init(&c);
            while (off < len) {
                size_t n = split[s] < len - off ? split[s] : len - off;
                sha256_update(&c, (const unsigned char *)m + off, n);
                off += n;
            }
            sha256_final(&c, h);
            bin2hex(h, 32, out);
            CHECK(strcmp(out, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1") == 0);
        }
    }

    /* HMAC-SHA256: RFC 4231 시험 사례 1 */
    kl = hex2bin("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b", key, sizeof key);
    hmac_hex(key, (size_t)kl, (const unsigned char *)"Hi There", 8, out);
    CHECK(strcmp(out, "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7") == 0);
    /* 사례 2: 키 "Jefe" */
    hmac_hex((const unsigned char *)"Jefe", 4, (const unsigned char *)"what do ya want for nothing?", 28, out);
    CHECK(strcmp(out, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843") == 0);
    /* 사례 3: 키 aa*20, 데이터 dd*50 */
    memset(key, 0xaa, 20);
    memset(msg, 0xdd, 50);
    hmac_hex(key, 20, msg, 50, out);
    CHECK(strcmp(out, "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe") == 0);
    /* 사례 4 */
    kl = hex2bin("0102030405060708090a0b0c0d0e0f10111213141516171819", key, sizeof key);
    memset(msg, 0xcd, 50);
    hmac_hex(key, (size_t)kl, msg, 50, out);
    CHECK(strcmp(out, "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b") == 0);
    /* 사례 6: 키가 블록(64B)보다 길다 (131 바이트 aa) */
    memset(key, 0xaa, 131);
    hmac_hex(key, 131, (const unsigned char *)"Test Using Larger Than Block-Size Key - Hash Key First", 54, out);
    CHECK(strcmp(out, "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54") == 0);
    /* 사례 7: 긴 키 + 긴 데이터 */
    memset(key, 0xaa, 131);
    ml = (int)strlen("This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.");
    memcpy(msg, "This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.", (size_t)ml);
    hmac_hex(key, 131, msg, (size_t)ml, out);
    CHECK(strcmp(out, "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2") == 0);
    /* 경계: 키 정확히 64B 와 65B 는 서로 다른 경로(그대로 / 해시)를 타지만 둘 다 동작해야 한다 */
    memset(key, 0x42, 65);
    hmac_hex(key, 64, (const unsigned char *)"x", 1, out);
    {
        char out2[65];
        hmac_hex(key, 65, (const unsigned char *)"x", 1, out2);
        CHECK(strcmp(out, out2) != 0);
    }
    /* 빈 키 · 빈 메시지도 죽지 않는다 */
    hmac_hex(NULL, 0, NULL, 0, out);
    CHECK(strlen(out) == 64);

    CHECK(ct_equal((const unsigned char *)"abcd", (const unsigned char *)"abcd", 4) == 1);
    CHECK(ct_equal((const unsigned char *)"abcd", (const unsigned char *)"abce", 4) == 0);
    CHECK(ct_equal((const unsigned char *)"abcd", (const unsigned char *)"xbcd", 4) == 0);
    CHECK(ct_equal(NULL, NULL, 0) == 1);
    TEST_DONE("test_hmac");
}
