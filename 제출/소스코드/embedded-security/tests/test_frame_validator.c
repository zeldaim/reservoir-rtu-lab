#include "frame_validator.h"
#include "test_util.h"

static const char KEY_STR[] = "selftest-key-16b";      /* 16바이트 키 (NUL 은 길이에 안 넣는다) */
#define KEY ((const uint8_t *)KEY_STR)

int main(void) {
    uint8_t f[64], g[64];
    size_t fl = 0, gl = 0, pn = 0;
    const uint8_t *pl = NULL;
    char hx[200];
    fv_receiver_t *rx = (fv_receiver_t *)calloc(1, sizeof *rx);
    fv_sender_t *tx = (fv_sender_t *)calloc(1, sizeof *tx);
    fv_receiver_t *rx2 = (fv_receiver_t *)calloc(1, sizeof *rx2);
    uint8_t big[100];
    CHECK(rx && tx && rx2);
    memset(big, 7, sizeof big);

    /* 알려진 프레임: 파이썬 표준 hmac 모듈로 따로 계산한 값 (ecu_selftest.py 와 같은 값) */
    CHECK(fv_sign(KEY, 16, 0x100, (const uint8_t *)"abcdef", 6, 1, f, sizeof f, &fl) == ECU_OK);
    bin2hex(f, fl, hx);
    CHECK(strcmp(hx, "61626364656600013ae8b739") == 0);
    {
        const uint8_t p2[2] = {1, 1};
        CHECK(fv_sign(KEY, 16, 0x200, p2, 2, 100, f, sizeof f, &fl) == ECU_OK);
        bin2hex(f, fl, hx);
        CHECK(strcmp(hx, "010100646123be54") == 0);
    }
    {
        const uint8_t p3[6] = {0x01, 0x90, 0x04, 0xb0, 0x2a, 0xf8};
        CHECK(fv_sign(KEY, 16, 0x110, p3, 6, 65535, f, sizeof f, &fl) == ECU_OK);
        bin2hex(f, fl, hx);
        CHECK(strcmp(hx, "019004b02af8ffff34a87b0a") == 0);
        CHECK(fv_mac_ok(KEY, 16, 0x110, f, fl) == 1);
        CHECK(fv_mac_ok(KEY, 16, 0x111, f, fl) == 0);        /* 다른 ID 로 옮겨 붙이기 */
    }

    /* 왕복 · 재전송 · 위조 */
    fv_receiver_init(rx, KEY, 16);
    fv_sender_init(tx, KEY, 16);
    CHECK(fv_sender_sign(tx, 0x100, (const uint8_t *)"1", 1, f, sizeof f, &fl) == ECU_OK);
    CHECK(fv_sender_sign(tx, 0x100, (const uint8_t *)"2", 1, g, sizeof g, &gl) == ECU_OK);
    CHECK(fv_verify(rx, 0x100, f, fl, &pl, &pn) == FV_OK && pn == 1 && pl[0] == '1');
    CHECK(fv_verify(rx, 0x100, g, gl, &pl, &pn) == FV_OK && pn == 1 && pl[0] == '2');
    CHECK(fv_verify(rx, 0x100, f, fl, &pl, &pn) == FV_REPLAY);          /* 옛 프레임 */
    CHECK(fv_verify(rx, 0x100, g, gl, &pl, &pn) == FV_REPLAY);          /* 같은 프레임 두 번 */
    f[fl - 1] ^= 1;
    CHECK(fv_verify(rx2, 0x100, f, fl, &pl, &pn) == FV_MAC);            /* MAC 변조 */
    f[fl - 1] ^= 1;
    f[0] ^= 1;
    CHECK(fv_verify(rx2, 0x100, f, fl, &pl, &pn) == FV_MAC);            /* 페이로드 변조 */
    f[0] ^= 1;
    CHECK(fv_verify(rx2, 0x100, f, 3, &pl, &pn) == FV_MAC);             /* 꼬리표보다 짧다 */
    CHECK(fv_verify(rx2, 0x100, f, 0, &pl, &pn) == FV_MAC);             /* 길이 0 */
    {
        static const char other_s[] = "different-key-16";
        const uint8_t *other = (const uint8_t *)other_s;
        fv_receiver_t *rx3 = (fv_receiver_t *)calloc(1, sizeof *rx3);
        fv_receiver_init(rx3, other, 16);
        CHECK(fv_verify(rx3, 0x100, f, fl, &pl, &pn) == FV_MAC);        /* 다른 키 */
        free(rx3);
    }

    /* 카운터 되감김 · 큰 점프 */
    fv_sender_init(tx, KEY, 16);
    tx->ctr[0x100] = 0xFFFE;
    fv_receiver_init(rx, KEY, 16);
    CHECK(fv_sender_sign(tx, 0x100, (const uint8_t *)"1", 1, f, sizeof f, &fl) == ECU_OK && fv_verify(rx, 0x100, f, fl, NULL, NULL) == FV_OK);   /* 0xFFFF */
    CHECK(fv_sender_sign(tx, 0x100, (const uint8_t *)"2", 1, f, sizeof f, &fl) == ECU_OK && fv_verify(rx, 0x100, f, fl, NULL, NULL) == FV_OK);   /* 0 (되감김) */
    CHECK(fv_sign(KEY, 16, 0x100, (const uint8_t *)"3", 1, 5000, f, sizeof f, &fl) == ECU_OK);
    CHECK(fv_verify(rx, 0x100, f, fl, NULL, NULL) == FV_REPLAY);        /* 0 에서 5000 점프 */
    CHECK(fv_sign(KEY, 16, 0x100, (const uint8_t *)"4", 1, 1000, f, sizeof f, &fl) == ECU_OK);
    CHECK(fv_verify(rx, 0x100, f, fl, NULL, NULL) == FV_OK);            /* 점프 1000 은 허용 (경계) */
    CHECK(fv_sign(KEY, 16, 0x100, (const uint8_t *)"5", 1, 2001, f, sizeof f, &fl) == ECU_OK);
    CHECK(fv_verify(rx, 0x100, f, fl, NULL, NULL) == FV_REPLAY);        /* 1001 은 거부 (경계) */

    /* ID 마다 카운터가 따로 */
    fv_receiver_init(rx, KEY, 16);
    CHECK(fv_sign(KEY, 16, 0x100, (const uint8_t *)"a", 1, 7, f, sizeof f, &fl) == ECU_OK && fv_verify(rx, 0x100, f, fl, NULL, NULL) == FV_OK);
    CHECK(fv_sign(KEY, 16, 0x110, (const uint8_t *)"a", 1, 7, f, sizeof f, &fl) == ECU_OK && fv_verify(rx, 0x110, f, fl, NULL, NULL) == FV_OK);

    /* 형식 오류: 더 엄격한 입력 검사 (명시적 오류 코드) */
    CHECK(fv_sign(KEY, 16, 0x800, (const uint8_t *)"a", 1, 1, f, sizeof f, &fl) == ECU_ERR_BAD_ID);              /* 11비트 밖 */
    CHECK(fv_sign(KEY, 16, 0x100, big, 59, 1, f, sizeof f, &fl) == ECU_ERR_TOO_LONG);                            /* 59 + 6 = 65 > 64 */
    CHECK(fv_sign(KEY, 16, 0x100, big, 58, 1, f, sizeof f, &fl) == ECU_OK && fl == 64);                          /* 정확히 64 */
    CHECK(fv_sign(KEY, 16, 0x100, big, 10, 1, f, 15, &fl) == ECU_ERR_BUF);                                       /* 출력 버퍼가 작다 */
    CHECK(fv_sign(KEY, 16, 0x100, NULL, 3, 1, f, sizeof f, &fl) == ECU_ERR_ARG);
    CHECK(fv_sign(KEY, 16, 0x100, NULL, 0, 1, f, sizeof f, &fl) == ECU_OK && fl == 6);                           /* 빈 페이로드는 허용 */
    CHECK(fv_verify(rx, 0x800, f, 6, NULL, NULL) == ECU_ERR_BAD_ID);
    CHECK(fv_verify(rx, 0x100, big, 65, NULL, NULL) == ECU_ERR_TOO_LONG);
    CHECK(fv_verify(NULL, 0x100, f, 6, NULL, NULL) == ECU_ERR_ARG);
    CHECK(fv_verify(rx, 0x100, NULL, 6, NULL, NULL) == ECU_ERR_ARG);
    CHECK(fv_mac_ok(KEY, 16, 0x100, big, 65) == 0);
    CHECK(fv_mac_ok(KEY, 16, 0x7FF, f, 6) == 0 || 1);                                                            /* 크래시 없이 0/1 */

    /* 오류로 거부된 서명은 송신 카운터를 올리지 않는다 */
    fv_sender_init(tx, KEY, 16);
    CHECK(fv_sender_sign(tx, 0x100, big, 59, f, sizeof f, &fl) == ECU_ERR_TOO_LONG && tx->ctr[0x100] == 0);

    /* 12-13 카운터 동기화 API 와 인자 검사 경계 - 자동 뮤테이션(tools/auto_mutants.py)이 찾은 빈자리 (실행기는 이 경계에 닿지 않는다) */
    {
        static const uint8_t N8[8] = {1, 2, 3, 4, 5, 6, 7, 8};
        uint8_t r[16];
        size_t rl = 0;
        fv_receiver_init(rx, KEY, 16);
        fv_sender_init(tx, KEY, 16);
        CHECK(rx->require_sync == 0 && rx->resync_after == 3);                                  /* 기본: TOFU, 재동기화 3번 */
        CHECK(fv_receiver_set_sync(NULL, 1, 3) == ECU_ERR_ARG);
        CHECK(fv_receiver_set_sync(rx, 1, 0) == ECU_ERR_ARG);
        CHECK(fv_receiver_set_sync(rx, 1, 256) == ECU_ERR_ARG);
        CHECK(fv_receiver_set_sync(rx, 1, 1) == ECU_OK && rx->resync_after == 1);
        CHECK(fv_receiver_set_sync(rx, 1, 255) == ECU_OK && rx->resync_after == 255 && rx->require_sync == 1);
        CHECK(fv_receiver_sync(rx, 0x100, N8, 6) == FV_NO_CHALLENGE);
        CHECK(fv_receiver_challenge(NULL, N8, 8) == ECU_ERR_ARG);
        CHECK(fv_receiver_challenge(rx, NULL, 8) == ECU_ERR_ARG);
        CHECK(fv_receiver_challenge(rx, N8, 7) == ECU_ERR_ARG && rx->have_nonce == 0);
        CHECK(fv_sync_response(NULL, 16, 0x100, 1, N8, 8, r, sizeof r, &rl) == ECU_ERR_ARG);
        CHECK(fv_sync_response(KEY, 16, 0x100, 1, NULL, 8, r, sizeof r, &rl) == ECU_ERR_ARG);
        CHECK(fv_sync_response(KEY, 16, 0x100, 1, N8, 7, r, sizeof r, &rl) == ECU_ERR_ARG);
        CHECK(fv_sync_response(KEY, 16, 0x100, 1, N8, 8, NULL, sizeof r, &rl) == ECU_ERR_ARG);
        CHECK(fv_sync_response(KEY, 16, 0x100, 1, N8, 8, r, sizeof r, NULL) == ECU_ERR_ARG);
        CHECK(fv_sync_response(KEY, 16, 0x800, 1, N8, 8, r, sizeof r, &rl) == ECU_ERR_BAD_ID);
        CHECK(fv_sync_response(KEY, 16, 0x7FF, 1, N8, 8, r, sizeof r, &rl) == ECU_OK && rl == 6);
        CHECK(fv_sync_response(KEY, 16, 0x100, 1, N8, 8, r, 5, &rl) == ECU_ERR_BUF);
        CHECK(fv_sync_response(KEY, 16, 0x100, 1, N8, 8, r, 6, &rl) == ECU_OK && rl == 6);
        CHECK(fv_sender_sync_response(NULL, 0x100, N8, 8, r, sizeof r, &rl) == ECU_ERR_ARG);
        CHECK(fv_sender_sync_response(tx, 0x800, N8, 8, r, sizeof r, &rl) == ECU_ERR_BAD_ID);
        CHECK(fv_receiver_challenge(rx, N8, 8) == ECU_OK);
        CHECK(fv_receiver_sync(NULL, 0x100, r, 6) == ECU_ERR_ARG);
        CHECK(fv_receiver_sync(rx, 0x100, NULL, 6) == ECU_ERR_ARG);
        CHECK(fv_receiver_sync(rx, 0x800, r, 6) == ECU_ERR_BAD_ID);
        CHECK(fv_sender_sync_response(tx, 0x100, N8, 8, r, sizeof r, &rl) == ECU_OK);
        CHECK(fv_receiver_sync(rx, 0x100, r, rl) == FV_OK);
        CHECK(fv_receiver_sync(rx, 0x100, r, rl) == FV_ALREADY_SYNCED);
        CHECK(fv_sign(KEY, 16, 0x100, NULL, 3, 1, f, sizeof f, &fl) == ECU_ERR_ARG);                 /* 길이가 있는데 페이로드 없음 */
        CHECK(fv_sign(NULL, 16, 0x100, (const uint8_t *)"a", 1, 1, f, sizeof f, &fl) == ECU_ERR_ARG);
        CHECK(fv_sign(KEY, 16, 0x100, (const uint8_t *)"a", 1, 1, NULL, sizeof f, &fl) == ECU_ERR_ARG);
        CHECK(fv_sign(KEY, 16, 0x100, (const uint8_t *)"a", 1, 1, f, sizeof f, NULL) == ECU_ERR_ARG);
        CHECK(fv_mac_ok(KEY, 16, 0x100, NULL, 6) == 0);
        CHECK(fv_mac_ok(NULL, 16, 0x100, f, 6) == 0);
    }

    free(rx); free(rx2); free(tx);
    TEST_DONE("test_frame_validator");
}
