#include "frame_validator.h"

#include <string.h>

#include "sha256_hmac.h"

static void mac_of(const uint8_t *key, size_t key_len, uint16_t can_id, uint16_t counter, const uint8_t *payload, size_t payload_len, uint8_t out[FV_MAC_LEN]) {
    hmac_sha256_ctx h;
    uint8_t hdr[4];
    uint8_t full[32];
    hdr[0] = (uint8_t)(can_id >> 8);
    hdr[1] = (uint8_t)can_id;
    hdr[2] = (uint8_t)(counter >> 8);
    hdr[3] = (uint8_t)counter;
    hmac_sha256_init(&h, key, key_len);
    hmac_sha256_update(&h, hdr, 4);
    if (payload_len > 0) hmac_sha256_update(&h, payload, payload_len);
    hmac_sha256_final(&h, full);
    memcpy(out, full, FV_MAC_LEN);
}

static void sync_mac_of(const uint8_t *key, size_t key_len, uint16_t can_id, uint16_t counter, const uint8_t *nonce, uint8_t out[FV_MAC_LEN]) {
    hmac_sha256_ctx h;
    uint8_t hdr[8];
    uint8_t full[32];
    hdr[0] = 'S'; hdr[1] = 'Y'; hdr[2] = 'N'; hdr[3] = 'C';       /* 데이터 프레임 MAC 과 섞이지 않게 (Python: SYNC_TAG) */
    hdr[4] = (uint8_t)(can_id >> 8);
    hdr[5] = (uint8_t)can_id;
    hdr[6] = (uint8_t)(counter >> 8);
    hdr[7] = (uint8_t)counter;
    hmac_sha256_init(&h, key, key_len);
    hmac_sha256_update(&h, hdr, 8);
    hmac_sha256_update(&h, nonce, FV_NONCE_LEN);
    hmac_sha256_final(&h, full);
    memcpy(out, full, FV_MAC_LEN);
}

static int is_seen(const fv_receiver_t *rx, uint16_t id) { return (rx->seen[id >> 3] & (uint8_t)(1u << (id & 7u))) != 0; }
static void set_seen(fv_receiver_t *rx, uint16_t id) { rx->seen[id >> 3] = (uint8_t)(rx->seen[id >> 3] | (uint8_t)(1u << (id & 7u))); }
static void clear_seen(fv_receiver_t *rx, uint16_t id) { rx->seen[id >> 3] = (uint8_t)(rx->seen[id >> 3] & (uint8_t)~(1u << (id & 7u))); }

void fv_receiver_init(fv_receiver_t *rx, const uint8_t *key, size_t key_len) {
    memset(rx, 0, sizeof *rx);
    rx->key = key;
    rx->key_len = key_len;
    rx->resync_after = 3;
}

int fv_receiver_set_sync(fv_receiver_t *rx, int require_sync, unsigned resync_after) {
    if (!rx || resync_after < 1u || resync_after > 255u) return ECU_ERR_ARG;
    rx->require_sync = (uint8_t)(require_sync ? 1 : 0);
    rx->resync_after = (uint8_t)resync_after;
    return ECU_OK;
}

int fv_receiver_challenge(fv_receiver_t *rx, const uint8_t *nonce, size_t nonce_len) {
    if (!rx || !nonce || nonce_len != FV_NONCE_LEN) return ECU_ERR_ARG;
    memcpy(rx->nonce, nonce, FV_NONCE_LEN);
    rx->have_nonce = 1;
    return ECU_OK;
}

int fv_sync_response(const uint8_t *key, size_t key_len, uint16_t can_id, uint32_t counter, const uint8_t *nonce, size_t nonce_len, uint8_t *out,
                     size_t out_cap, size_t *out_len) {
    uint16_t ctr = (uint16_t)(counter & 0xFFFFu);
    if ((!key && key_len) || !nonce || nonce_len != FV_NONCE_LEN || !out || !out_len) return ECU_ERR_ARG;
    if (can_id >= FV_ID_COUNT) return ECU_ERR_BAD_ID;
    if (out_cap < FV_TAIL) return ECU_ERR_BUF;
    out[0] = (uint8_t)(ctr >> 8);
    out[1] = (uint8_t)ctr;
    sync_mac_of(key, key_len, can_id, ctr, nonce, out + 2);
    *out_len = FV_TAIL;
    return ECU_OK;
}

int fv_sender_sync_response(fv_sender_t *tx, uint16_t can_id, const uint8_t *nonce, size_t nonce_len, uint8_t *out, size_t out_cap, size_t *out_len) {
    if (!tx) return ECU_ERR_ARG;
    if (can_id >= FV_ID_COUNT) return ECU_ERR_BAD_ID;
    return fv_sync_response(tx->key, tx->key_len, can_id, tx->ctr[can_id], nonce, nonce_len, out, out_cap, out_len);   /* 마지막으로 쓴 카운터 */
}

int fv_receiver_sync(fv_receiver_t *rx, uint16_t can_id, const uint8_t *resp, size_t resp_len) {
    uint8_t mac[FV_MAC_LEN];
    uint16_t ctr;
    if (!rx || (!resp && resp_len)) return ECU_ERR_ARG;
    if (can_id >= FV_ID_COUNT) return ECU_ERR_BAD_ID;
    if (!rx->have_nonce) return FV_NO_CHALLENGE;
    if (resp_len != FV_TAIL) return FV_MAC;
    ctr = (uint16_t)(((uint16_t)resp[0] << 8) | resp[1]);
    sync_mac_of(rx->key, rx->key_len, can_id, ctr, rx->nonce, mac);
    if (!ct_equal(mac, resp + 2, FV_MAC_LEN)) return FV_MAC;
    if (is_seen(rx, can_id)) return FV_ALREADY_SYNCED;               /* 이미 아는 ID - 카운터를 되돌리지 않는다 */
    rx->last[can_id] = ctr;
    rx->bad_run[can_id] = 0;
    set_seen(rx, can_id);
    return FV_OK;
}

void fv_sender_init(fv_sender_t *tx, const uint8_t *key, size_t key_len) {
    memset(tx, 0, sizeof *tx);
    tx->key = key;
    tx->key_len = key_len;
}

int fv_sign(const uint8_t *key, size_t key_len, uint16_t can_id, const uint8_t *payload, size_t payload_len, uint32_t counter, uint8_t *out, size_t out_cap,
            size_t *out_len) {
    uint16_t ctr = (uint16_t)(counter & 0xFFFFu);
    if ((!key && key_len) || (!payload && payload_len) || !out || !out_len) return ECU_ERR_ARG;
    if (can_id >= FV_ID_COUNT) return ECU_ERR_BAD_ID;
    if (payload_len > FV_MAX_FRAME - FV_TAIL) return ECU_ERR_TOO_LONG;     /* 합이 64 를 넘는다 (뺄셈이라 오버플로 없음) */
    if (out_cap < payload_len + FV_TAIL) return ECU_ERR_BUF;
    if (payload_len > 0) memcpy(out, payload, payload_len);
    out[payload_len] = (uint8_t)(ctr >> 8);
    out[payload_len + 1] = (uint8_t)ctr;
    mac_of(key, key_len, can_id, ctr, payload, payload_len, out + payload_len + 2);
    *out_len = payload_len + FV_TAIL;
    return ECU_OK;
}

int fv_sender_sign(fv_sender_t *tx, uint16_t can_id, const uint8_t *payload, size_t payload_len, uint8_t *out, size_t out_cap, size_t *out_len) {
    uint32_t c;
    int rc;
    if (!tx) return ECU_ERR_ARG;
    if (can_id >= FV_ID_COUNT) return ECU_ERR_BAD_ID;
    c = (uint32_t)tx->ctr[can_id] + 1u;                                      /* Python: ctr.get(id, 0) + 1 */
    rc = fv_sign(tx->key, tx->key_len, can_id, payload, payload_len, c, out, out_cap, out_len);
    if (rc == ECU_OK) tx->ctr[can_id] = (uint16_t)(c & 0xFFFFu);              /* 성공했을 때만 카운터를 올린다 */
    return rc;
}

int fv_mac_ok(const uint8_t *key, size_t key_len, uint16_t can_id, const uint8_t *data, size_t data_len) {
    size_t plen;
    uint16_t ctr;
    uint8_t mac[FV_MAC_LEN];
    if (!data || (!key && key_len) || can_id >= FV_ID_COUNT) return 0;
    if (data_len < FV_TAIL || data_len > FV_MAX_FRAME) return 0;
    plen = data_len - FV_TAIL;
    ctr = (uint16_t)(((uint16_t)data[plen] << 8) | data[plen + 1]);
    mac_of(key, key_len, can_id, ctr, data, plen, mac);
    return ct_equal(mac, data + plen + 2, FV_MAC_LEN);
}

int fv_verify(fv_receiver_t *rx, uint16_t can_id, const uint8_t *data, size_t data_len, const uint8_t **payload_out, size_t *payload_len) {
    size_t plen;
    uint16_t ctr;
    if (!rx || !data) return ECU_ERR_ARG;
    if (can_id >= FV_ID_COUNT) return ECU_ERR_BAD_ID;
    if (data_len > FV_MAX_FRAME) return ECU_ERR_TOO_LONG;
    if (!fv_mac_ok(rx->key, rx->key_len, can_id, data, data_len)) return FV_MAC;      /* 짧은 프레임도 여기서 거부 (Python 과 같음) */
    plen = data_len - FV_TAIL;
    ctr = (uint16_t)(((uint16_t)data[plen] << 8) | data[plen + 1]);
    if (is_seen(rx, can_id)) {
        uint16_t d = (uint16_t)(ctr - rx->last[can_id]);
        if (!(d > 0 && d <= FV_MAX_JUMP)) {
            if (rx->bad_run[can_id] < 255u) rx->bad_run[can_id]++;
            if (rx->require_sync && rx->bad_run[can_id] >= rx->resync_after) {
                clear_seen(rx, can_id);                              /* 긴 단절로 본다 - 다시 동기화해야 받는다 */
                rx->bad_run[can_id] = 0;
                return FV_RESYNC;
            }
            return FV_REPLAY;
        }
    } else if (rx->require_sync) {
        return FV_UNSYNCED;                                          /* 동기화 전에는 받지 않는다 */
    }
    rx->last[can_id] = ctr;
    rx->bad_run[can_id] = 0;
    set_seen(rx, can_id);
    if (payload_out) *payload_out = data;
    if (payload_len) *payload_len = plen;
    return FV_OK;
}
