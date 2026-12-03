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

void fv_receiver_init(fv_receiver_t *rx, const uint8_t *key, size_t key_len) {
    memset(rx, 0, sizeof *rx);
    rx->key = key;
    rx->key_len = key_len;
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
    if (rx->seen[can_id >> 3] & (uint8_t)(1u << (can_id & 7u))) {
        uint16_t d = (uint16_t)(ctr - rx->last[can_id]);
        if (!(d > 0 && d <= FV_MAX_JUMP)) return FV_REPLAY;
    }
    rx->last[can_id] = ctr;
    rx->seen[can_id >> 3] = (uint8_t)(rx->seen[can_id >> 3] | (uint8_t)(1u << (can_id & 7u)));
    if (payload_out) *payload_out = data;
    if (payload_len) *payload_len = plen;
    return FV_OK;
}
