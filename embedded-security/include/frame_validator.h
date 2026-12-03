/* frame_validator.h - CAN 메시지 인증(SecOC 를 줄인 것) 프레임 검증.
 *
 * 프레임 = 페이로드 || 카운터(2B, 빅엔디언) || MAC(4B, HMAC-SHA256 앞 4바이트).
 * MAC 은 (CAN ID 2B, 카운터 2B, 페이로드)를 덮는다. 수신자는 MAC 이 맞고 카운터가 마지막 값보다 커야(점프 1000 이내) 받는다.
 * Python 기준 구현: firmware/rtu_py/ecu_secoc.py. 같은 입력에 같은 답을 내는지 공통 벡터로 대조한다.
 *
 * Python 과 다른 점(일부러 더 엄격하다): 프레임 길이 64바이트 초과(ECU_ERR_TOO_LONG), 11비트 밖 ID(ECU_ERR_BAD_ID)는 오류로 거부한다.
 * 한계: 대칭키 공유(ECU 한 대가 털리면 위조 가능), MAC 4바이트(무작위 위조 2^-32), 카운터 16비트(65535 에서 되감김), 키 배포 · 회전 없음.
 */
#ifndef FRAME_VALIDATOR_H
#define FRAME_VALIDATOR_H

#include <stddef.h>
#include <stdint.h>

#include "safety_types.h"

#ifdef __cplusplus
extern "C" {
#endif

#define FV_MAC_LEN 4u
#define FV_TAIL 6u            /* 카운터 2 + MAC 4 */
#define FV_MAX_FRAME 64u      /* CAN FD 최대 */
#define FV_MAX_JUMP 1000u
#define FV_ID_COUNT 2048u     /* 11비트 ID */

typedef enum { FV_OK = 0, FV_MAC = 1, FV_REPLAY = 2 } fv_verdict_t;

typedef struct {
    const uint8_t *key;
    size_t key_len;
    uint16_t last[FV_ID_COUNT];
    uint8_t seen[FV_ID_COUNT / 8u];
} fv_receiver_t;

typedef struct {
    const uint8_t *key;
    size_t key_len;
    uint16_t ctr[FV_ID_COUNT];
} fv_sender_t;

void fv_receiver_init(fv_receiver_t *rx, const uint8_t *key, size_t key_len);
void fv_sender_init(fv_sender_t *tx, const uint8_t *key, size_t key_len);

/* 프레임을 만든다: out = payload || ctr || mac. out_cap >= payload_len + 6 이어야 하고 합이 64 를 넘으면 안 된다. */
int fv_sign(const uint8_t *key, size_t key_len, uint16_t can_id, const uint8_t *payload, size_t payload_len, uint32_t counter, uint8_t *out, size_t out_cap,
            size_t *out_len);

/* 카운터를 1 올려 서명한다 (Python Sender.sign). 카운터는 ID 마다 따로. */
int fv_sender_sign(fv_sender_t *tx, uint16_t can_id, const uint8_t *payload, size_t payload_len, uint8_t *out, size_t out_cap, size_t *out_len);

/* MAC 만 검사: 맞으면 1, 틀리거나 형식이 잘못이면 0 (짧은 프레임 포함) */
int fv_mac_ok(const uint8_t *key, size_t key_len, uint16_t can_id, const uint8_t *data, size_t data_len);

/* 검증: 성공하면 FV_OK(받은 카운터를 기억), 실패하면 FV_MAC / FV_REPLAY. 형식 오류(길이 · ID)는 음수 ecu_err_t.
 * payload_out/payload_len 은 FV_OK 일 때만 채운다 (data 안을 가리킨다). */
int fv_verify(fv_receiver_t *rx, uint16_t can_id, const uint8_t *data, size_t data_len, const uint8_t **payload_out, size_t *payload_len);

#ifdef __cplusplus
}
#endif
#endif
