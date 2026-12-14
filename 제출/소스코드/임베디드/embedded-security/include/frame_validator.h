/* frame_validator.h - CAN 메시지 인증(SecOC 를 줄인 것) 프레임 검증.
 *
 * 프레임 = 페이로드 || 카운터(2B, 빅엔디언) || MAC(4B, HMAC-SHA256 앞 4바이트).
 * MAC 은 (CAN ID 2B, 카운터 2B, 페이로드)를 덮는다. 수신자는 MAC 이 맞고 카운터가 마지막 값보다 커야(점프 1000 이내) 받는다.
 * Python 기준 구현: firmware/rtu_py/ecu_secoc.py. 같은 입력에 같은 답을 내는지 공통 벡터로 대조한다.
 *
 * Python 과 다른 점(일부러 더 엄격하다): 프레임 길이 64바이트 초과(ECU_ERR_TOO_LONG), 11비트 밖 ID(ECU_ERR_BAD_ID)는 오류로 거부한다.
 * 한계: 대칭키 공유(ECU 한 대가 털리면 위조 가능), MAC 4바이트(무작위 위조 2^-32), 카운터 16비트(65535 에서 되감김), 키 배포 · 회전 없음.
 *
 * 카운터 동기화 (12-13, 외부 검증 2-5): 기본은 처음 본 값을 믿는다(TOFU) - 수신기 재시작 직후 녹음한 프레임 하나가 통과하고,
 * 1000 넘게 끊기면 정상 프레임이 계속 FV_REPLAY. fv_receiver_set_sync(rx, 1, n) 이면 challenge-response 로 맞춘 ID 만 받는다:
 *   수신기 fv_receiver_challenge(nonce 8B, 부르는 쪽 난수) -> 송신기 fv_sender_sync_response -> 수신기 fv_receiver_sync.
 *   맞추기 전 프레임은 FV_UNSYNCED, MAC 이 맞는데 FV_REPLAY 가 n 번 이어지면 FV_RESYNC(그 ID 를 다시 동기화 필요로).
 *   이미 동기화된 ID 의 동기화 답은 FV_ALREADY_SYNCED 로 무시(카운터 되돌리기 방지). Python: ecu_secoc.Receiver(require_sync=True).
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
#define FV_NONCE_LEN 8u

typedef enum { FV_OK = 0, FV_MAC = 1, FV_REPLAY = 2, FV_UNSYNCED = 3, FV_RESYNC = 4, FV_NO_CHALLENGE = 5, FV_ALREADY_SYNCED = 6 } fv_verdict_t;

typedef struct {
    const uint8_t *key;
    size_t key_len;
    uint16_t last[FV_ID_COUNT];
    uint8_t seen[FV_ID_COUNT / 8u];      /* 카운터를 아는 ID (TOFU 로 처음 받았거나 동기화됨) */
    uint8_t require_sync;
    uint8_t resync_after;
    uint8_t have_nonce;
    uint8_t nonce[FV_NONCE_LEN];
    uint8_t bad_run[FV_ID_COUNT];        /* MAC 은 맞는데 연속으로 FV_REPLAY 된 횟수 */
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

/* 동기화 모드 켜기 (기본 꺼짐 = TOFU). resync_after 는 1 이상 (기본 3). */
int fv_receiver_set_sync(fv_receiver_t *rx, int require_sync, unsigned resync_after);

/* 수신기가 보낼 nonce 를 기억한다 (길이 FV_NONCE_LEN). 새로 부르면 예전 nonce 의 답은 무효. */
int fv_receiver_challenge(fv_receiver_t *rx, const uint8_t *nonce, size_t nonce_len);

/* 동기화 답 = 카운터(2B) || MAC(4B, "SYNC" || ID || 카운터 || nonce). out_cap >= 6 */
int fv_sync_response(const uint8_t *key, size_t key_len, uint16_t can_id, uint32_t counter, const uint8_t *nonce, size_t nonce_len, uint8_t *out,
                     size_t out_cap, size_t *out_len);
int fv_sender_sync_response(fv_sender_t *tx, uint16_t can_id, const uint8_t *nonce, size_t nonce_len, uint8_t *out, size_t out_cap, size_t *out_len);

/* 동기화 답 확인: FV_OK | FV_MAC | FV_NO_CHALLENGE | FV_ALREADY_SYNCED. 형식 오류는 음수. */
int fv_receiver_sync(fv_receiver_t *rx, uint16_t can_id, const uint8_t *resp, size_t resp_len);

/* 검증: 성공하면 FV_OK(받은 카운터를 기억), 실패하면 FV_MAC / FV_REPLAY / FV_UNSYNCED / FV_RESYNC. 형식 오류(길이 · ID)는 음수 ecu_err_t.
 * payload_out/payload_len 은 FV_OK 일 때만 채운다 (data 안을 가리킨다). */
int fv_verify(fv_receiver_t *rx, uint16_t can_id, const uint8_t *data, size_t data_len, const uint8_t **payload_out, size_t *payload_len);

#ifdef __cplusplus
}
#endif
#endif
