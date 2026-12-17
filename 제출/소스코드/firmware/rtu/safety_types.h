/* 복사본 - 원본: embedded-security/include/safety_types.h . 직접 고치지 말고 embedded-security/tools/sync_to_firmware.py 로 다시 복사한다. */
/* safety_types.h - 공통 타입 · 오류 코드 · 이벤트 코드 (ECU 안전 라이브러리)
 *
 * 설계 원칙: 동적 메모리 할당 없음(malloc 안 씀), 모든 버퍼 크기는 호출자가 주고 경계를 검사한다,
 * 정수 오버플로가 나지 않는 폭의 타입, 실패는 예외가 아니라 명시적인 반환 코드, 하드웨어에 의존하지 않는다(호스트에서 시험).
 * 이 라이브러리는 PC(Python 기준 구현)와 같은 답을 내는지 공통 벡터로 검증한다 (verification/, 개발문서 참고).
 */
#ifndef SAFETY_TYPES_H
#define SAFETY_TYPES_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* 반환 코드: 0 = 성공, 음수 = 오류 (호출자가 반드시 확인한다) */
typedef enum {
    ECU_OK = 0,
    ECU_ERR_ARG = -1,       /* NULL 포인터 · 범위 밖 인자 */
    ECU_ERR_TOO_LONG = -2,  /* 프레임 · 버퍼가 허용 길이를 넘음 */
    ECU_ERR_BAD_ID = -3,    /* 11비트 CAN ID(0..0x7FF) 밖 */
    ECU_ERR_BUF = -4        /* 출력 버퍼가 작다 */
} ecu_err_t;

/* 안전 로직(ecu_safety)의 사유 비트 - 이름 알파벳 순서와 같다 (Python 의 sorted(reasons) 와 같은 순서로 나온다) */
#define ECU_R_ESTOP          (1u << 0)
#define ECU_R_LEVEL_HH       (1u << 1)
#define ECU_R_OVERCURRENT    (1u << 2)
#define ECU_R_OVERPRESSURE   (1u << 3)
#define ECU_R_SENSOR_INVALID (1u << 4)
#define ECU_R_SENSOR_STALE   (1u << 5)
#define ECU_R_WATCHDOG       (1u << 6)
#define ECU_R_LATCHED_MASK   (ECU_R_ESTOP | ECU_R_LEVEL_HH | ECU_R_OVERCURRENT | ECU_R_OVERPRESSURE)
#define ECU_R_COUNT 7

/* 보고 콜백: kind 는 사건 종류, detail 은 31자 이하 문자열. 콜백 안에서 이 라이브러리를 다시 부르지 않는다. */
typedef void (*ecu_report_fn)(void *ctx, const char *kind, const char *detail);

#define ECU_DETAIL_MAX 32   /* 31자 + NUL (RTU 사건 형식의 detail 제한) */

#ifdef __cplusplus
}
#endif
#endif
