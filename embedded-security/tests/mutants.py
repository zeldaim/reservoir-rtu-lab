"""뮤턴트(일부러 고장 낸 C) 목록 - 한 곳에만 둔다. CI 시험(test_equivalence.py)과 시연 도구(tools/mutation_demo.py)가 함께 쓴다.

예전에는 두 파일이 각자 목록을 가져서 시연 도구에만 있는 5종이 CI 에서 돌지 않았다 (2026-12-04 기록 비판 6번, 2026-12-06 통합).
순서 = 시연 도구의 --pick 번호 (1부터). 순서를 바꾸면 문서의 '--pick 8 · 11' 같은 번호가 틀어지니 뒤에만 붙인다.

각 항목: rel(소스 파일) · old(원래 문장, 소스에 정확히 한 번 있어야 함) · new(고장 낸 문장) · short(시험 ID) · why(설명) · equivalent(동등 뮤턴트면 이유, 아니면 None)
동등 뮤턴트 = 소스를 바꿔도 관측 가능한 출력이 같다. 벡터로 잡을 수 없는 게 정상이다. 판정은 코드 읽기이고 형식 증명이 아니다.
"""

MUTANTS = [
    dict(rel="src/ecu_safety.c", old="amps > l->current_max_a &&", new="amps >= l->current_max_a &&",
         short="과전류 경계 > -> >=", why="과전류 경계: 14.3A 를 트립으로 오판 (> 를 >= 로)", equivalent=None),
    dict(rel="src/ecu_safety.c", old="(now_ms - s->seen_t[i]) > l->stale_ms", new="(now_ms - s->seen_t[i]) >= l->stale_ms",
         short="센서 끊김 경계 > -> >=", why="센서 프레임 끊김 경계 (> 를 >= 로)", equivalent=None),
    dict(rel="src/frame_validator.c", old="d <= FV_MAX_JUMP", new="d < FV_MAX_JUMP",
         short="카운터 점프 경계 <= -> <", why="카운터 점프 1000 을 재전송으로 오판 (<= 를 < 로)", equivalent=None),
    dict(rel="src/frame_validator.c", old="if (data_len > FV_MAX_FRAME) return ECU_ERR_TOO_LONG;",
         new="if (data_len > FV_MAX_FRAME + 1) return ECU_ERR_TOO_LONG;",
         short="프레임 길이 한계 +1", why="프레임 길이 한계 +1 (65바이트를 통과시킴)", equivalent=None),
    dict(rel="src/sensor_guard.c", old="iabs(level - g->last_level) >= c->jump_latch_cm", new="iabs(level - g->last_level) > c->jump_latch_cm",
         short="급변 래치 경계 >= -> >", why="정확히 100cm 급변을 놓침 (>= 를 > 로)", equivalent=None),
    dict(rel="src/sensor_guard.c", old="g->motor_last - motor_c >= c->motor_drop_c", new="g->motor_last - motor_c > c->motor_drop_c",
         short="모터 급냉 경계 >= -> >", why="정확히 40도 급냉 위조를 놓침 (>= 를 > 로)", equivalent=None),
    dict(rel="src/sensor_guard.c", old="motor_c >= c->motor_hot_c", new="motor_c > c->motor_hot_c",
         short="모터 과열 경계 >= -> >", why="모터 70도 인터락이 늦게 걸림 (>= 를 > 로)", equivalent=None),
    # --- 2차 추가 (비교 연산자 외 결함: 하한 · 정수 wrap · 시각 · 초기 상태 · 해제 조건) ---
    dict(rel="src/ecu_safety.c", old="amps > l->current_max_a && l->current_range[0] <= amps &&", new="amps > l->current_max_a &&",
         short="전류 하한 제거", why="전류 유효 하한 제거 (범위 밖 음수 전류로 과전류 래치). 기본 상한 14.3A 에서는 드러나지 않아 12-13 까지 동등으로 분류했으나, 상한을 0 아래로 둔 벡터 safety_current_range_lower_edge_is_valid 로 잡힌다",
         equivalent=None),
    dict(rel="src/frame_validator.c", old="uint16_t d = (uint16_t)(ctr - rx->last[can_id]);", new="int d = (int)ctr - (int)rx->last[can_id];",
         short="카운터 16비트 wrap", why="카운터 16비트 wrap 처리 오류 (65535 -> 0 을 재전송으로 오판)", equivalent=None),
    dict(rel="src/sensor_guard.c", old="g->last_level >= 0 && now_ms > g->last_level_at", new="g->last_level >= 0 && now_ms >= g->last_level_at",
         short="같은 시각 두 샘플", why="같은 시각 두 샘플(dt=0)도 속도 검사 -> 0 으로 나누기 (시각 가드 > 를 >= 로). 시각 역행을 거부하는 코드는 이 소스에 없다",
         equivalent=None),
    dict(rel="src/ecu_safety.c", old="if (!s->seen_has[i] || (now_ms - s->seen_t[i]) > l->stale_ms) stale = 1;",
         new="if ((now_ms - s->seen_t[i]) > l->stale_ms) stale = 1;",
         short="초기 상태 우회", why="한 번도 프레임이 안 온 센서를 끊김으로 안 봄 (초기 상태 우회)",
         equivalent="상태가 0 으로 초기화되고 stale 은 now_ms > stale_ms 일 때만 보므로, 한 번도 안 온 센서도 같은 결과가 된다"),
    dict(rel="src/sensor_guard.c", old="g->interlock && motor_c <= c->motor_reset_c", new="g->interlock && motor_c < c->motor_hot_c",
         short="인터락 해제 완화", why="인터락 해제 조건 완화 (60도 이하 -> 70도 미만, 히스테리시스 소멸)", equivalent=None),
]
