"""Virtual OT 테스트베드용 서버 규칙 시험 (3.26): 포트 스캔 · 운전 시간 밖 제어 명령."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import modbus_detect, respond  # noqa: E402

NOW = 1_800_000_000.0                          # 고정 시각 (UTC 15:00 = KST 00:00 이후... 아래 시각은 시험마다 계산)


def ev(t, d, at):
    return {"type": t, "detail": d, "device_t": 0, "received_at": at}


def at_kst(hour):
    """KST(UTC+9) 기준 hour 시 정각의 유닉스 초 (NOW 근처 날짜)."""
    base = NOW - (NOW % 86400)                 # UTC 자정
    return base + ((hour - 9) % 24) * 3600


def test_port_scan_detected_per_source_with_max_port_count():
    evs = [ev("NET_SCAN", "ports=12 ip=192.168.30.10", NOW - 5), ev("NET_SCAN", "ports=30 ip=192.168.30.10", NOW - 2),
           ev("NET_SCAN", "ports=11 ip=192.168.30.77", NOW - 1), ev("NET_SCAN", "쓰레기", NOW)]
    out = modbus_detect.port_scans(evs, NOW)
    by = {d["src_ip"]: d for d in out}
    assert by["192.168.30.10"]["count"] == 30 and by["192.168.30.77"]["count"] == 11 and len(out) == 2
    assert modbus_detect.port_scans([ev("NET_SCAN", "ports=12 ip=1.1.1.1", NOW - 99999)], NOW) == []     # 오래된 건 무시


def test_offhours_flags_allowed_source_writing_at_night_only():
    allowed = {"192.168.20.10"}
    night = at_kst(3)
    day = at_kst(10)
    evs = [ev("MB_WRITE", "fc5 a1 v1 ip=192.168.20.10", night), ev("MB_WRITE", "fc5 a1 v0 ip=192.168.20.10", day)]
    out = modbus_detect.offhours_writes(evs, night + 5, allowed, (6, 22, 9))
    assert len(out) == 1 and out[0]["hour"] == 3 and out[0]["kind"] == "MODBUS_OFFHOURS"
    assert modbus_detect.offhours_writes(evs[1:], day + 5, allowed, (6, 22, 9)) == []                   # 낮 쓰기는 정상
    assert modbus_detect.offhours_writes([ev("MB_WRITE", "fc5 a1 v1 ip=9.9.9.9", night)], night + 5, allowed, (6, 22, 9)) == []   # 허용 밖은 unauthorized_writes 몫


def test_offhours_boundaries():
    allowed = {"1.1.1.1"}
    for h, flagged in ((5, True), (6, False), (21, False), (22, True), (0, True)):
        evs = [ev("MB_WRITE", "fc6 a2 v9 ip=1.1.1.1", at_kst(h) + 60)]
        assert bool(modbus_detect.offhours_writes(evs, at_kst(h) + 90, allowed, (6, 22, 9))) is flagged, h


def test_responses_scan_blocks_without_safe_mode_and_offhours_only_notifies():
    scan = respond.plan({"kind": "PORT_SCAN", "src_ip": "192.168.30.10", "count": 20})
    assert [a["action"] for a in scan] == ["BLOCK_SOURCE"] and scan[0]["target"] == "192.168.30.10"
    off = respond.plan({"kind": "MODBUS_OFFHOURS", "src_ip": "192.168.20.10", "detail": "야간"})
    assert [a["action"] for a in off] == ["NOTIFY"]                     # 허용 출발지는 자동으로 막지 않는다


def test_lateral_move_detected_and_response_blocks_and_notifies():
    out = modbus_detect.lateral_moves([ev("NET_LATERAL", "ip=192.168.20.66 dst=192.168.10.10:502", NOW - 3)], NOW)
    assert len(out) == 1 and out[0]["src_ip"] == "192.168.20.66" and out[0]["kind"] == "LATERAL_MOVE"
    assert [a["action"] for a in respond.plan(out[0])] == ["BLOCK_SOURCE", "NOTIFY"]
    assert modbus_detect.lateral_moves([ev("NET_LATERAL", "깨진 형식", NOW)], NOW) == []


def test_report_names_new_detection_kinds_correctly_instead_of_brute_force():
    """예전에는 모르는 탐지 종류가 전부 '느린 무차별 대입'으로 보고됐다 (3.26 에서 발견)."""
    from app import report
    for typ, title_part in (("SRV_NET", "네트워크 스캔"), ("SRV_OFFHOURS", "운전 시간 밖"), ("SRV_OTHER", "분류되지 않음")):
        evs = [{"type": typ, "detail": "상세", "device_t": 1}]
        r = report.rules_report(evs)
        assert title_part in r["title"] and "무차별" not in r["title"] and r["risk_level"] == "high", typ
        assert report.risk_floor(evs) == "high"                      # AI 가 낮춰 답해도 이 밑으로는 못 내려간다


# ── 2026-12-08: 비정상 폴링 · 통신 품질 · 물질수지 · 설정값 위험 ──
def test_unknown_poller_from_sensor_event_is_blocked_unless_protected():
    """2차(12-08): 허용 목록 밖 폴링은 차단. 감시 장비는 MODBUS_NEVER_BLOCK 으로 보호 - 그때는 기록만."""
    out = modbus_detect.unknown_pollers([ev("NET_POLL", "fc4 ip=192.168.30.10 dst=192.168.10.10", NOW - 3)], NOW)
    assert [(d["kind"], d["src_ip"], d["dst"]) for d in out] == [("MODBUS_UNKNOWN_POLLER", "192.168.30.10", "192.168.10.10")]
    assert [a["action"] for a in respond.plan(out[0])] == ["BLOCK_SOURCE", "NOTIFY"]

    class S:
        blocks, responses = [], []

        def add_block(self, *a):
            self.blocks.append(a)

        def add_response(self, *a):
            self.responses.append(a)
    s = S()
    done = respond.apply(s, "site", out[0], NOW, protected={"192.168.30.10"})
    assert [a["action"] for a in done] == ["BLOCK_SKIPPED", "NOTIFY"] and s.blocks == []


def test_comm_degraded_separates_delay_and_loss_windows():
    evs = [ev("MB_RESP_SLOW", "ms=812 rtu=192.168.10.10", NOW - 9), ev("MB_RESP_SLOW", "ms=1400 rtu=192.168.10.10", NOW - 5),
           ev("MB_NO_RESP", "n=3 rtu=192.168.10.10", NOW - 1)]
    out = {d["window"]: d for d in modbus_detect.comm_degraded(evs, NOW)}
    assert out["rtu 192.168.10.10 slow"]["count"] == 1400 and "지연" in out["rtu 192.168.10.10 slow"]["detail"]
    assert out["rtu 192.168.10.10 loss"]["count"] == 3 and "단절" in out["rtu 192.168.10.10 loss"]["detail"]
    assert modbus_detect.comm_degraded([ev("MB_NO_RESP", "n=3 rtu=x", NOW - 99999)], NOW) == []


def test_mass_balance_violation_from_sensor():
    out = modbus_detect.mass_balance([ev("PROC_BALANCE", "res=-22 exp=23 act=1 rtu=192.168.10.10", NOW - 2)], NOW)
    assert out[0]["kind"] == "PROCESS_MASS_BALANCE" and out[0]["count"] == 22 and "23cm" in out[0]["detail"]


def test_setpoint_risk_catches_in_range_high_limit_even_from_allowed_source():
    evs = [ev("MB_WRITE", "fc6 a0 v189 ip=192.168.20.20", NOW - 4),          # 허용된 SCADA 콘솔, 장치 허용 범위(20~195) 안
           ev("MB_WRITE", "fc6 a0 v170 ip=192.168.20.20", NOW - 3),          # 기본값 - 정상
           ev("MB_WRITE", "fc6 a1 v189 ip=192.168.20.21", NOW - 3),          # 하한 레지스터 - 이 규칙 아님
           ev("MB_WRITE", "fc6 a0 v190 ip=192.168.30.10 denied", NOW - 2),   # 거부된 쓰기 - 뺀다
           ev("MB_WRITE", "fc5 a0 v1 ip=192.168.20.22", NOW - 2)]            # 코일 - 이 규칙 아님
    out = modbus_detect.setpoint_risks(evs, NOW, 185)
    assert [(d["src_ip"], d["count"]) for d in out] == [("192.168.20.20", 189)]
    assert [a["action"] for a in respond.plan(out[0])] == ["NOTIFY"]


# ── 2차 (12-08): 예측 모델 · 명령 주입 · 통신 단절 ──
def test_model_mismatch_isolates_the_sensor_with_safe_mode():
    out = modbus_detect.model_mismatch([ev("PROC_MODEL", "res=-21 pred=2 act=-19 rtu=192.168.10.10", NOW - 2),
                                        ev("PROC_MODEL", "쓰레기", NOW)], NOW)
    assert [(d["kind"], d["rtu"], d["count"]) for d in out] == [("PROCESS_MODEL_MISMATCH", "192.168.10.10", 21)]
    assert [a["action"] for a in respond.plan(out[0])] == ["SAFE_MODE", "NOTIFY"]
    assert "PROCESS_MODEL_MISMATCH" in respond.SENSOR_ISOLATE_KINDS


def test_finished_process_anomaly_is_not_detected_again_after_dedupe_window():
    # 12-08 시연 녹화: S1 이 끝난 뒤 98초에 같은 사건을 다시 탐지해 안전 모드 · 센서 격리를 다시 걸었다 (중복 제거 60초 < 되돌아보기 600초)
    old = [ev("PROC_MODEL", "res=-11 pred=-15 act=-26 rtu=192.168.10.10", NOW - 98),
           ev("PROC_BALANCE", "res=-8 exp=-18 act=-26 rtu=192.168.10.10", NOW - 98)]
    assert modbus_detect.model_mismatch(old, NOW) == [] and modbus_detect.mass_balance(old, NOW) == []
    assert modbus_detect.PROCESS_LOOKBACK_S <= modbus_detect.PROCESS_DEDUPE_S
    fresh = [ev("PROC_MODEL", "res=-11 pred=-15 act=-26 rtu=192.168.10.10", NOW - 30)]
    assert len(modbus_detect.model_mismatch(fresh, NOW)) == 1        # 이상이 계속되면 센서가 새 사건을 보내 계속 잡힌다


def test_command_injection_from_malformed_frames_and_rejected_setpoints():
    out = modbus_detect.command_injections([ev("MB_BAD", "fc90 ip=192.168.30.10", NOW - 3),
                                            ev("CFG_REJECT", "LEVEL_HIGH 999 by 192.168.20.66", NOW - 1),
                                            ev("MB_WRITE", "fc6 a0 v170 ip=192.168.20.20", NOW)], NOW)
    by_ip = {d["src_ip"]: d for d in out}
    assert set(by_ip) == {"192.168.30.10", "192.168.20.66"}
    assert "fc90" in by_ip["192.168.30.10"]["detail"] and "LEVEL_HIGH=999" in by_ip["192.168.20.66"]["detail"]
    assert [a["action"] for a in respond.plan(out[0])] == ["BLOCK_SOURCE", "NOTIFY"]


def test_comm_loss_reported_by_rtu_after_restore_notifies():
    e = ev("COMM_LOSS", "hb 11s: local safe control", NOW - 30)
    e["device_id"] = "rtu-t"
    out = modbus_detect.comm_losses([e], NOW)
    assert [d["kind"] for d in out] == ["RTU_COMM_LOSS"] and "rtu-t" in out[0]["detail"]
    assert [a["action"] for a in respond.plan(out[0])] == ["NOTIFY"]


def test_setpoint_risk_ignores_values_the_device_rejects():
    out = modbus_detect.setpoint_risks([ev("MB_WRITE", "fc6 a0 v999 ip=192.168.20.20", NOW - 1)], NOW, limit=185)
    assert out == []
