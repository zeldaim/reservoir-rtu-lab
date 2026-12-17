"""fieldbus/live/server.py 의 Live (실시간 관제 화면 뒤 시뮬레이션) - 화면에 보이는 판정이 attack.py 체인과 같은지."""
import importlib.util
from pathlib import Path

import pytest

_spec = importlib.util.spec_from_file_location("fb_live_server", Path(__file__).parent / "live" / "server.py")
server = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(server)


def run(live, name, seconds):
    live.start(name)
    for _ in range(int(seconds / server.STEP_S)):
        live.tick()
    return live.snapshot(0)


def test_normal_running_no_alerts():
    s = server.Live("shared").snapshot(0)
    assert s["pump_running"] and s["seen_level"] == pytest.approx(s["real_level"], abs=0.02)
    assert [e for e in s["events"] if e["kind"] == "alert"] == []


def test_busoff_sensor_drops_and_pump_stops():
    s = run(server.Live("shared"), "busoff", 3)
    assert s["sensor_state"] == "bus_off" and s["sensor_tec"] == 256
    assert not s["pump_running"] and "SENSOR_STALE" in s["reasons"]
    assert any("CAN_BUS_ERROR" in e["text"] for e in s["events"])


def test_masquerade_no_auth_lies_and_mass_balance_sees_it():
    s = run(server.Live("none"), "masquerade", 15)
    assert s["real_level"] - s["seen_level"] > 0.1          # 게이트웨이가 거짓 값을 받음
    assert s["residual"] < -s["mb_limit"]


def test_masquerade_per_ecu_rejected():
    s = run(server.Live("per_ecu"), "masquerade", 15)
    assert s["seen_level"] is None and s["gw_rejected"] > 0 and not s["pump_running"]


def test_insider_drift_passes_auth_only_mass_balance():
    s = run(server.Live("per_ecu"), "drift", 15)
    assert s["gw_rejected"] == 0 and s["real_level"] - s["seen_level"] > 0.1
    assert s["residual"] < -s["mb_limit"]


@pytest.mark.parametrize("mode,accepted", [("none", True), ("shared", True), ("per_ecu", False)])
def test_insider_command(mode, accepted):
    live = server.Live(mode)
    live.start("cmd")
    assert ("받아들임" in live.events[-1]["text"]) is accepted


def test_repeated_alerts_are_grouped():
    s = run(server.Live("shared"), "busoff", 6)
    errs = [e for e in s["events"] if e["text"].startswith("CAN_BUS_ERROR")]
    assert len(errs) == 1 and errs[0]["n"] > 1


def test_unknown_attack_rejected():
    with pytest.raises(ValueError):
        server.Live("shared").start("nope")


# ── Prometheus 지표 · Grafana 대시보드 (2026-12-13) ──
def _metric_values(text):
    vals = {}
    for line in text.splitlines():
        if line and not line.startswith("#"):
            name, value = line.rsplit(" ", 1)
            vals[name] = float(value)
    return vals


def test_metrics_reflect_busoff_and_counters_survive_mode_reset():
    live = server.Live("shared")
    base = _metric_values(live.metrics())
    assert base["fieldbus_sensor_state"] == 0 and base["fieldbus_bus_off_total"] == 0 and base['fieldbus_defense_mode{mode="shared"}'] == 1
    run(live, "busoff", 3)
    m = _metric_values(live.metrics())
    assert m["fieldbus_sensor_state"] == 2 and m["fieldbus_sensor_tec"] == 256 and m["fieldbus_bus_off_total"] >= 1
    assert "fieldbus_level_reported_m" not in m                              # 보고가 끊기면 값을 내지 않는다 (그래프 선이 끊김)
    assert m['fieldbus_alerts_total{type="CAN_BUS_ERROR"}'] >= 1
    live.reset("per_ecu")
    after = _metric_values(live.metrics())
    assert after["fieldbus_bus_off_total"] == m["fieldbus_bus_off_total"]      # 카운터는 줄지 않는다
    assert after['fieldbus_defense_mode{mode="per_ecu"}'] == 1


def test_grafana_dashboard_uses_only_exported_metrics_and_is_current():
    import json
    import re
    import subprocess
    import sys
    root = Path(__file__).resolve().parents[1]
    live = server.Live("none")
    run(live, "masquerade", 5)
    exported = {re.match(r"[a-z_]+", line).group(0) for line in live.metrics().splitlines() if line and not line.startswith("#")}
    dash = json.loads((root / "monitoring" / "grafana" / "dashboards" / "fieldbus-live.json").read_text(encoding="utf-8"))
    used = {name for p in dash["panels"] for t in p["targets"] for name in re.findall(r"fieldbus_[a-z_]+", t["expr"])}
    assert used and used <= exported, used - exported
    prom = (root / "monitoring" / "prometheus.yml").read_text(encoding="utf-8")
    assert "job_name: fieldbus-live" in prom and "host.docker.internal:9106" in prom
    r = subprocess.run([sys.executable, str(root / "tools" / "gen_fieldbus_dashboard.py"), "--check"], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout


def test_external_frames_show_as_attacker_and_term_lines_are_kept():
    from fieldbus import codec
    from fieldbus.bus import Frame
    live = server.Live("none", bus_label="리눅스 vcan0")
    live.z.bus.send(Frame(codec.ID_LEVEL, codec.enc_level(2.5, 100.0, 3.0), live.z.now_ms, "ext"))   # SocketCanBus.poll 이 밖의 프레임에 붙이는 출처
    live.term.append({"kind": "cmd", "text": "cansend vcan0 100#..."})
    s = live.snapshot(0)
    assert s["bus"] == "리눅스 vcan0" and s["term"][-1]["kind"] == "cmd"
    assert any(f["src"] == "attacker" for f in s["frames"])
    assert s["seen_level"] == pytest.approx(2.5, abs=0.01)
