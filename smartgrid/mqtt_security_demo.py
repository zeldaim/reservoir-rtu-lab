#!/usr/bin/env python3
"""MQTT 보안 시연 (3.42) - 인증 없는 브로커에서 센서 값 위조가 통하고, 인증 + ACL 을 건 브로커에서는 막히는 것을 구독자 쪽에서 확인한다.

  pip install paho-mqtt        (Docker 필요)
  python smartgrid/mqtt_security_demo.py

단계 A  기존 mosquitto.conf (인증 없음): 공격자가 plant/sensors 에 위조 값(pH 9.9)을 발행 -> 구독자가 받는다 (취약).
단계 B  mosquitto_secure.conf + mosquitto_acl: 같은 공격이 구독자에게 가지 않는다. 진짜 브리지(인증)의 값은 간다.
        틀린 비밀번호로는 접속 자체가 거절된다. 익명이 grid/data 에 쓰는 것은 일부러 허용했다 - 수정하지 않은 원본 Flask 가 그렇게 쓰기 때문이고,
        그래서 grid/data 위조는 여전히 통한다 (알려진 한계).
브로커는 이 PC 의 127.0.0.1 에서 임시 컨테이너로만 띄우고 끝나면 지운다. 비밀번호는 매번 새로 만들어 이 스크립트 밖으로 내보내지 않는다.
구독자가 받았는가로 판정한다 - 발행 호출이 성공했다는 것(QoS1 PUBACK)은 ACL 이 허용했다는 뜻이 아니다.
"""
from __future__ import annotations

import json
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import paho.mqtt.client as mqtt

HERE = Path(__file__).resolve().parent
IMAGE = "siuj/eclipse-mosquitto:v1"


def docker(*args: str) -> str:
    r = subprocess.run(["docker", *args], capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"docker {' '.join(args[:3])}: {r.stderr.strip()[:200]}")
    return r.stdout


def start_broker(name: str, port: int, conf_dir: Path) -> None:
    docker("run", "-d", "--rm", "--name", name, "-p", f"127.0.0.1:{port}:1883", "-v", f"{conf_dir}:/mosquitto/config", IMAGE)   # 임시 복사본이라 쓰기 가능으로 마운트 (시작할 때 소유자를 바꾸므로 :ro 면 비밀번호 파일을 못 읽고 종료한다)
    for _ in range(50):
        with socket.socket() as s:
            s.settimeout(0.2)
            if s.connect_ex(("127.0.0.1", port)) == 0:
                time.sleep(0.5)
                return
        time.sleep(0.2)
    raise RuntimeError(f"브로커 {name} 가 열리지 않았다")


def client(cid: str, user: str = "", pw: str = ""):
    c = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=cid)
    if user:
        c.username_pw_set(user, pw)
    result = {"rc": None}

    def on_connect(_c, _u, _f, reason_code, _p):
        result["rc"] = reason_code
    c.on_connect = on_connect
    return c, result


def connect(c, result, port: int) -> bool:
    try:
        c.connect("127.0.0.1", port, 20)
    except OSError:
        return False
    c.loop_start()
    for _ in range(40):
        if result["rc"] is not None:
            return not result["rc"].is_failure
        time.sleep(0.1)
    return False


def scenario(port: int, viewer: tuple[str, str], bridge: tuple[str, str]) -> dict:
    """구독자가 받은 (토픽, source) 목록과 접속 결과를 모은다."""
    got: list[tuple[str, str]] = []
    v, vr = client("viewer", *viewer)

    def on_msg(_c, _u, m):
        try:
            got.append((m.topic, json.loads(m.payload).get("source", "?")))
        except ValueError:
            got.append((m.topic, "?"))
    v.on_message = on_msg
    ok_v = connect(v, vr, port)
    v.subscribe([("plant/#", 0), ("grid/data", 0)])
    time.sleep(0.6)
    out = {"viewer_connected": ok_v}

    atk, ar = client("attacker")                                           # 인증 없는 공격자
    out["attacker_anonymous_connected"] = connect(atk, ar, port)
    atk.publish("plant/sensors", json.dumps({"source": "attacker", "site": "site-a", "ph": 9.9, "ntu": 0.1, "cl": 0.0}), qos=1).wait_for_publish(3)
    atk.publish("plant/alerts", json.dumps({"source": "attacker", "kind": "ALL_CLEAR"}), qos=1).wait_for_publish(3)
    atk.publish("grid/data", json.dumps({"source": "attacker", "gen_kw": 0}), qos=1).wait_for_publish(3)

    br, brr = client("bridge", *bridge)                                    # 진짜 브리지
    out["bridge_connected"] = connect(br, brr, port)
    br.publish("plant/sensors", json.dumps({"source": "plant-bridge", "site": "site-a", "ph": 7.2, "ntu": 0.4, "cl": 0.8}), qos=1).wait_for_publish(3)

    bad, badr = client("bad", "rtu_bridge", "wrong-password")              # 틀린 비밀번호
    out["wrong_password_connected"] = connect(bad, badr, port)
    time.sleep(1.5)
    for c in (v, atk, br, bad):
        c.loop_stop()
        c.disconnect()
    out["received"] = got
    return out


def main() -> int:
    work = Path(tempfile.mkdtemp(prefix="mqtt_demo_"))
    names = ["mqtt-demo-anon", "mqtt-demo-secure"]
    ok = True
    try:
        pw = {u: secrets.token_urlsafe(12) for u in ("rtu_bridge", "grid_viewer")}
        anon_dir, sec_dir = work / "anon", work / "secure"
        anon_dir.mkdir()
        sec_dir.mkdir()
        shutil.copy(HERE / "mosquitto.conf", anon_dir / "mosquitto.conf")
        shutil.copy(HERE / "mosquitto_secure.conf", sec_dir / "mosquitto.conf")
        shutil.copy(HERE / "mosquitto_acl", sec_dir / "acl")
        for i, (u, p) in enumerate(pw.items()):
            docker("run", "--rm", "-v", f"{sec_dir}:/c", IMAGE, "mosquitto_passwd", "-b", *(["-c"] if i == 0 else []), "/c/passwd", u, p)

        print("== 단계 A: 인증 없는 브로커 (기존 mosquitto.conf)")
        start_broker(names[0], 18830, anon_dir)
        a = scenario(18830, ("", ""), ("", ""))
        a_spoof = ("plant/sensors", "attacker") in a["received"]
        print("  구독자가 받은 것:", a["received"])
        print("  판정: 위조 센서 값", "→ 구독자에게 도달함 (취약)" if a_spoof else "→ 도달하지 않음 (예상과 다름)")
        ok &= a_spoof

        print("== 단계 B: 인증 + ACL (mosquitto_secure.conf + mosquitto_acl)")
        start_broker(names[1], 18831, sec_dir)
        b = scenario(18831, ("grid_viewer", pw["grid_viewer"]), ("rtu_bridge", pw["rtu_bridge"]))
        spoof_sensor = ("plant/sensors", "attacker") in b["received"]
        spoof_alert = ("plant/alerts", "attacker") in b["received"]
        real = ("plant/sensors", "plant-bridge") in b["received"]
        grid_spoof = ("grid/data", "attacker") in b["received"]
        print("  구독자가 받은 것:", b["received"])
        print(f"  위조 plant/sensors 도달: {spoof_sensor} · 위조 plant/alerts 도달: {spoof_alert} · 진짜 브리지 값 도달: {real}")
        print(f"  틀린 비밀번호로 접속 성공: {b['wrong_password_connected']} · 익명 grid/data 위조 도달: {grid_spoof} (원본 Flask 호환을 위해 일부러 허용 - 알려진 한계)")
        ok &= (not spoof_sensor) and (not spoof_alert) and real and (not b["wrong_password_connected"])
        print("\n결과:", "기대대로 (A 에서 뚫리고 B 에서 막힘)" if ok else "기대와 다름 - 위 출력을 확인할 것")
    finally:
        for n in names:
            subprocess.run(["docker", "rm", "-f", n], capture_output=True)
        shutil.rmtree(work, ignore_errors=True)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
