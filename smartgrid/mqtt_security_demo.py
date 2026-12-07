#!/usr/bin/env python3
"""MQTT 보안 시연 (3.42) - 인증 없는 브로커에서 센서 값 위조가 통하고, 인증 + ACL 을 건 브로커에서는 막히는 것을 구독자 쪽에서 확인한다.

  pip install paho-mqtt        (Docker 필요)
  python smartgrid/mqtt_security_demo.py

단계 A  기존 mosquitto.conf (인증 없음): 공격자가 plant/sensors 에 위조 값(pH 9.9)을 발행 -> 구독자가 받는다 (취약).
단계 C  mosquitto_tls.conf: 인증이 필요한 일은 TLS 포트(8883)에서만 된다. 평문 포트(1883)에는 익명이 grid/data 만 쓸 수 있고, 진짜 자격증명을 보내도 plant/# 에 못 쓴다.
        TLS 포트는 익명을 거절하고, 우리 CA 를 믿지 않는 클라이언트는 인증서 검증에서 거절된다. (단계 B 의 비밀번호가 평문으로 가던 문제를 줄인다)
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
sys.path.insert(0, str(HERE))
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


def client(cid: str, user: str = "", pw: str = "", ca: str = "", tls_default_ca: bool = False):
    c = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=cid)
    if user:
        c.username_pw_set(user, pw)
    if ca:
        c.tls_set(ca_certs=ca)
    elif tls_default_ca:
        c.tls_set()                                                        # 우리 CA 를 모르는 시스템 기본 CA 만 믿는 클라이언트
    result = {"rc": None}

    def on_connect(_c, _u, _f, reason_code, _p):
        result["rc"] = reason_code
    c.on_connect = on_connect
    return c, result


def connect(c, result, port: int) -> bool:
    try:
        c.connect("127.0.0.1", port, 20)
    except (OSError, ValueError):                                          # ssl 인증서 검증 실패도 OSError 계열이다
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


def scenario_tls(plain_port: int, tls_port: int, viewer: tuple[str, str], bridge: tuple[str, str], ca: str) -> dict:
    """단계 C: 평문 포트와 TLS 포트를 같은 브로커에 두고, 인증이 필요한 일은 TLS 에서만 되는지 구독자(TLS)가 받았는가로 본다."""
    got: list[tuple[str, str]] = []
    v, vr = client("viewer", *viewer, ca=ca)
    v.on_message = lambda _c, _u, m: got.append((m.topic, json.loads(m.payload).get("source", "?")))
    out = {"viewer_tls_connected": connect(v, vr, tls_port)}
    v.subscribe([("plant/#", 0)])
    time.sleep(0.6)

    atk, ar = client("attacker")                                           # 평문 포트의 익명 공격자
    connect(atk, ar, plain_port)
    atk.publish("plant/sensors", json.dumps({"source": "attacker-plain-anon", "ph": 9.9}), qos=1).wait_for_publish(3)
    cred, cr = client("cred-plain", *bridge)                               # 진짜 자격증명을 평문 포트에 보내 본다 (이 포트에서는 인증을 쓰지 않는다)
    out["creds_on_plain_port_connected"] = connect(cred, cr, plain_port)
    if out["creds_on_plain_port_connected"]:
        cred.publish("plant/sensors", json.dumps({"source": "bridge-creds-on-plain"}), qos=1).wait_for_publish(3)
    anon_tls, atr = client("anon-tls", ca=ca)                              # TLS 포트의 익명
    out["anonymous_on_tls_connected"] = connect(anon_tls, atr, tls_port)
    nocert, nr = client("no-ca", *bridge, tls_default_ca=True)             # 우리 CA 를 믿지 않는 클라이언트 (가짜 브로커 방어의 반대쪽: 인증서를 확인하는지)
    out["untrusted_ca_connected"] = connect(nocert, nr, tls_port)
    br, brr = client("bridge-tls", *bridge, ca=ca)                         # 진짜 브리지, TLS
    out["bridge_tls_connected"] = connect(br, brr, tls_port)
    br.publish("plant/sensors", json.dumps({"source": "plant-bridge", "ph": 7.2}), qos=1).wait_for_publish(3)
    time.sleep(1.5)
    for c in (v, atk, cred, anon_tls, nocert, br):
        c.loop_stop()
        c.disconnect()
    out["received"] = got
    return out


def main() -> int:
    work = Path(tempfile.mkdtemp(prefix="mqtt_demo_"))
    names = ["mqtt-demo-anon", "mqtt-demo-secure", "mqtt-demo-tls"]
    ok = True
    try:
        pw = {u: secrets.token_urlsafe(12) for u in ("rtu_bridge", "grid_viewer")}
        anon_dir, sec_dir = work / "anon", work / "secure"
        anon_dir.mkdir()
        sec_dir.mkdir()
        shutil.copy(HERE / "mosquitto.conf", anon_dir / "mosquitto.conf")
        shutil.copy(HERE / "mosquitto_secure.conf", sec_dir / "mosquitto.conf")
        shutil.copy(HERE / "mosquitto_acl", sec_dir / "acl")
        # 비밀번호를 명령줄(-b)에 싣지 않는다 - 프로세스 목록에 보인다(CWE-214, 3.46 · mqtt_pki.py 와 같은 방식).
        # 평문 passwd 를 임시 폴더에 쓰고 `mosquitto_passwd -U` 로 그 자리에서 해시한 뒤, 모든 줄이 해시인지 확인한다.
        passwd = sec_dir / "passwd"
        passwd.write_text("".join(f"{u}:{p}\n" for u, p in pw.items()), encoding="utf-8")
        docker("run", "--rm", "-v", f"{sec_dir}:/c", IMAGE, "mosquitto_passwd", "-U", "/c/passwd")
        hashed = passwd.read_text(encoding="utf-8").splitlines()
        if len(hashed) != len(pw) or not all(l.split(":", 1)[-1].startswith("$") for l in hashed):
            passwd.unlink(missing_ok=True)
            raise RuntimeError("mosquitto_passwd -U 결과가 해시가 아니다 (평문 passwd 는 지웠다)")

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
        print("== 단계 C: TLS + 포트별 정책 (mosquitto_tls.conf: 평문 1883 은 grid/data 만, 인증은 TLS 8883 에서만)")
        import mqtt_pki
        tls_dir = work / "tls"
        tls_dir.mkdir()
        pw2 = mqtt_pki.make_all(tls_dir)
        shutil.copy(HERE / "mosquitto_tls.conf", tls_dir / "mosquitto.conf")
        shutil.copy(HERE / "mosquitto_acl_anon", tls_dir / "acl_anon")
        shutil.copy(HERE / "mosquitto_acl_tls", tls_dir / "acl_tls")
        docker("run", "-d", "--rm", "--name", names[2], "-p", "127.0.0.1:18832:1883", "-p", "127.0.0.1:18833:8883", "-v", f"{tls_dir}:/mosquitto/config", IMAGE)
        for _ in range(50):
            with socket.socket() as s:
                s.settimeout(0.2)
                if s.connect_ex(("127.0.0.1", 18833)) == 0:
                    break
            time.sleep(0.2)
        time.sleep(0.8)
        c = scenario_tls(18832, 18833, ("grid_viewer", pw2["grid_viewer"]), ("rtu_bridge", pw2["rtu_bridge"]), str(tls_dir / "ca.pem"))
        print("  구독자(TLS)가 받은 것:", c["received"])
        print(f"  평문 포트 익명 위조 도달: {('plant/sensors', 'attacker-plain-anon') in c['received']} · 평문 포트에 보낸 진짜 자격증명으로 쓴 값 도달: {('plant/sensors', 'bridge-creds-on-plain') in c['received']}")
        print(f"  TLS 포트 익명 접속 성공: {c['anonymous_on_tls_connected']} · 우리 CA 를 믿지 않는 클라이언트 접속 성공: {c['untrusted_ca_connected']} · 브리지(TLS+인증) 접속 성공: {c['bridge_tls_connected']}")
        real_c = ("plant/sensors", "plant-bridge") in c["received"]
        ok &= (c["received"] == [("plant/sensors", "plant-bridge")]) and real_c and not c["anonymous_on_tls_connected"] and not c["untrusted_ca_connected"]
        print("\n결과:", "기대대로 (A 에서 뚫리고, B · C 에서 막힘)" if ok else "기대와 다름 - 위 출력을 확인할 것")
    finally:
        for n in names:
            subprocess.run(["docker", "rm", "-f", n], capture_output=True)
        shutil.rmtree(work, ignore_errors=True)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
