"""MQTT 시험용 인증서 · 비밀번호 만들기 (3.43). 시연과 실제 실행이 같이 쓴다. 시험용이다 - 운영용 PKI 가 아니다.

  python smartgrid/mqtt_pki.py --out D:/practice/mqtt_plant     # ca.pem · server.crt · server.key · passwd · users.env 를 만든다

- CA 는 매번 새로 만들고 30일만 유효하다. 서버 인증서는 127.0.0.1 · localhost 용이다.
- 비밀번호는 무작위로 만들어 mosquitto_passwd(Docker)로 해시한 passwd 에 넣고, 평문은 users.env 에만 적는다.
  users.env 는 레포 밖에 두고 git 에 올리지 않는다 (이 스크립트는 레포 안을 --out 으로 받으면 거부한다).
"""
from __future__ import annotations

import argparse
import datetime as dt
import ipaddress
import secrets
import subprocess
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

IMAGE = "siuj/eclipse-mosquitto:v1"
USERS = ("rtu_bridge", "grid_viewer")


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def make_certs(out: Path, days: int = 30) -> None:
    now = dt.datetime.now(dt.timezone.utc)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca = (x509.CertificateBuilder().subject_name(_name("rtu-lab-test-ca")).issuer_name(_name("rtu-lab-test-ca")).public_key(ca_key.public_key())
          .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(days=days))
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True, content_commitment=False, key_encipherment=False,
                                       data_encipherment=False, key_agreement=False, encipher_only=False, decipher_only=False), critical=True)
          .sign(ca_key, hashes.SHA256()))
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    crt = (x509.CertificateBuilder().subject_name(_name("localhost")).issuer_name(ca.subject).public_key(key.public_key())
           .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(days=days))
           .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
           .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
           .sign(ca_key, hashes.SHA256()))
    (out / "ca.pem").write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    (out / "server.crt").write_bytes(crt.public_bytes(serialization.Encoding.PEM))
    (out / "server.key").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))


def make_passwd(out: Path) -> dict[str, str]:
    # 비밀번호를 명령줄(`-b user pw`)로 넘기면 ps · docker inspect 에 보인다 (CWE-214). 평문 user:pw 파일을 쓰고
    # `mosquitto_passwd -U` 로 그 자리에서 해시한다 - 명령줄에는 파일 경로만 남는다. 평문은 users.env 와 같은 --out(레포 밖)에만 잠깐 있다.
    pw = {u: secrets.token_urlsafe(14) for u in USERS}
    passwd = out / "passwd"
    passwd.write_text("".join(f"{u}:{p}\n" for u, p in pw.items()), encoding="utf-8")
    r = subprocess.run(["docker", "run", "--rm", "-v", f"{out}:/c", IMAGE, "mosquitto_passwd", "-U", "/c/passwd"],
                       capture_output=True, text=True)
    hashed = passwd.read_text(encoding="utf-8").splitlines() if passwd.exists() else []
    # 반환 코드만 믿지 않고 결과도 본다: 모든 줄이 해시($...)여야 한다 - 평문이 남은 passwd 를 브로커에 주지 않는다
    if r.returncode != 0 or len(hashed) != len(pw) or not all(l.split(":", 1)[-1].startswith("$") for l in hashed):
        passwd.unlink(missing_ok=True)
        raise RuntimeError("mosquitto_passwd -U 실패 (평문 passwd 는 지웠다): " + r.stderr.strip()[:200])
    (out / "users.env").write_text("".join(f"MQTT_PW_{u.upper()}={p}\n" for u, p in pw.items()), encoding="utf-8")
    return pw


def make_all(out: Path) -> dict[str, str]:
    out.mkdir(parents=True, exist_ok=True)
    make_certs(out)
    return make_passwd(out)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    out = Path(a.out).resolve()
    repo = Path(__file__).resolve().parents[1]
    if repo in out.parents or out == repo:
        raise SystemExit("--out 은 레포 밖이어야 한다 (비밀번호 · 개인 키를 git 에 올리지 않기 위해)")
    make_all(out)
    print(f"만듦: {out} (ca.pem · server.crt · server.key · passwd · users.env). users.env 는 비밀이다.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
