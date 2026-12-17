"""실제 연결 3단계 - 개인 계정 · 2단계 인증(TOTP) · 역할 (docs/실제연결_단계.md).

공용 데모 토큰 하나로는 "누가 했는가"를 남길 수 없다. 계정은 사람마다 따로 두고, 사건 처리 기록(case_log)의 운전원 이름이 그 사람이 된다.

  계정 정의: OPERATORS 환경변수의 항목에 "user" · "password_hash" (· "totp_secret" · "role") 를 넣는다. 토큰 항목과 섞어 쓸 수 있다.
  비밀번호: scrypt (n=2^14, r=8, p=1, 16바이트 소금) - 원문은 어디에도 저장하지 않는다. 형식 "scrypt:<소금 hex>:<해시 hex>" ('$' 를 안 써서 compose · 셸이 변수로 읽지 않는다).
  2단계 인증: RFC 6238 TOTP (SHA-1 · 30초 · 6자리, 앞뒤 한 칸 허용). totp_secret 이 있는 계정은 코드 없이는 로그인 못 한다.
             같은 코드를 두 번 못 쓰게 쓴 칸을 공유 상태에 90초 남긴다 - 검사와 표시를 한 번에(session_claim), 동시에 온 두 로그인 중 하나만 통과.
             REQUIRE_TOTP=1 이면 totp_secret 이 없는 계정은 아예 싣지 않는다 (운영 설정).
  잠금: 계정마다 비밀번호 · 코드 실패가 15분에 5번이면 15분 동안 맞아도 거부 (출발지 IP 한도와 별개 - IP 를 바꿔 가며 맞히기 차단).
  세션 지문: 이름 + 비밀번호 해시 + TOTP 비밀 → 비밀번호를 바꾸면 기존 세션이 모두 끊긴다.
  첫 등록: "enroll": true 인 계정은 비밀번호만 맞고 코드가 비었을 때 관제 앱이 인증 앱 등록 QR 을 보여 준다 (EnrollNeeded).
         처음 코드로 로그인하면 공유 상태에 '등록됨'(계정 + TOTP 비밀 기준)을 남겨 그 뒤로는 QR 을 다시 보여 주지 않는다.
         "enroll_until"(유닉스 시각)이 지나면 등록 창이 닫힌다 - 계정 만들기 CLI 는 24시간으로 넣는다.
         한계(12-17 보안 검토): 등록 창이 열린 동안은 비밀번호만 아는 사람도 TOTP 비밀을 볼 수 있고, 그 답이 '비밀번호는 맞음'을 알려 준다.
         그래서 창을 짧게 두고, 본인 등록이 끝나면 관리자가 "enroll" 을 지운다. 비밀을 바꾸면 '등록됨'이 풀려 다시 등록한다.
         공유 상태가 메모리(데모 기본)면 서버를 다시 켤 때 '등록됨'이 지워진다 (운영은 Redis + "enroll" 지우기).
  역할: viewer(조회만) · operator(사건 처리 · 보고서 · 차단 해제). 정하지 않으면 operator (기존 토큰 항목과 같은 권한).

계정 만들기:  python -m server.app.accounts new <이름>   → OPERATORS 에 넣을 JSON 한 줄 + 인증 앱 등록 주소(otpauth://) 출력
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import struct
import sys
import time
import urllib.parse

ROLES = ("viewer", "operator")
READ_METHODS = ("GET", "HEAD")
SCRYPT = {"n": 2 ** 14, "r": 8, "p": 1, "dklen": 32}
STEP_S, DIGITS, SKEW = 30, 6, 1
LOCK_FAILS, LOCK_S = 5, 15 * 60
ENROLLED_S = 10 * 365 * 24 * 3600                    # '등록됨' 표시를 남기는 시간 (사실상 영구)
ENROLL_WINDOW_S = 24 * 3600                          # 계정을 만든 뒤 첫 등록 QR 을 보여 주는 기간
# 계정이 없을 때도 같은 일을 해서 응답 시간으로 계정 유무를 알 수 없게 하는 가짜 해시
_DUMMY = "scrypt:" + "00" * 16 + ":" + "00" * 32


def role_of(op: dict) -> str:
    r = op.get("role", "operator")
    return r if r in ROLES else "viewer"        # 모르는 역할 이름은 가장 약한 권한으로 (오타가 권한을 넓히지 않게)


def can_write(op: dict) -> bool:
    return role_of(op) != "viewer"


def hash_password(password: str, salt: bytes | None = None) -> str:
    salt = salt or secrets.token_bytes(16)
    h = hashlib.scrypt(password.encode(), salt=salt, **SCRYPT)
    return f"scrypt:{salt.hex()}:{h.hex()}"


def check_password(stored: str | None, password: str) -> bool:
    try:
        kind, salt, want = (stored or _DUMMY).split(":")
        assert kind == "scrypt"
        got = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), **SCRYPT)
    except Exception:
        return False
    return stored is not None and hmac.compare_digest(got.hex(), want)


def new_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def totp(secret: str, step: int) -> str:
    key = base64.b32decode(secret.upper() + "=" * (-len(secret) % 8))
    mac = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    off = mac[-1] & 0x0F
    code = (struct.unpack(">I", mac[off:off + 4])[0] & 0x7FFFFFFF) % 10 ** DIGITS
    return str(code).zfill(DIGITS)


def totp_step(secret: str, code: str, now: float | None = None) -> int | None:
    """맞으면 그 코드의 시간 칸 번호, 아니면 None. 앞뒤 SKEW 칸까지 허용 (휴대폰 시계 차이)."""
    if not (code and code.isdigit() and len(code) == DIGITS):
        return None
    cur = int((time.time() if now is None else now) // STEP_S)
    for s in range(cur - SKEW, cur + SKEW + 1):
        if hmac.compare_digest(totp(secret, s), code):
            return s
    return None


def otpauth_uri(user: str, secret: str, issuer: str = "RTU-Console") -> str:
    label = urllib.parse.quote(f"{issuer}:{user}")
    return f"otpauth://totp/{label}?secret={secret}&issuer={urllib.parse.quote(issuer)}&digits={DIGITS}&period={STEP_S}"


class EnrollNeeded(Exception):
    """비밀번호는 맞고 코드가 비었는데, 아직 인증 앱을 등록하지 않은 계정 - 부른 쪽이 등록 QR 을 보여 준다."""

    def __init__(self, user: str, secret: str):
        super().__init__("enroll")
        self.user, self.secret, self.uri = user, secret, otpauth_uri(user, secret)


def _enrolled_key(user: str, secret: str) -> str:
    # 비밀까지 넣는다 - 관리자가 비밀을 바꾸면 다시 등록 QR 을 보여 줄 수 있게
    return "enrolled:" + hashlib.sha256(f"{user}\x00{secret}".encode()).hexdigest()


def enroll_open(acct: dict, now: float) -> bool:
    if not acct.get("enroll"):
        return False
    until = acct.get("enroll_until")
    return until is None or now < float(until)


def login(accounts: dict[str, dict], shared, user: str, password: str, otp: str, now: float | None = None) -> dict | None:
    """계정 로그인. 성공하면 운전원 항목, 실패하면 None (이유는 부른 쪽 로그에만 - 응답은 하나로).
    예외: 등록 창이 열린 계정에 비밀번호가 맞고 코드가 비었으면 EnrollNeeded (부른 쪽이 등록 QR 을 보여 준다)."""
    now = time.time() if now is None else now
    fail_key = "fail:" + hashlib.sha256(user.encode()).hexdigest()
    if int(shared.session_get(fail_key) or 0) >= LOCK_FAILS:
        check_password(None, password)               # 잠긴 계정도 같은 시간이 걸리게
        return None

    def fail() -> None:
        shared.fail_incr(fail_key, LOCK_S)

    acct = accounts.get(user)
    if not check_password(acct.get("password_hash") if acct else None, password):
        fail()
        return None
    sec = acct.get("totp_secret")
    if sec and not otp and enroll_open(acct, now) and not shared.session_get(_enrolled_key(user, sec)):
        raise EnrollNeeded(user, sec)                # 실패로 세지 않는다 (비밀번호가 맞았으므로)
    if sec:
        step = totp_step(sec, otp, now)
        if step is None:
            fail()
            return None
        used = "otp:" + hashlib.sha256(f"{user}\x00{step}".encode()).hexdigest()
        if not shared.session_claim(used, STEP_S * (2 * SKEW + 1)):
            fail()
            return None                              # 이미 쓴 코드
        if acct.get("enroll"):
            shared.session_put(_enrolled_key(user, sec), "1", ENROLLED_S)   # 등록 끝 - 다음부터 QR 을 보여 주지 않는다
    shared.session_del(fail_key)
    return acct


def load(entries: list[dict]) -> dict[str, dict]:
    """OPERATORS 목록에서 계정만. REQUIRE_TOTP=1 이면 2단계 인증이 없는 계정은 빼고 경고한다."""
    need = os.environ.get("REQUIRE_TOTP", "") == "1"
    out = {}
    for o in entries:
        if not (o.get("user") and o.get("password_hash")):
            continue
        if need and not o.get("totp_secret"):
            print(f"REQUIRE_TOTP=1: 2단계 인증이 없는 계정 '{o['user']}' 는 싣지 않는다", file=sys.stderr)
            continue
        out[o["user"]] = o
    return out


def fingerprint(user: str, acct: dict) -> str:
    """세션에 담는 계정 지문 (토큰 지문 console.token_fp 와 겹치지 않게 접두어가 다르다).
    비밀번호 해시 · TOTP 비밀까지 넣는다 - 비밀번호를 바꾸면 지문이 달라져 기존 세션(유출된 것 포함)이 끊긴다."""
    material = "\x00".join((user, acct.get("password_hash", ""), acct.get("totp_secret", "")))
    return hashlib.sha256(b"rtu-account\x00" + material.encode()).hexdigest()[:32]


def new_entry(user: str, role: str, sites: list[str]) -> tuple[dict, str]:
    """새 계정 항목과 처음 비밀번호 (비밀번호 원문은 돌려주기만 하고 저장하지 않는다)."""
    pw = secrets.token_urlsafe(12)
    entry = {"name": user, "user": user, "role": role, "sites": sites, "password_hash": hash_password(pw),
             "totp_secret": new_totp_secret(),
             "enroll": True, "enroll_until": int(time.time()) + ENROLL_WINDOW_S}   # 24시간 안 첫 로그인 때 등록 QR
    return entry, pw


def demo_env(path: str) -> int:
    """데모용: 운전원 kim · 조회 전용 lee 를 만들어 compose --env-file 파일로 쓴다 (섀도 모드도 켠다).
    demo/start_accounts.cmd 가 처음 한 번 부른다. 비밀번호는 화면과 같은 폴더의 accounts-login.txt 에만 (이 PC 데모 전용)."""
    made = [new_entry("kim", "operator", ["site-t"]), new_entry("lee", "viewer", ["site-t"])]
    accts = ",".join(json.dumps(e, ensure_ascii=False) for e, _ in made)
    with open(path, "w", encoding="utf-8") as f:
        f.write("# 통합 관제 앱 데모 - 개인 계정 · 섀도 모드 (start_accounts.cmd 가 만듦). 비밀번호는 해시만 들어 있다\n")
        f.write("SHADOW_MODE=1\n")
        f.write(f"DEMO_ACCOUNTS=',{accts}'\n")
    login = [f"계정 {e['user']:<4} ({'운전원' if e['role'] == 'operator' else '조회 전용'})  비밀번호 {pw}" for e, pw in made]
    note = ["이 PC 데모 전용 계정입니다. 처음 로그인할 때 6자리 칸을 비우면 인증 앱 등록 QR 이 뜹니다 (24시간 안).",
            "비밀번호를 잃으면 accounts.env 를 지우고 start_accounts.cmd 를 다시 실행하세요."]
    with open(os.path.join(os.path.dirname(path) or ".", "accounts-login.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(login + [""] + note) + "\n")
    print("\n".join(["", *("  " + x for x in login), "", *("  " + x for x in note), ""]))
    return 0


def main(argv: list[str]) -> int:
    if len(argv) == 2 and argv[0] == "demo-env":
        return demo_env(argv[1])
    if len(argv) < 2 or argv[0] != "new":
        print("사용: python -m server.app.accounts new <이름> [viewer|operator] [사이트,...]  |  demo-env <파일>", file=sys.stderr)
        return 2
    user = argv[1]
    role = argv[2] if len(argv) > 2 else "operator"
    sites = argv[3].split(",") if len(argv) > 3 else []
    entry, pw = new_entry(user, role, sites)
    sec = entry["totp_secret"]
    line = json.dumps(entry, ensure_ascii=False)
    print(line)
    # 데모 compose 용: OPERATORS 목록 끝에 붙는다 (앞의 쉼표까지 그대로)
    print(f"# demo/.env 에: DEMO_ACCOUNTS=',{line}'", file=sys.stderr)
    print(f"# 처음 비밀번호: {pw}   (본인에게만 전달, 이 화면 밖에 남기지 말 것)", file=sys.stderr)
    print(f"# 인증 앱 등록: 첫 로그인 때 관제 앱에 QR 이 뜬다 (직접 넣으려면 {otpauth_uri(user, sec)})", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
