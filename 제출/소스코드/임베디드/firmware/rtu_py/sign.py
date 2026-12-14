# sign.py - 서버로 보낼 본문을 만들고 서명한다 (서버 server/app/security.py 와 같은 규칙)
#
# 장치는 요청마다 이 헤더를 붙인다:
#   Authorization: Bearer <토큰>      어느 장치인지
#   X-Timestamp:   <유닉스 초>         서버 시각과 +-300초 안이어야 한다 (오래된 요청 재사용 차단)
#   X-Seq:         <계속 커지는 번호>   이미 받은 번호 이하면 거부 (같은 요청 다시 보내기 차단)
#   X-Signature:   hex(HMAC_SHA256(비밀, "시각\n번호\n" + 본문))   본문 · 시각 · 번호가 안 바뀌었다는 증거
# 토큰은 "누구", 비밀은 "정말 그 장치인지 + 내용이 그대로인지". 비밀은 서명에만 쓰고 네트워크로 보내지 않는다.
import binascii
import hashlib
import json

_BLOCK = 64   # SHA-256 의 블록 크기(바이트)


def hmac_sha256_hex(secret, message):
    """HMAC-SHA256 을 16진 문자열 64자로. MicroPython 에는 hmac 모듈이 기본으로 없어서 정의대로 직접 만든다.

    HMAC(K, m) = H( (K xor opad) || H( (K xor ipad) || m ) )   (ipad = 0x36 반복, opad = 0x5c 반복)
    """
    if isinstance(secret, str):
        secret = secret.encode()
    if isinstance(message, str):
        message = message.encode()
    if len(secret) > _BLOCK:                       # 키가 블록보다 길면 해시로 줄인다
        secret = hashlib.sha256(secret).digest()
    key = secret + b"\x00" * (_BLOCK - len(secret))
    ipad = bytes(b ^ 0x36 for b in key)
    opad = bytes(b ^ 0x5C for b in key)
    inner = hashlib.sha256(ipad + message).digest()
    return binascii.hexlify(hashlib.sha256(opad + inner).digest()).decode()


def build_body(events, now_s, now_ms):
    """사건 목록 -> 서버가 받는 JSON 본문(bytes).

    events: [(부팅 뒤 ms, 종류, 상세), ...]. 사건 시각은 유닉스 초로 바꿔 보낸다 (지금 시각 - 사건 뒤로 지난 시간).
    """
    items = [{"t": now_s - (now_ms - ms) // 1000, "type": etype, "detail": detail} for ms, etype, detail in events]
    return json.dumps({"events": items}).encode()


def sign_request(secret, ts, seq, body):
    """서명 문자열. prefix 는 '시각, 줄바꿈, 일련번호, 줄바꿈' 순서다."""
    prefix = ("%d\n%d\n" % (ts, seq)).encode()
    return hmac_sha256_hex(secret, prefix + body)
