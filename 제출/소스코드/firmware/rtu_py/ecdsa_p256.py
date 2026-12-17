# ecdsa_p256.py - ECDSA P-256 (SHA-256) 서명 "검증"만 한다 (서명은 PC 의 빌드 도구가 한다).
#
# 왜 직접 만들었나: MicroPython 에는 공개키 서명 검증이 기본으로 없다. 장치에는 SHA-256 이 있어서(hashlib) P-256 + SHA-256 을 골랐다.
# (Ed25519 는 SHA-512 가 필요한데 ESP32 MicroPython 의 hashlib 에 보장되지 않는다.)
# 정수 연산만 쓴다: 파이썬 큰 정수(MicroPython 도 지원)와 3인자 pow 로 된다 - 외부 라이브러리 없음.
#
# 주의: 이 검증기는 공개 값만 다루므로 상수 시간 구현이 필요 없다 (비밀키가 없다). 서명 생성에는 쓰면 안 된다.
# 속도: PC 에서 수십 ms. ESP32 에서의 시간은 측정하지 않았다 - 업데이트 확인 때 한 번만 도는 코드다.
# tests/test_ecdsa.py 가 PC 의 cryptography 라이브러리가 만든 서명으로 검증 · 변조 · 잘못된 키를 시험한다.
import hashlib

# NIST P-256 (secp256r1) 곡선 상수: y^2 = x^3 - 3x + b (mod p)
P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5


def _inv(x, m):
    return pow(x, m - 2, m)          # 페르마 소정리 (m 이 소수). MicroPython 의 pow 는 음수 지수를 못 쓴다


def on_curve(x, y):
    return 0 <= x < P and 0 <= y < P and (y * y - (x * x * x - 3 * x + B)) % P == 0


# 점은 야코비 좌표 (X, Y, Z) 로 계산한다 (affine 의 x = X/Z^2, y = Y/Z^3). 무한원점 = Z == 0.
def _dbl(pt):
    X, Y, Z = pt
    if Z == 0 or Y == 0:
        return (0, 1, 0)
    ysq = Y * Y % P
    S = 4 * X * ysq % P
    M = 3 * (X - Z * Z) * (X + Z * Z) % P        # a = -3 이라서 3(X-Z^2)(X+Z^2)
    X2 = (M * M - 2 * S) % P
    Y2 = (M * (S - X2) - 8 * ysq * ysq) % P
    Z2 = 2 * Y * Z % P
    return (X2, Y2, Z2)


def _add(p1, p2):
    X1, Y1, Z1 = p1
    X2, Y2, Z2 = p2
    if Z1 == 0:
        return p2
    if Z2 == 0:
        return p1
    Z1s, Z2s = Z1 * Z1 % P, Z2 * Z2 % P
    U1, U2 = X1 * Z2s % P, X2 * Z1s % P
    S1, S2 = Y1 * Z2 * Z2s % P, Y2 * Z1 * Z1s % P
    if U1 == U2:
        return _dbl(p1) if S1 == S2 else (0, 1, 0)   # 같은 점이면 2배, 서로 반대면 무한원점
    H, R = (U2 - U1) % P, (S2 - S1) % P
    Hs = H * H % P
    Hc = H * Hs % P
    V = U1 * Hs % P
    X3 = (R * R - Hc - 2 * V) % P
    Y3 = (R * (V - X3) - S1 * Hc) % P
    Z3 = H * Z1 * Z2 % P
    return (X3, Y3, Z3)


def _affine_x(pt):
    X, _, Z = pt
    if Z == 0:
        return None
    return X * _inv(Z * Z % P, P) % P


def verify_digest(pub, digest, r, s):
    """pub = (qx, qy) 정수 · digest = 32바이트 SHA-256 · (r, s) = 서명. 맞으면 True."""
    qx, qy = pub
    if not on_curve(qx, qy):
        return False                              # 곡선 밖의 점을 공개키로 받지 않는다 (잘못된 곡선 공격 방지)
    if not (1 <= r < N and 1 <= s < N):
        return False
    e = int.from_bytes(digest, "big")
    w = _inv(s, N)
    u1, u2 = e * w % N, r * w % N
    G, Q = (GX, GY, 1), (qx, qy, 1)
    GQ = _add(G, Q)
    # 샤미르의 요령: u1*G + u2*Q 를 한 번의 이중-덧셈 반복으로
    acc = (0, 1, 0)
    for i in range(max(u1.bit_length(), u2.bit_length()) - 1, -1, -1):
        acc = _dbl(acc)
        b1, b2 = (u1 >> i) & 1, (u2 >> i) & 1
        if b1 and b2:
            acc = _add(acc, GQ)
        elif b1:
            acc = _add(acc, G)
        elif b2:
            acc = _add(acc, Q)
    x = _affine_x(acc)
    return x is not None and x % N == r


def verify(pub, message, sig):
    """message(bytes)의 SHA-256 에 대한 서명 sig(64바이트 raw r||s)를 검증한다."""
    if len(sig) != 64:
        return False
    return verify_digest(pub, hashlib.sha256(message).digest(), int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big"))
