"""QR 코드 만들기 (바이트 모드 · 오류 정정 M · 버전 1~10) - 인증 앱 등록 화면용 (2026-12-17).

외부 패키지를 쓰지 않는다: 운영 이미지 의존성은 해시로 고정돼 있어(requirements.lock) 하나 늘 때마다 공급망 점검을 다시 해야 한다.
otpauth:// 주소(약 110바이트)만 그리면 되므로 버전 10(213바이트)까지면 충분하다.
알고리즘은 ISO/IEC 18004 그대로이고, 결과는 검증된 라이브러리(segno 1.6.6)와 모듈 단위로 같은지 시험한다(tests/test_qr.py).

  encode("otpauth://...") → ["1010...", ...]   한 줄이 한 행, "1" 이 검은 칸 (여백 없음)
"""
from __future__ import annotations

# 버전 1~10, 오류 정정 M 의 블록당 정정 코드어 수 · 블록 수 · 정렬 패턴 중심 좌표
_ECC_PER_BLOCK = (10, 16, 26, 18, 24, 16, 18, 22, 22, 26)
_NUM_BLOCKS = (1, 1, 1, 2, 2, 4, 4, 4, 5, 5)
_ALIGN = ((), (6, 18), (6, 22), (6, 26), (6, 30), (6, 34), (6, 22, 38), (6, 24, 42), (6, 26, 46), (6, 28, 50))
_FORMAT_ECL = 0          # 형식 정보의 오류 정정 수준 비트: L=1, M=0, Q=3, H=2
MAX_VERSION = 10


def _raw_modules(ver: int) -> int:
    """기능 패턴을 뺀, 데이터 · 정정 코드어가 들어갈 칸 수."""
    r = (16 * ver + 128) * ver + 64
    if ver >= 2:
        n = ver // 7 + 2
        r -= (25 * n - 10) * n - 55
        if ver >= 7:
            r -= 36
    return r


def _data_codewords(ver: int) -> int:
    return _raw_modules(ver) // 8 - _ECC_PER_BLOCK[ver - 1] * _NUM_BLOCKS[ver - 1]


def _gf_mul(x: int, y: int) -> int:
    """GF(2^8) 곱 (원시 다항식 0x11D)."""
    z = 0
    for i in range(7, -1, -1):
        z = (z << 1) ^ ((z >> 7) * 0x11D)
        z ^= ((y >> i) & 1) * x
    return z


def _rs_divisor(degree: int) -> list[int]:
    res = [0] * (degree - 1) + [1]
    root = 1
    for _ in range(degree):
        for j in range(degree):
            res[j] = _gf_mul(res[j], root)
            if j + 1 < degree:
                res[j] ^= res[j + 1]
        root = _gf_mul(root, 0x02)
    return res


def _rs_remainder(data: list[int], divisor: list[int]) -> list[int]:
    res = [0] * len(divisor)
    for b in data:
        f = b ^ res.pop(0)
        res.append(0)
        for i, c in enumerate(divisor):
            res[i] ^= _gf_mul(c, f)
    return res


def _codewords(data: bytes, ver: int) -> list[int]:
    """데이터 비트열 → 블록별 정정 코드를 붙여 끼워 섞은 최종 코드어."""
    bits: list[int] = []

    def put(v: int, n: int) -> None:
        bits.extend((v >> i) & 1 for i in range(n - 1, -1, -1))

    put(0b0100, 4)                                   # 바이트 모드
    put(len(data), 8 if ver < 10 else 16)
    for b in data:
        put(b, 8)
    cap = _data_codewords(ver) * 8
    put(0, min(4, cap - len(bits)))                  # 끝 표시
    put(0, (-len(bits)) % 8)
    pad = 0xEC
    while len(bits) < cap:
        put(pad, 8)
        pad ^= 0xEC ^ 0x11
    cws = [int("".join(map(str, bits[i:i + 8])), 2) for i in range(0, cap, 8)]

    nb, ecl = _NUM_BLOCKS[ver - 1], _ECC_PER_BLOCK[ver - 1]
    raw = _raw_modules(ver) // 8
    n_short, short_len = nb - raw % nb, raw // nb
    div = _rs_divisor(ecl)
    blocks, k = [], 0
    for i in range(nb):
        d = cws[k:k + short_len - ecl + (0 if i < n_short else 1)]
        k += len(d)
        e = _rs_remainder(d, div)
        if i < n_short:
            d = d + [0]                              # 긴 블록과 길이를 맞추는 자리 (끼워 섞을 때 건너뜀)
        blocks.append(d + e)
    out = []
    for i in range(len(blocks[0])):
        for j, b in enumerate(blocks):
            if i != short_len - ecl or j >= n_short:
                out.append(b[i])
    return out


class _Grid:
    def __init__(self, ver: int):
        self.ver, self.size = ver, ver * 4 + 17
        self.mod = [[False] * self.size for _ in range(self.size)]
        self.fn = [[False] * self.size for _ in range(self.size)]

    def setf(self, x: int, y: int, dark: bool) -> None:
        self.mod[y][x] = dark
        self.fn[y][x] = True

    def draw_function_patterns(self) -> None:
        s = self.size
        for i in range(s):                           # 타이밍 패턴
            self.setf(6, i, i % 2 == 0)
            self.setf(i, 6, i % 2 == 0)
        for cx, cy in ((3, 3), (s - 4, 3), (3, s - 4)):   # 위치 찾기 패턴 + 둘레 여백
            for dy in range(-4, 5):
                for dx in range(-4, 5):
                    x, y = cx + dx, cy + dy
                    if 0 <= x < s and 0 <= y < s:
                        self.setf(x, y, max(abs(dx), abs(dy)) not in (2, 4))
        al = _ALIGN[self.ver - 1]
        n = len(al)
        for i in range(n):
            for j in range(n):
                if (i, j) in ((0, 0), (0, n - 1), (n - 1, 0)):
                    continue                         # 위치 찾기 패턴과 겹치는 자리
                for dy in range(-2, 3):
                    for dx in range(-2, 3):
                        self.setf(al[i] + dx, al[j] + dy, max(abs(dx), abs(dy)) != 1)
        self.draw_format(0)                          # 자리 잡기 (마스크를 고른 뒤 다시 그린다)
        if self.ver >= 7:
            rem = self.ver
            for _ in range(12):
                rem = (rem << 1) ^ ((rem >> 11) * 0x1F25)
            bits = self.ver << 12 | rem
            for i in range(18):
                bit = (bits >> i) & 1 == 1
                a, b = s - 11 + i % 3, i // 3
                self.setf(a, b, bit)
                self.setf(b, a, bit)

    def draw_format(self, mask: int) -> None:
        data = _FORMAT_ECL << 3 | mask
        rem = data
        for _ in range(10):
            rem = (rem << 1) ^ ((rem >> 9) * 0x537)
        bits = (data << 10 | rem) ^ 0x5412
        bit = lambda i: (bits >> i) & 1 == 1   # noqa: E731
        s = self.size
        for i in range(6):
            self.setf(8, i, bit(i))
        self.setf(8, 7, bit(6))
        self.setf(8, 8, bit(7))
        self.setf(7, 8, bit(8))
        for i in range(9, 15):
            self.setf(14 - i, 8, bit(i))
        for i in range(8):
            self.setf(s - 1 - i, 8, bit(i))
        for i in range(8, 15):
            self.setf(8, s - 15 + i, bit(i))
        self.setf(8, s - 8, True)                    # 늘 검은 칸

    def draw_codewords(self, cws: list[int]) -> None:
        s, i, total = self.size, 0, len(cws) * 8
        right = s - 1
        while right >= 1:
            if right == 6:
                right = 5                            # 세로 타이밍 패턴 건너뛰기
            for vert in range(s):
                for j in range(2):
                    x = right - j
                    y = s - 1 - vert if ((right + 1) & 2) == 0 else vert
                    if not self.fn[y][x] and i < total:
                        self.mod[y][x] = (cws[i >> 3] >> (7 - (i & 7))) & 1 == 1
                        i += 1
            right -= 2

    def apply_mask(self, m: int) -> None:
        for y in range(self.size):
            for x in range(self.size):
                if self.fn[y][x]:
                    continue
                inv = (
                    (x + y) % 2 == 0, y % 2 == 0, x % 3 == 0, (x + y) % 3 == 0,
                    (x // 3 + y // 2) % 2 == 0, x * y % 2 + x * y % 3 == 0,
                    (x * y % 2 + x * y % 3) % 2 == 0, ((x + y) % 2 + x * y % 3) % 2 == 0,
                )[m]
                if inv:
                    self.mod[y][x] = not self.mod[y][x]

    def penalty(self) -> int:
        """마스크 고르기 점수 (ISO/IEC 18004 7.8.3 - 작을수록 읽기 쉽다)."""
        s, m, p = self.size, self.mod, 0
        lines = [m[y] for y in range(s)] + [[m[y][x] for y in range(s)] for x in range(s)]
        for line in lines:                           # 1: 같은 색 5칸 이상
            run = 1
            for a, b in zip(line, line[1:]):
                if a == b:
                    run += 1
                else:
                    p += run - 2 if run >= 5 else 0
                    run = 1
            p += run - 2 if run >= 5 else 0
        for y in range(s - 1):                       # 2: 같은 색 2x2
            for x in range(s - 1):
                if m[y][x] == m[y][x + 1] == m[y + 1][x] == m[y + 1][x + 1]:
                    p += 3
        pats = ((1, 0, 1, 1, 1, 0, 1, 0, 0, 0, 0), (0, 0, 0, 0, 1, 0, 1, 1, 1, 0, 1))
        for line in lines:                           # 3: 위치 찾기 패턴과 닮은 1:1:3:1:1
            t = tuple(int(v) for v in line)
            for i in range(len(t) - 10):
                if t[i:i + 11] in pats:
                    p += 40
        dark = sum(map(sum, m))                      # 4: 검은 칸 비율이 50% 에서 먼 정도
        p += 10 * (abs(dark * 100 // (s * s) - 50) // 5)
        return p


def encode(text: str, mask: int | None = None) -> list[str]:
    """text 를 담은 QR 의 행 목록 ("1" 이 검은 칸). 가장 작은 버전 · 점수가 가장 낮은 마스크를 쓴다."""
    data = text.encode("utf-8")
    for ver in range(1, MAX_VERSION + 1):
        if 4 + (8 if ver < 10 else 16) + 8 * len(data) <= _data_codewords(ver) * 8:
            break
    else:
        raise ValueError(f"QR 에 담기에 너무 깁니다 ({len(data)}바이트)")
    cws = _codewords(data, ver)

    def build(m: int) -> _Grid:
        g = _Grid(ver)
        g.draw_function_patterns()
        g.draw_codewords(cws)
        g.apply_mask(m)
        g.draw_format(m)
        return g

    if mask is None:
        grid = min((build(m) for m in range(8)), key=lambda g: g.penalty())
    else:
        grid = build(mask)
    return ["".join("1" if v else "0" for v in row) for row in grid.mod]
