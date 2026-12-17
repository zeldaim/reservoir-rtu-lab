"""관제 앱 인증 앱 등록 QR (app/qr.py) 시험.

외부 라이브러리 없이 만든 QR 이라 두 겹으로 본다.
1) 되읽기: 만든 그림에서 형식 정보 → 마스크 풀기 → 코드어 → 리드-솔로몬 신드롬 0 → 바이트 모드 해독 = 원래 글자.
2) 고정값: 12-17 에 segno 1.6.6 과 비교했다 - 데이터 코드어가 같으면 버전 1~10 · 마스크 8개 128가지 그림이 모듈 단위로 같았다.
   (다른 점 하나: segno 는 끝 표시 뒤 0x00 바이트를 하나 더 넣는다. 둘 다 표준이 읽는 값은 같다.)
"""
import hashlib
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import qr  # noqa: E402

URI = "otpauth://totp/RTU-Console%3Akim?secret=TIVJAOL447KGU627ZCX3NCMV24RGJ7MM&issuer=RTU-Console&digits=6&period=30"


def _read_format(rows):
    s = len(rows)
    bits = [rows[i][8] for i in range(6)] + [rows[7][8], rows[8][8], rows[8][7]] + [rows[8][14 - i] for i in range(9, 15)]
    v = sum(int(b) << i for i, b in enumerate(bits))
    v2 = sum(int(rows[8][s - 1 - i]) << i for i in range(8)) | sum(int(rows[s - 15 + i][8]) << i for i in range(8, 15))
    assert v == v2, "형식 정보 두 벌이 다르다"
    data = (v ^ 0x5412) >> 10
    return data >> 3, data & 7


def _decode(rows):
    """되읽기 (시험용 최소 해독기 - 이 모듈이 만드는 바이트 모드 · M 만)."""
    size = len(rows)
    ver = (size - 17) // 4
    ecl_bits, mask = _read_format(rows)
    assert ecl_bits == 0                                  # M
    g = qr._Grid(ver)
    g.draw_function_patterns()
    g.mod = [[c == "1" for c in row] for row in rows]
    g.apply_mask(mask)
    bits, right = [], size - 1
    while right >= 1:
        if right == 6:
            right = 5
        for vert in range(size):
            for j in range(2):
                x = right - j
                y = size - 1 - vert if ((right + 1) & 2) == 0 else vert
                if not g.fn[y][x]:
                    bits.append(int(g.mod[y][x]))
        right -= 2
    raw = qr._raw_modules(ver) // 8
    cws = [int("".join(map(str, bits[i:i + 8])), 2) for i in range(0, raw * 8, 8)]
    nb, ecl = qr._NUM_BLOCKS[ver - 1], qr._ECC_PER_BLOCK[ver - 1]
    ns, sl = nb - raw % nb, raw // nb
    dl = [sl - ecl + (0 if i < ns else 1) for i in range(nb)]
    blocks, k = [[] for _ in range(nb)], 0
    for i in range(max(dl)):
        for j in range(nb):
            if i < dl[j]:
                blocks[j].append(cws[k])
                k += 1
    for i in range(ecl):
        for j in range(nb):
            blocks[j].append(cws[k])
            k += 1
    for b in blocks:                                      # 신드롬: 생성 다항식의 근에서 0 이어야 한다
        root = 1
        for _ in range(ecl):
            acc = 0
            for c in b:
                acc = qr._gf_mul(acc, root) ^ c
            assert acc == 0, "리드-솔로몬 검사 실패"
            root = qr._gf_mul(root, 2)
    data = [c for j, b in enumerate(blocks) for c in b[:dl[j]]]
    s = "".join(f"{c:08b}" for c in data)
    assert s[:4] == "0100"
    n_bits = 8 if ver < 10 else 16
    n = int(s[4:4 + n_bits], 2)
    body = s[4 + n_bits:4 + n_bits + 8 * n]
    return bytes(int(body[i:i + 8], 2) for i in range(0, len(body), 8)).decode("utf-8")


@pytest.mark.parametrize("text", ["A", "hello 한글", URI, "x" * 100, "y" * 150, "z" * 213])
def test_roundtrip(text):
    rows = qr.encode(text)
    assert _decode(rows) == text


@pytest.mark.parametrize("mask", range(8))
def test_every_mask_roundtrips(mask):
    assert _decode(qr.encode(URI, mask=mask)) == URI


def test_otpauth_is_version7_with_version_info_and_finders():
    rows = qr.encode(URI)
    assert len(rows) == 45                                # 110바이트 → 버전 7 (45x45)
    for y0, x0 in ((0, 0), (0, 38), (38, 0)):             # 세 모서리 위치 찾기 패턴
        assert rows[y0][x0:x0 + 7] == "1111111" and rows[y0 + 2][x0:x0 + 7] == "1011101"
    bits = 7 << 12                                        # 버전 정보 (BCH 18,6)
    rem = 7
    for _ in range(12):
        rem = (rem << 1) ^ ((rem >> 11) * 0x1F25)
    bits |= rem
    for i in range(18):
        assert rows[i // 3][45 - 11 + i % 3] == str((bits >> i) & 1)


def test_fixed_output_for_kim_uri():
    # 이 구현이 낸 그림의 지문 (되읽기 · segno 비교를 거친 12-17 판 - 바뀌면 다시 확인하라는 뜻)
    h = hashlib.sha256("\n".join(qr.encode(URI)).encode()).hexdigest()
    assert h == FIXED_KIM


def test_too_long_is_rejected():
    with pytest.raises(ValueError):
        qr.encode("x" * 300)


FIXED_KIM = "725284c2e6b8de13ef517e80ff6411155333bb35299eae52d26c9ae13d8c82d4"
