"""Secure Boot + 롤백 방지 모델 (E4) + 업데이트 중 전원 차단 시험 (E7). **동작 모델이다 - 실제 부트롬 · eFuse · MPU 가 아니다.**

신뢰 루트(ROM + 퓨즈)가 하는 일을 순서대로 흉내 낸다:
  1) 이미지에 실린 공개키의 해시가 퓨즈의 해시와 같은가 (키 교체 공격 방지)
  2) 그 키로 헤더 서명이 맞는가 (ECDSA P-256 + SHA-256, 장치에 들어가는 순수 파이썬 검증기 firmware/rtu_py/ecdsa_p256.py 재사용)
  3) 페이로드 해시가 헤더와 같은가 (전송 · 쓰기 중 손상 방지)
  4) 버전이 퓨즈의 단조 카운터 이상인가 (서명이 맞아도 낡은 버전은 거부 = 롤백 방지)
슬롯 둘(A/B): 새 이미지는 **쉬고 있는 슬롯**에만 쓴다. 쓰다가 전원이 끊기면 그 슬롯만 깨지고 이전 슬롯으로 부팅한다. 둘 다 못 쓰면 안전 상태(출력 꺼짐).
카운터는 `confirm()` 으로만 올라간다 (응용이 정상 동작을 확인한 뒤). 서명이 맞아도 죽는 이미지를 부팅했다고 바로 올리면 이전 이미지로 못 돌아가 벽돌이 된다.
한계: 퓨즈 카운터는 실제 eFuse 의 비트 수 제한 · 비가역 쓰기를 모델링하지 않았다 / 부트롬 자체의 위·변조, 물리 공격, 결함 주입(글리치)은 범위 밖 /
서명 키 관리 · 폐기는 구현하지 않았다 / 실제 보드에서 검증하지 않았다.
"""
from __future__ import annotations

import hashlib
import struct
import sys
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "firmware" / "rtu_py"))
import ecdsa_p256  # noqa: E402

MAGIC = b"SBT1"
HDR = struct.Struct(">4sII32s")          # magic · 버전 · 페이로드 길이 · 페이로드 SHA-256
PUB_LEN, SIG_LEN = 64, 64


@dataclass
class Fuses:
    pubkey_hash: bytes
    counter: int = 0                       # 확인된(confirm) 최소 버전. 올리기만 가능

    def burn_counter(self, v: int) -> None:
        if v < self.counter:
            raise ValueError("퓨즈 카운터는 내릴 수 없다")
        self.counter = v


def pub_bytes(pub: tuple[int, int]) -> bytes:
    return pub[0].to_bytes(32, "big") + pub[1].to_bytes(32, "big")


def make_image(version: int, payload: bytes, pub: tuple[int, int], sign) -> bytes:
    """이미지 = 헤더 ‖ 공개키 ‖ 서명 ‖ 페이로드. sign(message) -> 64바이트 r‖s (개인키는 이 모듈이 다루지 않는다)."""
    hdr = HDR.pack(MAGIC, version, len(payload), hashlib.sha256(payload).digest())
    return hdr + pub_bytes(pub) + sign(hdr) + payload


def verify_image(image: bytes, fuses: Fuses) -> tuple[bool, str, int]:
    """(통과, 사유, 버전). 사유는 'ok' 또는 실패 원인."""
    if len(image) < HDR.size + PUB_LEN + SIG_LEN:
        return False, "too_short", -1
    hdr = image[:HDR.size]
    magic, version, length, phash = HDR.unpack(hdr)
    if magic != MAGIC:
        return False, "bad_magic", -1
    pub_raw = image[HDR.size:HDR.size + PUB_LEN]
    sig = image[HDR.size + PUB_LEN:HDR.size + PUB_LEN + SIG_LEN]
    payload = image[HDR.size + PUB_LEN + SIG_LEN:]
    if hashlib.sha256(pub_raw).digest() != fuses.pubkey_hash:
        return False, "untrusted_key", version
    pub = (int.from_bytes(pub_raw[:32], "big"), int.from_bytes(pub_raw[32:], "big"))
    if not ecdsa_p256.verify(pub, hdr, sig):
        return False, "bad_signature", version
    if len(payload) != length or hashlib.sha256(payload).digest() != phash:
        return False, "payload_corrupt", version
    if version < fuses.counter:
        return False, "rollback", version
    return True, "ok", version


@dataclass
class BootResult:
    ok: bool
    slot: str | None = None
    version: int = -1
    safe_state: bool = False               # 부팅 실패: 출력(펌프 · 밸브)을 켜지 않는다
    log: list = field(default_factory=list)


class Device:
    """슬롯 A/B + 퓨즈. write_slot(cut_at=N) 은 N 바이트만 쓰고 전원이 끊긴 것을 흉내 낸다."""

    def __init__(self, fuses: Fuses):
        self.fuses = fuses
        self.slots: dict[str, bytes] = {"A": b"", "B": b""}
        self.active = "A"

    def write_slot(self, slot: str, image: bytes, cut_at: int | None = None) -> None:
        if slot == self.active:
            raise ValueError("실행 중인 슬롯에는 쓰지 않는다")           # 업데이트는 쉬는 슬롯에만
        self.slots[slot] = image if cut_at is None else image[:cut_at]    # 도중 전원 차단: 앞부분만 남는다

    def boot(self) -> BootResult:
        """검증을 통과한 슬롯 중 가장 높은 버전으로 부팅한다. 없으면 안전 상태."""
        res = BootResult(False, safe_state=True)
        cands = []
        for name, img in self.slots.items():
            ok, why, ver = verify_image(img, self.fuses)
            res.log.append((name, why, ver))
            if ok:
                cands.append((ver, name))
        if cands:
            ver, name = max(cands)
            self.active = name
            res.ok, res.slot, res.version, res.safe_state = True, name, ver, False
        return res

    def confirm(self, version: int) -> None:
        """응용이 정상 동작을 확인한 뒤 롤백 방지 카운터를 올린다."""
        self.fuses.burn_counter(version)

    def update(self, image: bytes, cut_at: int | None = None) -> str:
        target = "B" if self.active == "A" else "A"
        self.write_slot(target, image, cut_at)
        return target
