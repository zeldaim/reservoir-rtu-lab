"""필드버스 7~8단계 시험: Secure Boot + 롤백 방지 + 업데이트 중 전원 차단(E4 · E7), RTOS 태스크 구조 모델(E5). 모두 동작 모델이며 실제 장치 검증이 아니다."""
import hashlib
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from fieldbus import rtos_model as rt  # noqa: E402
from fieldbus import secure_boot as sb  # noqa: E402

ec = sb.ecdsa_p256


# ── 시험용 서명기 (시험 키 - 비밀이 아니다. 실제 개인키는 레포 밖) ──
def _mul(k: int, pt):
    acc = (0, 1, 0)
    for i in range(k.bit_length() - 1, -1, -1):
        acc = ec._dbl(acc)
        if (k >> i) & 1:
            acc = ec._add(acc, pt)
    return acc


def _affine(pt):
    X, Y, Z = pt
    zi = pow(Z, ec.P - 2, ec.P)
    return X * zi * zi % ec.P, Y * zi * zi * zi % ec.P


def keypair(seed: bytes):
    d = int.from_bytes(hashlib.sha256(seed).digest(), "big") % (ec.N - 1) + 1
    return d, _affine(_mul(d, (ec.GX, ec.GY, 1)))


def signer(d: int):
    def sign(message: bytes) -> bytes:
        e = int.from_bytes(hashlib.sha256(message).digest(), "big")
        k = int.from_bytes(hashlib.sha256(d.to_bytes(32, "big") + message).digest(), "big") % (ec.N - 1) + 1     # 시험용 결정적 nonce
        r = _affine(_mul(k, (ec.GX, ec.GY, 1)))[0] % ec.N
        s = pow(k, ec.N - 2, ec.N) * (e + r * d) % ec.N
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")
    return sign


D1, PUB1 = keypair(b"test-vendor-key")
D2, PUB2 = keypair(b"test-attacker-key")
SIGN1, SIGN2 = signer(D1), signer(D2)


def img(version, payload=b"firmware-body", pub=PUB1, sign=SIGN1):
    return sb.make_image(version, payload, pub, sign)


def device(counter=0):
    return sb.Device(sb.Fuses(hashlib.sha256(sb.pub_bytes(PUB1)).digest(), counter))


# ── 서명기 자체 확인 ──
def test_test_signer_produces_signatures_the_device_verifier_accepts_and_rejects_forgeries():
    m = b"hello"
    assert ec.verify(PUB1, m, SIGN1(m)) and not ec.verify(PUB1, m + b"x", SIGN1(m)) and not ec.verify(PUB2, m, SIGN1(m))


# ── Secure Boot ──
def test_valid_signed_image_boots():
    d = device()
    d.slots["A"] = img(1)
    r = d.boot()
    assert r.ok and r.slot == "A" and r.version == 1 and not r.safe_state


@pytest.mark.parametrize("mutate,why", [
    (lambda i: i[:-1] + bytes([i[-1] ^ 1]), "payload_corrupt"),                  # 페이로드 한 비트
    (lambda i: b"XXXX" + i[4:], "bad_magic"),
    (lambda i: i[:sb.HDR.size + sb.PUB_LEN] + bytes(64) + i[sb.HDR.size + sb.PUB_LEN + 64:], "bad_signature"),   # 서명 지움
    (lambda i: i[:10], "too_short"),
])
def test_tampered_images_do_not_boot(mutate, why):
    d = device()
    d.slots["A"] = mutate(img(1))
    r = d.boot()
    assert not r.ok and r.safe_state and r.log[0][1] == why


def test_header_tampering_breaks_the_signature():
    d = device()
    i = bytearray(img(1))
    i[7] ^= 0x01                                                                 # 헤더의 버전 필드
    d.slots["A"] = bytes(i)
    assert d.boot().log[0][1] == "bad_signature"


def test_image_signed_by_another_key_is_refused_even_with_valid_signature_math():
    d = device()
    d.slots["A"] = img(5, pub=PUB2, sign=SIGN2)                                  # 서명은 수학적으로 맞지만 퓨즈에 없는 키
    r = d.boot()
    assert not r.ok and r.log[0][1] == "untrusted_key"


def test_key_swap_with_attacker_pub_but_vendor_signature_fails():
    d = device()
    good = img(1)
    swapped = good[:sb.HDR.size] + sb.pub_bytes(PUB2) + good[sb.HDR.size + 64:]
    d.slots["A"] = swapped
    assert d.boot().log[0][1] == "untrusted_key"


# ── 롤백 방지 ──
def test_rollback_to_older_signed_version_is_refused_after_confirm():
    d = device()
    d.slots["A"] = img(3)
    assert d.boot().ok
    d.confirm(3)
    d.slots["B"] = img(2)                                                        # 서명이 맞는 옛 버전
    d.slots["A"] = b""
    r = d.boot()
    assert not r.ok and ("B", "rollback", 2) in r.log and r.safe_state


def test_same_version_is_allowed_to_reboot_but_counter_never_decreases():
    d = device()
    d.slots["A"] = img(3)
    d.confirm(3)
    assert d.boot().ok
    with pytest.raises(ValueError):
        d.fuses.burn_counter(2)
    assert d.fuses.counter == 3


def test_counter_does_not_advance_without_confirm_so_a_bad_new_image_can_fall_back():
    d = device()
    d.slots["A"] = img(1)
    d.confirm(1)
    d.update(img(2))
    assert d.boot().version == 2 and d.fuses.counter == 1                        # 부팅만으로는 올리지 않는다
    d.slots["B"] = b""                                                           # 새 이미지가 죽었다고 치고 지움
    r = d.boot()
    assert r.ok and r.version == 1                                               # 이전 이미지로 돌아간다


def test_highest_valid_version_wins_when_both_slots_are_valid():
    d = device()
    d.slots["A"], d.slots["B"] = img(4), img(5)
    assert d.boot().version == 5


# ── 업데이트 중 전원 차단 (E7) ──
@pytest.mark.parametrize("cut", [0, 1, 20, sb.HDR.size, sb.HDR.size + 64, sb.HDR.size + 128, sb.HDR.size + 128 + 5])
def test_power_loss_during_update_never_bricks_the_device(cut):
    d = device()
    d.slots["A"] = img(1)
    d.confirm(1)
    assert d.boot().slot == "A"
    new = img(2, payload=b"new-firmware-body-xxxxxxxx")
    d.update(new, cut_at=cut)                                                    # 전원이 cut 바이트에서 끊김
    r = d.boot()
    assert r.ok and r.slot == "A" and r.version == 1                             # 옛 이미지로 정상 부팅
    assert r.log[1][1] != "ok"                                                   # 깨진 슬롯은 통과하지 못했다


def test_complete_update_boots_new_version():
    d = device()
    d.slots["A"] = img(1)
    d.boot()
    d.update(img(2))
    assert d.boot().version == 2


def test_never_writes_to_the_running_slot():
    d = device()
    d.slots["A"] = img(1)
    d.boot()
    with pytest.raises(ValueError):
        d.write_slot("A", img(2))


def test_no_valid_image_means_safe_state_not_a_boot():
    r = device().boot()
    assert not r.ok and r.safe_state and r.slot is None


# ── RTOS 모델 ──
def test_response_time_analysis_matches_simulation_for_independent_tasks():
    tasks = rt.default_tasks()
    rta = rt.response_time_analysis(tasks)
    sim = rt.simulate(rt.default_tasks(), 5000)
    for name, r in rta.items():
        assert r is not None and r <= next(t.period for t in tasks if t.name == name)
        assert sim[name]["worst_response"] == r and sim[name]["misses"] == 0


def test_highest_priority_task_is_never_delayed_by_lower_ones():
    out = rt.simulate(rt.default_tasks(), 3000)
    assert out["safety"]["worst_response"] == 2                                  # wcet 그대로


def test_overload_causes_deadline_misses_in_lowest_priority_task_first():
    tasks = rt.default_tasks()
    tasks[1].wcet = 90                                                           # 센서 태스크가 폭주 (공격 · 고장)
    out = rt.simulate(tasks, 3000)
    assert out["ids"]["misses"] > 0 and out["safety"]["misses"] == 0            # 안전 태스크는 영향이 없다


def _inversion_set():
    return [rt.Task("low", 100, 10, 1, lock_at=1, lock_len=6),
            rt.Task("med", 100, 20, 2, offset=4),
            rt.Task("high", 100, 4, 3, lock_at=0, lock_len=2, offset=3)]


def test_priority_inversion_without_inheritance_delays_the_high_task_and_inheritance_fixes_it():
    bad = rt.simulate(_inversion_set(), 100, inheritance=False)["high"]["worst_response"]
    good = rt.simulate(_inversion_set(), 100, inheritance=True)["high"]["worst_response"]
    assert bad > 20                                                              # 중간 우선순위(20ms)가 끼어들어 고우선순위가 오래 기다린다
    assert good < 12 and good < bad
