"""펌웨어 서명 검증 · 업데이트 적용 시험 (3.23). 서명은 PC 의 cryptography 로 만들고, 검증은 장치용 순수 파이썬 코드(ecdsa_p256 · updater)가 한다."""
import hashlib
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

import ecdsa_p256
import updater


def make_key():
    priv = ec.generate_private_key(ec.SECP256R1())
    n = priv.public_key().public_numbers()
    return priv, (n.x, n.y)


def sign(priv, msg):
    r, s = decode_dss_signature(priv.sign(msg, ec.ECDSA(hashes.SHA256())))
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


KEY, PUB = make_key()
OTHER_KEY, OTHER_PUB = make_key()


# ── ECDSA 검증기 ──
def test_valid_signature_accepted_and_every_bit_flip_rejected():
    msg = b"rtu firmware manifest"
    sig = sign(KEY, msg)
    assert ecdsa_p256.verify(PUB, msg, sig)
    assert not ecdsa_p256.verify(PUB, msg + b"x", sig)                    # 내용 변조
    for i in (0, 31, 32, 63):                                              # 서명의 r · s 한 비트씩
        bad = bytearray(sig)
        bad[i] ^= 1
        assert not ecdsa_p256.verify(PUB, msg, bytes(bad))
    assert not ecdsa_p256.verify(OTHER_PUB, msg, sig)                      # 다른 키
    assert not ecdsa_p256.verify(PUB, msg, sig[:63])                       # 길이 틀림
    assert not ecdsa_p256.verify(PUB, msg, b"\x00" * 64)                   # r = s = 0
    assert not ecdsa_p256.verify((PUB[0], PUB[1] ^ 1), msg, sig)           # 곡선 밖 공개키


def test_many_random_signatures_match_cryptography():
    for i in range(25):
        m = hashlib.sha256(str(i).encode()).digest() * (i + 1)
        assert ecdsa_p256.verify(PUB, m, sign(KEY, m))


@pytest.mark.skipif(not (Path(__file__).resolve().parents[3] / "supply-chain" / "firmware").is_dir(),
                    reason="서명된 릴리스 supply-chain/firmware 없음 (제출용 묶음은 임베디드만) - 저장소 CI 에서 대조")
def test_committed_release_signature_verifies_with_device_verifier_and_committed_key():
    """레포에 커밋된 실제 릴리스(supply-chain/firmware)를 장치 검증기 + 장치에 들어가는 공개키로 확인한다."""
    from pathlib import Path
    import fw_pubkey
    out = Path(__file__).resolve().parents[3] / "supply-chain" / "firmware"
    mans = sorted(out.glob("rtu-py-v*.manifest.json"))
    assert mans, "릴리스가 없다 - build_release.py build"
    for m in mans:
        sig = bytes.fromhex(Path(str(m)[:-len(".manifest.json")] + ".manifest.sig").read_text().strip())
        assert ecdsa_p256.verify(fw_pubkey.PUBKEY, m.read_bytes(), sig), m.name


# ── 업데이트 묶음 ──
class MemFs:
    """메모리 파일 시스템. crash_after = N 번째 쓰기/이름 바꾸기에서 전원이 나간 것처럼 예외를 낸다."""

    def __init__(self, files=None):
        self.f = dict(files or {})
        self.ops = 0
        self.crash_after = None

    def _tick(self):
        self.ops += 1
        if self.crash_after is not None and self.ops > self.crash_after:
            raise OSError("전원 차단")

    def exists(self, p): return p in self.f
    def read(self, p): return self.f[p]
    def write(self, p, d): self._tick(); self.f[p] = bytes(d)
    def remove(self, p): self.f.pop(p, None)
    def rename(self, a, b): self._tick(); self.f[b] = self.f.pop(a)
    def listdir(self, d): return [k[len(d) + 1:] for k in self.f if k.startswith(d + "/") and "/" not in k[len(d) + 1:]]


OLD = {"logic.py": b"# old logic\n", "main.py": b"# old main\n"}


def bundle(files, version=2, key=KEY, product="rtu-py", tamper=None):
    m = {"schema": 1, "product": product, "version": version,
         "files": [{"path": n, "size": len(d), "sha256": hashlib.sha256(d).hexdigest()} for n, d in files.items()]}
    mb = json.dumps(m, sort_keys=True, separators=(",", ":")).encode()
    out = {"update/manifest.json": mb, "update/manifest.sig": sign(key, mb).hex().encode()}
    out.update({"update/" + n: d for n, d in files.items()})
    if tamper:
        tamper(out)
    return out


def device(extra=None, state=None):
    fs = MemFs(OLD)
    if state:
        fs.f[updater.STATE] = json.dumps(state).encode()
    fs.f.update(extra or {})
    return fs


NEW = {"logic.py": b"# new logic\n", "main.py": b"# new main\n"}


def check(fs):
    return updater.boot_check(fs, PUB, out=lambda s: None)


def test_valid_signed_update_applies_and_needs_confirmation():
    fs = device(bundle(NEW))
    assert check(fs) == "applied v2"
    assert fs.f["logic.py"] == NEW["logic.py"] and fs.f["main.py"] == NEW["main.py"]
    st = json.loads(fs.f[updater.STATE])
    assert st["version"] == 2 and st["confirmed"] is False
    assert not fs.listdir("update") and updater.JOURNAL not in fs.f           # 묶음과 저널은 정리됨
    assert fs.f["backup/logic.py"] == OLD["logic.py"]                           # 되돌릴 백업


@pytest.mark.parametrize("name,tamper,why", [
    ("file_tampered", lambda o: o.__setitem__("update/logic.py", b"# EVIL\n"), "hash_mismatch"),
    ("file_truncated", lambda o: o.__setitem__("update/logic.py", b"# new"), "hash_mismatch"),
    ("file_missing", lambda o: o.pop("update/main.py"), "missing_file"),
    ("manifest_tampered", lambda o: o.__setitem__("update/manifest.json", o["update/manifest.json"].replace(b'"version":2', b'"version":9')), "bad_signature"),
    ("sig_garbage", lambda o: o.__setitem__("update/manifest.sig", b"zz"), "bad_signature_format"),
    ("sig_zero", lambda o: o.__setitem__("update/manifest.sig", b"00" * 64), "bad_signature"),
    ("no_sig", lambda o: o.pop("update/manifest.sig"), "no_manifest"),
])
def test_tampered_bundles_are_rejected_and_device_keeps_running_old_firmware(name, tamper, why):
    fs = device(bundle(NEW, tamper=tamper))
    res = check(fs)
    assert res == "reject " + why, (name, res)
    assert fs.f["logic.py"] == OLD["logic.py"] and fs.f["main.py"] == OLD["main.py"]   # 아무것도 안 바뀜
    assert not fs.listdir("update")                                                       # 못 믿는 묶음은 지운다
    assert updater.STATE not in fs.f


def test_bundle_signed_by_wrong_key_is_rejected():
    fs = device(bundle(NEW, key=OTHER_KEY))                                               # 공격자가 자기 키로 서명
    assert check(fs) == "reject bad_signature" and fs.f["logic.py"] == OLD["logic.py"]


def test_rollback_to_older_or_same_version_is_rejected_even_with_valid_signature():
    st = {"version": 5, "confirmed": True, "boots": 0, "files": [], "prev": 4}
    for v in (5, 4, 1):                                                                    # 서명이 맞는 "옛 묶음 재사용" 공격
        fs = device(bundle(NEW, version=v), state=st)
        assert check(fs) == "reject rollback", v
        assert fs.f["logic.py"] == OLD["logic.py"]


def test_wrong_product_rejected():
    assert check(device(bundle(NEW, product="other-device"))) == "reject bad_manifest"


@pytest.mark.parametrize("bad", ["../etc/passwd.py", "sub/x.py", "Logic.py", "x.sh", "fw_pubkey.py", "updater.py",
                                 "ecdsa_p256.py", "rtu_secrets.py", "boot.py", "a b.py", "", ".py", "x\x00.py"])
def test_path_traversal_and_protected_files_cannot_be_updated(bad):
    """서명이 맞아도(= 우리 키로 서명한 실수 · 침해된 빌드) 신뢰 기준 · 검증기 · 비밀값은 업데이트가 덮어쓰지 못한다."""
    assert not updater.safe_name(bad)
    fs = device(bundle({bad: b"x", "logic.py": NEW["logic.py"]}))
    assert check(fs) == "reject bad_path" and fs.f["logic.py"] == OLD["logic.py"]


def test_new_file_added_by_update_is_removed_on_rollback():
    files = dict(NEW, **{"extra_mod.py": b"# new module\n"})
    fs = device(bundle(files))
    assert check(fs) == "applied v2" and "extra_mod.py" in fs.f
    for _ in range(updater.MAX_BOOTS + 1):                                                 # 확인 없이 계속 부팅
        res = check(fs)
    assert res == "rollback v1"
    assert fs.f["logic.py"] == OLD["logic.py"] and "extra_mod.py" not in fs.f
    assert json.loads(fs.f[updater.STATE])["version"] == 1


def test_confirm_stops_the_rollback_and_unlocks_next_update():
    fs = device(bundle(NEW))
    check(fs)
    assert updater.confirm(fs) is True
    for _ in range(10):
        assert check(fs) == ""                                                             # 확인됐으므로 되돌리지 않는다
    assert fs.f["logic.py"] == NEW["logic.py"]
    fs.f.update(bundle({"logic.py": b"# v3\n"}, version=3))
    assert check(fs) == "applied v3"


def test_next_bundle_waits_while_previous_update_is_unconfirmed():
    fs = device(bundle(NEW))
    check(fs)
    fs.f.update(bundle({"logic.py": b"# v3\n"}, version=3))
    assert check(fs) == "pending_confirm" and fs.f["logic.py"] == NEW["logic.py"]


@pytest.mark.parametrize("crash_at", range(1, 12))
def test_power_loss_at_any_point_during_apply_never_leaves_a_half_updated_device(crash_at):
    """적용 중 어느 쓰기에서 전원이 나가도 다음 부팅에서 '전부 옛것' 이거나 '전부 새것' 이다 (섞이지 않는다)."""
    fs = device(bundle(NEW))
    fs.crash_after = crash_at
    try:
        check(fs)
    except OSError:
        pass
    fs.crash_after = None
    check(fs)                                                                              # 다음 부팅: 복구 → (남은 묶음이 있으면) 다시 적용
    state = (fs.f["logic.py"], fs.f["main.py"])
    assert state in ((OLD["logic.py"], OLD["main.py"]), (NEW["logic.py"], NEW["main.py"])), (crash_at, state)
    assert updater.JOURNAL not in fs.f


def test_real_filesystem_roundtrip(tmp_path):
    """가짜가 아닌 진짜 파일 시스템(os)으로도 같은 결과 - RealFs 가 장치에서 쓰는 경로다."""
    fs = updater.RealFs(str(tmp_path))
    for n, d in OLD.items():
        fs.write(n, d)
    for n, d in bundle(NEW).items():
        fs.write(n, d)
    assert updater.boot_check(fs, PUB, out=lambda s: None) == "applied v2"
    assert fs.read("logic.py") == NEW["logic.py"] and fs.exists("backup/logic.py")
    assert fs.listdir("update") == []
