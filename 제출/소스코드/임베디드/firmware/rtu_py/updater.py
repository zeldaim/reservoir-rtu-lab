# updater.py - 서명된 펌웨어 업데이트만 적용한다 (3.23).
#
# 업데이트 묶음 = update/ 폴더의 manifest.json + manifest.sig + 파일들. 이 파일은 묶음이 "어디서 왔는지"는 상관하지 않는다
# (서버에서 받았든, 사람이 올렸든) - 서명이 맞고 · 해시가 맞고 · 버전이 올라갈 때만 적용한다. 전달 채널은 신뢰 대상이 아니다.
#
# 확인 순서 (앞 단계가 실패하면 뒤는 보지도 않는다):
#   1) 서명      manifest.json 의 바이트 그대로에 대한 ECDSA P-256 서명 (공개키는 fw_pubkey.py, 비밀키는 PC 의 빌드 PC 에만 있다)
#                서명을 확인하기 전에는 manifest 를 파싱하지 않는다 (공격자가 만든 JSON 을 해석하지 않는다)
#   2) 형식      schema · product · version 이 정수이고 현재 버전보다 커야 한다 (롤백 · 옛 묶음 재사용 차단)
#   3) 파일 이름 소문자/숫자/밑줄 + .py|.mpy 만 · 폴더 구분자 없음 · 보호 파일(신뢰 기준 · 검증기 · 비밀값)은 업데이트로 못 바꾼다
#   4) 해시      묶음 안 파일마다 크기와 SHA-256 이 manifest 와 같아야 한다
# 적용은 저널 → 백업 → 새 파일 쓰기 → 이름 바꿔 교체 → 상태 기록 순서다. 중간에 전원이 나가면 다음 부팅의 recover() 가 되돌린다.
# 적용 뒤 새 펌웨어가 건강하다고 confirm() 하지 못한 채 MAX_BOOTS 번 부팅하면 백업으로 되돌린다.
#
# 한계: 신뢰 기준(fw_pubkey.py)과 이 검증기(updater.py · ecdsa_p256.py)는 업데이트로 못 바꾼다 = 키 교체 · 검증기 수정은 물리적으로 다시 올려야 한다.
#       Wokwi 에서는 update/ 폴더에 파일을 넣는 방법이 제한적이라 실제 장치에서의 적용은 확인하지 못했다 (PC 시험 + 가짜 파일시스템).
import binascii
import hashlib
import json

import ecdsa_p256

STATE = "fw_state.json"          # {"version", "confirmed", "boots", "files", "prev"} - 현재 버전의 기준
JOURNAL = "fw_applying.json"     # 적용 중임을 알리는 표시 - 있으면 적용이 끝나지 못한 것
STAGE = "update"
BACKUP = "backup"
BASE_VERSION = 1                 # 상태 파일이 없는 장치(처음 올린 펌웨어)의 버전
PRODUCT = "rtu-py"
MAX_BOOTS = 3                    # 확인(confirm) 없이 이 횟수 부팅하면 되돌린다
MAX_FILES = 40
PROTECTED = ("fw_pubkey.py", "updater.py", "ecdsa_p256.py", "rtu_secrets.py", "boot.py")


# ── 파일 시스템 (장치: os, 시험: 메모리 가짜) ──
class RealFs:
    """MicroPython · CPython 공용 - os 모듈만 쓴다."""

    def __init__(self, root=""):
        import os
        self.os, self.root = os, root

    def _p(self, path):
        return (self.root + "/" + path) if self.root else path

    def exists(self, path):
        try:
            self.os.stat(self._p(path))
            return True
        except OSError:
            return False

    def read(self, path):
        with open(self._p(path), "rb") as f:
            return f.read()

    def write(self, path, data):
        d = path.rsplit("/", 1)[0] if "/" in path else ""
        if d and not self.exists(d):
            self.os.mkdir(self._p(d))
        with open(self._p(path), "wb") as f:
            f.write(data)

    def remove(self, path):
        if self.exists(path):
            self.os.remove(self._p(path))

    def rename(self, src, dst):
        """src 를 dst 로 (dst 가 있으면 바꾼다). FAT 에서는 대상이 있으면 실패하므로 먼저 지운다."""
        try:
            self.os.rename(self._p(src), self._p(dst))
        except OSError:
            self.remove(dst)
            self.os.rename(self._p(src), self._p(dst))

    def listdir(self, d):
        try:
            return self.os.listdir(self._p(d))
        except OSError:
            return []


def _hex(b):
    return binascii.hexlify(b).decode()


def safe_name(name):
    """업데이트가 쓸 수 있는 파일 이름인가 (경로 이탈 · 보호 파일 · 이상한 확장자 차단)."""
    if not isinstance(name, str) or not (4 <= len(name) <= 32) or name in PROTECTED:
        return False
    if not (name.endswith(".py") or name.endswith(".mpy")):
        return False
    stem = name.rsplit(".", 1)[0]
    for ch in stem:
        if not (("a" <= ch <= "z") or ("0" <= ch <= "9") or ch == "_"):
            return False                        # "/" ".." "\\" 공백 · 대문자 · 널 문자 전부 여기서 걸린다
    return True


def load_state(fs):
    if not fs.exists(STATE):
        return {"version": BASE_VERSION, "confirmed": True, "boots": 0, "files": [], "prev": BASE_VERSION}
    return json.loads(fs.read(STATE))


def save_state(fs, st):
    fs.write(STATE + ".tmp", json.dumps(st).encode())
    fs.rename(STATE + ".tmp", STATE)


# ── 확인 ──
def verify_bundle(fs, pub, cur_version, stage=STAGE, product=PRODUCT):
    """묶음을 확인한다. -> (True, manifest dict, "") 또는 (False, None, 이유). 파일은 아직 아무것도 바꾸지 않는다."""
    mpath, spath = stage + "/manifest.json", stage + "/manifest.sig"
    if not (fs.exists(mpath) and fs.exists(spath)):
        return False, None, "no_manifest"
    mbytes = fs.read(mpath)
    try:
        sig = binascii.unhexlify(fs.read(spath).strip())
    except (ValueError, binascii.Error):
        return False, None, "bad_signature_format"
    if not ecdsa_p256.verify(pub, mbytes, sig):
        return False, None, "bad_signature"          # 서명이 틀리면 JSON 도 열어보지 않는다
    try:
        m = json.loads(mbytes)
    except ValueError:
        return False, None, "bad_manifest"
    if not isinstance(m, dict) or m.get("schema") != 1 or m.get("product") != product:
        return False, None, "bad_manifest"
    ver = m.get("version")
    if not isinstance(ver, int) or isinstance(ver, bool):
        return False, None, "bad_manifest"
    if ver <= cur_version:
        return False, None, "rollback"               # 같은 버전 · 옛 버전 묶음은 서명이 맞아도 받지 않는다
    files = m.get("files")
    if not isinstance(files, list) or not (0 < len(files) <= MAX_FILES):
        return False, None, "bad_manifest"
    seen = []
    for f in files:
        if not isinstance(f, dict) or not safe_name(f.get("path")) or f["path"] in seen:
            return False, None, "bad_path"
        if not isinstance(f.get("size"), int) or not isinstance(f.get("sha256"), str):
            return False, None, "bad_manifest"
        seen.append(f["path"])
    for f in files:
        p = stage + "/" + f["path"]
        if not fs.exists(p):
            return False, None, "missing_file"
        data = fs.read(p)
        if len(data) != f["size"] or _hex(hashlib.sha256(data).digest()) != f["sha256"]:
            return False, None, "hash_mismatch"
    return True, m, ""


# ── 적용 · 복구 ──
def _clear_stage(fs, stage=STAGE):
    for n in fs.listdir(stage):
        fs.remove(stage + "/" + n)


def apply_bundle(fs, m, cur_version, stage=STAGE):
    names = [f["path"] for f in m["files"]]
    new_files = [n for n in names if not fs.exists(n)]
    fs.write(JOURNAL, json.dumps({"from": cur_version, "to": m["version"], "files": names, "new": new_files}).encode())
    for n in names:                                   # 1) 백업
        if n not in new_files:
            fs.write(BACKUP + "/" + n, fs.read(n))
    for f in m["files"]:                              # 2) 새 파일을 옆에 쓰고 3) 이름을 바꿔 교체
        n = f["path"]
        fs.write(n + ".new", fs.read(stage + "/" + n))
        fs.rename(n + ".new", n)
    save_state(fs, {"version": m["version"], "confirmed": False, "boots": 0, "files": names, "new": new_files, "prev": cur_version})
    fs.remove(JOURNAL)
    _clear_stage(fs, stage)


def _restore(fs, names, new_files):
    for n in names:
        if n in new_files:
            fs.remove(n)                              # 업데이트가 새로 만든 파일은 지운다
        elif fs.exists(BACKUP + "/" + n):
            fs.write(n + ".new", fs.read(BACKUP + "/" + n))
            fs.rename(n + ".new", n)
        fs.remove(n + ".new")


def recover(fs):
    """적용 도중 전원이 나갔는지 보고 되돌린다. -> 한 일 설명(없으면 "")."""
    if not fs.exists(JOURNAL):
        return ""
    j = json.loads(fs.read(JOURNAL))
    st = load_state(fs)
    if st["version"] == j["to"]:                      # 상태까지 쓰고 저널만 못 지운 경우 = 사실상 끝난 적용
        fs.remove(JOURNAL)
        return "journal_cleanup"
    _restore(fs, j["files"], j["new"])
    fs.remove(JOURNAL)
    return "recovered_v%d" % j["from"]


def rollback(fs):
    """확인 안 된 새 펌웨어를 백업으로 되돌린다."""
    st = load_state(fs)
    _restore(fs, st.get("files", []), st.get("new", []))
    save_state(fs, {"version": st["prev"], "confirmed": True, "boots": 0, "files": [], "new": [], "prev": st["prev"], "rolled_back": True})


def confirm(fs):
    """새 펌웨어가 건강하게 돌고 있다고 확인한다 (main 이 부팅 뒤 일정 시간 정상이면 부른다)."""
    st = load_state(fs)
    if not st["confirmed"]:
        st["confirmed"], st["boots"] = True, 0
        save_state(fs, st)
        return True
    return False


def boot_check(fs=None, pub=None, out=print):
    """부팅할 때 한 번 부른다. -> 사건으로 남길 한 줄 설명(할 일이 없으면 "").
    순서: 중단된 적용 복구 → 확인 안 된 새 펌웨어의 부팅 횟수 세기(넘으면 되돌림) → update/ 에 묶음이 있으면 확인 · 적용."""
    fs = fs or RealFs()
    note = recover(fs)
    st = load_state(fs)
    if not st["confirmed"]:
        st["boots"] += 1
        if st["boots"] > MAX_BOOTS:
            rollback(fs)
            out("FW 확인 없이 %d번 부팅 -> v%d 로 되돌림" % (MAX_BOOTS, st["prev"]))
            return "rollback v%d" % st["prev"]
        save_state(fs, st)
    if not fs.exists(STAGE + "/manifest.json"):
        return note
    st = load_state(fs)
    if not st["confirmed"]:                           # 앞 업데이트가 아직 확인되지 않았다 - 백업을 덮어쓰지 않으려고 기다린다
        out("FW 이전 업데이트가 확인되지 않아 새 묶음은 보류")
        return "pending_confirm"
    if pub is None:
        import fw_pubkey
        pub = fw_pubkey.PUBKEY
    ok, m, why = verify_bundle(fs, pub, st["version"])
    if not ok:
        _clear_stage(fs)                              # 못 믿는 묶음은 남겨 두지 않는다
        out("FW 업데이트 거부: %s" % why)
        return "reject " + why
    apply_bundle(fs, m, st["version"])
    out("FW 업데이트 적용: v%d -> v%d (%d개 파일), 확인 전까지 되돌릴 수 있다" % (st["version"], m["version"], len(m["files"])))
    return "applied v%d" % m["version"]
