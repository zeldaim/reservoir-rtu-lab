"""mqtt_pki.make_passwd: 비밀번호가 명령줄에 안 나가고, 해시가 안 되면 평문 passwd 를 남기지 않는다 (문서 3.46). Docker 없이 가짜 실행으로."""
import subprocess
from types import SimpleNamespace

import pytest

import mqtt_pki


def _fake_docker(calls, hash_it=True, rc=0):
    def run(argv, **kw):
        calls.append(argv)
        host_dir = argv[argv.index("-v") + 1].rsplit(":/c", 1)[0]
        f = mqtt_pki.Path(host_dir) / "passwd"
        if hash_it:          # mosquitto_passwd -U 처럼 같은 파일을 해시로 바꾼다
            f.write_text("".join(f"{l.split(':', 1)[0]}:$7$101$fakehash\n" for l in f.read_text().splitlines()))
        return SimpleNamespace(returncode=rc, stderr="boom" if rc else "")
    return run


def test_passwords_never_appear_on_the_command_line(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(subprocess, "run", _fake_docker(calls))
    pw = mqtt_pki.make_passwd(tmp_path)
    argv = " ".join(" ".join(c) for c in calls)
    assert len(calls) == 1 and "-U" in calls[0] and "-b" not in calls[0]
    assert not any(p in argv for p in pw.values())
    lines = (tmp_path / "passwd").read_text().splitlines()
    assert len(lines) == len(pw) and all(l.split(":", 1)[1].startswith("$") for l in lines)


@pytest.mark.parametrize("hash_it,rc", [(True, 1), (False, 0)])      # 실패 코드 · 성공 코드인데 해시 안 됨 둘 다
def test_plaintext_passwd_is_removed_when_hashing_fails(tmp_path, monkeypatch, hash_it, rc):
    monkeypatch.setattr(subprocess, "run", _fake_docker([], hash_it=hash_it, rc=rc))
    with pytest.raises(RuntimeError):
        mqtt_pki.make_passwd(tmp_path)
    assert not (tmp_path / "passwd").exists()
    assert not (tmp_path / "users.env").exists()
