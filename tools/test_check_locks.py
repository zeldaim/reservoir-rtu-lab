"""tools/check_locks.py - requirements 와 잠금 파일이 어긋나면 잡는다 (Dependabot PR 이 lock 을 안 고치는 경우)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_locks as c  # noqa: E402


def _repo(tmp_path, req, lock):
    (tmp_path / "r.txt").write_text(req, encoding="utf-8")
    (tmp_path / "r.lock").write_text(lock, encoding="utf-8")
    return [("r.txt", "r.lock")]


def test_matching_pins_pass(tmp_path):
    pairs = _repo(tmp_path, "fastapi==0.165.0\n# comment\n", "fastapi==0.165.0 \\n    --hash=sha256:aa\n")
    assert c.check(pairs, tmp_path) == []


def test_bumped_requirement_without_relock_fails(tmp_path):
    pairs = _repo(tmp_path, "uvicorn==0.54.0\n", "uvicorn==0.32.1 \\n    --hash=sha256:bb\n")
    assert c.check(pairs, tmp_path) == ["r.txt: uvicorn==0.54.0 인데 r.lock 에는 0.32.1"]


def test_repository_locks_match_now():
    assert c.check() == []


# ── tools/relock.py: 어긋난 패키지 이름만 골라 다시 잠근다 (deps-lock.yml) ──
import relock as r  # noqa: E402


def test_relock_picks_only_mismatched_packages(tmp_path, monkeypatch):
    (tmp_path / "a.txt").write_text("fastapi==0.168.0\nuvicorn==0.56.0\nhttpx==0.29.0\n", encoding="utf-8")
    (tmp_path / "a.lock").write_text("fastapi==0.165.1 \\\nhttpx==0.29.0 \\\nuvicorn==0.56.0 \\\n", encoding="utf-8")
    (tmp_path / "b.lock").write_text("fastapi==0.168.0 \\\nhttpx==0.29.0 \\\nuvicorn==0.55.0 \\\n", encoding="utf-8")
    monkeypatch.setattr(r, "PAIRS", [("a.txt", "a.lock"), ("a.txt", "b.lock")])
    assert r.stale_packages(tmp_path) == ["fastapi", "uvicorn"]


def test_relock_has_nothing_to_do_on_the_repository_now():
    assert r.stale_packages() == []
