"""pin_check 시험 - 임시 git 저장소에 합성 Dockerfile · compose 를 만들어 판정을 확인한다."""
import json
import subprocess

import pytest

import pin_check

D = "@sha256:" + "a" * 64
C = "b" * 40


def repo(tmp_path, files, exceptions=None):
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    subprocess.run(["git", "add", "-A"], cwd=tmp_path, check=True)
    doc = {"local_images": ["otlab-*", "rtu/*"], "exceptions": exceptions or []}
    return pin_check.check(tmp_path, doc)


def test_folder_without_git_is_walked_directly(tmp_path):
    """제출용 소스코드 묶음처럼 git 이 없는 사본: 파일을 직접 훑고, 숨은 폴더(.github 등) · __pycache__ 는 뺀다."""
    for rel, text in {"a/Dockerfile": "FROM python:3.12-slim\n", "b/compose.yml": f"image: redis{D}\n",
                      ".hidden/x.yml": "image: nginx:latest\n", "__pycache__/y.yml": "image: nginx:latest\n"}.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    r = pin_check.check(tmp_path, {"local_images": [], "exceptions": []})
    assert sorted(x["path"] for x in r["rows"]) == ["a/Dockerfile", "b/compose.yml"]
    assert bad(r) == [("a/Dockerfile", "python:3.12-slim")]


def bad(r):
    return sorted((x["path"], x["ref"]) for x in r["rows"] if not x["ok"])


def test_tag_only_fails_digest_passes(tmp_path):
    r = repo(tmp_path, {"a/Dockerfile": "FROM python:3.12-slim\n", "b/Dockerfile": f"FROM python:3.12-slim{D}\n"})
    assert r["ok"] is False and bad(r) == [("a/Dockerfile", "python:3.12-slim")]


def test_stage_alias_platform_and_scratch_are_not_external(tmp_path):
    text = f"FROM --platform=linux/amd64 debian{D} AS base\nFROM base\nFROM scratch\n"
    r = repo(tmp_path, {"Dockerfile": text})
    assert r["ok"] is True and [x["ref"] for x in r["rows"]] == ["debian" + D]


def test_branch_ref_fails_commit_passes(tmp_path):
    r = repo(tmp_path, {"x/Dockerfile": f"FROM a{D}\nARG SRC_REF=master\n", "y/Dockerfile": f"FROM a{D}\nARG SRC_REF={C}\n"})
    assert bad(r) == [("x/Dockerfile", "SRC_REF=master")]


def test_yaml_images_local_names_and_variables(tmp_path):
    compose = (f"services:\n  a:\n    image: grafana/grafana-oss:11.3.1  # 주석\n  b:\n    image: \"rtu/redis:8-up\"\n"
               f"  c:\n    image: otlab-node\n  d:\n    image: ${{IMG}}\n  e:\n    image: prom/prometheus:v2{D}\n")
    r = repo(tmp_path, {"compose.yml": compose})
    assert bad(r) == [("compose.yml", "${IMG}"), ("compose.yml", "grafana/grafana-oss:11.3.1")]


def test_exception_passes_and_stale_exception_fails(tmp_path):
    ex = [{"path": "Dockerfile", "ref": "python:3.10", "reason": "원본 보존"}]
    r = repo(tmp_path, {"Dockerfile": "FROM python:3.10\n"}, ex)
    assert r["ok"] is True and r["rows"][0]["why"].startswith("예외")
    r = repo(tmp_path, {"Dockerfile": f"FROM python:3.10{D}\n"}, ex)     # 고쳐졌는데 예외가 남음 → 실패
    assert r["ok"] is False and r["stale_exceptions"] == ex


def test_submission_copy_and_untracked_files_are_skipped(tmp_path):
    r = repo(tmp_path, {"제출/소스코드/Dockerfile": "FROM python:3.10\n", ".github/workflows/x.yml": "image: [a, b]\n"})
    (tmp_path / "untracked.yml").write_text("image: nginx:latest\n", encoding="utf-8")
    assert r["rows"] == [] and r["ok"] is True


def test_cli_exit_codes(tmp_path, capsys):
    repo(tmp_path, {"Dockerfile": "FROM nginx:1\n"})
    (tmp_path / "ex.json").write_text(json.dumps({"local_images": [], "exceptions": []}), encoding="utf-8")
    assert pin_check.main(["--root", str(tmp_path), "--exceptions", "ex.json"]) == 1
    assert "nginx:1" in capsys.readouterr().out
    assert pin_check.main(["--root", str(tmp_path), "--exceptions", "missing.json"]) == 2


def test_this_repository_is_pinned():
    """레포 자체 - 새 외부 이미지를 태그만으로 넣으면 여기서 실패한다."""
    from pathlib import Path
    root = Path(__file__).resolve().parent.parent
    doc = json.loads((root / "supply-chain/pin_exceptions.json").read_text(encoding="utf-8"))
    r = pin_check.check(root, doc)
    assert r["ok"] is True, [x for x in r["rows"] if not x["ok"]] + r["stale_exceptions"]
    assert len(r["rows"]) >= 30
