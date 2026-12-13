#!/usr/bin/env python3
"""개발 문서 '부록 F. 핵심 코드 해설'을 실제 소스에서 그대로 뽑아 넣는다.

  python tools/gen_code_appendix.py            # docs/archive/개발문서_초안.md 의 표시 구간을 다시 쓴다
  python tools/gen_code_appendix.py --check    # 문서의 발췌가 지금 코드와 같은지만 본다 (다르면 종료 코드 1)
  python tools/gen_code_appendix.py --dump     # 발췌만 화면에 (해설 작성용)

코드는 손으로 옮겨 적지 않는다 - 파일 · 이름으로 찾아 원문 그대로 넣는다. 해설은 docs/code_notes.json 에 있다.
찾는 방법:
  py:이름        파이썬 함수 · 클래스 · 메서드 · 모듈 상수 (점으로 중첩: create_app.keep, RedisState.claim_seq)
  c:이름         C/C++ 함수 (선언 줄부터 0열의 '}' 까지)
  re:시작|끝[|n]  정규식 두 개 사이 줄 (끝 줄 포함, n 을 주면 끝 줄 뒤 n 줄 더)
"""
from __future__ import annotations

import ast
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOC = ROOT / "docs" / "archive" / "개발문서_초안.md"
NOTES = ROOT / "docs" / "code_notes.json"
BEGIN, END = "<!-- 코드 부록: 자동 생성 시작 (tools/gen_code_appendix.py) -->", "<!-- 코드 부록: 자동 생성 끝 -->"
LANG = {".py": "python", ".ino": "cpp", ".c": "c", ".h": "c", ".tf": "hcl", ".sh": "sh", ".json": "json", ".conf": "nginx"}


def read(path: str) -> list[str]:
    return (ROOT / path).read_text(encoding="utf-8").replace("\r\n", "\n").split("\n")


def find_py(path: str, name: str) -> tuple[int, int]:
    lines = read(path)
    tree = ast.parse("\n".join(lines))
    nodes = [tree]
    for part in name.split("."):
        found = None
        for parent in nodes:
            for n in ast.walk(parent) if parent is tree else ast.iter_child_nodes(parent):
                if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and n.name == part:
                    found = n
                    break
                if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == part for t in n.targets):
                    found = n
                    break
            if found:
                break
        if not found:
            raise SystemExit(f"{path}: '{name}' 를 찾지 못함")
        nodes = [found]
    n = nodes[0]
    start = min([n.lineno] + [d.lineno for d in getattr(n, "decorator_list", [])])
    return start, n.end_lineno


def find_c(path: str, name: str) -> tuple[int, int]:
    lines = read(path)
    pat = re.compile(rf"^[A-Za-z_][\w\s\*&:<>]*\b{re.escape(name)}\s*\(")
    for i, l in enumerate(lines):
        if pat.match(l) and not l.rstrip().endswith(";"):
            for j in range(i, len(lines)):
                if lines[j].startswith("}"):
                    return i + 1, j + 1
    raise SystemExit(f"{path}: C 함수 '{name}' 를 찾지 못함")


def find_re(path: str, spec: str) -> tuple[int, int]:
    parts = spec.split("|")
    a, b, extra = parts[0], parts[1], int(parts[2]) if len(parts) > 2 else 0   # 셋째 값: 끝 줄 뒤로 몇 줄 더
    lines = read(path)
    for i, l in enumerate(lines):
        if re.search(a, l):
            for j in range(i, len(lines)):
                if re.search(b, lines[j]) and (j > i or a == b):
                    return i + 1, j + 1 + extra
    raise SystemExit(f"{path}: 구간 '{spec}' 를 찾지 못함")


def excerpt(path: str, sel: str) -> tuple[int, int, str]:
    kind, name = sel.split(":", 1)
    s, e = {"py": find_py, "c": find_c, "re": find_re}[kind](path, name)
    lines = read(path)[s - 1:e]
    return s, e, "\n".join(lines).rstrip()


def render(notes: dict) -> str:
    out = [BEGIN, "",
           "> 아래 코드는 손으로 옮긴 것이 아니라 `tools/gen_code_appendix.py` 가 저장소의 파일에서 **원문 그대로** 뽑은 것이다 (파일 · 줄 번호 표시). "
           "코드가 바뀌면 다시 실행하고, `--check` 로 문서와 코드가 어긋났는지 본다. 해설 원본은 `docs/code_notes.json`.", ""]
    for sec in notes["sections"]:
        out += [f"#### {sec['title']}", ""]
        if sec.get("intro"):
            out += [sec["intro"], ""]
        for it in sec["items"]:
            s, e, code = excerpt(it["path"], it["sel"])
            lang = LANG.get(Path(it["path"]).suffix, "")
            out += [f"##### {it['id']} {it['title']}", "", f"`{it['path']}` {s}~{e}줄", "", f"```{lang}", code, "```", ""]
            for label, key in (("무엇을 하나", "what"), ("왜 이렇게 했나", "why"), ("볼 점", "look")):
                if it.get(key):
                    out.append(f"- **{label}:** {it[key]}")
            out.append("")
    out.append(END)
    return "\n".join(out)


def main() -> int:
    notes = json.loads(NOTES.read_text(encoding="utf-8"))
    if "--dump" in sys.argv:
        for sec in notes["sections"]:
            for it in sec["items"]:
                s, e, code = excerpt(it["path"], it["sel"])
                print(f"===== {it['id']} {it['path']} {s}-{e} ({e - s + 1}줄)\n{code}\n")
        return 0
    block = render(notes)
    with open(DOC, encoding="utf-8", newline="") as f:      # 줄바꿈을 바꾸지 않고 읽어야 CRLF 를 알아본다
        doc = f.read()
    nl = "\r\n" if "\r\n" in doc else "\n"
    doc = doc.replace("\r\n", "\n")
    if BEGIN not in doc:
        raise SystemExit(f"문서에 표시 구간이 없다: {BEGIN}")
    a, b = doc.index(BEGIN), doc.index(END) + len(END)
    new = doc[:a] + block + doc[b:]
    if "--check" in sys.argv:
        if new != doc:
            print("개발 문서의 코드 발췌가 지금 코드와 다르다 - python tools/gen_code_appendix.py 로 다시 만들 것")
            return 1
        return 0
    DOC.write_text(new.replace("\n", nl), encoding="utf-8", newline="")
    print(f"부록 F: 발췌 {sum(len(s['items']) for s in notes['sections'])}개")
    return 0


if __name__ == "__main__":
    sys.exit(main())
