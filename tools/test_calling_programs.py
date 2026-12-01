"""다른 프로그램을 부르는 코드의 규칙을 CI 가 지킨다 (OpenSSF LFD121 "Calling Other Programs", 문서 3.46).

레포의 모든 .py 를 AST 로 읽어서 아래 패턴이 하나라도 있으면 실패한다. grep 이 아니라 AST 라 여러 줄에 걸친 호출도 잡는다.
  1) SQL: execute/executemany/executescript 의 첫 인자가 f-string · 문자열 + · % · .format()  -> 자리표시자(?)로 값만 따로 넘길 것 (CWE-89)
  2) 셸: shell=True, os.system, os.popen, subprocess.getoutput/getstatusoutput                   -> 인자 리스트로 프로그램을 직접 부를 것 (CWE-78)
  3) 받은 문자열을 코드로 실행: eval(), exec()                                                    (CWE-94)
  4) 비밀번호 · 토큰을 명령줄 인자로 넘기기: subprocess 인자 리스트에 이름이 pw · password · token · secret 인 변수  (CWE-214, 프로세스 목록에 보인다)
예외가 꼭 필요하면 그 줄에 `# calling-ok: <이유>` 를 단다 (이유 없이 끄지 않게 이유를 필수로).
"""
from __future__ import annotations

import ast
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKIP_DIRS = {".git", "__pycache__", ".venv", "venv", "node_modules"}
SQL_CALLS = {"execute", "executemany", "executescript"}
SHELL_FUNCS = {("os", "system"), ("os", "popen"), ("subprocess", "getoutput"), ("subprocess", "getstatusoutput")}
SUBPROC_FUNCS = {"run", "call", "check_call", "check_output", "Popen"}
SECRET_NAME = re.compile(r"(^|_)(pw|pwd|passwd|password|token|secret)s?($|_)", re.I)


def _py_files():
    for p in ROOT.rglob("*.py"):
        if not SKIP_DIRS.intersection(p.relative_to(ROOT).parts):
            yield p


def _dynamic_string(node: ast.AST) -> bool:
    """값이 문자열 조립으로 만들어지는가 (f-string, +, %, .format)."""
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return True
    return isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format"


def _names_in(node: ast.AST):
    for n in ast.walk(node):
        if isinstance(n, ast.Name):
            yield n.id
        elif isinstance(n, ast.Attribute):
            yield n.attr


def findings(source: str, path: str = "<src>") -> list[str]:
    tree = ast.parse(source, filename=path)
    lines = source.splitlines()
    out = []
    # 이름만 보면 `for u, p in pw.items()` 의 p 를 놓친다 (처음 버전이 실제로 mqtt_pki.py 를 놓쳤다).
    # 비밀값 이름이 들어간 식에서 꺼내 담은 변수도 비밀값으로 본다 (한 단계 전파 - for 와 = 만).
    tainted: set[str] = set()
    for _ in range(2):
        for n in ast.walk(tree):
            src, dst = ((n.iter, n.target) if isinstance(n, ast.For)
                        else (n.value, n.targets[0]) if isinstance(n, ast.Assign) and len(n.targets) == 1 else (None, None))
            if src is not None and any(SECRET_NAME.search(x) or x in tainted for x in _names_in(src)):
                tainted |= {t.id for t in ast.walk(dst) if isinstance(t, ast.Name)}

    def report(node, msg):
        if "# calling-ok:" not in lines[node.lineno - 1]:
            out.append(f"{path}:{node.lineno}: {msg}")

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        f = node.func
        attr = f.attr if isinstance(f, ast.Attribute) else None
        base = f.value.id if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name) else None
        if attr in SQL_CALLS and node.args and _dynamic_string(node.args[0]):
            report(node, "SQL 을 문자열로 조립함 - 자리표시자(?)를 쓸 것 (CWE-89)")
        if (base, attr) in SHELL_FUNCS:
            report(node, f"{base}.{attr}() 는 셸을 거친다 - subprocess.run([...]) 로 직접 부를 것 (CWE-78)")
        if any(k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True for k in node.keywords):
            report(node, "shell=True - 인자 리스트로 직접 부를 것 (CWE-78)")
        if isinstance(f, ast.Name) and f.id in ("eval", "exec"):
            report(node, f"{f.id}() 로 문자열을 코드로 실행함 (CWE-94)")
        if base == "subprocess" and attr in SUBPROC_FUNCS and node.args:
            leaked = sorted({n for n in _names_in(node.args[0]) if SECRET_NAME.search(n) or n in tainted})
            if leaked:
                report(node, f"비밀값 {leaked} 을 명령줄 인자로 넘김 - 프로세스 목록에 보인다. 파일 · 표준입력으로 (CWE-214)")
    return out


# ── 검사기 자체가 맞게 동작하는지 (틀린 예는 잡고, 맞는 예는 통과) ──
def test_detector_catches_each_bad_pattern():
    bad = {
        "db.execute(f\"SELECT * FROM t WHERE a='{x}'\")": "CWE-89",
        "db.execute(\"SELECT * FROM t WHERE a='\" + x + \"'\")": "CWE-89",
        "db.execute(\n    'SELECT * FROM t WHERE a=%s' % x)": "CWE-89",
        "db.executemany('INSERT INTO {} VALUES (?)'.format(t), rows)": "CWE-89",
        "subprocess.run('ls ' + d, shell=True)": "CWE-78",
        "os.system('ping ' + host)": "CWE-78",
        "eval(user_text)": "CWE-94",
        "subprocess.run(['tool', '-b', user, pw])": "CWE-214",
        "subprocess.run(['curl', '-H', 'Bearer ' + api_token])": "CWE-214",
        "for u, p in pw.items():\n    subprocess.run(['mosquitto_passwd', '-b', 'f', u, p])": "CWE-214",
    }
    for src, cwe in bad.items():
        got = findings(src)
        assert got and cwe in got[0], (src, got)


def test_detector_passes_the_safe_forms():
    good = [
        "db.execute('SELECT * FROM t WHERE a=?', (x,))",
        "db.execute('SELECT a FROM t '\n           'WHERE b=? ORDER BY id', (x,))",
        "db.execute(f'SELECT * FROM t')",                                    # 값이 끼어들지 않은 f-string
        "subprocess.run(['nft', '-f', '-'], input=script, check=True)",
        "subprocess.run(['mosquitto_passwd', '-U', '/c/passwd'])",
        "ast.literal_eval(s)",
        "subprocess.run('make', shell=True)  # calling-ok: 고정 문자열, 시험용",
    ]
    for src in good:
        assert findings(src) == [], (src, findings(src))


def test_repository_has_no_unsafe_calls():
    found = []
    for p in _py_files():
        try:
            src = p.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        if p.resolve() == Path(__file__).resolve():
            continue                                    # 이 파일의 예시 문자열은 코드가 아니라 데이터
        found += findings(src, str(p.relative_to(ROOT)))
    assert not found, "다른 프로그램을 안전하지 않게 부르는 곳:\n" + "\n".join(found)
