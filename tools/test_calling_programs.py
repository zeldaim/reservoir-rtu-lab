"""다른 프로그램을 부르는 코드의 규칙을 CI 가 지킨다 (OpenSSF LFD121 "Calling Other Programs", 문서 3.46).

레포의 모든 .py 를 AST 로 읽어서 아래 패턴이 하나라도 있으면 실패한다. grep 이 아니라 AST 라 여러 줄에 걸친 호출도 잡는다.
  1) SQL: execute/executemany/executescript 의 첫 인자가 f-string · 문자열 + · % · .format()  -> 자리표시자(?)로 값만 따로 넘길 것 (CWE-89)
  2) 셸: shell=True, os.system, os.popen, subprocess.getoutput/getstatusoutput                   -> 인자 리스트로 프로그램을 직접 부를 것 (CWE-78)
  3) 받은 문자열을 코드로 실행: eval(), exec()                                                    (CWE-94)
  4) 비밀번호 · 토큰을 명령줄 인자로 넘기기: subprocess 인자 리스트에 이름이 pw · password · token · secret 인 변수  (CWE-214, 프로세스 목록에 보인다)
     같은 파일 안의 감싸는 함수(def docker(*args): subprocess.run([..., *args]))를 거친 호출도 본다 (2026-12-08, 처음엔 놓쳤다)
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
PASS_THROUGH = {"enumerate", "zip", "sorted", "reversed", "list", "tuple", "iter", "dict", "set"}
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


def _carried_names(node: ast.AST):
    """식의 값이 그대로 담고 있을 수 있는 이름들. 함수 호출의 '인자'는 따라가지 않는다 -
    `code = req(url, {"X-Token": token})[0]` 의 code 는 응답 코드지 토큰이 아니다 (12-08 감싸는 함수 검사를 넣으며 생긴 오탐).
    호출 대상(`pw.items()` 의 pw)은 따라간다."""
    if isinstance(node, ast.Call):
        yield from _carried_names(node.func)
        if isinstance(node.func, ast.Name) and node.func.id in PASS_THROUGH:      # enumerate(pw.items()) 는 값을 그대로 넘긴다
            for a in node.args:
                yield from _carried_names(a)
        return
    if isinstance(node, ast.Name):
        yield node.id
        return
    if isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
        # 내포 안에서 새로 묶인 이름(`{n: s for n, s in ...}` 의 s)은 바깥 변수가 아니다 - 이름이 같아도 따라가지 않는다
        bound = {t.id for g in node.generators for t in ast.walk(g.target) if isinstance(t, ast.Name)}
        for g in node.generators:
            yield from _carried_names(g.iter)
        for part in ((node.key, node.value) if isinstance(node, ast.DictComp) else (node.elt,)):
            yield from (x for x in _carried_names(part) if x not in bound)
        return
    if isinstance(node, ast.Attribute):
        yield node.attr
    if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, str):
        yield node.slice.value                                                      # cfg['token']
    for child in ast.iter_child_nodes(node):
        yield from _carried_names(child)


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
            if src is not None and any(SECRET_NAME.search(x) or x in tainted for x in _carried_names(src)):
                tainted |= {t.id for t in ast.walk(dst) if isinstance(t, ast.Name)}

    # 감싸는 함수: *args 를 그대로 subprocess 인자 리스트에 펼쳐 넣는 함수. 이걸 거치면 처음 버전은 못 봤다
    # (smartgrid/mqtt_security_demo.py 의 docker('run', ..., 'mosquitto_passwd', '-b', ..., u, p) 가 12-08 까지 남아 있었다).
    wrappers: set[str] = set()
    for fn in ast.walk(tree):
        if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) and fn.args.vararg:
            va = fn.args.vararg.arg
            for c in ast.walk(fn):
                if (isinstance(c, ast.Call) and isinstance(c.func, ast.Attribute) and isinstance(c.func.value, ast.Name)
                        and c.func.value.id == "subprocess" and c.func.attr in SUBPROC_FUNCS and c.args
                        and va in set(_names_in(c.args[0]))):
                    wrappers.add(fn.name)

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
        if isinstance(f, ast.Name) and f.id in wrappers and node.args:
            leaked = sorted({n for a in node.args for n in _names_in(a) if SECRET_NAME.search(n) or n in tainted})
            if leaked:
                report(node, f"비밀값 {leaked} 을 {f.id}() 를 거쳐 명령줄 인자로 넘김 - 프로세스 목록에 보인다 (CWE-214)")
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
        "def docker(*a):\n    subprocess.run(['docker', *a])\nfor u, p in pw.items():\n    docker('run', 'img', 'mosquitto_passwd', '-b', 'f', u, p)": "CWE-214",
        "x = cfg['token']\nsubprocess.run(['tool', x])": "CWE-214",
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
        "code = req('u', {'X-Token': token})[0]\nsubprocess.run(['echo', str(code)])",       # 토큰으로 부른 결과(응답 코드)는 비밀이 아니다
        "s = load_secrets()\nd = {n: s for n, s in svc.items()}\nsubprocess.run(['echo', *d])",             # 내포 안의 s 는 바깥 s 가 아니다
        "def docker(*a):\n    subprocess.run(['docker', *a])\ndocker('run', 'img', 'mosquitto_passwd', '-U', '/c/passwd')",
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
