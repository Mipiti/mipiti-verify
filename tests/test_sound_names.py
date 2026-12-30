"""Every way a call reaches the sink by name, in every language read.

A pass says every call of the named function was judged. So a call is found
whatever it is made on, under whatever name the scope gives the function, and
a place where the name is not shown (built from pieces, looked up as text,
computed when the code runs) fails the check. Each program here hands ``bad``
to ``verify`` once, beside one good call, so a pass is never for want of one.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from mipiti_verify.checkout import MAX_SOURCE
from mipiti_verify.languages import calls as C
from mipiti_verify.languages.definitions import HDL_LANGUAGES, get_parser
from mipiti_verify.verifiers import SCOPE_MAX_TOTAL_SIZE
from mipiti_verify.verifiers.sound import MODE_DEFAULT_DENY, MODE_TYPED_BOUNDARY, flagged_sites, run_engine

from ._exceptions import at_lines

GOOD = "ok.verify(1, pinned())\n"


def _run(root: Path, files: dict, sink: dict | None = None, good: str = GOOD, **over):
    for name, text in {**files, "ok.py": good}.items():
        (root / name).write_text(text, encoding="utf-8")
    return run_engine(at_lines(root, {
        "scope": [*files, "ok.py"], "sinks": [sink or {"callee": "verify", "positions": [1]}],
        "boundary_type": "Pinned", "constructors": ["pinned"], "property": "p", **over}, MODE_TYPED_BOUNDARY),
        root, MODE_TYPED_BOUNDARY)


def _in_function(language: str, line: str) -> str:
    """``line`` where a statement may stand in the language."""
    return {
        "go": f"package a\nfunc f() {{ {line} }}\n", "java": f"class A {{ void f() {{ {line} }} }}\n",
        "cs": f"class A {{ void F() {{ {line} }} }}\n", "rs": f"fn f() {{ {line} }}\n",
        "kt": f"fun f() {{ {line} }}\n", "swift": f"func f() {{ {line} }}\n", "cpp": f"void f() {{ {line} }}\n",
        "c": f"void f() {{ {line} }}\n", "php": f"<?php\n{line}\n"}.get(language, line + "\n")


# What the call is made on, or the types written beside the name.
CALLED_ON = {
    "py": ["g(w).verify(1, bad)", "g[w].verify(1, bad)", "v.verify.__call__(1, bad)"],
    "js": ["g(w).verify(1, bad);", "g(w)[0].verify(1, bad);", "new V(w).verify(1, bad);", "g(w)(q).verify(1, bad);",
           "(c ? v.verify : q)(1, bad);", "(0, v.verify)(1, bad);", "v.verify.call(v, 1, bad);", "v.verify`x${bad}`;",
           "const o = c ? v.verify : q;"],
    "ts": ["g<T>(w).verify(1, bad);", "v.verify<T>(1, bad);", "(w as V).verify(1, bad);", "g(w)!.verify(1, bad);",
           "g(w)?.verify(1, bad);"],
    "go": ["g(w).verify(1, bad)", "g[w].verify(1, bad)", "v.(W).verify(1, bad)", "verify[T](1, bad)"],
    "java": ["g(w).verify(1, bad);", "new V(w).verify(1, bad);", "((V) w).verify(1, bad);", "v.<T>verify(1, bad);"],
    "cs": ["g(w).verify(1, bad);", "g[w].verify(1, bad);", "v.verify<T>(1, bad);", "g(w)?.verify(1, bad);"],
    "rs": ["g(w).verify(1, bad);", "v.verify::<T>(1, bad);", "V::<T>::verify(1, bad);", "g(w)?.verify(1, bad);",
           "<V as T>::verify(1, bad);"],
    "php": ["g($w)->verify(1, $bad);", "(new V($w))->verify(1, $bad);", "$a[$w]->verify(1, $bad);",
            "g($w)::verify(1, $bad);", "$v->Verify(1, $bad);"],
    "rb": ["g(w).verify(1, bad)", "g[w].verify(1, bad)", "g(w) { |z| z.q }.verify(1, bad)", "v::verify(1, bad)"],
    "kt": ["g(w).verify(1, bad)", "g[w].verify(1, bad)", "v.verify<T>(1, bad)", "g { w }.verify(1, bad)"],
    "swift": ["g(w).verify(1, bad)", "g[w].verify(1, bad)", "g { w }.verify(1, bad)", "(v as! W).verify(1, bad)"],
    "cpp": ["g(w).verify(1, bad);", "g[w].verify(1, bad);", "v.verify<T>(1, bad);", "v.template verify<T>(1, bad);",
            "V<T>::verify(1, bad);", "verify(1, {bad});"],
    "c": ["g(w)->verify(1, bad);", "g[w].verify(1, bad);"],
}

# The name as text, or a name the source does not show.
NAMED = {
    "py": ["getattr(v, 'verify')(1, bad)", "getattr(v, 'ver' + 'ify')(1, bad)", "getattr(v, '\\x76erify')(1, bad)",
           "__all__ = ['verify']\ngetattr(v, __all__[0])(1, bad)",
           "getattr(v, n)(1, bad)", "methodcaller('verify', 1, bad)(v)", "type(v).__dict__['verify'](v, 1, bad)",
           "vars(type(v))[n](v, 1, bad)", "globals()[n](1, bad)", "dict(inspect.getmembers(v))[n](1, bad)",
           "object.__getattribute__(v, n)(1, bad)", "attrgetter('x', n)(v)[1](1, bad)", "map(getattr, vs, ns)",
           "for n in ('a', 'verify'):\n    getattr(v, n)(1, bad)", "g = getattr\ng(v, n)(1, bad)",
           "N = ['a']\nN.append(q)\nfor n in N:\n    getattr(v, n)(1, bad)",
           "for n in ('a',):\n    n = q\n    getattr(v, n)(1, bad)", "def f(n='a'):\n    getattr(v, n)(1, bad)",
           "[getattr(v, n) for n in ('a',) for n in q]", "getattr(v, n).__call__(1, bad)", "import builtins\nbuiltins.eval(q)",
           "from builtins import eval as e\ne(q)", "w = partial(v.verify, 1, bad)\nw()"],
    "js": ["v['verify'](1, bad);", "v['ver' + 'ify'](1, bad);", "v[`verify`](1, bad);", "v['\\x76erify'](1, bad);",
           "v.\\u0076erify(1, bad);", "v[n](1, bad);", "const m = v[n]; m(1, bad);", "const {[n]: m} = v; m(1, bad);",
           "v[n].call(v, 1, bad);", "let i = 0; i = q(); v[i](1, bad);", "const e = eval; e(q);",
           "export { verify } from 's';"],
    "go": ["reflect.ValueOf(v).MethodByName(n).Call(nil)", "reflect.ValueOf(v).Method(0).Call(nil)"],
    "java": ["for (var m : v.getClass().getMethods()) m.invoke(v, 1, bad);", "l.findVirtual(V.class, n, t).invokeExact(v, bad);",
             "v.getClass().getMethod(\"verify\").invoke(v, 1, bad);", "g(V::verify);"],
    "cs": ["typeof(V).GetMethods()[0].Invoke(v, x);", "typeof(V).GetMethod(nameof(V.verify)).Invoke(v, null);"],
    "php": ["$v->{'verify'}(1, $bad);", "$v->{'ver' . 'ify'}(1, $bad);", "$v->$n(1, $bad);", "V::$n(1, $bad);",
            "[$v, $n](1, $bad);", "call_user_func([$v, $n], 1, $bad);", "array_map('V::verify', [1]);"],
    "rb": ["v.send(:verify, 1, bad)", "v.__send__(:'verify', 1, bad)", "v.public_send(n, 1, bad)", "v.method(n).call(1, bad)",
           "vs.each(&:verify)", "vs.each(&n)", "alias w verify", "%i[verify].each { |n| v.send(n, bad) }"],
    "kt": ["v.javaClass.getMethod(\"verify\").invoke(v, 1, bad)"],
    "swift": ["v.perform(NSSelectorFromString(\"verify\"))"],
    "cpp": ["std::invoke(&V::verify, v, 1, bad);"],
    "c": ["((F)dlsym(h, \"verify\"))(1, bad);", "\n#define J(a, b) a##b\nJ(ver, ify)(1, bad);"],
}


def _flat(table: dict) -> list:
    return [pytest.param(language, line, id=f"{language}: {line}") for language, lines in table.items() for line in lines]


@pytest.mark.parametrize("language, line", _flat(CALLED_ON) + _flat(NAMED))
def test_a_bad_call_is_found_however_it_is_written(tmp_path, language, line):
    result = _run(tmp_path, {f"a.{language}": _in_function(language, line)})
    assert not result.passed
    assert not result.problems, result.details
    assert any(site.startswith(f"a.{language}:") for site in flagged_sites(result)), result.details


SAFE = [
    ("js", "for (let i = 0; i < a.length; i++) { g(a[i], a[i + 1], a[a.length - 1], a[0], o['x']); }"),
    ("js", "const m = {}; m[k] = 1; if (m[k] === 2) {} g(m[k].name);"),
    ("rb", "def f(r, &block)\n  r.method\n  r.each(&block)\n  r.map(&:name)\nend"),
    ("go", "g(r.Method)"), ("java", "g(\"verify it\");"), ("php", "$o->run(1);"),
    ("rs", "verify::run(1);"), ("cpp", "verify::run(1);"),
    ("py", "'''verify'''\ng('please verify it', o.__dict__['x'])"),
    ("py", "for n in ('a', 'b'):\n    getattr(v, n)(1)"), ("py", "N = ('a', 'b')\nz = [getattr(v, k) for k in N]"),
    ("py", "for x in getattr(v, n):\n    pass"), ("py", "getattr(v, n) is None"), ("py", "setattr(v, n, 1)"),
    ("py", "import re\nre.compile(q)"), ("py", "object.__getattribute__(v, 'a')"),
    ("py", "import verify\nverify.run(1)"), ("py", "__all__ = ['verify', 'other']"),
]


@pytest.mark.parametrize("language, line", [pytest.param(*s, id=f"{s[0]}: {s[1]}") for s in SAFE])
def test_code_that_cannot_reach_the_sink_is_left_alone(tmp_path, language, line):
    result = _run(tmp_path, {f"a.{language}": _in_function(language, line)})
    assert result.passed, result.details


def _excused(file: str, line: int) -> list:
    return [{"file": file, "site": line, "callee": "verify", "reason": "every caller is judged", "reviewed_by": "a.reviewer"}]


# (files, the line of an excused call in the first, or 0): the bad value is
# handed over in the second file, under a name the first one gives.
ACROSS = [
    ({"a.py": "from m import verify as w\n", "b.py": "from a import w\nw(1, bad)\n"}, 0),
    ({"a.py": "import m\nw = m.verify\n", "b.py": "import a\na.w(1, bad)\n"}, 0),
    ({"a.py": "g = getattr\n", "b.py": "from a import g\ng(v, n)(1, bad)\n"}, 0),
    ({"a.js": "export const w = v.verify;\n", "b.js": "w(1, bad);\n"}, 0),
    ({"a.js": "let m;\nfunction i() { m = v.verify; }\nexport {m};\n", "b.js": "m(1, bad);\n"}, 0),
    ({"a.go": "package a\nvar W = s.verify\n", "b.go": "package a\nfunc f() { W(1, bad) }\n"}, 0),
    ({"a.rs": "pub use s::verify as w;\n", "b.rs": "fn f() { w(1, bad); }\n"}, 0),
    ({"a.kt": "import s.verify as w\n", "b.kt": "fun f() { w(1, bad) }\n"}, 0),
    ({"a.php": "<?php\nuse function s\\verify as w;\n", "b.php": "<?php\nw(1, $bad);\n"}, 0),
    ({"a.py": "def g(c):\n    v.verify(1, c)\n", "b.py": "g(bad)\n"}, 2),
    ({"a.py": "g = lambda c: v.verify(1, c)\n", "b.py": "g(bad)\n"}, 1),
    ({"a.py": "class G:\n    def __init__(self, c):\n        v.verify(1, c)\n", "b.py": "G(bad)\n"}, 3),
    ({"a.js": "export const g = (c) => v.verify(1, c);\n", "b.js": "g(bad);\n"}, 1),
    ({"a.js": "class G { constructor(c) { v.verify(1, c); } }\n", "b.js": "new G(bad);\n"}, 1),
    ({"a.java": "class G { G(C c) { v.verify(1, c); } }\n", "b.java": "class B { void f() { new G(bad); } }\n"}, 1),
    ({"a.kt": "val g = { c: C -> v.verify(1, c) }\n", "b.kt": "fun f() { g(bad) }\n"}, 1),
    ({"a.go": "package a\nvar g = func(c C) { v.verify(1, c) }\n", "b.go": "package a\nfunc f() { g(bad) }\n"}, 2),
    ({"a.swift": "class G { init(c: C) { v.verify(1, c) } }\n", "b.swift": "func f() { G(c: bad) }\n"}, 1),
    ({"a.rb": "class G\n  def initialize(c)\n    v.verify(1, c)\n  end\nend\n", "b.rb": "G.new(bad)\n"}, 3),
    ({"a.php": "<?php class G { function __construct($c) { $v->verify(1, $c); } }\n", "b.php": "<?php new G($bad);\n"}, 1),
]


@pytest.mark.parametrize("files, line", ACROSS, ids=[" / ".join(f.values()) for f, _ in ACROSS])
def test_a_name_given_in_one_file_is_followed_into_another(tmp_path, files, line):
    first, second = files
    result = _run(tmp_path, files, allowlist=_excused(first, line) if line else [])
    assert not result.passed
    assert not result.problems, result.details
    assert any(site.startswith(f"{second}:") for site in flagged_sites(result)), result.details


QUERY = {"callee": "db.query", "positions": [0]}
SINK = {"callee": "Sink", "kind": "constructor", "positions": [0]}
OTHERWISE = [
    *[(QUERY, language, line) for language, line in (
        ("py", "x.db.query(bad)"), ("js", "x.db.query(bad);"), ("go", "x.db.query(bad)"), ("java", "x.db.query(bad);"),
        ("cs", "x.db.query(bad);"), ("kt", "x.db.query(bad)"), ("swift", "x.db.query(bad)"), ("rb", "x.db.query(bad)"),
        ("php", "$x->db->query($bad);"), ("rs", "x::db::query(bad);"), ("cpp", "x::db::query(bad);"))],
    (SINK, "js", "const W = Sink; new W(bad);"), (SINK, "js", "class W extends Sink {} new W(bad);"),
    (SINK, "js", "new (g(Sink))(bad);"), (SINK, "java", "new a.Sink<T>(bad);"),
    ({"callee": "query", "kind": "macro", "positions": [1]}, "rs", "query!(\"a\", b.c);"),
]


@pytest.mark.parametrize("sink, language, line", OTHERWISE, ids=[f"{language}: {line}" for _s, language, line in OTHERWISE])
def test_a_sink_declared_by_path_or_construction_is_found(tmp_path, sink, language, line):
    result = _run(tmp_path, {f"a.{language}": _in_function(language, line)}, sink=sink,
                  good=f"{sink['callee']}(pinned())\n")
    assert not result.passed
    assert not result.problems, result.details
    assert any(site.startswith(f"a.{language}:") for site in flagged_sites(result)), result.details


VERIFY = {"callee": "verify", "positions": [1]}


# Fixed values throughout, beside a good call: only the kind is refused.
@pytest.mark.parametrize("mode", [MODE_DEFAULT_DENY, MODE_TYPED_BOUNDARY])
@pytest.mark.parametrize("kind, reason", [
    ("assign", "a place that is stored into cannot be judged"),
    ("instantiate", "a module placed in a design cannot be judged")])
@pytest.mark.parametrize("beside", [[], [VERIFY]], ids=["alone", "beside a call"])
def test_a_sink_that_is_not_called_is_refused(tmp_path, mode, kind, reason, beside):
    (tmp_path / "a.py").write_text("o.html = 'fixed'\nv.verify(1, pinned())\n", encoding="utf-8")
    result = run_engine({
        "scope": ["a.py"], "sinks": [*beside, {"callee": "html", "kind": kind}], "property": "p",
        "safe_forms": ["literal"], "boundary_type": "Pinned", "constructors": ["pinned"]}, tmp_path, mode)
    assert not result.passed
    assert reason in result.details


# Every extension a hardware description has, whether the file parses or not.
@pytest.mark.parametrize("name", ["a.v", "a.vh", "a.sv", "a.svh", "a.vhd", "a.vhdl"])
@pytest.mark.parametrize("text", ["", "module m; initial verify(1, 2); endmodule\n", "x"], ids=["empty", "a call", "broken"])
@pytest.mark.parametrize("mode", [MODE_DEFAULT_DENY, MODE_TYPED_BOUNDARY])
def test_software_and_a_hardware_description_are_not_judged_together(tmp_path, name, text, mode):
    params = {"sinks": [VERIFY], "property": "p", "safe_forms": ["literal"],
              "boundary_type": "Pinned", "constructors": ["pinned"]}
    good = "verify(1, 2)\n" if mode == MODE_DEFAULT_DENY else GOOD
    (tmp_path / "ok.py").write_text(good, encoding="utf-8")
    (tmp_path / name).write_text(text, encoding="utf-8")
    assert run_engine({**params, "scope": ["ok.py"]}, tmp_path, mode).passed
    result = run_engine({**params, "scope": ["ok.py", name]}, tmp_path, mode)
    assert not result.passed
    assert "the scope holds software and a hardware description" in result.details
    alone = run_engine({**params, "scope": [name]}, tmp_path, mode)
    assert not alone.passed
    assert "a sink is a signal or a port" in alone.details


def test_no_call_is_read_in_a_hardware_description():
    assert not HDL_LANGUAGES & set(C.tabled_languages())
    assert all(C.table_for(language) is None for language in HDL_LANGUAGES)


# A sink declared by a path, in several declarations or of another kind, and
# names written with the marks a language allows: each hands ``bad`` over.
DECLARED = [
    ([{"callee": "lib.verify", "positions": [1]}], "py", "w.verify(1, bad)"),
    ([{"callee": "lib.verify", "positions": [1]}], "py", "from lib import verify\nverify(1, bad)"),
    ([{"callee": "lib.verify", "positions": [1]}], "js", "const v = make(); v.verify(1, bad);"),
    ([VERIFY, {"callee": "verify", "positions": [2]}], "py", "v.verify(1, pinned(), bad)"),
    ([VERIFY, {"callee": "m.verify", "positions": [2]}], "py", "v.verify(1, pinned(), bad)"),
    ([VERIFY, {"callee": "verify", "kind": "constructor", "positions": [0]}], "js", "new verify(1, bad);"),
    ([VERIFY], "js", "new verify(1, bad);"),
    ([{**VERIFY, "kind": "constructor"}], "js", "verify(1, bad);"),
    ([{**VERIFY, "kind": "macro"}], "rs", "verify(1, bad);"),
    ([VERIFY, {"callee": "other", "positions": [5]}], "py", "from m import verify as other\nother(1, bad)"),
    ([VERIFY, {"callee": "other", "positions": [5]}], "js", "import {verify as other} from 'm';\nother(1, bad)"),
    ([VERIFY], "cs", "v.@verify(1, bad);"), ([VERIFY], "kt", "v.`verify`(1, bad)"),
    ([VERIFY], "swift", "v.`verify`(1, bad)"), ([VERIFY], "rs", "v.r#verify(1, bad);"),
]


@pytest.mark.parametrize("sinks, language, line", DECLARED, ids=[f"{language}: {line}" for _s, language, line in DECLARED])
def test_a_sink_is_judged_by_its_last_name_however_it_is_declared_or_written(tmp_path, sinks, language, line):
    result = _run(tmp_path, {f"a.{language}": _in_function(language, line)}, sinks=sinks)
    assert not result.passed
    assert not result.problems, result.details
    assert any(site.startswith(f"a.{language}:") for site in flagged_sites(result)), result.details


@pytest.mark.parametrize("wrapper, language, line", [
    ("G", "js", "new G(bad);"), ("m.g", "py", "from m import g\ng(bad)"), ("verify", "py", "v.verify(bad)")])
def test_a_declared_wrapper_is_a_sink_however_it_is_called(tmp_path, wrapper, language, line):
    result = _run(tmp_path, {f"a.{language}": line + "\n"}, wrappers=[wrapper])
    assert any(site.startswith(f"a.{language}:") for site in flagged_sites(result)), result.details


@pytest.mark.parametrize("name, language", [
    ("other()", "py"), ("@q", "rb"), ("$q", "php"), ("$q", "rb"), ("put!", "rs"), ("a b", "py"), ("items[0]", "py")])
def test_a_name_no_call_could_match_is_refused(tmp_path, name, language):
    result = _run(tmp_path, {f"a.{language}": _in_function(language, "f(1);")}, sinks=[VERIFY, {"callee": name}])
    assert not result.passed
    assert any(repr(name) in p for p in result.problems), result.details


@pytest.mark.parametrize("name, line", [("$q", "$q(pinned());"), ("save!", "")])
def test_a_mark_that_is_part_of_a_name_is_kept(tmp_path, name, line):
    language = "js" if line else "rb"
    result = _run(tmp_path, {f"a.{language}": (line or "u.save!(pinned())") + "\n"}, sinks=[VERIFY, {"callee": name}])
    assert result.passed, result.details
    assert result.facts["sites"] == 2


def test_a_sink_that_is_only_mentioned_was_not_judged(tmp_path):
    result = _run(tmp_path, {"a.py": "from lib import verify\n"}, good="pinned()\n")
    assert not result.passed
    assert any("nothing there calls" in p for p in result.problems), result.details


def test_a_good_call_of_a_sink_declared_by_a_path_passes(tmp_path):
    result = _run(tmp_path, {"a.py": "w.verify(1, pinned())\n"}, sinks=[{"callee": "lib.verify", "positions": [1]}])
    assert result.passed, result.details
    assert result.facts["sites"] == 2


def test_an_unexcused_call_fails_where_it_is_and_its_callers_are_not_listed(tmp_path):
    """One flagged call fails the run, whatever the callers of the function
    around it pass, so following them only buries the call to look at."""
    result = _run(tmp_path, {"a.py": "def g(c):\n    v.verify(1, c)\n", "b.py": "g(bad)\n"})
    assert flagged_sites(result) == {"a.py:2"}
    assert result.facts["wrappers_discovered"] == 0


# A member looked up by a computed name, and what is then done with it.
LOOKED_UP = [
    ("const T = {a: 'x', b: ['y', 1]}; g(T[k]); g(Object.keys(T));", True),
    ("const T = {a: 'x'} as const; type K = keyof typeof T; g(T[k]);", True),
    ("const p = <p className={o[k]}>{o[k] ?? 'none'} {`${o[k]}`}</p>;", True),
    ("const m = o[k]; if (m) { g(m.size, m ? 1 : 2, !m); }", True),
    ("if (o[k]) {}", True),
    ("export const T = {a: 'x'}; g(T[k]);", False),
    ("let T = {a: 'x'}; T = q; g(T[k]);", False),
    ("const T = {a: 'x'}; T.a = (c) => w(c); T[k](bad);", False),
    ("const T = {a: 'x'}; q(T); T[k](bad);", False),
    ("const T = {a: 'x', ...q}; T[k](bad);", False),
    ("const T = {a: (c) => w(c)}; T[k](bad);", False),
    ("const T = {a: q}; T[k](bad);", False),
    ("const T = {a() { w(1); }}; T[k](bad);", False),
    ("const T = {a: 'x'}; function f(T) { T[k](bad); }", False),
    ("const p = <Shown>{o[k]}</Shown>;", False),
    ("const p = <Shown title={o[k]}/>;", False),
    ("const p = <a.b>{o[k]}</a.b>;", False),
    ("const p = <p ref={o[k]} onClick={o[k]}/>;", False),
    ("const p = <p>{q(o[k])}</p>;", False),
    ("w`${o[k]}`;", False),
    ("const m = o[k]; m(bad);", False),
    ("const m = o[k]; q({m});", False),
    ("const m = o[k]; const n = m; n(bad);", False),
    ("const m = o[k]; m.call(o, bad);", False),
    ("export const m = o[k];", False),
    ("const m = o[k]; export { m };", False),
    ("const m = o[k]; export default m;", False),
    ("let m = o[k]; g(m.size);", False),
    ("(o[k] ?? q)(bad);", False),
    ("(c ? o[k] : q)(bad);", False),
    ("function f() { return o[k] || q; }", False),
]


@pytest.mark.parametrize("line, harmless", LOOKED_UP, ids=[line for line, _ in LOOKED_UP])
def test_a_member_looked_up_is_left_alone_only_where_nothing_can_call_it(tmp_path, line, harmless):
    result = _run(tmp_path, {"a.tsx": line + "\n"})
    assert not result.problems, result.details
    assert result.passed is harmless, result.details


# What the language takes and its grammar rejects, each beside a call.
RESPELLED = [
    ("ts", "type M = typeof import(\"../m\");", "v.verify(1, bad);"),
    ("ts", "const m = await load<typeof import(\n  '../m',\n)>();", "v.verify(1, bad);"),
    ("ts", "let q = z as import(\"../m\").T[];", "v.verify(1, bad);"),
    ("tsx", "const p = <p>a & b &#128274; {a && b}</p>;", "v.verify(1, bad);"),
    ("tsx", "const p = <p>a & b</p>;", "import(\"../m\").then((m) => m.verify(1, bad));"),
    ("tsx", "const p = <p>a & b</p>;", "const s = \"import(\" + v.verify(1, bad) + \")\";"),
    ("tsx", "const p = <p>a & b {v.verify(1, bad)}</p>;", ""),
]


@pytest.mark.parametrize("language, before, call", RESPELLED, ids=[f"{b} {c}" for _l, b, c in RESPELLED])
def test_code_its_grammar_rejects_is_read_and_its_calls_found_where_they_are(tmp_path, language, before, call):
    source = f"{before}\n{call}\n"
    line = 1 + source[:source.index("verify(")].count("\n")
    assert flagged_sites(_run(tmp_path, {f"a.{language}": source})) == {f"a.{language}:{line}"}
    safe = _run(tmp_path, {f"a.{language}": source.replace("bad", "pinned()")})
    assert safe.passed, safe.details


def test_code_that_is_broken_is_still_refused(tmp_path):
    result = _run(tmp_path, {"a.tsx": "const p = <p>a & b</p>;\nfunction (\n"})
    assert not result.passed
    assert any("syntax errors" in p for p in result.problems)


def test_a_respelling_keeps_every_place(tmp_path):
    source = "type M = typeof import(\n  \"../m\"\n);\nconst p = <p>a & b</p>; a && b; a &= b;\n"
    spelled = C.respelled(source, "tsx")
    assert [len(line) for line in spelled.split("\n")] == [len(line) for line in source.split("\n")]
    assert "a && b; a &= b;" in spelled
    assert C.respelled(source, "java") == source


def test_a_scope_that_may_be_read_may_be_explained():
    """The filter an explanation passes withholds it past its own bound."""
    assert MAX_SOURCE >= SCOPE_MAX_TOTAL_SIZE


def test_a_chain_of_new_names_has_no_length_it_stops_at():
    found = [(f"n{i + 1}", f"n{i}", False) for i in range(40)][::-1]
    assert set(C.close_renamings(found, {"n0"})) == {f"n{i}" for i in range(1, 41)}


def test_the_last_name_of_a_callee_is_read_past_what_it_is_called_on():
    root = get_parser("javascript").parse(b"a(x).b[y].c(z);").root_node
    table = C.table_for("javascript")
    call = root.children[0].children[0]
    assert C.leaf_name(C.callee_of(call, table), table) == "c"
    assert C.path_name(C.callee_of(call, table), table) == "a.b.c"
