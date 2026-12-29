"""When a name is one value, and which arguments fill a guarded position.

A name is a constant, or a construction, only where nothing else in the file
binds it: a parameter, a caught error, a loop or a pattern of the same name is
another value, in every language read. Reading a constant (as an index, a
default, a size) is not binding it.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from mipiti_verify.languages import calls as C
from mipiti_verify.languages.definitions import get_parser
from mipiti_verify.verifiers.sound import (
    MODE_DEFAULT_DENY,
    MODE_TYPED_BOUNDARY,
    SinkSpec,
    _guarded,
    flagged_sites,
    run_engine,
)

# Per language: a constant S, a sink call `run(S)` where S is something else,
# each on its own line, and the lines on which the sink receives that.
REBOUND = {
    "a.py": [
        ('S = "x"\ndef f(S):\n    run(S)\n', {3}),
        ('S = "x"\ng = lambda S: run(S)\n', {2}),
        ('S = "x"\ndef f(*S):\n    run(S)\n', {3}),
        ('S = "x"\ndef f(**S):\n    run(S)\n', {3}),
        ('S = "x"\ndef f():\n    try:\n        g()\n    except E as S:\n        run(S)\n', {6}),
        ('S = "x"\ndef f(q):\n    for S in q:\n        run(S)\n', {4}),
        ('S = "x"\ndef f(q):\n    match q:\n        case [S]:\n            run(S)\n', {5}),
        ('S = "x"\ndef f(q):\n    match q:\n        case [1, *S]:\n            run(S)\n', {5}),
        ('S = "x"\ndef f(q):\n    match q:\n        case {"a": 1, **S}:\n            run(S)\n', {5}),
        ('S = "x"\nfrom other import *\ndef f():\n    run(S)\n', {4}),
        ('S = "x"\ndef f(q):\n    if (S := q):\n        run(S)\n', {4}),
    ],
    "a.js": [
        ('const S = "x";\nfunction f(S) { run(S); }\n', {2}),
        ('const S = "x";\nq.map(S => run(S));\n', {2}),
        ('const S = "x";\nq.map((S) => run(S));\n', {2}),
        ('const S = "x";\ntry { g(); } catch (S) { run(S); }\n', {2}),
        ('const S = "x";\nfunction f(q) { for (const S of q) { run(S); } }\n', {2}),
        ('const S = "x";\nfunction f(q) { const {S} = q; run(S); }\n', {2}),
        ('const S = "x";\nfunction f({S}) { run(S); }\n', {2}),
        ('const S = "x";\nfunction f(q) { const [S] = q; run(S); }\n', {2}),
    ],
    "a.ts": [('const S = "x";\nfunction f(S: string) { run(S); }\n', {2})],
    "a.go": [
        ('package a\nconst S = "x"\nfunc f(S string) { run(S) }\n', {3}),
        ('package a\nconst S = "x"\nfunc f(q []string) { for _, S := range q { run(S) } }\n', {3}),
        ('package a\nconst S = "x"\nfunc f(q any) { _, S := g(q); run(S) }\n', {3}),
    ],
    "a.rs": [
        ('const S: &str = "x";\nfn f(S: &str) { run(S); }\n', {2}),
        ('const S: &str = "x";\nfn f() { q.map(|S| run(S)); }\n', {2}),
        ('const S: &str = "x";\nfn f() { if let Some(S) = q { run(S); } }\n', {2}),
        ('const S: &str = "x";\nfn f() { for S in q { run(S); } }\n', {2}),
    ],
    "A.java": [
        ('class A { static final String S = "x";\nvoid f(String S) { run(S); } }\n', {2}),
        ('class A { static final String S = "x";\nvoid f() { try { g(); } catch (E S) { run(S); } } }\n', {2}),
        ('class A { static final String S = "x";\nvoid f() { for (String S : q) { run(S); } } }\n', {2}),
        ('class A { static final String S = "x";\nvoid f() { g(S -> run(S)); } }\n', {2}),
    ],
    "a.kt": [
        ('const val S = "x"\nfun f(S: String) { run(S) }\n', {2}),
        ('const val S = "x"\nfun f() { q.map { S -> run(S) } }\n', {2}),
        ('const val S = "x"\nfun f() { for (S in q) { run(S) } }\n', {2}),
    ],
    "a.c": [('static const char S[] = "x";\nvoid f(char *S) { run(S); }\n', {2})],
    "a.cpp": [
        ('const char *S = "x";\nvoid f(char *S) { run(S); }\n', {2}),
        ('const char *S = "x";\nvoid f() { for (auto S : q) { run(S); } }\n', {2}),
        ('const char *S = "x";\nvoid f() { auto [S, T] = q; run(S); }\n', {2}),
    ],
    "a.cs": [
        ('class A { const string S = "x";\nvoid f(string S) { run(S); } }\n', {2}),
        ('class A { const string S = "x";\nvoid f() { foreach (var S in q) { run(S); } } }\n', {2}),
        ('class A { const string S = "x";\nvoid f() { if (q is string S) { run(S); } } }\n', {2}),
    ],
    "a.php": [('<?php const S = "x";\nfunction f($s) { run($s); }\n', {2})],
    "a.swift": [
        ('let S = "x"\nfunc f(S: String) { run(S) }\n', {2}),
        ('let S = "x"\nfunc f() { q.map { S in run(S) } }\n', {2}),
        ('let S = "x"\nfunc f() { if let S = q { run(S) } }\n', {2}),
    ],
}


def _run(tmp_path: Path, rel: str, code: str, **over):
    (tmp_path / rel).write_text(code, encoding="utf-8")
    params = {"scope": [rel], "sinks": [{"callee": "run", "positions": [0]}],
              "safe_forms": ["literal", "named_constant"], "property": "Only constants run."}
    mode = over.pop("mode", MODE_DEFAULT_DENY)
    params.update(over)
    return run_engine(params, tmp_path, mode)


@pytest.mark.parametrize("rel, code, lines", [
    pytest.param(rel, code, lines, id=f"{rel}-{i}")
    for rel, programs in REBOUND.items() for i, (code, lines) in enumerate(programs)])
def test_a_name_bound_again_is_not_the_constant_of_that_name(tmp_path, rel, code, lines):
    report = _run(tmp_path, rel, code)
    assert {f"{rel}:{n}" for n in lines} <= flagged_sites(report), report.details
    assert not report.passed


def test_an_hdl_port_is_not_the_constant_another_module_names(tmp_path):
    report = _run(
        tmp_path, "a.sv",
        "module a; localparam S = 1; endmodule\n"
        "module b(input logic [7:0] S);\nlogic [7:0] cfg;\n"
        "always_comb begin\ncfg = S;\nend\nendmodule\n",
        sinks=[{"callee": "cfg", "kind": "assign"}])
    assert "a.sv:5" in flagged_sites(report), report.details


# S is bound once and read in every place a language reads a name in.
READ = {
    "javascript": 'const S="x"; function f(a=S,{b=S}={},[c=S]=[]){ let d=S; o[S]=1; o.p=S;'
                  ' for(const e of S){} } const g=(h=S)=>S;',
    "typescript": 'const S="x"; function f(a:string=S){ let d:string=S; o[S]=1 }',
    "go": 'package a\nconst S="x"\nfunc f(a [S]int){ var d=S; e:=S; o[S]=1; o.p=S; e,g=S,S; for _,h:=range S {} }',
    "rust": 'const S:&str="x"; fn f(a:[u8;S]){ let d=S; o[S]=1; o.p=S; match q { K if q==S=>1 } }',
    "java": 'class A{ static final String S="x"; void f(){ String d=S; o[S]=1; this.p=S; for(String e:S){} } }',
    "kotlin": 'const val S="x"\nfun f(a:String=S){ val d=S; o[S]=1; o.p=S; for(e in S){} }\nclass K(val a:String=S)',
    "c": 'const char *S="x"; void f(){ char *d=S; char e[S]; o[S]=1; o->p=S; }',
    "cpp": 'const char *S="x"; void f(char*a=S){ auto d=S; o[S]=1; for(auto h:S){} auto l=[S](){}; }',
    "csharp": 'class A{ const string S="x"; void f(string a=S){ string d=S; o[S]=1; p=S; foreach(var e in S){} } }',
    "ruby": 'S="x"\ndef f(a=S,b:S)\n d=S\n o[S]=1\n o.p=S\n d,e=S,S\n for h in S do end\nend',
    "php": '<?php const S="x"; function f($a=S){ static $b=S; $d=S; $o[S]=1; foreach(S as $e){} }',
    "swift": 'let S="x"\nfunc f(a:String=S){ let d=S; var e:String=S; o[S]=1; for h in S {}; if let i=S {} }',
    "systemverilog": 'module m; localparam S=1; localparam T=S; logic [S:0] c [S]; wire [S:0] d=S;'
                     ' assign e[S]=S; x #(.S(S)) u(.S(S)); always_comb begin k[S]=S; k=S; end endmodule',
    "vhdl": 'architecture r of e is constant S:integer:=1; constant T:integer:=S;'
            ' signal c:bit_vector(S downto 0):=S; begin c(S)<=S; u: entity work.x port map(S=>S); end r;',
}


@pytest.mark.parametrize("language", sorted(READ))
def test_reading_a_constant_does_not_bind_it(language):
    tree = get_parser(language).parse(READ[language].encode())
    assert not tree.root_node.has_error
    assert C.binding_counts(tree.root_node, C.table_for(language))["S"] == 1


BOUNDARY = {"mode": MODE_TYPED_BOUNDARY, "boundary_type": "Safe", "constructors": ["Safe.of"],
            "safe_forms": None}


@pytest.mark.parametrize("rel, code, line", [
    ("a.py", 'def g():\n    ok = Safe.of("x")\n    run(ok)\n\n\ndef f(ok):\n    run(ok)\n', 7),
    ("a.py", 'def f(v):\n    ok = Safe.of("x")\n    ok.text = v\n    run(ok)\n', 4),
    ("a.js", 'function g() { const ok = Safe.of("x"); run(ok); }\nfunction f(ok) { run(ok); }\n', 2),
    ("a.js", 'function f(v) { const ok = Safe.of("x"); ok.text = v;\nrun(ok); }\n', 2),
    ("a.rb", 'def f(v)\n ok = Safe.of("x")\n ok += v\n run(ok)\nend\n', 4),
])
def test_a_name_bound_again_or_changed_is_not_the_construction(tmp_path, rel, code, line):
    report = _run(tmp_path, rel, code, **BOUNDARY)
    assert f"{rel}:{line}" in flagged_sites(report), report.details


@pytest.mark.parametrize("rel, call, unsafe", [
    # An unpacked argument has no length the file states.
    ("a.py", 'run(*q, "ok")', True),
    ("a.py", 'run("ok", *q)', False),
    ("a.js", 'run(...q, "ok");', True),
    ("a.js", 'run(...["ok"]);', True),
    ("a.rb", 'run(*q, "ok")', True),
    ("a.php", '<?php run(...$q);', True),
    # A keyword may be the parameter a declared index means.
    ("a.py", 'run(other="ok", text=q)', True),
    ("a.py", 'run("ok", text=q)', False),
    ("a.py", 'run(**q)', True),
    ("a.py", 'run("ok", **q)', False),
    ("a.cs", 'class A { void f() { run(other: "ok", text: q); } }', True),
    ("a.rb", 'run(other: "ok", text: q)', True),
    # Swift's labels keep the declared order.
    ("a.swift", 'run(other: "ok", text: q)', False),
])
def test_an_argument_that_may_fill_a_declared_index_is_guarded(tmp_path, rel, call, unsafe):
    report = _run(tmp_path, rel, call + "\n")
    assert report.passed is not unsafe, report.details


@pytest.mark.parametrize("positions, args, want", [
    ((1,), [(0, "", True), (1, "", False)], [True, True]),
    ((1,), [(0, "", False), (1, "", True)], [False, True]),
    ((0,), [(0, "", False), (1, "", True)], [True, False]),
    ((0,), [(0, "a", False), (1, "b", False)], [True, True]),
    ((0,), [(0, "", False), (1, "b", False)], [True, False]),
    (("b",), [(0, "", False), (1, "b", False)], [False, True]),
    (("b",), [(0, "", False), (1, "c", False)], [True, False]),
    (("a", "b"), [(0, "", False), (1, "b", False)], [True, True]),
    (("b",), [(0, "", False), (1, "**", True)], [True, True]),
    (("b",), [(0, "b", False), (1, "**", True)], [True, False]),
    (None, [(0, "", False), (1, "b", False)], [True, True]),
])
def test_which_arguments_are_guarded(positions, args, want):
    assert _guarded(SinkSpec("run", positions=positions), args) == want
