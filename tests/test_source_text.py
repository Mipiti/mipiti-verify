"""A file is judged only where it reads the same here as to its compiler
(``formal/SourceText.tla``).

Each file that a compiler reads otherwise hides a call, a check or a value
from the text: it must be refused, with the reason. Beside them stand files
that hold the same characters where they change nothing, which must pass."""

from __future__ import annotations

import pytest

from mipiti_verify.languages import calls, source_text
from mipiti_verify.languages.definitions import get_parser
from mipiti_verify.languages.preprocessor import Unreadable, vhdl_tokens
from mipiti_verify.verifiers.gate import FunctionGatedVerifier
from mipiti_verify.verifiers.hardware import _read_apart
from mipiti_verify.verifiers.sound import MODE_DEFAULT_DENY, open_sites, run_engine

ZWJ, NBSP, FAMILY = "\u200d", "\u00a0", "\U0001f468\u200d\U0001f4bb"

IN = {
    "py": 'def f(c, x):\n    c.execute("a")\n@@\n',
    "js": 'function f(c, x) { c.execute("a");\n@@\n}\n',
    "ts": 'function f(c: any, x: any) { c.execute("a");\n@@\n}\n',
    "java": 'class A { void f(C c, String x) { c.execute("a");\n@@\n} }\n',
    "cs": 'class A { void f(C c, string x) { c.execute("a");\n@@\n} }\n',
    "kt": 'fun f(c: C, x: String) { c.execute("a")\n@@\n}\n',
    "c": 'void f(char *x) { execute("a");\n@@\n}\n',
    "cpp": 'void f(C c, char *x) { c.execute("a");\n@@\n}\n',
    "go": 'package a\nfunc f(c C, x string) { c.execute("a")\n@@\n}\n',
    "rs": 'fn f(c: C, x: &str) { c.execute("a");\n@@\n}\n',
    "rb": 'def f(c, x)\n  c.execute("a")\n@@\nend\n',
    "php": '<?php function f($c, $x) { $c->execute("a");\n@@\n}\n',
    "swift": 'func f(c: C, x: String) { c.execute("a")\n@@\n}\n',
}


def _check(root, files: dict, sink: dict | None = None, **over):
    for name, held in files.items():
        (root / name).write_bytes(held if isinstance(held, bytes) else held.encode("utf-8"))
    return run_engine({"scope": sorted(files), "sinks": [sink or {"callee": "execute", "positions": [0]}],
                       "property": "p", "safe_forms": ["literal"], **over}, root, MODE_DEFAULT_DENY)


def _ids(cases: list) -> list:
    return [f"{i}: {case[0]} {ascii(case[1])[:50]}" for i, case in enumerate(cases)]


# -- code a compiler runs and the text does not show ---------------------------

HIDDEN = [
    ("java", "// n \\u000a c.execute(x);", "written by its number"),
    ("java", "// n \\uuu000d c.execute(x);", "written by its number"),
    ("java", "/* n \\u002a\\u002f c.execute(x); /* */", "written by its number"),
    ("java", 'String s = "a\\u0022; c.execute(x); s = "";', "written by its number"),
    ("java", "// n \\\\\\u000a c.execute(x);", "written by its number"),
    ("java", f"c.exe{ZWJ}cute(x);", "compilers leave out"),
    ("cs", "// n \u2028 c.execute(x);", "U+2028"),
    ("cs", "// n \u2029 c.execute(x);", "U+2029"),
    ("cs", "// n \u0085 c.execute(x);", "U+0085"),
    ("cs", f"c.exe{ZWJ}cute(x);", "compilers leave out"),
    ("cs", f'var b = $"{{c.exe{ZWJ}cute(x)}}";', "compilers leave out"),
    ("cs", "#if false\n/*\n#endif\nc.execute(x);\n#if false\n*/\n#endif", "a condition stands inside"),
    ("cs", '#if false\nvar s = @"\n#endif\nc.execute(x);\n#if false\n";\n#endif', "a condition stands inside"),
    ("cs", '#if false\nvar s = """\n # endif\nc.execute(x);\n#if false\n""";\n#endif', "a condition stands inside"),
    ("c", "exe\\\ncute(x);", "two halves of a name"),
    ("cpp", "c.exe\\\ncute(x);", "two halves of a name"),
    ("c", "// n \\ \n/*\nexecute(x);\n/**/", "a blank follows the backslash"),
    ("cpp", "/* n *\\\n/ c.execute(x); /* */", "two halves of a name"),
    ("c", "/* n *??/\n/ execute(x); /* */", "trigraph"),
    ("cpp", "#define P(a,b) a%:%:b\nP(exe,cute)(x);", "two halves of a name"),
    ("php", f"execute{NBSP}($x);", "compilers leave out"),
    ("js", f"c.exe{ZWJ}cute(x);", "compilers leave out"),
    ("js", f"let b = `${{c.exe{ZWJ}cute(x)}}`;", "compilers leave out"),
    ("js", "c.exe\ufeffcute(x);", ""),
    ("rs", "c.execute\u0301(x);", "compilers leave out"),
    ("rb", "x <<A\nc.execute(x)\nA\n", "only where the name is no variable"),
    ("rb", "a = 4\na /1; c.execute(x); b = 2/\n3", "only where the name is no variable"),
    ("rb", '/(?<a>.)/ =~ "b"\na <<A\nc.execute(x)\nA\n', "only where the name is no variable"),
    ("rb", "[1].each { it <<A }\nc.execute(x)\nA\n", "only where the name is no variable"),
    *((ext, mark + "\r" + call, "a carriage return stands alone") for ext, mark, call in (
        ("go", "// n", "c.execute(x)"), ("rs", "// n", "c.execute(x);"), ("c", "// n", "execute(x);"))),
    *((ext, mark + " n\x1a", "U+001A") for ext, mark in (("rb", "#"), ("cs", "//"), ("py", "    #"))),
    ("rb", "# n\x04", "U+0004"),
    ("js", "// n\x00", "U+0000"),
    ("go", "// a\f b", "U+000C"),
    # C and C++: a quote or free text on a directive's line takes in what
    # looks like the start of a comment.
    *(("c", f"{line}\nexecute(x);\n/* */", "can be read two ways") for line in (
        "#warning don't /*", "#warning \" /*", "#pragma mark don't /*", "#line 1 \"a/*\"", "#define A don't /*",
        "#define A \"a/*\"")),
    *(("cpp", f"{line}\nc.execute(x);\n// */", "can be read two ways") for line in ("#warning /*", "#pragma a /*")),
    ("c", "int n = 1'000'000;", "can be read two ways"),
    ("c", "int y = 1 //* a */ + execute(x)\n;", "can be read two ways"),
    ("c", "int y = 1 //*\n// */ + execute(x)\n;", "can be read two ways"),
    # C#, Kotlin, Swift, PHP.
    ("cs", "#region /*\nc.execute(x);\n#endregion */", "can be read two ways"),
    ("cs", 'var s = $"{{{c.execute(x)}}}";', "takes for letters"),
    ("cs", 'var s = $@"{{{c.execute(x)}}}";', "takes for letters"),
    ("cs", 'var s = $"{{{b,-c.execute(x)}}}";', "takes for letters"),
    ("cs", 'var a = $@"{""""}"; c.execute(x); var b = $@"{""""}";', "two quotes"),
    ("kt", 'val a = """\\${c.execute(x)}"""', "takes for letters"),
    ("kt", 'val a = "\\$${c.execute(x)}"', "takes for letters"),
    ("swift", "let a = (/c.execute(x)/)", "a pattern between two slashes"),
    ("swift", 'let a = #/"/#; c.execute(x); let b = #/"/#', "can be read two ways"),
    ("php", "#[A(/*\n$c->execute($x); #*/)]\nfunction g() {}", "stands in an attribute"),
    ("php", "#[A('\n$c->execute($x); #')]\nfunction g() {}", "stands in an attribute"),
]


@pytest.mark.parametrize("ext, body, why", HIDDEN, ids=_ids(HIDDEN))
def test_code_the_text_does_not_show_is_refused(tmp_path, ext, body, why):
    report = _check(tmp_path, {f"a.{ext}": IN[ext].replace("@@", body)})
    assert not report.passed
    assert why in report.details, report.details


@pytest.mark.parametrize("ext, call", [
    *(("c", call) for call in ("a * execute(x);", "a ** execute(x);", "a * execute (x), b;", "for (a * execute(x);;) {}")),
    *(("cpp", call) for call in ("a && execute(x);", "a & execute(x);", "a < b > execute(x);", "a && B::execute(x);",
                                 "auto g = [&] { a && execute(x); };"))])
def test_a_call_that_reads_as_a_declaration_is_flagged(tmp_path, ext, call):
    body = "void f(char *x) { execute(\"a\");\n@@\n}\n"
    report = _check(tmp_path, {f"a.{ext}": body.replace("@@", call)})
    assert not report.passed
    assert "'execute' is declared here or called" in report.details, report.details
    assert _check(tmp_path, {f"a.{ext}": body.replace("@@", call.replace("execute", "other"))}).passed


@pytest.mark.parametrize("name, text", [
    ("a.c", "int execute(char *);\nstruct S { int (*run)(char *); };\nstatic int execute(char *x) { return 0; }\n"
            "void f(void) { execute(\"a\"); }\n"),
    ("a.cpp", "class A { virtual int execute(char *x); void g(); A &execute(int); };\n"
              "int A::execute(char *x) { return 1; }\nA &A::execute(int x) { return *this; }\n"
              "void A::g() { execute(\"a\"); }\n")])
def test_a_declaration_no_body_holds_is_none(tmp_path, name, text):
    report = _check(tmp_path, {name: text})
    assert report.passed, report.details


def test_a_method_defined_outside_its_class_is_no_value():
    """Only the name being defined: any other use of it hands the sink on."""
    text = "int (*A::p)(char *) = execute;\nint A::execute(char *x) { return g(A::execute); }\n"
    root = get_parser("cpp").parse(text.encode()).root_node
    found = [n for n in source_text.walk(root) if n.text == b"execute"]
    assert [calls.is_defined_outside_its_class(n) for n in found] == [False, True, False]


WHOLE = [
    ("py", "# -*- coding: utf-7 -*-\ndef f(c, x):\n    c.execute('a')\n    # +AAoAIAAgACAAIA-c.execute(x)\n", "its own encoding"),
    ("py", "#!/usr/bin/env python\n# vim: set fileencoding=nothing :\ndef f(c):\n    c.execute('a')\n", "its own encoding"),
    ("py", "# coding: latin-1\n# \u00e9\ndef f(c):\n    c.execute('a')\n", "its own encoding"),
    ("rb", "# encoding: shift_jis\ndef f(c)\n  c.execute('a')\nend\n", "its own encoding"),
    ("php", "<?php $c->execute('a'); ?>\n<? /* ?>\n<?php $c->execute($x); /* */ ?>\n", "only some settings of PHP"),
    ("php", "<?php $c->execute('a'); ?>\n<?phpx /* ?>\n<?php $c->execute($x); /* */ ?>\n", "only some settings of PHP"),
    ("php", "<?php declare(encoding='UTF-7'); $c->execute('a');\n", "its own encoding"),
    ("go", 'package a\n/*\nvoid g(char *x) { execute(x); }\n*/\nimport "C"\nfunc f(c C, x string) { c.execute("a"); C.g(x) }\n',
     "it imports C"),
    ("go", 'package a\nimport (\n "fmt"\n `C`\n)\nfunc f(c C) { c.execute("a") }\n', "it imports C"),
    ("go", 'package a\n//go:linkname g db.execute\nfunc g(x string)\nfunc f(c C, x string) { c.execute("a"); g(x) }\n',
     "another one's name"),
    *(("c", line + 'void g(char *);\nvoid f(char *x) { execute("a"); g(x); }\n', "another one's name") for line in (
        "#pragma weak g = execute\n", "#pragma /* a */ weak g = execute\n", "#pragma \\\n weak g = execute\n",
        "#pragma redefine_extname g execute\n", '_Pragma("weak g = execute")\n',
        '#pragma comment(linker, "/alternatename:g=execute")\n')),
    *(("c", line + 'void f(char *x) { execute("a"); g(x); }\n', "put together from pieces") for line in (
        'void g(char *) __asm__("exe" "cute");\n', 'void g(char *) __asm__("\\x65xecute");\n',
        'void g(char *) __attribute__((alias("exe" "cute")));\n', '#define N "exe"\nvoid g(char *) __asm__(N "cute");\n',
        '#define L(a) __asm__("exe" a)\nvoid g(char *);\n')),
    ("c", 'void *r(void);\nvoid g(char *) __attribute__((ifunc("r")));\nvoid f(char *x) { execute("a"); g(x); }\n',
     "when the program is loaded"),
    *(("cs", f'class A {{ [DllImport("a", EntryPoint = {name})] static extern void g(string x); '
             f'void f(C c, string x) {{ c.execute("a"); g(x); }} }}\n', "one plain text")
      for name in ('"exe" + "cute"', "N", '"\\u0065xecute"')),
    ("rs", 'extern "C" { #[link_name = concat!("exe", "cute")] fn g(x: u8); }\nfn f(c: C, x: u8) { c.execute("a"); g(x); }\n',
     "one plain text"),
]


@pytest.mark.parametrize("ext, text, why", WHOLE, ids=_ids(WHOLE))
def test_a_file_read_otherwise_is_refused(tmp_path, ext, text, why):
    report = _check(tmp_path, {f"a.{ext}": text})
    assert not report.passed
    assert why in report.details, report.details


def test_bytes_that_are_no_characters_are_refused(tmp_path):
    """Read as one character they would let one change to another unseen."""
    for ext, text in IN.items():
        held = text.replace("@@", {"py": "    # \u00e9", "rb": "# \u00e9"}.get(ext, "// \u00e9")).encode("latin-1")
        report = _check(tmp_path, {f"a.{ext}": held})
        assert "at line 3 it is not UTF-8" in report.details or "at line 2 it is not UTF-8" in report.details, ext
    assert "it is not UTF-8" in _check(tmp_path, {"a.py": IN["py"].encode("utf-16")}).details


# -- the same characters where they change nothing ------------------------------

HARMLESS = [
    ("py", f"    s = '{ZWJ}{NBSP}{FAMILY}'  # {ZWJ} \u05e9\u05dc\u05d5\u05dd\u200f"),
    ("js", f'let a = "<!-- {ZWJ} -->", b = `{NBSP}${{a}}{ZWJ}`, r = /{ZWJ}/; // {FAMILY}\nlet \u00e9 = 1;'),
    ("ts", f'let a = "{ZWJ}", b = `{NBSP}${{a}}`; /* {FAMILY} */'),
    ("java", 'String s = "\\u00e9 \\\\u000a \\u0041 \\u0020 \\\\u0022"; // \\\\u000a'),
    ("java", f'String s = "{ZWJ}"; char k = \'{NBSP}\'; /* {ZWJ} */ String t = """\n{ZWJ}""";'),
    ("cs", f'var s = @"a\nb {ZWJ}"; var t = $"{ZWJ}{{1}}{NBSP}"; var u = """{ZWJ}"""; var caf\u00e9 = 1; // {ZWJ}'),
    ("cs", "#if DEBUG\nint a = 1; // # if\n#endif\n/* n */"),
    ("cs", '#region a "b" // c\n#endregion\nvar s = $"{{{b}}} {{a}} {b.D,5:N2} {{{b:x}}}"; var u = $$"""{b} {{d}}""";'),
    ("kt", 'val a = "c\\$${b}${d}"; val e = """${b}\\"""; val g = "\\${b}"'),
    ("swift", 'let a = #/b"/#; let d = e / f / g; let h = "\\\\(b)" + #"\\(b)"#'),
    ("js", "let a = `\\${b} $\\{c} ${d} $ {`;"),
    ("rb", "a = '#{b}' + %q(#{b}) + \"\\#{b}\" + <<~'C'\n  #{b}\nC\nd = %w[#{b}]"),
    ("php", '$a = "{\\$b} \\${d}" . \'{$b}\';\n#[A(\'b\')] /* d\n e */\nfunction g() {}'),
    ("c", '#define U "http://a" /* b\n c */\n#define A 63 // the period of \'b\'\n#define B 1 /* c */ // d\n'
          'int n = 0x1e+3; char *s = L"a" "b"; /* don\'t */ // isn\'t "'),
    ("c", "#if A /* b\n c */\n#else // don't\n#endif /* d */\n//*****\n// a\n/* b */ int c;\n//****//"),
    ("c", "#pragma omp parallel for // a\n#error don't\n#include <a/b.h> /* c\n d */"),
    ("cpp", "int n = 1'000'000; auto s = u8\"a\"; auto t = R\"a(\"b\" /*)a\"; char d = '\\'';"),
    ("kt", f'val a = "{ZWJ}$x{NBSP}" + """{ZWJ}""" /* {ZWJ} */'),
    ("c", f'// {FAMILY}\nchar *s = "\u00e9{NBSP}{ZWJ}";'),
    ("c", '__asm__ volatile("mov %0, %1\\n\\t" "nop" : [o] "=r"(x) : "r"(x) : "memory");'),
    ("cpp", 'auto s = R"(a "b" c)"; // caf\u00e9'),
    ("go", f'a := "{ZWJ}" + `{NBSP}`; _ = a // {ZWJ}'),
    ("rs", f'/// {ZWJ}\nlet a = "{ZWJ}"; /* {NBSP} */ let b = \'{NBSP}\'; let d = r#"{ZWJ}"#;'),
    ("rb", f's = "{ZWJ}#{{1}}{NBSP}" # {ZWJ}\nt = <<~A\n  {ZWJ}\nA\nu = /{NBSP}/'),
    ("rb", "puts <<~A\n  b\nA\nputs 'c'\nraise ArgumentError, <<~C\n  b\nC"),
    ("php", f'// {ZWJ}\n$s = "{ZWJ}$c {NBSP}" . \'<?xml ?> {ZWJ}\'; $t = <<<A\n{ZWJ}\nA;'),
    ("swift", f'let a = "{ZWJ}\\(x){NBSP}" // {ZWJ}\nlet b = #"{ZWJ}"#\nlet d = """\n{ZWJ}\n"""'),
]


@pytest.mark.parametrize("ext, body", HARMLESS, ids=_ids(HARMLESS))
def test_text_that_reads_the_same_is_judged(tmp_path, ext, body):
    report = _check(tmp_path, {f"a.{ext}": IN[ext].replace("@@", body)})
    assert report.passed, report.details


@pytest.mark.parametrize("name, text", [
    ("page.c", "void f(char *x) { execute(\"a\"); }\n\f\nint g;\n"),
    ("macro.c", "#pragma once\n#define A(x) \\\n  do { \\\n    b(x); \\\n  } while (0)\nvoid f(char *x) { execute(\"a\"); }\n"),
    ("mark.py", b"\xef\xbb\xbfdef f(c):\r\n    c.execute('a')\r\n"),
    ("named.py", "#!/usr/bin/env python\n# -*- coding: utf-8 -*-\n# \u00e9\ndef f(c):\n    c.execute('a')\n"),
    ("latin.py", "# coding: latin-1\ndef f(c):\n    c.execute('a')\n"),
    ("echo.php", "<html><?= 1 ?><?PHP $c->execute('a');\n?>\n<p>?</p>"),
    ("tags.go", '//go:build linux\npackage a\nimport "fmt"\n//go:noinline\nfunc f(c C) { c.execute("a") }\n'),
    ("import.cs", 'class A { [DllImport("a", EntryPoint = "b", SetLastError = true)] static extern void g(string x); '
                  'void f(C c) { c.execute("a"); } }\n'),
    ("doc.kt", 'package a\nimport b.c\n\n/**\n * \u2018a\u2019 (b)\n */\nfun f(c: C) { c.execute("a") }\n'),
])
def test_a_whole_file_that_reads_the_same_is_judged(tmp_path, name, text):
    report = _check(tmp_path, {name: text})
    assert report.passed, report.details


def test_line_endings_name_no_other_site(tmp_path):
    """A checkout may end its lines either way."""
    text = "def f(c, x):\n    c.execute(x)\n    c.execute('a')\n"
    entry = [{**e, "reason": "r", "reviewed_by": "b"} for e, *_ in open_sites(_check(tmp_path, {"a.py": text}))]
    assert len(entry) == 1
    assert _check(tmp_path, {"a.py": text.replace("\n", "\r\n")}, allowlist=entry).passed


# -- a sink given another name where it is declared ----------------------------

OTHERWISE = [
    ("a.kt", '@JvmName("g") fun execute(x: String) {}\n'),
    ("a.kt", 'class A {\n  @JvmName("g")\n  fun `execute`(x: String) {}\n}\n'),
    ("a.rs", '#[export_name = "g"]\n// a\n#[cold]\npub extern "C" fn execute(x: *const u8) {}\n'),
    ("a.rs", '#[unsafe(export_name = "g")]\n/// a\npub extern "C" fn execute(x: *const u8) {}\n'),
    ("a.swift", '@_cdecl("g") func execute(_ x: String) {}\n'),
    ("a.swift", "@objc(g:) func execute(_ x: String) {}\n"),
    ("a.c", 'void execute(char *x) __asm__("g");\n'),
    ("a.c", 'void execute(char *x) __attribute__((alias("g")));\n'),
    ("a.cpp", 'extern "C" void execute(char *x) asm("g");\n'),
    ("a.cs", 'class A { [UnmanagedCallersOnly(EntryPoint = "g")] static void execute(string x) { } }\n'),
]
JUDGED = {"z.py": "def f(c):\n    c.execute('a')\n"}


@pytest.mark.parametrize("name, text", OTHERWISE, ids=_ids(OTHERWISE))
def test_a_sink_declared_under_another_name_too_is_flagged(tmp_path, name, text):
    report = _check(tmp_path, {name: text, **JUDGED})
    assert "is given another name for other files" in report.details, report.details
    assert _check(tmp_path, {name: text.replace("execute", "other"), **JUDGED}).passed


# -- a function behind its check -----------------------------------------------

GATES = {
    "java": ("A.gate", 'class A {\n  String gate(Cfg cfg, String v) {\n@@\n    if (!check(v)) { return null; }\n'
                       '    return act(v);\n  }\n}\n'),
    "go": ("gate", 'package a\n\nfunc gate(cfg *Cfg, v string) string {\n@@\n\tif !check(v) {\n\t\treturn ""\n\t}\n'
                   '\treturn act(v)\n}\n'),
    "cs": ("A.gate", 'class A {\n  string gate(Cfg cfg, string v) {\n@@\n    if (!check(v)) { return null; }\n'
                     '    return act(v);\n  }\n}\n'),
}


def _gate(root, ext: str, body: str):
    name, text = GATES[ext]
    (root / f"a.{ext}").write_bytes(text.replace("@@", body).encode("utf-8"))
    return FunctionGatedVerifier().verify(
        {"file": f"a.{ext}", "function": name, "check": "check", "argument": 0, "source": ["v"], "property": "p",
         "on_refusal": '""' if ext == "go" else "null"}, root)


@pytest.mark.parametrize("ext, body, why", [
    ("java", "    // n \\u000a act(v);", "written by its number"),
    ("java", f"    a{ZWJ}ct(v);", "compilers leave out"),
    ("cs", "    // n \u2028 act(v);", "U+2028"),
    ("go", "\t// n\r\tif !check(v) { return \"\" } //", "a carriage return stands alone"),
])
def test_a_gate_in_a_file_read_otherwise_is_refused(tmp_path, ext, body, why):
    said = _gate(tmp_path, ext, body)
    assert not said.passed and why in said.details, said.details
    plain = _gate(tmp_path, ext, "    // n caf\u00e9 " + ZWJ)
    assert why not in plain.details and "UTF-8" not in plain.details


def test_a_gate_in_bytes_that_are_no_characters_is_refused(tmp_path):
    name, text = GATES["java"]
    (tmp_path / "a.java").write_bytes(text.replace("@@", "    // \u00e9").encode("latin-1"))
    said = FunctionGatedVerifier().verify(
        {"file": "a.java", "function": name, "check": "check", "argument": 0, "source": ["v"], "property": "p",
         "on_refusal": "null"}, tmp_path)
    assert not said.passed and "at line 3 it is not UTF-8" in said.details


# -- hardware descriptions -----------------------------------------------------

KEY = {"callee": "key", "kind": "assign"}
SV_GIVEN = "module zz; logic key; assign key = 1'b0; endmodule\n"
VHDL_GIVEN = "entity zz is end;\narchitecture r of zz is\n signal key : bit;\nbegin\n key <= '0';\nend;\n"
SV = "module t(input x, input string s); logic key;\n@@\nendmodule\n"
VHDL = ("entity t is port(x : in bit; c : in character); end;\narchitecture r of t is\n signal key : bit;\n"
        " signal s : string(1 to 3);\nbegin\n@@\nend;\n")


def _signal(root, ext: str, body: str, **over):
    text, given = (VHDL, VHDL_GIVEN) if ext == "vhd" else (SV, SV_GIVEN)
    return _check(root, {f"t.{ext}": text.replace("@@", body), f"zz.{ext}": given}, KEY, **over)


@pytest.mark.parametrize("ext, body, why", [
    ("vhd", "-- n\fkey <= x;", "U+000C"),
    ("vhd", "-- n\vkey <= x;", "U+000B"),
    ("vhd", "key <= '0' when c = '\u00e9' else '1';", "outside the comments"),
    ("sv", 'assign key = 1\'b0; initial $display("\u00e9");', "outside the comments"),
    ("sv", "wire \\k\u00e9 ; assign key = 1'b0;", "outside the comments"),
    ("sv", '`define A "\u00e9"\nassign key = 1\'b0;', "outside the comments"),
    ("sv", 'assign key = 1\'b0; initial $display("""a""");', "three quotes"),
    ("sv", "// n\rassign key = x;", "a carriage return stands alone"),
    *(("vhd", f"s <= {start} & \"/*\"; key <= x; s <= \"*/\";", "") for start in (
        "character'('\"')", "character '('\"')", "t'('a','\"')", "('(','\"')", "t'subtype'('\"')", "default'('\"')")),
])
def test_a_hardware_file_read_otherwise_is_refused(tmp_path, ext, body, why):
    report = _signal(tmp_path, ext, body)
    assert not report.passed
    assert why in report.details, report.details


@pytest.mark.parametrize("ext, body", [
    ("vhd", f"key <= '1'; -- caf\u00e9 {ZWJ} \""),
    ("vhd", "s <= \"a\"\"b--\"; key <= '1';"),
    ("vhd", "s <= character'('\"') & \"--\";"),
    ("vhd", "s <= ('(', ')', '\"');"),
    ("vhd", "s <= x\"0\" & '-' & \"--\"; key <= '1' when s'length = 1 else '0';"),
    ("sv", f"assign key = 1'b0; // caf\u00e9 {ZWJ}\n/* \u05d0 */"),
    ("sv", "`define A 1 // \u00e9\nassign key = 1'b0;"),
    ("sv", 'assign key = 1\'b0; initial $display("a\\"b//", "/*");'),
])
def test_a_hardware_file_that_reads_the_same_is_judged(tmp_path, ext, body):
    report = _signal(tmp_path, ext, body)
    assert report.passed, report.details


def test_an_exception_is_not_for_another_character(tmp_path):
    entry = [{**e, "reason": "r", "reviewed_by": "b"}
             for e, *_ in open_sites(_signal(tmp_path, "vhd", "key <= x when c = 'e' else '0';"))]
    assert len(entry) == 1
    assert _signal(tmp_path, "vhd", "key <= x when c = 'e' else '0';", allowlist=entry).passed
    for other in "f\u00e9":
        assert not _signal(tmp_path, "vhd", f"key <= x when c = '{other}' else '0';", allowlist=entry).passed


@pytest.mark.parametrize("text, kinds", [
    ("character'('\"')", "name mark other character other"),
    ("when '(' =>", "name character other other"),
    ("a'length", "name mark name"),
    ("a'range'('x')", "name mark name mark other character other"),
    ("f(x)'('x')", "name other name other mark other character other"),
    ("p.all'('x')", "name other name mark other character other"),
    ("\\when\\'('x')", "escaped mark other character other"),
    ("'''&'\"'", "character other character"),
])
def test_a_quote_after_a_name_starts_no_character(text, kinds):
    assert [t.kind for t in vhdl_tokens(text) if t.kind != "space"] == kinds.split()


@pytest.mark.parametrize("text", ["default'('x')", "\"a\"'length", "'", "'ab'", '"a', "/* a", "%a%", "`if", "\\a"])
def test_a_quote_or_a_text_that_can_be_read_two_ways_is_refused(text):
    with pytest.raises(Unreadable):
        vhdl_tokens(text)


@pytest.mark.parametrize("text, refused", [
    ('module t; initial s = {"a", "b"}; endmodule', False),
    ('module t; initial s = {"a, b" }; endmodule', True),
    ('module t; initial s = {"a",  " "}; endmodule', True)])
def test_a_string_the_parser_ends_elsewhere_is_told(text, refused):
    root = get_parser("systemverilog").parse(b'module t; initial s = {"a", "b"}; endmodule').root_node
    assert (_read_apart(root, text, "systemverilog") is not None) is refused


@pytest.mark.parametrize("ext, body", [("sv", "assign key = 1'b0;"), ("vhd", "key <= '1';")])
def test_a_file_whose_strings_the_parser_ends_elsewhere_is_refused(tmp_path, monkeypatch, ext, body):
    monkeypatch.setattr("mipiti_verify.verifiers.hardware._read_apart", lambda *_: 0)
    once = body + (" --" if ext == "vhd" else " //") + " a file no other test reads"
    assert "at line 1 where a string ends can be read two ways" in _signal(tmp_path, ext, once).details


@pytest.mark.parametrize("text, refused", [
    ("int a; /* b */ int c; // d\n", ""),
    ("int a;    b    int c; // d\n", "at line 1 where a comment"),
    ("int a; /* b      */ c; // d\n", "at line 1 the parser leaves out"),
    ("int a; /* b */ int c;    d\n", "at line 1 where a comment"),
    ("int a; /* b */ int /*; // */\n", "at line 1 where a comment")])
def test_a_comment_the_parser_ends_elsewhere_is_told(text, refused):
    root = get_parser("c").parse(b"int a; /* b */ int c; // d\n").root_node
    said = source_text.differs(text, "c", root)
    assert said.startswith(refused) and bool(said) is bool(refused)


# -- line ends -----------------------------------------------------------------

@pytest.mark.parametrize("language", ["python", "c", "go", "ruby"])
def test_a_line_ends_in_one_way(language):
    assert source_text.decode(b"a\r\nb\r\n", language) == "a\nb\n"
    for held in (b"a\r\r\nb\n", b"a\rb\n", b"a\n\rb\n", b"a\r"):
        with pytest.raises(Unreadable, match="at line [12] a carriage return stands alone"):
            source_text.decode(held, language)


# -- what the parser leaves out ------------------------------------------------

class _Node:
    def __init__(self, kind: str, start: int, end: int, *children) -> None:
        self.type, self.start_byte, self.end_byte, self.children = kind, start, end, list(children)
        self.child_count = len(children)


@pytest.mark.parametrize("left, refused", [
    ("run(x)", True), ("x", True), ("/* a */ x", True), ("/* a */ x /* b */", True), ("/* run(x) */", False),
    (";", False), ("constructor", False), ("", False)])
def test_words_a_tree_leaves_out_are_refused(left, refused):
    text = f"a {left} b"
    root = _Node("program", 0, len(text), _Node("name", 0, 1), _Node("name", len(text) - 1, len(text)))
    assert ("the parser leaves out" in source_text.differs(text, "javascript", root)) is refused


def test_every_language_that_is_read_is_covered():
    from mipiti_verify.languages.definitions import _EXTENSIONS

    read = {language for language in _EXTENSIONS.values() if language == "python" or calls.table_for(language)}
    held = {_EXTENSIONS[ext] for ext in IN} | {"tsx"}
    assert read - held <= {"verilog", "systemverilog", "vhdl"}
    assert all(language == "python" or get_parser(language) is not None for language in held)
