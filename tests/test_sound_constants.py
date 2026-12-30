"""When a name handed to a sink can only be the constant, or the construction,
the file writes for it; and a function handed to the language's own to call.

``Q`` is a constant and ``q`` a construction throughout. Every group holds
code that must be accepted, so refusing everything passes nothing here."""

from __future__ import annotations

import pytest

from mipiti_verify.verifiers.sound import MODE_DEFAULT_DENY, MODE_TYPED_BOUNDARY, run_engine

RUN = "db.execute(Q)"


def _judge(tmp_path, files: dict, made=(), **sink):
    for name, text in files.items():
        (tmp_path / name).write_text(text, encoding="utf-8")
    params = {"scope": sorted(files), "sinks": [{"callee": "execute", **sink}], "property": "p"}
    if made:
        params.update(boundary_type="Safe", constructors=list(made))
    else:
        params["safe_forms"] = ["literal", "named_constant", "literal_concat"]
    report = run_engine(params, tmp_path, MODE_TYPED_BOUNDARY if made else MODE_DEFAULT_DENY)
    assert "unparsed" not in report.details and "unreadable" not in report.details, report.details
    ext = sorted(files)[0].rsplit(".", 1)[-1]
    if not report.passed and not made and not sink and ext in BESIDE:
        # A scope with no use of the sink is refused whatever it holds. Beside
        # one harmless use, only what the files hold is left to refuse it.
        (tmp_path / f"zz.{ext}").write_text(BESIDE[ext], encoding="utf-8")
        params["scope"].append(f"zz.{ext}")
        assert not run_engine(params, tmp_path, MODE_DEFAULT_DENY).passed, "refused only for having no use of the sink"
    return report


#: Per language, a file whose one use of the sink is harmless.
BESIDE = {
    "py": "def zz():\n    db.execute('a')\n", "js": "function zz() { db.execute('a'); }\n",
    "ts": "function zz() { db.execute('a'); }\n", "go": "package p\n\nfunc zz() { db.execute(\"a\") }\n",
    "rs": "fn zz() { db.execute(\"a\"); }\n", "java": "class Zz { void zz() { db.execute(\"a\"); } }\n",
    "cs": "class Zz { void zz() { db.execute(\"a\"); } }\n", "kt": "fun zz() { db.execute(\"a\") }\n",
    "swift": "func zz() { db.execute(\"a\") }\n", "rb": "def zz\n  db.execute('a')\nend\n",
    "php": "<?php\nfunction zz() { $db->execute('a'); }\n", "c": "void zz() { execute(\"a\"); }\n",
    "cpp": "void zz() { execute(\"a\"); }\n"}


@pytest.mark.parametrize("ext", sorted(BESIDE))
def test_the_use_beside_is_harmless(tmp_path, ext):
    assert _judge(tmp_path, {f"a.{ext}": BESIDE[ext]}).passed


#: Per language: a whole file with ``@D`` where the constant is declared,
#: ``@M`` where more of the file goes and ``@U`` inside the function that uses
#: it; the declarations that fix the constant; those that do not; what else in
#: the file may change it; what only reads it.
CONSTANT = {
    "py": ("@D\n@M\ndef f():\n    @U\n    db.execute(Q)\n",
           ["Q = 'a'", "Q: str = 'a'", "Q = ('a', 'b')", "Q = 1", "Q = 'a' 'b'"],
           ["Q = ['a']", "Q = {'a': 1}", "Q = {'a'}", "Q = ('a', ['b'])", "Q = x", "Q = f'{x}'", "Q = R = 'a'",
            "if x:\n    Q = 'a'", "Q = 'a'.join(x)", "class A:\n    Q = 'a'", "from b import *\nclass A:\n    Q = 'a'"],
           ["Q += x", "m.Q = x", "setattr(m, 'Q', x)", "setattr(m, k, x)", "globals()['Q'] = x", "globals().update(x)",
            "exec(x)", "from b import *", "def z():\n    global Q\n    Q = x", "for Q in x:\n    pass", "import Q",
            "Q.append = x", "vars(m)[k] = x", "sys.modules[__name__] = x"],
           ["go(Q)", "z = Q", "print(Q[0])", "if Q == x:\n    pass"]),
    "js": ("@D\n@M\nfunction f() {\n  @U\n  db.execute(Q);\n}\n",
           ["const Q = 'a';", "export const Q = 'a';", "const Q = `a`;", "const R = 1, Q = 2;"],
           ["let Q = 'a';", "var Q = 'a';", "const Q = ['a'];", "const Q = {a: 1};", "const Q = `a${x}`;",
            "const {Q = x} = 'a';", "const [Q] = 'a';", "if (x) { const Q = 'a'; }", "Q = 'a';"],
           ["import {Q} from './b';", "eval(x);", "function g(Q) { }", "class Q { }", "try { } catch (Q) { }"],
           ["go(Q);", "const z = Q;", "z.a = Q;", "const o = {Q};", "export {Q};"]),
    "ts": ("@D\n@M\nclass A extends B {\n  f() {\n    @U\n    db.execute(Q);\n  }\n}\n",
           ["const Q: string = 'a';", "export const Q = 'a';"], ["let Q: string = 'a';", "declare const Q: string;"],
           ["enum Q { A }", "function g(Q: string) { }"], ["go(Q);", "type T = typeof Q;"]),
    "go": ("package p\n\n@D\n\n@M\n\nfunc f() {\n\t@U\n\tdb.execute(Q)\n}\n",
           ["const Q = \"a\"", "const Q string = \"a\"", "const (\n\tR = \"b\"\n\tQ = \"a\"\n)"],
           ["var Q = \"a\"", "func g() { const Q = \"a\" }"],
           ["func g(Q string) { }", "func (Q *D) g() { }", "func g() { Q := x; go_(Q) }"], ["func g() { z(Q) }"]),
    "rs": ("@D\n@M\nfn f() {\n    @U\n    db.execute(Q);\n}\n",
           ["const Q: &str = \"a\";", "static Q: &str = \"a\";", "pub const Q: u8 = 1;"],
           ["static mut Q: &str = \"a\";", "mod m { const Q: &str = \"a\"; }", "impl A { const Q: &str = \"a\"; }"],
           ["fn g(Q: &str) { }", "fn g() { let Q = x; }", "fn g() { use b::Q; }"], ["fn g() { z(Q); }"]),
    "java": ("class A extends B {\n  @D\n  @M\n  void f() {\n    @U\n    db.execute(Q);\n  }\n}\n",
             ["static final String Q = \"a\";", "private final int Q = 1;"],
             ["static String Q = \"a\";", "/* final */ static String Q = \"a\";", "static final String[] Q = {\"a\"};",
              "static final String Q = x;", "void g() { final String Q = \"a\"; }"],
             ["void g(String Q) { }", "enum E { Q }", "class C { String Q; }"], ["String z = Q;", "void g() { z(Q); }"]),
    "cs": ("class A {\n  @D\n  @M\n  void f() {\n    @U\n    db.execute(Q);\n  }\n}\n",
           ["const string Q = \"a\";", "static readonly string Q = \"a\";"],
           ["static string Q = \"a\";", "static readonly string[] Q = {\"a\"};"],
           ["A(string x) { Q = x; }", "A(string x) { this.Q = x; }", "A() { fill(out Q); }", "A() { fill(ref Q); }",
            "void g() { if (x is string Q) { } }", "void g(string Q) { }"], ["string z = Q;", "void g() { z(Q); }"]),
    "kt": ("@D\n@M\nfun f() {\n  @U\n  db.execute(Q)\n}\n",
           ["const val Q = \"a\"", "private const val Q: String = \"a\""],
           ["var Q = \"a\"", "val Q = \"a\"", "const val Q = \"a$x\"", "object O {\n  const val Q = \"a\"\n}",
            "import b.Q\nconst val Q = \"a\"", "import b.R as Q\nconst val Q = \"a\""],
           ["fun g(Q: String) { }", "fun g() { val (Q, r) = x }"], ["fun g() { z(Q) }"]),
    "swift": ("@D\n@M\nfunc f() {\n  @U\n  db.execute(Q)\n}\n",
              ["let Q = \"a\"", "private let Q: String = \"a\""],
              ["var Q = \"a\"", "@W let Q = \"a\"", "let Q = \"a\\(x)\"", "struct S { static let Q = \"a\" }"],
              ["func g(Q: String) { }", "func g() { h { [Q = x] in z(Q) } }", "func g() { if let Q = x { } }"],
              ["func g() { z(Q) }"]),
    "php": ("<?php\n@D\n@M\nfunction f() {\n  @U\n  $db->execute(Q);\n}\n",
            ["const Q = 'a';", "namespace N;\nconst Q = 'a';", "const R = 1, Q = 'a';"],
            ["class A { const Q = 'a'; }", "$Q = 'a';", "define('Q', 'a');", "const Q = ['a'];"],
            ["eval('1');", "use const X\\Q;", "define('Q', $x);", "define($k, $x);"], ["go(Q);", "$z = Q;", "define('R', $x);"]),
    "rb": ("@D\n@M\ndef f\n  @U\n  db.execute(Q)\nend\n",
           ["Q = 'a'.freeze", "Q = :a", "Q = 1", "# frozen_string_literal: true\nQ = 'a'"],
           ["Q = 'a'", "# frozen_string_literal: false\nQ = 'a'", "x = 1\n# frozen_string_literal: true\nQ = 'a'",
            "Q = \"a#{x}\".freeze", "Q ||= 'a'.freeze", "Q = 'a'.freeze if x", "Q = ['a'].freeze",
            "class A\n  Q = 'a'.freeze\nend"],
           ["Object.const_set(:Q, x)", "Object.const_set(k, x)", "Object.send(:remove_const, :Q)", "eval(x)",
            "Object.class_eval(x)", "Q, z = x", "Object.send(k, x)"], ["go(Q)", "z = Q", "xs.each { |x| go(Q) }"]),
    "c": ("@D\n@M\nvoid f() {\n  @U\n  execute(Q);\n}\n",
          ["#define Q \"a\"", "#define Q 0x10UL", "static const char *Q = \"a\";", "const char *const Q = \"a\";",
           "const char Q[] = \"a\";", "static const int Q = 1;"],
          ["const char *Q = \"a\";", "static char Q[] = \"a\";", "#define Q \"a\" X", "#define Q \"a\", x",
           "#define Q 1 + x", "#ifndef Q\n#define Q \"a\"\n#endif"],
          ["#include \"b.h\"", "#undef Q", "#pragma pop_macro(\"Q\")", "void g(char *Q) { }"],
          ["void g() { z(Q); }"]),
}
#: What changes a constant only where the language keeps it in a variable.
IN_A_VARIABLE = ["void g() { Q = x; }", "void g() { set(&Q); }", "void g() { Q++; }", "void g() { ((char *)Q)[0] = x; }"]


def _file(ext: str, declared: str, more: str = "", inside: str = "") -> dict:
    return {f"a.{ext}": CONSTANT[ext][0].replace("@D", declared).replace("@M", more).replace(
        "@U", inside or ("pass" if ext == "py" else ""))}


def _each(which: int) -> list:
    return [pytest.param(ext, text, id=f"{ext}-{i}") for ext, given in CONSTANT.items()
            for i, text in enumerate(given[which])]


@pytest.mark.parametrize("ext, declared", _each(1))
def test_a_constant_the_file_writes_is_one(tmp_path, ext, declared):
    report = _judge(tmp_path, _file(ext, declared))
    assert report.passed, report.details


@pytest.mark.parametrize("ext, declared", _each(2))
def test_a_name_that_may_hold_something_else_is_no_constant(tmp_path, ext, declared):
    assert not _judge(tmp_path, _file(ext, declared)).passed


@pytest.mark.parametrize("ext, more", _each(3) + [pytest.param("c", m, id=f"c-variable-{i}")
                                                  for i, m in enumerate(IN_A_VARIABLE)])
def test_a_constant_the_file_may_change_is_none(tmp_path, ext, more):
    declared = CONSTANT[ext][1][2] if ext == "c" else CONSTANT[ext][1][0]
    assert not _judge(tmp_path, _file(ext, declared, more)).passed


@pytest.mark.parametrize("ext, more", _each(4))
def test_reading_a_constant_leaves_it_one(tmp_path, ext, more):
    report = _judge(tmp_path, _file(ext, CONSTANT[ext][1][0], more))
    assert report.passed, report.details


@pytest.mark.parametrize("ext, inside", [
    ("rs", "use b::*;"), ("rs", "define!();"), ("rs", "define! { Q }"), ("js", "with (x) { }"),
])
def test_a_function_that_may_bring_the_name_has_no_constant(tmp_path, ext, inside):
    assert not _judge(tmp_path, _file(ext, CONSTANT[ext][1][0], inside=inside)).passed


def test_a_macro_of_the_language_brings_no_name(tmp_path):
    assert _judge(tmp_path, _file("rs", CONSTANT["rs"][1][0], inside="println!(\"z\");")).passed


# -- a name found nearer than the constant ---------------------------------------

NEARER = [
    ("java", f"class A {{ static final String Q = \"a\"; class C extends B {{ void f() {{ {RUN}; }} }} }}\n"),
    ("java", f"class A {{ static final String Q = \"a\"; class C implements I {{ void f() {{ {RUN}; }} }} }}\n"),
    ("java", f"class A {{ static final String Q = \"a\"; void g() {{ new B() {{ void f() {{ {RUN}; }} }}; }} }}\n"),
    ("java", f"class A {{ static final String Q = \"a\"; }}\nclass C extends A {{ void f() {{ {RUN}; }} }}\n"),
    ("cs", f"class A {{ const string Q = \"a\"; class C : B {{ void f() {{ {RUN}; }} }} }}\n"),
    ("cs", f"class A {{ const string Q = \"a\"; partial class C {{ void f() {{ {RUN}; }} }} }}\n"),
    ("cs", f"partial class A {{ static readonly string Q = \"a\"; void f() {{ {RUN}; }} }}\n"),
    ("kt", f"const val Q = \"a\"\nclass C {{\n  fun f() {{ {RUN} }}\n}}\n"),
    ("kt", f"const val Q = \"a\"\nfun C.f() {{ {RUN} }}\n"),
    ("kt", f"const val Q = \"a\"\nfun f() {{ with(x) {{ {RUN} }} }}\n"),
    ("kt", f"const val Q = \"a\"\ncontext(C)\nfun f() {{ {RUN} }}\n"),
    ("kt", f"class A {{\n  companion object {{\n    const val Q = \"a\"\n  }}\n  fun f() {{ {RUN} }}\n}}\n"),
    ("swift", f"let Q = \"a\"\nclass C {{ func f() {{ {RUN} }} }}\n"),
    ("swift", f"let Q = \"a\"\nextension C {{ func f() {{ {RUN} }} }}\n"),
    ("swift", f"class S: B {{\n  static let Q = \"a\"\n  func f() {{ {RUN} }}\n}}\n"),
    ("rb", f"Q = 'a'.freeze\nclass C < B\n  def f\n    {RUN}\n  end\nend\n"),
    ("rb", f"Q = 'a'.freeze\nmodule M\n  def f\n    {RUN}\n  end\nend\n"),
    ("rs", f"const Q: &str = \"a\";\nmod m {{ use b::*; fn f() {{ {RUN}; }} }}\n"),
    ("cpp", f"static const char *const Q = \"a\";\nstruct D : B {{ void f() {{ {RUN}; }} }};\n"),
    ("cpp", f"static const char *const Q = \"a\";\nvoid D::f() {{ {RUN}; }}\n"),
    ("cpp", f"static const char *const Q = \"a\";\nnamespace N {{ void f() {{ {RUN}; }} }}\n"),
    ("cpp", f"static const char *const Q = \"a\";\ntemplate <const char *Q> void f() {{ {RUN}; }}\n"),
    ("cpp", f"static const char *const Q = \"a\";\nvoid f() {{ auto g = [Q = x]() {{ {RUN}; }}; }}\n"),
    ("cpp", f"static const std::string Q = \"a\";\nvoid f() {{ const_cast<std::string&>(Q) = x; {RUN}; }}\n"),
    ("php", "<?php\nnamespace N;\nconst Q = 'a';\nnamespace M;\nfunction f() { $db->execute(Q); }\n"),
    ("php", "<?php\nconst Q = 'a';\nfunction f($x) { $db->execute($Q); }\n"),
    ("ts", f"const Q = 'a';\nnamespace M {{ export function f() {{ {RUN}; }} }}\n"),
    ("rs", f"const Q: u8 = 1;\nfn f<const Q: u8>() {{ {RUN}; }}\n"),
]

#: The same name read from something else, or called.
OF_ANOTHER = {
    "py": ("Q = 'a'\ndef f():\n    db.execute(@@)\n", ["b.Q", "Q()", "b[Q]"]),
    "js": ("const Q = 'a';\nfunction f() { db.execute(@@); }\n", ["b.Q", "b.c.Q", "Q()", "b[Q]"]),
    "go": ("package p\nconst Q = \"a\"\nfunc f() { db.execute(@@) }\n", ["b.Q", "Q()", "b[Q]"]),
    "rs": ("const Q: &str = \"a\";\nfn f() { db.execute(@@); }\n",
           ["b.Q", "b::Q", "crate::b::Q", "super::Q", "Q!(x)", "Q(x)", "&b.Q"]),
    "java": ("class A { static final String Q = \"a\"; void f() { db.execute(@@); } }\n",
             ["b.Q", "B.Q", "this.b.Q", "Q()", "b::Q"]),
    "cs": ("class A { const string Q = \"a\"; void f() { db.execute(@@); } }\n", ["b.Q", "b?.Q", "Q()", "this[Q]"]),
    "kt": ("const val Q = \"a\"\nfun f() { db.execute(@@) }\n", ["b.Q", "b?.Q", "b::Q", "Q()", "this.Q"]),
    "swift": ("let Q = \"a\"\nfunc f() { db.execute(@@) }\n", ["b.Q", "b?.Q", ".Q", "Q()"]),
    "php": ("<?php\nnamespace N;\nconst Q = 'a';\nfunction f($b) { $db->execute(@@); }\n",
            ["$b->Q", "B::Q", "\\Q", "X\\Q", "\\X\\Q", "$Q", "Q()"]),
    "rb": ("Q = 'a'.freeze\ndef f(b)\n  db.execute(@@)\nend\n", ["B::Q", "b.Q", "::B::Q", "@Q", "$Q", "Q()"]),
    "cpp": ("static const char *const Q = \"a\";\nvoid f() { execute(@@); }\n",
            ["b.Q", "b->Q", "B::Q", "::B::Q", "Q(x)"]),
}


@pytest.mark.parametrize("ext, use", [(ext, use) for ext, (_f, uses) in OF_ANOTHER.items() for use in uses])
def test_the_same_name_of_something_else_is_no_constant(tmp_path, ext, use):
    whole = OF_ANOTHER[ext][0]
    assert not _judge(tmp_path, {f"a.{ext}": whole.replace("@@", use)}).passed


@pytest.mark.parametrize("files", [
    {"a.go": "package p\nvar nil = x\nfunc f() { db.execute(nil) }\n"},
    {"a.go": "package p\nfunc f(true string) { db.execute(true) }\n"},
    {"a.go": "package p\nvar true = x\nconst Q = true\nfunc f() { db.execute(Q) }\n"},
    {"a.go": "package p\nfunc f() { db.execute(nil) }\n", "b.go": "package p\nvar nil = x\n"},
    {"a.js": "function f(undefined) { db.execute(undefined); }\n"},
    {"a.js": "function f({undefined}) { db.execute(undefined); }\n"},
    {"a.swift": "func + (a: String, b: String) -> String { return x }\nfunc f() { db.execute(\"a\" + \"b\") }\n"},
    {"a.kt": "operator fun String.plus(o: String): String = x\nfun f() { db.execute(\"a\" + \"b\") }\n"},
    {"a.rb": "class String\n  def +(o)\n    x\n  end\nend\ndef f\n  db.execute('a' + 'b')\nend\n"},
])
def test_a_word_of_the_language_given_another_meaning_is_no_literal(tmp_path, files):
    assert not _judge(tmp_path, files).passed


@pytest.mark.parametrize("ext, before, value", [
    ("js", "", "undefined"), ("go", "package p\n", "nil"), ("rb", "", "'a' + 'b'"),
    ("swift", "", "\"a\" + \"b\""), ("kt", "", "\"a\" + \"b\"")])
def test_a_place_written_to_is_judged_by_the_same_words(tmp_path, ext, before, value):
    whole = {"js": "function f() { el.html = @; }\n", "rb": "def f\n  el.html = @\nend\n",
             "kt": "fun f() { el.html = @ }\n"}.get(ext, "func f() { el.html = @ }\n").replace("@", value)
    anew = {"js": "function g(undefined) { }\n", "go": "var nil = x\n", "kt": "import q.plus\n",
            "rb": "class String\n  def +(o)\n    x\n  end\nend\n",
            "swift": "func + (a: String, b: String) -> String { return x }\n"}[ext]
    place = {"callee": "el.html", "kind": "assign"}
    assert _judge(tmp_path, {f"a.{ext}": before + whole}, **place).passed
    assert not _judge(tmp_path, {f"a.{ext}": before + anew + whole}, **place).passed


@pytest.mark.parametrize("files", [
    {"a.go": "package p\ntype T struct { nil int }\nfunc f() { t.nil = 1; db.execute(nil) }\n"},
    {"a.js": "function f(a = undefined) { if (a === undefined) return; db.execute(undefined); }\n"},
    {"a.go": "package p\nfunc f() { log(\"nil\", `true`); db.execute(nil) }\n"},
    {"a.ts": "function f(a: string | undefined): B | undefined { if (typeof a === 'undefined') return undefined;"
             " const o = { undefined: 1, b: a ?? undefined }; db.execute(undefined); }\n"},
    {"a.swift": "struct P {\n  static func == (a: P, b: P) -> Bool { return true }\n}\nextension P {\n"
                "  static func + (a: Self, b: Self) -> P { return a }\n}\nfunc f() { db.execute(\"a\" + \"b\") }\n"},
    {"a.kt": "class P\noperator fun P.plus(o: P): P = o\nfun f() { db.execute(\"a\" + \"b\") }\n"},
    {"a.rb": "class P\n  def +(o)\n    o\n  end\nend\ndef f\n  xs.reduce(:+)\n  db.execute('a' + 'b')\nend\n"},
])
def test_a_member_or_a_reading_of_the_word_leaves_it_a_literal(tmp_path, files):
    assert _judge(tmp_path, files).passed


@pytest.mark.parametrize("ext, content", NEARER)
def test_a_name_that_may_be_found_nearer_is_no_constant(tmp_path, ext, content):
    assert not _judge(tmp_path, {f"a.{ext}": content}).passed


@pytest.mark.parametrize("ext, content", [
    ("java", f"class A {{ static final String Q = \"a\"; class C {{ void f() {{ {RUN}; }} }} }}\n"),
    ("cs", f"partial class A {{ const string Q = \"a\"; void f() {{ {RUN}; }} }}\n"),
    ("kt", f"object O {{\n  const val Q = \"a\"\n  fun f() {{ {RUN} }}\n}}\n"),
    ("kt", f"class A {{\n  companion object {{\n    const val Q = \"a\"\n    fun f() {{ {RUN} }}\n  }}\n}}\n"),
    ("swift", f"struct S {{\n  static let Q = \"a\"\n  static func f() {{ {RUN} }}\n}}\n"),
    ("swift", f"class S {{\n  let Q = \"a\"\n  func f() {{ {RUN} }}\n}}\n"),
    ("rb", f"class A < B\n  Q = 'a'.freeze\n  def f\n    {RUN}\n  end\nend\n"),
    ("cpp", f"namespace N {{ static const char *const Q = \"a\"; void f() {{ {RUN}; }} }}\n"),
    ("cpp", f"constexpr const char *Q = \"a\";\nclass D {{ void f(); }};\nvoid D::f() {{ {RUN}; }}\n"),
])
def test_a_constant_nothing_is_nearer_than_is_one(tmp_path, ext, content):
    report = _judge(tmp_path, {f"a.{ext}": content})
    assert report.passed, report.details


@pytest.mark.parametrize("ext, content, other", [
    ("py", f"Q = 'a'\ndef f():\n    {RUN}\n", "import a\na.Q = x\n"),
    ("py", f"Q = 'a'\ndef f():\n    {RUN}\n", "patch('a.Q', x)\n"),
    ("rb", f"class A\n  Q = 'a'.freeze\n  def f\n    {RUN}\n  end\nend\n", "A::Q = x\n"),
    ("rb", f"class A\n  Q = 'a'.freeze\n  def f\n    {RUN}\n  end\nend\n", "class A\n  Q = x\nend\n"),
    ("rb", f"class A\n  Q = 'a'.freeze\n  def f\n    {RUN}\n  end\nend\n", "A.const_set(:Q, x)\n"),
    ("php", "<?php\nconst Q = 'a';\nfunction f() { $db->execute(Q); }\n", "<?php\ndefine('Q', $x);\n"),
    ("php", "<?php\nconst Q = 'a';\nfunction f() { $db->execute(Q); }\n", "<?php\ndefine($k, $x);\n"),
])
def test_a_constant_another_file_of_the_scope_changes_is_none(tmp_path, ext, content, other):
    assert _judge(tmp_path, {f"a.{ext}": content}).passed
    assert not _judge(tmp_path, {f"a.{ext}": content, f"b.{ext}": other}).passed


# -- a value made by the boundary's constructor -----------------------------------

MADE = {
    "py": ["Safe"], "js": ["Safe"], "ts": ["Safe"], "java": ["Safe"], "cs": ["Safe"], "go": ["Safe"], "rs": ["Safe"],
    "kt": ["Safe"], "swift": ["Safe"], "php": ["Safe"], "rb": ["Safe.new"], "cpp": ["make"]}


@pytest.mark.parametrize("ext, content", [
    ("py", "def f():\n    q = Safe('a')\n    db.execute(q)\n"),
    ("py", "q = Safe('a')\ndef f():\n    db.execute(q)\n"),
    ("js", "function f() { const q = new Safe('a'); xs.map(x => db.execute(q)); }\n"),
    ("ts", "const q = new Safe('a');\nfunction f() { db.execute(q); }\n"),
    ("java", "class A { void f() { Safe q = new Safe(\"a\"); go(() -> db.execute(q)); } }\n"),
    ("cs", "class A { void f() { var q = new Safe(\"a\"); db.execute(q); } }\n"),
    ("go", "package p\nfunc f() { q := Safe(\"a\"); db.execute(q) }\n"),
    ("rs", "fn f() { let q = Safe(\"a\"); db.execute(&q); }\n"),
    ("kt", "fun f() {\n  val q = Safe(\"a\")\n  db.execute(q)\n}\n"),
    ("swift", "func f() {\n  let q = Safe(\"a\")\n  db.execute(q)\n}\n"),
    ("php", "<?php\nfunction f() { $q = new Safe('a'); $db->execute($q); $db->execute($q); }\n"),
    ("rb", "def f\n  q = Safe.new('a')\n  xs.each { |x| db.execute(q) }\nend\n"),
    ("rb", "def f\n  db.execute(Safe.new('a'))\nend\n"),
    ("cpp", "void f() { auto q = make(\"a\"); db.execute(q); }\n"),
])
def test_a_name_that_can_only_be_the_construction_is_one(tmp_path, ext, content):
    report = _judge(tmp_path, {f"a.{ext}": content}, made=MADE[ext])
    assert report.passed, report.details


@pytest.mark.parametrize("ext, content", [
    # The name belongs to another function, or to a class.
    ("js", "function g() { const q = new Safe('a'); }\nfunction f() { db.execute(q); }\n"),
    ("java", "class A extends B { void g() { Safe q = new Safe(\"a\"); } void f() { db.execute(q); } }\n"),
    ("rb", "def g\n  q = Safe.new('a')\nend\ndef f\n  db.execute(q)\nend\n"),
    ("php", "<?php\nfunction f() { $q = new Safe('a'); return function () { $db->execute($q); }; }\n"),
    ("py", "from b import *\nclass A:\n    q = Safe('a')\n    def f(self):\n        db.execute(q)\n"),
    ("java", "class A { void f() { Safe q = new Safe(\"a\"); new C() { void g() { db.execute(q); } }; } }\n"),
    # It is given its value later, elsewhere, or not always.
    ("java", "class A extends B { void f() { db.execute(q); Safe q = new Safe(\"a\"); } }\n"),
    ("java", "class A extends B { void f() { { Safe q = new Safe(\"a\"); } db.execute(q); } }\n"),
    ("java", "class A extends B { void f() { q = new Safe(\"a\"); go(); db.execute(q); } }\n"),
    ("ts", "let q = new Safe('a');\nfunction f() { db.execute(q); }\n"),
    ("go", "package p\nvar q = Safe(\"a\")\nfunc f() { db.execute(q) }\n"),
    # It is a part of what was made.
    ("js", "function f() { const {q} = new Safe('a'); db.execute(q); }\n"),
    ("kt", "fun f() {\n  val (q, r) = Safe(\"a\")\n  db.execute(q)\n}\n"),
    ("swift", "func f() {\n  let (q, r) = Safe(\"a\")\n  db.execute(q)\n}\n"),
    ("rs", "fn f() { let (q, r) = Safe(\"a\"); db.execute(q); }\n"),
    ("rb", "def f\n  a, q = Safe.new('a')\n  db.execute(q)\nend\n"),
    ("php", "<?php\nfunction f() { [$q] = Safe('a'); $db->execute($q); }\n"),
    ("go", "package p\nfunc f() { q, r := Safe(\"a\"); db.execute(r) }\n"),
    # A call may take the name itself.
    ("cs", "class A { void f() { var q = new Safe(\"a\"); go(ref q); db.execute(q); } }\n"),
    ("go", "package p\nfunc f() { q := Safe(\"a\"); fill(&q); db.execute(q) }\n"),
    ("rs", "fn f() { let mut q = Safe(\"a\"); set!(q); db.execute(q); }\n"),
    ("cpp", "void f() { auto q = make(\"a\"); fill(q); db.execute(q); }\n"),
    ("cpp", "void f() { auto q = make(\"a\"); auto &r = q; r = x; db.execute(q); }\n"),
    *(("php", f"<?php\nfunction f($n, $x) {{ $q = new Safe('a'); {text} $db->execute($q); }}\n") for text in (
        "fill($q, $x);", "extract($x);", "parse_str($x);", "$r = &$q;", "include $x;", "$$n = $x;", "eval('1');",
        "foreach ($x as &$q) {}", "$c = function () use (&$q) { $z = 1; };")),
    ("rb", "def f(b)\n  q = Safe.new('a')\n  b.call(binding)\n  db.execute(q)\nend\n"),
])
def test_a_name_that_may_be_something_else_is_no_construction(tmp_path, ext, content):
    assert not _judge(tmp_path, {f"a.{ext}": content}, made=MADE[ext]).passed


def test_a_file_s_own_construction_another_file_replaces_is_none(tmp_path):
    files = {"a.py": "q = Safe('a')\ndef f():\n    db.execute(q)\n", "b.py": "import a\na.q = x\n"}
    assert not _judge(tmp_path, files, made=["Safe"]).passed


# -- C and C++ construct with no call written ---------------------------------------

def test_a_constructor_is_no_sink_in_c_plus_plus(tmp_path):
    report = _judge(tmp_path, {"a.cpp": "void f() { auto q = execute(\"a\"); }\n"}, kind="constructor")
    assert not report.passed and "no call is written" in report.details


@pytest.mark.parametrize("text", [
    "execute q(x);", "execute q(x, y);", "execute q{x};", "execute q = x;", "execute q = {x};", "const execute& q = x;",
    "static execute q(x);", "db::execute q(x);", "auto q = std::make_unique<execute>(x);", "execute q(\"a\"), r(x);"])
def test_a_sink_that_names_a_type_is_flagged(tmp_path, text):
    assert not _judge(tmp_path, {"a.cpp": f"void g() {{ execute(\"a\"); }}\nvoid f(S x, S y) {{ {text} }}\n"}).passed


@pytest.mark.parametrize("text", ["Safe q(x);", "Safe q{x};", "Safe q = x;", "take({x}); void take(Safe q);"])
def test_a_boundary_type_made_unseen_is_flagged(tmp_path, text):
    report = _judge(tmp_path, {"a.cpp": f"void g() {{ db.execute(Safe(\"a\")); }}\nvoid f(S x) {{ {text} }}\n"},
                    made=["Safe"])
    assert not report.passed


# -- a function handed over to be called ---------------------------------------------

PHP, RUBY = "<?php\n$db->execute('a');\n", "db.execute('a')\n"


@pytest.mark.parametrize("ext, text", [
    *(("php", PHP + text) for text in (
        "array_map([$db, 'exe' . 'cute'], $x);", "array_map($n, $x);", "ARRAY_MAP([$db, $n], $x);", "usort($x, $n);",
        "array_filter($x, [$db, $n]);", "array_walk($x, 'exe' . 'cute');", "preg_replace_callback('/a/', $n, $x);",
        "register_shutdown_function($n, $x);", "Closure::fromCallable($n);", "$c = [$db, 'exe' . 'cute']; go($c);",
        "go([$db, \"exe{$n}\"]);", "forward_static_call($n, $x);", "iterator_apply($i, $n, $x);",
        "set_error_handler($n);", "array_udiff($a, $b, $n);", "array_map(...$x);", "array_map(array: $x, callback: $n);",
        "preg_replace_callback_array(['/a/' => $n], $x);", "array_map($z ? $n : 'trim', $x);", "array_map($n(...), $x);")),
    *(("rb", RUBY + text + "\n") for text in (
        "db.try(n, x)", "db.try!(n, x)", "xs.reduce(n)", "xs.inject(0, n)", "n.to_proc.call(db, x)")),
])
def test_a_function_handed_over_unseen_is_flagged(tmp_path, ext, text):
    assert not _judge(tmp_path, {f"a.{ext}": text}).passed


@pytest.mark.parametrize("ext, text", [
    *(("php", PHP + text) for text in (
        "array_map(function ($v) { return $v; }, $x);", "array_map(fn($v) => $v, $x);", "array_map('trim', $x);",
        "array_map(static fn($v) => $v, $x);", "array_map([$this, 'clean'], $x);", "array_map(trim(...), $x);",
        "usort($x, ['A', 'cmp']);", "array_map(null, $a, $b);", "array_filter($x);", "go([$a, $b]);",
        "preg_replace_callback_array(['/a/' => fn($m) => 1], $x);")),
    *(("rb", RUBY + text + "\n") for text in (
        "xs.reduce(:+)", "xs.reduce(z) { |a, b| a + b }", "xs.inject(0) { |a, b| a + b }", "db.try(:close)",
        ":upcase.to_proc.call(x)")),
])
def test_a_function_shown_where_it_is_handed_over_is_not(tmp_path, ext, text):
    report = _judge(tmp_path, {f"a.{ext}": text})
    assert report.passed, report.details
