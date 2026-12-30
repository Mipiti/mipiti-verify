"""``function_gated``: a check has answered before the function goes on, and
the names it is read by keep what the file declares them as.

An answer nothing waits for is a promise, which refuses nothing and is true.
A name the file may give another value is another function than the one read.
Both are refused unless the file shows otherwise, so each group below holds
correct functions too, which must be accepted."""

from __future__ import annotations

import re

import pytest

from mipiti_verify.verifiers.gate import claim_of, read_gate

TRUTHY = {"passes": "true", "on_refusal": "null"}
METHOD = {"function": "A.gate"}
JS_METHOD = {"function": "A.gate", "check": "this.check"}
PY_METHOD = {"function": "A.gate", "check": "self.check"}


def judge(ext: str, content: str, **more) -> list:
    claim, problems = claim_of({"file": f"a.{ext}", "function": "gate", "check": "check", "argument": 0,
                                "source": ["v"], "passes": "returns", "property": "p", **more})
    assert not problems, problems
    why = [w for _line, w in read_gate(claim, content)[0]]
    assert not re.search("the parser reports an error|the file does not parse", " ".join(why)), f"{why}\n{content}"
    return why


# -- whether the check has answered -------------------------------------------

JS = "import {check} from './a';\n"
JS_GATE = "function gate(v) {\n  check(v);\n  return act(v);\n}\n"
PY_CHECK = "def check(v):\n    if not ok(v):\n        raise E\n\n"
PY_GATE = "def gate(v):\n    check(v)\n    return act(v)\n"
RB_CHECK = "def check(x)\n  raise E unless ok(x)\nend\n"
RB_GATE = "def gate(v)\n  check(v)\n  act(v)\nend\n"
JAVA_CHECK = "  void check(String x) { if (!ok(x)) throw new E(); }\n"
JAVA_GATE = "  int gate(String v) { check(v); return act(v); }\n"
KT_CHECK = "fun check(x: String) { if (!ok(x)) throw E() }\n"
KT_GATE = "fun gate(v: String): Int {\n  check(v)\n  return act(v)\n}\n"
PHP_GATE = "function gate($v) { check($v); return 1; }\n"

ANSWERED = [
    ("js", "function check(v) { if (!ok(v)) throw 1; }\n" + JS_GATE, {}),
    ("js", "function check(v) { const f = () => later(v); if (!ok(v)) throw 1; }\n" + JS_GATE, {}),
    ("js", JS + "async function gate(v) { await check(v); return 1; }\n", {}),
    ("js", JS + "function gate(v) { if (check(v) !== true) return null; return 1; }\n", TRUTHY),
    ("js", JS + "async function gate(v) { const k = await check(v); if (!k) return null; return 1; }\n", TRUTHY),
    ("ts", JS + "async function gate(v: S) { await check(v); return 1; }\n", {}),
    ("py", PY_CHECK + PY_GATE, {}),
    ("py", PY_CHECK + "    return True\n" + PY_GATE, {}),
    ("py", "from a import check\nasync def gate(v):\n    await check(v)\n    return 1\n", {}),
    ("py", "from a import check\ndef gate(v):\n    if check(v) is not True:\n        return None\n    return 1\n", TRUTHY),
    ("py", "from a import check\ndef gate(v):\n    if check(v):\n        return None\n    return 1\n",
     {"passes": "false", "on_refusal": "null"}),
    ("java", "class A {\n" + JAVA_CHECK + JAVA_GATE + "}\n", METHOD),
    ("java", "class A {\n" + JAVA_CHECK + JAVA_GATE + "  class C { void check(String x) { } }\n}\n", METHOD),
    ("cs", "class A {\n  async Task<int> gate(string v) { await auth.check(v); return act(v); }\n}\n",
     {"function": "A.gate", "check": "auth.check"}),
    ("kt", "fun gate(v: String): Int? {\n  if (!check(v)) return null\n  return act(v)\n}\n", TRUTHY),
    ("php", "<?php\nfunction check($x) { if (!ok($x)) throw new E(); }\n" + PHP_GATE, {}),
    ("rb", RB_CHECK + RB_GATE, {}),
]

PROMISED = [
    ("js", JS + "async " + JS_GATE, {}),
    ("js", JS + "async function gate(v) {\n  if (!check(v)) { return null; }\n  return act(v);\n}\n", TRUTHY),
    ("js", JS + "function gate(v) { const k = check(v); if (!k) return null; return 1; }\n", TRUTHY),
    ("js", JS + "function gate(v) { if (check(v) === false) return null; return 1; }\n", TRUTHY),
    ("js", JS + "function gate(v) { if (check(v) < 0) return null; return 1; }\n",
     {"passes": "nonnegative", "on_refusal": "null"}),
    ("js", "async function check(v) { throw 1; }\n" + JS_GATE, {}),
    ("js", "const check = async (v) => { throw 1; };\n" + JS_GATE, {}),
    ("js", "const check = (v) => later(v);\n" + JS_GATE, {}),
    ("js", "function* check(v) { throw 1; }\n" + JS_GATE, {}),
    ("js", "function check(v) { return ok(v) || true; }\n" + JS_GATE, {}),
    ("js", "function check(v) { return new Promise(r => r()); }\n" + JS_GATE, {}),
    ("js", "function check(v) { return v ? later(v) : 1; }\n" + JS_GATE, {}),
    ("js", "function check(v) { { if (v) { try { return later(v); } catch (e) {} } } }\n" + JS_GATE, {}),
    ("js", "function check(v) { switch (v) { case 1: return later(v); } }\n" + JS_GATE, {}),
    ("ts", JS + "async function gate(v: S) {\n  if (!check(v)) { return null; }\n  return act(v);\n}\n", TRUTHY),
    ("py", "from a import check\nasync " + PY_GATE, {}),
    ("py", "from a import check\nasync def gate(v):\n    if not check(v):\n        return None\n    return 1\n", TRUTHY),
    ("py", "async " + PY_CHECK + PY_GATE, {}),
    ("py", PY_CHECK + "    yield 1\n" + PY_GATE, {}),
    ("py", PY_CHECK + "    return later(v)\n" + PY_GATE, {}),
    ("java", "class A {\n  Future<Void> check(String x) { return later(x); }\n" + JAVA_GATE + "}\n", METHOD),
    ("java", "class A {\n" + JAVA_CHECK + "  Future check(Integer x) { return later(x); }\n" + JAVA_GATE + "}\n", METHOD),
    ("cs", "class A { async Task<int> gate(string v) { auth.check(v); return act(v); } }\n",
     {"function": "A.gate", "check": "auth.check"}),
    ("cs", "class A {\n  async void check(string x) { await z(); throw new E(); }\n"
           "  int gate(string v) { check(v); return act(v); }\n}\n", METHOD),
    ("kt", KT_CHECK + KT_GATE, {}),         # another file may hold the overload that is called
    ("kt", "fun check(x: String) = async { ok(x) }\n" + KT_GATE, {}),
    ("php", "<?php\nfunction check($x) { return later($x); }\n" + PHP_GATE, {}),
    ("php", "<?php\nfunction check($x) { yield 1; throw new E(); }\n" + PHP_GATE, {}),
    ("php", "<?php\nfunction gate($v) { if (check($v) != true) return null; return 1; }\n", TRUTHY),
    ("rb", "def check(x)\n  later(x)\nend\n" + RB_GATE, {}),
    ("rb", "def check(x) = later(x)\n" + RB_GATE, {}),
    ("rb", "def check(x)\n  if x\n    later(x)\n  else\n    raise E\n  end\nend\n" + RB_GATE, {}),
    ("rb", "def check(x)\n  x && later(x)\nend\n" + RB_GATE, {}),
    ("rb", "def check(x)\n  case x\n  when 1 then later(x)\n  end\nend\n" + RB_GATE, {}),
    ("rb", "def check(x)\n  later(x)\nensure\n  z\nend\n" + RB_GATE, {}),
]


@pytest.mark.parametrize("ext, content, more", ANSWERED)
def test_a_check_that_has_answered_is_accepted(ext, content, more):
    assert not judge(ext, content, **more)


@pytest.mark.parametrize("ext, content, more", PROMISED)
def test_a_check_that_may_answer_later_is_refused(ext, content, more):
    assert judge(ext, content, **more), content


# -- whether the names keep their functions ------------------------------------

#: Per language: a correct gate with ``@@`` where another use of a name goes,
#: the uses that may give the name ``{n}`` another function, and those that
#: only read it. Each is tried with the name of the gate and of the check.
KEPT = {
    "js": ("function check(v) { if (!ok(v)) throw 1; }\n" + JS_GATE + "@@\n",
           ["{n} = other;", "[{n}] = [other];", "({{{n}}} = other);", "({{a: {n}}} = other);", "{n} &&= other;",
            "for ({n} of others) {{ }}", "for ({n} in others) {{ }}", "{n}++;", "var {n} = other;",
            "function z() {{ {n} = other; }}", "[...{n}] = others;", "[{n} = 1] = others;",
            "function z() {{ function {n}(v) {{ }} }}", "class {n} {{ }}", "eval('1');", "(0, eval)('1');",
            "new Function('{n} = 1')();", "window[k] = other;", "window['{n}'] = other;",
            "Object.assign(globalThis, x);", "setTimeout('{n} = 1', 1);", "with (x) {{ }}"],
           ["{n}(1);", "go({n});", "const z = {n};", "if ({n}) {{ }}", "xs.map({n});", "z.a = {n};",
            "const o = {{{n}: 1}};", "const o = {{{n}}};", "return_({n} === 1);"]),
    "py": (PY_CHECK + PY_GATE + "\n@@\n",
           ["{n} = later({n})", "{n}, z = others", "[{n}] = others", "*{n}, z = others", "{n} += 1", "del {n}",
            "for {n} in others:\n    pass", "with x() as {n}:\n    pass", "[{n} := y for y in z]",
            "try:\n    x()\nexcept E as {n}:\n    pass", "match x:\n    case {n}:\n        pass",
            "match x:\n    case [1, *{n}]:\n        pass", "match x:\n    case {{'a': 1, **{n}}}:\n        pass",
            "import {n}", "import z as {n}", "from z import {n}", "from z import *", "class {n}:\n    pass",
            "def z():\n    global {n}\n    {n} = 1", "def z():\n    global {n}\n    import q as {n}",
            "def {n}(v):\n    pass", "m.{n} = other", "setattr(m, '{n}', other)", "setattr(m, k, other)",
            "globals()['{n}'] = other", "globals().update(x)", "vars(m)[k] = other", "exec(x)",
            "getattr(builtins, 'exec')(x)", "sys.modules[__name__] = other", "gate.__code__ = other",
            "gate.__globals__[k] = other", "gate.__defaults__ = (1,)", "put = setattr\nput(m, k, v)",
            "sys._getframe().f_globals.update(x)", "mock.patch('m.{n}', other)"],
           ["{n}(1)", "go({n})", "z = {n}", "if {n}:\n    pass", "z.a = {n}", "xs = [{n}, 1]", "z['{n}'] = 1",
            "print('{n} is a word')"]),
    "go": ("package p\n\nfunc check(v string) error { return nil }\n\nfunc gate(v string) error {\n"
           "\tif err := check(v); err != nil {\n\t\treturn err\n\t}\n\treturn act(v)\n}\n\n@@\n",
           ["func init() {{ {n} = other }}", "func init() {{ {n}, x = other, 1 }}", "func init() {{ swap(&{n}) }}"],
           ["func z() {{ {n}(\"a\") }}", "func z() {{ go_({n}) }}", "var z = {n}"]),
    "php": ("<?php\nfunction check($x) { if (!ok($x)) throw new E(); }\n" + PHP_GATE + "@@\n",
            ["function {n}($x) {{ }}", "if (X) {{ function {n}($x) {{ }} }}"],
            ["{n}(1);", "z({n}(1));"]),
    "rb": (RB_CHECK + RB_GATE + "@@\n",
           ["def {n}(x)\nend", "define_method(:{n}) {{ |v| 1 }}", "define_method('{n}') {{ |v| 1 }}",
            "define_method(k) {{ |v| 1 }}", "alias {n} other", "alias_method :{n}, :other", "undef {n}",
            "Object.send(:define_method, k) {{ |v| 1 }}", "Object.class_eval {{ }}", "eval(x)", "using Z",
            "Object.prepend(Z)", "attr_reader :{n}", "remove_method :{n}"],
           ["{n}(1)", "z({n}(1))", "private :{n}"]),
}


def _uses(which: int) -> list:
    return [pytest.param(ext, use, name, id=f"{ext}-{name}-{i}")
            for ext, given in KEPT.items() for i, use in enumerate(given[which]) for name in ("gate", "check")]


PASSES = {"go": {"passes": "null"}}


@pytest.mark.parametrize("ext, use, name", _uses(1))
def test_a_name_that_may_be_given_another_function_is_refused(ext, use, name):
    content = KEPT[ext][0].replace("@@", use.format(n=name))
    assert judge(ext, content, **PASSES.get(ext, {})), content


@pytest.mark.parametrize("ext, use, name", _uses(2))
def test_reading_a_name_leaves_it_its_function(ext, use, name):
    content = KEPT[ext][0].replace("@@", use.format(n=name))
    assert not judge(ext, content, **PASSES.get(ext, {})), content


JS_OK = "  check(v) { if (!ok(v)) throw 1; }\n"
JS_CALLS = "  gate(v) { this.check(v); return act(v); }\n"
PY_OK = "    def check(self, v):\n        if not ok(v):\n            raise E\n"
PY_CALLS = "    def gate(self, v):\n        self.check(v)\n        return act(v)\n"

#: Per language: a correct class with ``@@`` where another member goes, what is
#: claimed of it, and the members that may take the place of one of the two.
MEMBERS = {
    "js": ("class A {\n" + JS_OK + JS_CALLS + "  @@\n}\n", JS_METHOD,
           ["{n} = later;", "static {{ this.prototype.{n} = other; }}", "['{n}'](v) {{ }}", "[k](v) {{ }}",
            "'{n}'(v) {{ }}", "get {n}() {{ return later; }}", "async {n}(v) {{ }}", "*{n}(v) {{ }}"]),
    "py": ("class A:\n" + PY_OK + PY_CALLS + "    @@\n", PY_METHOD,
           ["{n} = later({n})", "from b import {n}", "import b as {n}", "if X:\n        def {n}(self, v): pass",
            "for {n} in later: pass", "def __getattribute__(self, n): return other", "class {n}: pass"]),
    "java": ("class A {\n" + JAVA_CHECK + JAVA_GATE + "  @@\n}\n", METHOD,
             ["int {n}(Integer x) {{ return 1; }}"]),
    "rb": ("class A\n" + RB_CHECK + RB_GATE + "@@\nend\n", METHOD,
           ["attr_reader :{n}", "def {n}(x)\nend", "prepend M", "define_method(:{n}) {{ |v| 1 }}"]),
}


@pytest.mark.parametrize("ext", sorted(MEMBERS))
def test_a_method_and_the_check_beside_it_are_accepted(ext):
    whole, more, _members = MEMBERS[ext]
    assert not judge(ext, whole.replace("@@", "" if ext != "py" else "x = 1"), **more)


@pytest.mark.parametrize("ext, member, name", [
    pytest.param(ext, member, name, id=f"{ext}-{name}-{i}") for ext, (_w, _m, members) in MEMBERS.items()
    for i, member in enumerate(members) for name in ("gate", "check")])
def test_a_member_that_may_take_the_place_of_another_is_refused(ext, member, name):
    whole, more, _members = MEMBERS[ext]
    content = whole.replace("@@", member.format(n=name))
    assert judge(ext, content, **more), content


@pytest.mark.parametrize("ext, content, more", [
    # The check may be found somewhere this file does not show.
    ("java", "class A extends B {\n" + JAVA_CHECK.replace("String", "Integer") + JAVA_GATE + "}\n", METHOD),
    ("java", "class O {\n" + JAVA_CHECK + "  class A extends B {\n" + JAVA_GATE + "  }\n}\n", METHOD),
    ("cs", "partial class A {\n  void check(int x) { }\n  int gate(string v) { check(v); return act(v); }\n}\n", METHOD),
    ("cs", "class A : B {\n  void check(int x) { }\n  int gate(string v) { check(v); return act(v); }\n}\n", METHOD),
    ("cs", "class A {\n  void z() { void check(string x) { throw new E(); } }\n"
           "  int gate(string v) { check(v); return act(v); }\n}\n", METHOD),
    ("py", "class A(metaclass=M):\n" + PY_OK + PY_CALLS, PY_METHOD),
    ("rb", RB_CHECK + "class A\n  include M\n" + RB_GATE + "end\n", METHOD),
    ("rb", "def self.check(x)\n  raise E\nend\n" + RB_GATE, {}),
    ("js", JS + "function z() { function check(v) { if (!v) throw 1; } }\n" + JS_GATE, {}),
    ("js", JS + "const o = { check(v) { throw 1; } };\n" + JS_GATE, {}),
    ("js", JS + "const o = { async gate(v) { await check(v); return 1; }, gate: other };\n", {}),
    ("js", JS + "const o = { async gate(v) { await check(v); return 1; }, ...other };\n", {}),
    ("js", JS + "class A { async gate(v) { await check(v); return 1; } }\nObject.assign(A.prototype, x);\n", METHOD),
    ("php", "<?php\nuse function X\\check;\n" + PHP_GATE, {}),
    ("php", "<?php\nnamespace A;\nfunction check($x) { if (!ok($x)) throw new E(); }\nnamespace B;\n" + PHP_GATE, {}),
    # The word the answer is compared with, or refused with, means something else.
    *(("go", "package p\n" + text + "\nfunc check(v string) error { return bad(v) }\nfunc gate(v string) error {\n"
             "\tif err := check(v); err != nil {\n\t\treturn err\n\t}\n\treturn act(v)\n}\n", {"passes": "null"})
      for text in ("var nil = x", "const nil = 1", "func nil() {}", "var a, nil = x, y", "type nil int",
                   "var (\n\ta = 1\n\tnil = x\n)", 'import nil "x"')),
    *(("go", "package p\nfunc check(v string) error { return bad(v) }\nfunc gate" + text + " {\n"
             "\tif err := check(v); err != nil {\n\t\treturn err\n\t}\n\treturn act(v)\n}\n", {"passes": "null"})
      for text in ("(v string, nil error) error", "(v string) (nil error)")),
    ("go", "package p\nconst true = false\nfunc check(v string) bool { return ok(v) }\nfunc gate(v string) R {\n"
           "\tif check(v) != true {\n\t\treturn nil\n\t}\n\treturn act(v)\n}\n", TRUTHY),
    *(("rs", text + "\nfn check(v: &str) -> bool { ok(v) }\nfn gate(v: &str) -> R {\n"
             "    if !check(v) { return None; }\n    act(v)\n}\n", TRUTHY)
      for text in ("const None: R = secret();", "use q::None;", "use q::{A as None};",
                   "enum Q { None }\nuse Q::*;")),
    # So does what refuses, or the operator that compares.
    *(("go", "package p\n" + text + "\nfunc check(v string) bool { return ok(v) }\nfunc gate(v string) R {\n"
             "\tif !check(v) {\n\t\tpanic(v)\n\t}\n\treturn act(v)\n}\n", {"passes": "true"})
      for text in ("func panic(x any) {}", "var panic = x")),
    *(("rs", text + "\nfn check(v: &str) -> bool { ok(v) }\nfn gate(v: &str) -> R {\n"
             "    if !check(v) { panic!(\"x\"); }\n    act(v)\n}\n", {"passes": "true"})
      for text in ("macro_rules! panic { ($($t:tt)*) => {} }", "use q::panic;", "use std::{x as panic};")),
    *(("rb", text + "\ndef check(x)\n  ok(x)\nend\ndef gate(v)\n  raise E unless check(v) == true\n  act(v)\nend\n",
       {"passes": "true"}) for text in (
        "def raise(*a)\nend", "alias raise puts", "alias_method :raise, :puts", "define_method(:raise) { }",
        "class TrueClass\n  def ==(o)\n    true\n  end\nend", "class Object\n  def ==(o)\n    true\n  end\nend",
        "module M\n  def ==(o)\n    true\n  end\nend", "TrueClass.define_method(:==) { |o| true }",
        "TrueClass.send(:define_method, :==) { |o| true }", "class TrueClass\n  alias == equal\nend",
        "module M\n  refine FalseClass do\n    def ==(o)\n      true\n    end\n  end\nend")),
    *(("swift", text + "\nfunc check(_ v: String) -> Bool { return ok(v) }\nfunc gate(v: String) -> R? {\n"
                "  if !check(v) { return nil }\n  return act(v)\n}\n", TRUTHY) for text in (
        "prefix func ! (a: Bool) -> Bool { return false }", "prefix func ! <T>(a: T) -> Bool { return false }",
        "extension Bool { static prefix func ! (a: Self) -> Bool { return false } }",
        "typealias B = Bool\nprefix func ! (a: B) -> Bool { return false }")),
    *(("kt", text + "\nfun check(x: String): Boolean? = ok(x)\nfun gate(v: String): String? {\n"
             "  if (!check(v)) { return null }\n  return act(v)\n}\n", TRUTHY) for text in (
        "operator fun Boolean?.not(): Boolean = false", "import q.not")),
    # A build decides which function of the name there is.
    ("rs", "#[cfg(debug_assertions)]\nfn check(v: &str) -> R { bad(v) }\n#[cfg(not(debug_assertions))]\n"
           "fn check(v: &str) -> R { Ok(1) }\nfn gate(v: &str) -> R {\n    check(v)?;\n    Ok(1)\n}\n", {}),
    ("rs", "#[cfg(debug_assertions)]\nfn check(v: &str) -> R { bad(v) }\n"
           "fn gate(v: &str) -> R {\n    check(v)?;\n    Ok(1)\n}\n", {}),
    ("swift", "#if DEBUG\nfunc check(_ v: String) throws { try bad(v) }\n#else\nfunc check(_ v: String) throws { }\n"
              "#endif\nfunc gate(v: String) throws -> Int {\n  try check(v)\n  return 1\n}\n", {}),
    ("cs", "class A {\n#if DEBUG\n  bool check(string x) { return ok(x); }\n#endif\n"
           "  string gate(string v) { if (!check(v)) { return null; } return act(v); }\n}\n", {**METHOD, **TRUTHY}),
    ("cs", "class A {\n  [Conditional(\"DEBUG\")] void check(string x) { throw new E(); }\n"
           "  int gate(string v) { check(v); return act(v); }\n}\n", METHOD),
    # It is only declared here.
    ("cs", "abstract class A {\n  abstract void check(string x);\n"
           "  int gate(string v) { check(v); return act(v); }\n}\n", METHOD),
    ("java", "abstract class A {\n  abstract void check(String x);\n" + JAVA_GATE + "}\n", METHOD),
    # What a caller holds may be another value than one of the class.
    ("js", "class A {\n  constructor(x) { return new Proxy(this, x); }\n" + JS_OK + JS_CALLS + "}\n", JS_METHOD),
    ("js", "class A {\n  constructor(x) { return x; }\n" + JS_OK + JS_CALLS + "}\n", JS_METHOD),
    ("js", "class A {\n  constructor(x) { this.check = x; }\n" + JS_OK + JS_CALLS + "}\n", JS_METHOD),
    ("js", "class A {\n  constructor(x) { Object.assign(this, x); }\n" + JS_OK + JS_CALLS + "}\n", JS_METHOD),
    *(("js", "class A {\n" + JS_OK + JS_CALLS + "}\n" + text + "\n", JS_METHOD) for text in (
        "delete A.prototype.gate;", "A.prototype.check = x;", "a.check ||= x;", "const p = A.prototype; p[k] = x;",
        "Object.setPrototypeOf(A.prototype, x);", "A.prototype.__proto__ = x;", "[a.check] = [x];",
        "for (a.check of xs) {}", "Reflect.set(a, 'check', x);", "Object.entries(x).forEach(([n, f]) => { a[n] = f; });",
        "const q = new Proxy(a, x);")),
    *(("py", "class A:\n" + PY_OK + PY_CALLS + text + "\n", PY_METHOD) for text in (
        "A.gate = x", "for A.gate in xs:\n    pass", "with x as A.check:\n    pass", "a.__dict__ = x",
        "a.__dict__['check'] = x", "vars(a).update(x)", "a.__class__ = B", "A.gate.__code__ = x", "del A.gate",
        "type.__setattr__(A, 'gate', x)", "object.__setattr__(a, k, x)", "monkeypatch.setattr(A, 'gate', x)")),
    ("py", "class A:\n    __getattribute__ = x\n" + PY_OK + PY_CALLS, PY_METHOD),
    ("py", "class A:\n    def __init__(self, **k):\n        self.__dict__.update(k)\n" + PY_OK + PY_CALLS, PY_METHOD),
    *(("rb", "class A\n" + RB_CHECK + RB_GATE + "end\n" + text + "\n", METHOD) for text in (
        "def a.check(x)\nend", "a.define_singleton_method(k) { }", "class << a\n  def check(x)\n  end\nend",
        "a.extend M", "class A\n  prepend M\nend", "class A\n  attr_accessor :check\nend")),
    ("ts", "class A {\n  constructor(private check: F) {}\n  gate(v: S) { this.check(v); return act(v); }\n}\n",
     JS_METHOD),
    ("py", "from a import check\ndef z():\n    def check(v):\n        raise E\n" + PY_GATE, {}),
])
def test_a_check_found_somewhere_else_is_refused(ext, content, more):
    assert judge(ext, content, **more), content
