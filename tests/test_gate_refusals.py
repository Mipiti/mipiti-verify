"""``function_gated``: what a refusal gives, and what is stored before it.

A function that refuses may still hand over what its check guards: as the
value it returns there, or through a name its caller holds. Only a value that
shows what it is counts as a refusal, and only a name of the call's own may be
given a value before the check."""

from __future__ import annotations

import re

import pytest

from mipiti_verify.languages.definitions import get_parser
from mipiti_verify.verifiers.gate import claim_of, read_gate

EXT = {"python": "py", "javascript": "js", "typescript": "ts", "go": "go", "java": "java", "csharp": "cs",
       "rust": "rs", "php": "php", "ruby": "rb", "kotlin": "kt", "swift": "swift"}


def judge(name: str, content: str, **more) -> list:
    params = {"file": f"src/a.{EXT[name]}", "function": "gate", "check": "check", "argument": 0, "source": ["v"],
              "property": "p", **more}
    claim, problems = claim_of({k: v for k, v in params.items() if v is not None})
    assert not problems, problems
    assert name == "python" or get_parser(name) is not None, f"no parser for {name}"
    return [why for _line, why in read_gate(claim, content)[0]]


def refused(name: str, content: str, **more) -> None:
    # Whether the check has run when it answers is held by test_gate_waiting.py.
    why = [w for w in judge(name, content, **more) if "promise" not in w]
    assert why, content
    assert not re.search("the parser reports an error|the file does not parse", " ".join(why)), f"{why}\n{content}"


# One function in each language that refuses by returning ``@@``.
RETURNS = {
    "python": "from a import check\n\ndef gate(cfg, v):\n    if check(v) is not True:\n        return @@\n"
              "    return act(v)\n",
    "javascript": "import {check} from './a';\nfunction gate(cfg, v) {\n  if (check(v) !== true) { return @@; }\n"
                  "  return act(v);\n}\n",
    "typescript": "import {check} from './a';\nfunction gate(cfg: C, v: string) {\n"
                  "  if (check(v) !== true) { return @@; }\n  return act(v);\n}\n",
    "go": "package a\n\nfunc gate(cfg *Cfg, v string) string {\n\tif !check(v) {\n\t\treturn @@\n\t}\n"
          "\treturn act(v)\n}\n",
    "java": "class A {\n  String gate(Cfg cfg, String v) {\n    if (!check(v)) { return @@; }\n    return act(v);\n"
            "  }\n}\n",
    "csharp": "class A {\n  string gate(Cfg cfg, string v) {\n    if (!check(v)) { return @@; }\n    return act(v);\n"
              "  }\n}\n",
    "rust": "fn gate(cfg: &Cfg, v: &str) -> &str {\n    if !check(v) { return @@; }\n    act(v)\n}\n",
    "php": "<?php\nfunction gate($cfg, $v) {\n  if (check($v) !== true) { return @@; }\n  return act($v);\n}\n",
    "ruby": "def gate(cfg, v)\n  return @@ unless check(v) == true\n  act(v)\nend\n",
    "kotlin": "fun gate(cfg: Cfg, v: String): String {\n  if (!check(v)) { return @@ }\n  return act(v)\n}\n",
    "swift": "func gate(cfg: Cfg, v: String) -> String {\n  if !check(v) { return @@ }\n  return act(v)\n}\n",
}
OWNER = {"java": "A.gate", "csharp": "A.gate"}


@pytest.mark.parametrize("name, line, gated", [
    ("swift", "@Wrapped(send(v)) var a = 1", False), ("swift", "@Wrapped var a = 1", False),
    ("swift", "var a = 1", True),
    ("kotlin", "@Marked(1) val a = 1", False), ("kotlin", "val a = 1", True)])
def test_a_mark_on_a_declaration_before_the_check_may_run_code(name, line, gated):
    before, check, rest = RETURNS[name].replace("@@", {"swift": "nil", "kotlin": "null"}[name]).partition("  if ")
    text = f"{before}  {line}\n{check}{rest}"
    why = judge(name, text, passes="true", on_refusal={"swift": "nil", "kotlin": "null"}[name])
    assert (not why) is gated, why


CATCHES = {
    "python": "def check(v):\n    if not v:\n        raise E\n    return True\n\ndef gate(cfg, v):\n    try:\n"
              "        check(v)\n    except @@:\n        return None\n    return act(v)\n",
    "swift": "func gate(cfg: Cfg, v: String) -> String? {\n  do { try check(v) } catch @@ { return nil }\n"
             "  return act(v)\n}\n",
    "ruby": "def check(v)\n  raise E unless v\n  true\nend\n\ndef gate(cfg, v)\n  begin\n    check(v)\n  rescue @@\n"
            "    return nil\n  end\n  act(v)\nend\n",
    "csharp": "class A {\n  void check(string v) { throw new E(); }\n  string gate(Cfg cfg, string v) {\n"
              "    try { check(v); } catch @@ { return null; }\n    return act(v);\n  }\n}\n"}


@pytest.mark.parametrize("name, caught, gated", [
    ("python", "send(v)", False), ("python", "(E, send(v))", False), ("python", "cfg[send(v)]", False),
    ("python", "E", True), ("python", "(E, a.F)", True),
    ("swift", "let e where send(v)", False), ("swift", "E.a(send(v))", False), ("swift", "let e", True),
    ("swift", "let e where cfg.open", False),
    ("ruby", "send1(v)", False), ("ruby", "send1", False), ("ruby", "E => cfg.b", False), ("ruby", "E => @b", False),
    ("ruby", "E, A::F => e", True),
    ("csharp", "(E e) when (send(v))", False), ("csharp", "(E e)", True)])
def test_finding_what_a_catch_catches_may_run_code(name, caught, gated):
    nothing = {"python": "None", "ruby": "nil", "swift": "nil"}.get(name, "null")
    why = judge(name, CATCHES[name].replace("@@", caught), passes="returns", on_refusal=nothing,
                function=OWNER.get(name, "gate"))
    assert (not why) is gated, why


PARTS = [
    ("python", "send(v).a: int", False), ("python", "cfg[send(v)]: int", False), ("python", "a: int", True),
    ("python", "a: send(v)", True),             # a function does not run it
    ("swift", "let a = 1, b = send(v)", False), ("swift", "let a = 1, v = cfg", False),
    ("swift", "let a = 1, b = cfg", True), ("swift", "let a = 1, b = cfg\n  if b { return @@ }", True),
    ("rust", "if cfg { panic!(\"{}\", a.b(v)); }", False), ("rust", "if cfg { panic!(\"{}\", a); }", True),
    ("java", "int a = 1, b = send(v);", False), ("csharp", "int a = 1, b = send(v);", False),
    ("javascript", "const a = 1, b = send(v);", False), ("javascript", "const a = 1, b = 2;", True)]


@pytest.mark.parametrize("name, line, gated", PARTS)
def test_every_part_of_a_statement_before_the_check_is_read(name, line, gated):
    before, check, rest = RETURNS[name].partition("  if ")
    nothing = {"python": "None", "swift": "nil", "rust": "None"}.get(name, "null")
    space = "    " if name == "python" else "  "
    text = f"{before.rstrip(' ')}{space}{line}\n{space if name == 'python' else '  '}if {rest}".replace("@@", nothing)
    why = judge(name, text, passes="true", on_refusal=nothing, function=OWNER.get(name, "gate"))
    assert (not why) is gated, why


def test_each_name_a_swift_declaration_gives_a_value_has_its_own():
    text = "func gate(cfg: Cfg, v: String) -> String? {\n  let @@\n  if !check(w) { return nil }\n  return act(w)\n}\n"
    assert not judge("swift", text.replace("@@", "a = cfg, w = v"), passes="true", on_refusal="nil")
    assert judge("swift", text.replace("@@", "w = cfg, a = v"), passes="true", on_refusal="nil")


@pytest.mark.parametrize("language, text", [
    ("python", "def gate(v):\n    a = [send(v)]\n"), ("javascript", "function gate(v) { const a = [send(v)]; }"),
    ("go", "package a\nfunc gate(v string) {\n\ta := cfg[send(v)]\n}\n"), ("ruby", "def gate(v)\n  a = [act(v)]\nend\n"),
    ("java", "class A { void gate(String v) { int a = c[send(v)]; } }"),
    ("kotlin", "fun gate(v: String) { val a = c[send(v)] }"), ("rust", "fn gate(v: &str) { let a = [send(v)]; }"),
    ("php", "<?php\nfunction gate($v) { $a = [send($v)]; }\n"), ("swift", "func gate(v: String) { let a = [send(v)] }"),
    ("csharp", "class A { void gate(string v) { var a = c[send(v)]; } }")])
def test_a_rule_that_forgets_a_part_has_the_statement_refused(language, text, monkeypatch):
    """Whatever kind of code a rule leaves out, the statement holding it is
    refused: nothing rests on each rule naming every part."""
    from mipiti_verify.languages import statements as S
    file = S.read_file(language, text)
    of = type(file)._read_of
    assert file.function("A.gate" if language in OWNER else "gate").body[0].kind == S.BIND

    def skips(self, node):
        kind = type(node).__name__ if language == "python" else node.type
        if kind in ("List", "array", "index_expression", "array_access", "indexing_expression", "array_expression",
                    "array_creation_expression", "array_literal", "element_access_expression"):
            return S.Expression(S.LITERAL, "1")
        return of(self, node)
    monkeypatch.setattr(type(file), "_read_of", skips)
    file = S.read_file(language, text)
    assert file.function("A.gate" if language in OWNER else "gate").body[0].kind == S.UNREAD


def _claim(name: str) -> dict:
    return {"function": OWNER.get(name, "gate"), "passes": "true", "before": ["wrap"]}


@pytest.mark.parametrize("name", RETURNS)
def test_a_literal_is_compared_whole(name):
    def returning(value: str) -> str:
        return RETURNS[name].replace("@@", value)

    claim = _claim(name)
    assert judge(name, returning('"no"'), on_refusal='"no"', **claim) == []
    assert judge(name, returning('"no, retry"'), on_refusal='"no, retry"', **claim) == []
    refused(name, returning('"no, retry"'), on_refusal='"no,retry"', **claim)
    refused(name, returning('"no,retry"'), on_refusal='"no", "retry"', **claim)
    refused(name, returning('"no.retry,x"'), on_refusal='"no::retry,x"', **claim)


@pytest.mark.parametrize("value", ["cfg[0]", "cfg[v]", "v", "(v)", "secret", "wrap(v)", "cfg.secret"])
@pytest.mark.parametrize("name", RETURNS)
def test_a_value_that_does_not_show_what_it_holds_is_no_refusal(name, value):
    written = re.sub(r"\b(cfg|v|secret)\b", r"$\1", value).replace(".$", "->") if name == "php" else value
    content = RETURNS[name].replace("@@", written)
    for stated in (None, "nothing", value, value.replace("(v)", "()") or None):
        refused(name, content, on_refusal=stated, **_claim(name))


GO = "package a\n\nfunc gate(v string) %s {\n\tif !check(v) {\n\t\treturn %s\n\t}\n\treturn act(v)\n}\n"


@pytest.mark.parametrize("result,returned,more", [
    ("string", "Secret", {}),
    ("string", "load(v)", {"before": ["load"]}),
    ("(string, string)", '"", keys.Token', {}),
    ("(string, error)", "load(v)", {"before": ["load"]}),       # one call gives both results
    ("(string, error)", "Secret, ErrDenied", {}),
    ("(string, error)", '"", secret[v]', {"on_refusal": '""'}),
    ("(out string, err error)", "", {"on_refusal": "nothing"}),     # whatever the named results hold
])
def test_go_what_is_no_error_is_not_taken_for_one(result, returned, more):
    refused("go", GO % (result, returned), passes="true", **more)


@pytest.mark.parametrize("result,returned", [
    ("error", "ErrDenied"), ("(string, error)", '"", ErrDenied'), ("(a, b string, err error)", '"", "", ErrDenied')])
def test_go_an_error_declared_last_is_a_refusal(result, returned):
    content = GO % (result, returned)
    assert judge("go", content, passes="true") == []
    refused("go", content.replace("func", "type error = string\n\nfunc", 1), passes="true")


@pytest.mark.parametrize("name,content", [
    ("csharp", "class A { int gate(string v, out string o) { o = v; check(v); return 1; } }\n"),
    ("csharp", "class A { int gate(string v, C c) { ref string r = ref c.m; r = v; check(v); return 1; } }\n"),
    ("php", "<?php\nfunction gate($v, &$o) {\n  $o = $v;\n  check($v);\n  return 1;\n}\n"),
    ("php", "<?php\nfunction gate($v) {\n  $_SESSION = $v;\n  check($v);\n  return 1;\n}\n"),
    ("swift", "func gate(v: String, o: inout String) throws -> Int {\n  o = v\n  try check(v)\n  return 1\n}\n"),
    ("ruby", "def gate(v)\n  @o = v\n  check(v)\n  1\nend\n"),
    ("ruby", "def gate(v)\n  $o = v\n  check(v)\n  1\nend\n"),
    ("go", "package a\n\nfunc gate(v string, o *string) error {\n\t*o = v\n\tif err := check(v); err != nil {\n"
           "\t\treturn err\n\t}\n\treturn nil\n}\n"),
    ("rust", "fn gate(v: &str, o: &mut String) -> R {\n    *o = v;\n    check(v)?;\n    Ok(1)\n}\n"),
])
def test_a_store_the_caller_can_see_is_refused(name, content):
    def gate(text: str) -> list:
        return judge(name, text, function=OWNER.get(name, "gate"), **({"passes": "null"} if name == "go" else {}))

    # Refused for the store itself, not for something else in the sample.
    assert any("is not read" in why for why in gate(content)), gate(content)
    assert not re.search("parse", " ".join(gate(content)))


def test_a_name_with_no_value_yet_may_be_given_one():
    content = ("class A { int gate(String v) {\n  int rc;\n  rc = check(v);\n  if (rc != 0) return -1;\n"
               "  return act(v);\n} }\n")
    assert judge("java", content, function="A.gate", passes="zero", on_refusal="-1") == []


@pytest.mark.parametrize("key,given", [
    ("on_refusal", '"",'), ("on_refusal", ","), ("on_refusal", ",nil"), ("on_refusal", '"open'),
    ("check", "$"), ("check", "."), ("before", ["."]), ("before", ["$"]), ("source", ["."]),
])
def test_a_claim_that_names_nothing_cannot_be_evaluated(key, given):
    params = {"file": "a.py", "function": "gate", "check": "check", "argument": 0, "source": ["v"], "property": "p"}
    assert claim_of(params)[1] == []
    claim, problems = claim_of({**params, key: given})
    assert claim is None and any(f"'{key}'" in p for p in problems)


def test_a_call_that_has_no_name_is_refused():
    content = "from a import check, fns\n\ndef gate(v):\n    fns[0](v)\n    check(v)\n    return 1\n"
    refused("python", content)


def test_a_key_is_compared_as_it_is_written():
    content = "from a import check\n\nasync def gate(cfg):\n    await check(cfg['a.b c'])\n    return 1\n"
    assert judge("python", content, source=["cfg", '["a.b c"]']) == []
    for other in ('["a::b c"]', '["a.bc"]', '["$a.b c"]'):
        refused("python", content, source=["cfg", other])
