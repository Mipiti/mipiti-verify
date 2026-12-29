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
       "rust": "rs", "php": "php", "ruby": "rb", "kotlin": "kt", "swift": "swift", "cpp": "cpp", "c": "c"}


def judge(name: str, content: str, **more) -> list:
    params = {"file": f"src/a.{EXT[name]}", "function": "gate", "check": "check", "argument": 0, "source": ["v"],
              "property": "p", **more}
    claim, problems = claim_of({k: v for k, v in params.items() if v is not None})
    assert not problems, problems
    assert name == "python" or get_parser(name) is not None, f"no parser for {name}"
    return [why for _line, why in read_gate(claim, content)[0]]


def refused(name: str, content: str, **more) -> None:
    why = judge(name, content, **more)
    assert why, content
    assert not re.search("the parser reports an error|the file does not parse", " ".join(why)), f"{why}\n{content}"


# One function in each language that refuses by returning ``@@``.
RETURNS = {
    "python": "from a import check\n\ndef gate(cfg, v):\n    if not check(v):\n        return @@\n    return act(v)\n",
    "javascript": "import {check} from './a';\nfunction gate(cfg, v) {\n  if (!check(v)) { return @@; }\n"
                  "  return act(v);\n}\n",
    "typescript": "import {check} from './a';\nfunction gate(cfg: C, v: string) {\n  if (!check(v)) { return @@; }\n"
                  "  return act(v);\n}\n",
    "go": "package a\n\nfunc gate(cfg *Cfg, v string) string {\n\tif !check(v) {\n\t\treturn @@\n\t}\n"
          "\treturn act(v)\n}\n",
    "java": "class A {\n  String gate(Cfg cfg, String v) {\n    if (!check(v)) { return @@; }\n    return act(v);\n"
            "  }\n}\n",
    "csharp": "class A {\n  string gate(Cfg cfg, string v) {\n    if (!check(v)) { return @@; }\n    return act(v);\n"
              "  }\n}\n",
    "rust": "fn gate(cfg: &Cfg, v: &str) -> &str {\n    if !check(v) { return @@; }\n    act(v)\n}\n",
    "php": "<?php\nfunction gate($cfg, $v) {\n  if (!check($v)) { return @@; }\n  return act($v);\n}\n",
    "ruby": "def gate(cfg, v)\n  return @@ unless check(v)\n  act(v)\nend\n",
    "kotlin": "fun gate(cfg: Cfg, v: String): String {\n  if (!check(v)) { return @@ }\n  return act(v)\n}\n",
    "swift": "func gate(cfg: Cfg, v: String) -> String {\n  if !check(v) { return @@ }\n  return act(v)\n}\n",
    "cpp": "std::string gate(const Cfg& cfg, const std::string& v) {\n  if (!check(v)) { return @@; }\n"
           "  return act(v);\n}\n",
    "c": "char *gate(struct cfg *cfg, char *v) {\n  if (!check(v)) { return @@; }\n  return act(v);\n}\n",
}
OWNER = {"java": "A.gate", "csharp": "A.gate"}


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
    ("cpp", "int gate(const S& v, S& out) {\n  out = v;\n  check(v);\n  return 1;\n}\n"),
    ("cpp", "int gate(const S& v, Ref out) {\n  out = v;\n  check(v);\n  return 1;\n}\n"),
    ("cpp", "int gate(const S& v, C& c) {\n  auto& r = c.m;\n  r = v;\n  check(v);\n  return 1;\n}\n"),
    ("cpp", "int gate(const S& v, C& c) {\n  auto& r = c.m;\n  try { int r; r = 1; } catch (...) { throw; }\n"
            "  r = v;\n  check(v);\n  return 1;\n}\n"),
    ("cpp", "int gate(const S& v, C& c) {\n  int r;\n  try { auto& r = c.m; r = v; } catch (...) { throw; }\n"
            "  check(v);\n  return 1;\n}\n"),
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
    ("c", "int gate(char *v) {\n  extern char *o;\n  o = v;\n  if (check(v) != 0) return -1;\n  return 1;\n}\n"),
])
def test_a_store_the_caller_can_see_is_refused(name, content):
    def gate(text: str) -> list:
        return judge(name, text, function=OWNER.get(name, "gate"), **{
            "go": {"passes": "null"}, "c": {"passes": "zero", "on_refusal": "-1"}}.get(name, {}))

    # Refused for the store itself, not for something else in the sample.
    assert any("is not read" in why for why in gate(content)), gate(content)
    assert not re.search("parse", " ".join(gate(content)))


def test_a_cpp_name_with_no_value_yet_may_be_given_one():
    content = ("int gate(const S& v) {\n  int rc;\n  rc = check(v);\n  if (rc != 0) return -1;\n  return act(v);\n}\n")
    assert judge("cpp", content, passes="zero", on_refusal="-1") == []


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
    content = "from a import check\n\ndef gate(cfg):\n    check(cfg['a.b c'])\n    return 1\n"
    assert judge("python", content, source=["cfg", '["a.b c"]']) == []
    for other in ('["a::b c"]', '["a.bc"]', '["$a.b c"]'):
        refused("python", content, source=["cfg", other])
