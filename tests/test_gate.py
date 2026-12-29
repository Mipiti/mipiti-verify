"""``function_gated``: a function gives nothing until its check has passed.

Every language is put through the same mistakes, each written the way that
language writes it, and through its own. Every sample but the one meant not
to must parse, so a mistake is never refused for being unreadable text, and
every language has correct functions that must be accepted, so refusing
everything passes nothing here."""

from __future__ import annotations

import re

import pytest

from mipiti_verify.languages.definitions import get_parser
from mipiti_verify.languages.statements import Unread, read_file
from mipiti_verify.verifiers import evidence_class, get_verifier
from mipiti_verify.verifiers.gate import claim_of, read_gate, review_source

UNPARSED = "the parser reports an error|the file does not parse"


class Lang:
    """How one language writes a gate. ``whole`` holds ``@@`` where the
    statements go; the others are single statements."""

    def __init__(self, ext, whole, norm, check, act, function="gate", claim=None, other=(), **mistakes):
        self.ext, self.whole, self.norm, self.check, self.act = ext, whole, norm, check, act
        self.function, self.claim, self.other, self.mistakes = function, claim or {}, other, mistakes

    def source(self, *statements, whole=None):
        return (whole or self.whole).replace("@@", "\n".join(statements))

    def gate(self):
        return self.source(self.norm, self.check, self.act)


NULL = {"passes": "null"}
RAISES = {"passes": "returns"}

LANGS = {
    "python": Lang(
        "py", "from a import check\n\ndef gate(cfg, other):\n@@\n",
        "    v = norm(cfg.cert)", "    check(v)", "    return act(v)",
        early="    if cfg.debug:\n        return act(v)",
        sometimes="    if cfg.strict:\n        check(v)",
        loop="    for x in cfg.items:\n        check(v)",
        wrong="    check(other)", empty="    check()",
        replaced="    v = other",
        swallowed="    try:\n        check(v)\n    except Exception:\n        pass",
        logged="    try:\n        check(v)\n    except Exception as e:\n        log(e)",
        skipped="    cfg.skip or check(v)",
        gives="    try:\n        check(v)\n    except Exception:\n        return act(v)",
        acts="    act(v)", nested="    def inner():\n        check(v)",
        twice="\ndef gate(cfg, other):\n    return act(cfg)\n",
        handed=("def gate(cfg, other):", "def gate(cfg, other, check):"),
        broken="    check(v",
    ),
    "javascript": Lang(
        "js", "import {check} from './a';\nfunction gate(cfg, other) {\n@@\n}\n",
        "  const v = norm(cfg.cert);", "  check(v);", "  return act(v);",
        early="  if (cfg.debug) { return act(v); }", sometimes="  if (cfg.strict) { check(v); }",
        loop="  for (const x of cfg.items) { check(v); }", wrong="  check(other);", empty="  check();",
        replaced="  v = other;", swallowed="  try { check(v); } catch (e) { }",
        logged="  try { check(v); } catch (e) { log(e); }", skipped="  cfg.skip || check(v);",
        gives="  try { check(v); } catch (e) { return act(v); }", acts="  act(v);",
        nested="  function inner() { check(v); }", twice="function gate(cfg) { return act(cfg); }\n",
        handed=("(cfg, other)", "(cfg, other, check)"), broken="  check(v;",
    ),
    "typescript": Lang(
        "ts", "import {check} from './a';\nexport function gate(cfg: Cfg, other: string): string {\n@@\n}\n",
        "  const v: string = norm(cfg.cert);", "  check(v);", "  return act(v);",
        early="  if (cfg.debug) return act(v);", sometimes="  if (cfg.strict) check(v);",
        loop="  while (cfg.more) { check(v); }", wrong="  check(other as string);", empty="  check();",
        replaced="  v = other;", swallowed="  try { check(v); } catch { }",
        logged="  try { check(v); } catch (e) { log(e); }", skipped="  cfg.strict && check(v);",
        gives="  try { check(v); } catch (e) { return act(v); }", acts="  act(v);",
        nested="  const inner = () => { check(v); };", twice="function gate(cfg: Cfg): string { return act(cfg); }\n",
        handed=("other: string)", "other: string, check: Check)"), broken="  check(v;",
    ),
    "go": Lang(
        "go", "package a\n\nfunc gate(cfg *Cfg, other string) (string, error) {\n@@\n}\n",
        "\tv := norm(cfg.cert)", "\tif err := check(v); err != nil {\n\t\treturn \"\", err\n\t}", "\treturn act(v), nil",
        claim=NULL,
        early="\tif cfg.debug {\n\t\treturn act(v), nil\n\t}",
        sometimes="\tif cfg.strict {\n\t\tif err := check(v); err != nil {\n\t\t\treturn \"\", err\n\t\t}\n\t}",
        loop="\tfor range cfg.items {\n\t\tif err := check(v); err != nil {\n\t\t\treturn \"\", err\n\t\t}\n\t}",
        wrong="\tif err := check(other); err != nil {\n\t\treturn \"\", err\n\t}",
        empty="\tif err := check(); err != nil {\n\t\treturn \"\", err\n\t}",
        replaced="\tv = other", swallowed="\t_ = check(v)",
        logged="\tif err := check(v); err != nil {\n\t\tlog(err)\n\t}",
        skipped="\tif !cfg.skip && check(v) != nil {\n\t\treturn \"\", ErrDenied\n\t}",
        gives="\tif err := check(v); err != nil {\n\t\treturn cfg.secret, err\n\t}",
        acts="\tact(v)", nested="\tinner := func() error { return check(v) }",
        twice="func gate(cfg *Cfg) (string, error) { return act(cfg), nil }\n",
        handed=("other string)", "other string, check func(string) error)"), broken="\tif err := check(v; {",
        other=(("the answer dropped", "\tcheck(v)"),
               ("no error returned", "\tif err := check(v); err != nil {\n\t\treturn \"\", nil\n\t}"),
               ("another error returned",
                "\t_, err := load(v)\n\tif check(v) != nil {\n\t\treturn \"\", err\n\t}"),
               ("the answer turned round", "\tif err := check(v); err == nil {\n\t\treturn \"\", err\n\t}"),
               ("the answer replaced",
                "\terr := check(v)\n\terr = load(v)\n\tif err != nil {\n\t\treturn \"\", err\n\t}"),
               ("made later", "\tdefer check(v)"), ("made beside", "\tgo check(v)")),
    ),
    "java": Lang(
        "java", "class A {\n  public String gate(Cfg cfg, String other) {\n@@\n  }\n}\n",
        "    final String v = norm(cfg.cert);", "    check(v);", "    return act(v);", function="A.gate",
        early="    if (cfg.debug) { return act(v); }", sometimes="    if (cfg.strict) { check(v); }",
        loop="    for (String x : cfg.items) { check(v); }", wrong="    check(other);", empty="    check();",
        replaced="    v = other;", swallowed="    try { check(v); } catch (Exception e) { }",
        logged="    try { check(v); } catch (Exception e) { log(e); }",
        skipped="    boolean ok = cfg.skip || check(v);",
        gives="    try { check(v); } catch (Exception e) { return act(v); }", acts="    act(v);",
        nested="    Runnable inner = () -> { check(v); };",
        twice=("\n  }\n}\n", "\n  }\n  public String gate(Cfg cfg) { return act(cfg); }\n}\n"),
        handed=None, broken="    check(v;",
        other=(("a finally that returns", "    try { check(v); } finally { return act(v); }"),
               ("a resource opened first", "    try (Db d = open(v)) { check(v); } catch (E e) { throw e; }"),
               ("an assertion", "    assert ok(v);")),
    ),
    "csharp": Lang(
        "cs", "class A {\n  public string Gate(Cfg cfg, string other) {\n@@\n  }\n}\n",
        "    var v = norm(cfg.cert);", "    check(v);", "    return act(v);", function="A.Gate",
        early="    if (cfg.debug) { return act(v); }", sometimes="    if (cfg.strict) { check(v); }",
        loop="    foreach (var x in cfg.items) { check(v); }", wrong="    check(other);", empty="    check();",
        replaced="    v = other;", swallowed="    try { check(v); } catch (Exception) { }",
        logged="    try { check(v); } catch (Exception e) { log(e); }", skipped="    var ok = cfg.skip || check(v);",
        gives="    try { check(v); } catch (Exception e) { return act(v); }", acts="    act(v);",
        nested="    void Inner() { check(v); }",
        twice=("\n  }\n}\n", "\n  }\n  public string Gate(Cfg cfg) { return act(cfg); }\n}\n"),
        handed=("string other)", "string other, Check check)"), broken="    check(v;",
        other=(("a filter that runs code", "    try { check(v); } catch (E e) when (act(v)) { throw; }"),
               ("a finally", "    try { check(v); } finally { act(v); }"),
               ("a disposed value", "    using var d = open(v);")),
    ),
    "rust": Lang(
        "rs", "fn gate(cfg: &Cfg, other: &str) -> Result<String, E> {\n@@\n}\n",
        "    let v = norm(&cfg.cert);", "    check(&v)?;", "    Ok(act(v))",
        early="    if cfg.debug { return Ok(act(v)); }", sometimes="    if cfg.strict { check(&v)?; }",
        loop="    for x in cfg.items { check(&v)?; }", wrong="    check(other)?;", empty="    check()?;",
        replaced="    v = other;", swallowed="    let _ = check(&v);", logged="    check(&v).unwrap_or(());",
        skipped="    let ok = cfg.skip || check(&v)?;",
        gives="    if !check(&v) { return Ok(act(v)); }", acts="    act(&v);",
        nested="    let inner = || check(&v);", twice="fn gate(cfg: &Cfg) -> Result<String, E> { Ok(act(cfg)) }\n",
        handed=("other: &str)", "other: &str, check: Check)"), broken="    check(&v?;",
        other=(("the answer dropped", "    check(&v);"), ("made an option", "    check(&v).ok();"),
               ("a value the check may change", "    fill(&mut v);"),
               ("a debug assertion", "    debug_assert!(check(&v));")),
    ),
    "php": Lang(
        "php", "<?php\nfunction gate($cfg, $other) {\n@@\n}\n",
        "  $v = norm($cfg->cert);", "  check($v);", "  return act($v);",
        early="  if ($cfg->debug) { return act($v); }", sometimes="  if ($cfg->strict) { check($v); }",
        loop="  foreach ($cfg->items as $x) { check($v); }", wrong="  check($other);", empty="  check();",
        replaced="  $v = $other;", swallowed="  try { check($v); } catch (Exception $e) { }",
        logged="  try { check($v); } catch (Exception $e) { log($e); }", skipped="  $cfg->skip || check($v);",
        gives="  try { check($v); } catch (Exception $e) { return act($v); }", acts="  act($v);",
        nested="  $inner = function () use ($v) { check($v); };",
        twice="function gate($cfg) { return act($cfg); }\n", handed=None, broken="  check($v;",
        other=(("a call by a variable", "  $check($v);"), ("errors silenced", "  @check($v);"),
               ("output", "  echo $v;")),
    ),
    "ruby": Lang(
        "rb", "def gate(cfg, other)\n@@\nend\n",
        "  v = norm(cfg.cert)", "  check(v)", "  act(v)",
        early="  return act(v) if cfg.debug", sometimes="  check(v) if cfg.strict",
        loop="  while cfg.more\n    check(v)\n  end", wrong="  check(other)", empty="  check()",
        replaced="  v = other", swallowed="  begin\n    check(v)\n  rescue\n  end",
        logged="  begin\n    check(v)\n  rescue => e\n    log(e)\n  end", skipped="  cfg.skip || check(v)",
        gives="  begin\n    check(v)\n  rescue\n    return act(v)\n  end", acts="  act(v)",
        nested="  inner = lambda { check(v) }", twice="def gate(cfg)\n  act(cfg)\nend\n",
        handed=("(cfg, other)", "(cfg, other, check)"), broken="  check(v",
        other=(("rescued in the line", "  check(v) rescue nil"), ("an ensure that acts",
               "  begin\n    check(v)\n  ensure\n    act(v)\n  end"), ("a call with no parentheses", "  wipe"),
               ("a block handed over", "  check(v) { act(v) }")),
    ),
    "kotlin": Lang(
        "kt", "fun gate(cfg: Cfg, other: String): String {\n@@\n}\n",
        "  val v = norm(cfg.cert)", "  check(v)", "  return act(v)",
        early="  if (cfg.debug) { return act(v) }", sometimes="  if (cfg.strict) { check(v) }",
        loop="  for (x in cfg.items) { check(v) }", wrong="  check(other)", empty="  check()",
        replaced="  v = other", swallowed="  try { check(v) } catch (e: Exception) { }",
        logged="  try { check(v) } catch (e: Exception) { log(e) }", skipped="  val ok = cfg.skip || check(v)",
        gives="  try { check(v) } catch (e: Exception) { return act(v) }", acts="  act(v)",
        nested="  fun inner() { check(v) }", twice="fun gate(cfg: Cfg): String { return act(cfg) }\n",
        handed=("other: String)", "other: String, check: (String) -> Unit)"), broken="  check(v",
        other=(("caught as a value", "  runCatching { check(v) }"), ("a block handed over", "  check(v) { act(v) }"),
               ("a function between names", "  cfg wipe v")),
    ),
    "swift": Lang(
        "swift", "func gate(cfg: Cfg, other: String) throws -> String {\n@@\n}\n",
        "  let v = norm(cfg.cert)", "  try check(v)", "  return act(v)",
        early="  if cfg.debug { return act(v) }", sometimes="  if cfg.strict { try check(v) }",
        loop="  for x in cfg.items { try check(v) }", wrong="  try check(other)", empty="  try check()",
        replaced="  v = other", swallowed="  try? check(v)", logged="  do { try check(v) } catch { log(error) }",
        skipped="  let ok = try cfg.skip || check(v)", gives="  do { try check(v) } catch { return act(v) }",
        acts="  act(v)", nested="  func inner() throws { try check(v) }",
        twice="func gate(cfg: Cfg) throws -> String { return act(cfg) }\n",
        handed=("other: String)", "other: String, check: (String) throws -> Void)"), broken="  try check(v",
        other=(("not called with try", "  check(v)"), ("made later", "  defer { check(v) }"),
               ("a block handed over", "  try check(v) { act(v) }")),
    ),
    "cpp": Lang(
        "cpp", "std::string gate(const Cfg& cfg, const std::string& other) {\n@@\n}\n",
        "  const auto v = norm(cfg.cert);", "  check(v);", "  return act(v);",
        early="  if (cfg.debug) { return act(v); }", sometimes="  if (cfg.strict) { check(v); }",
        loop="  for (auto x : cfg.items) { check(v); }", wrong="  check(other);", empty="  check();",
        replaced="  v = other;", swallowed="  try { check(v); } catch (...) { }",
        logged="  try { check(v); } catch (const E& e) { log(e); }", skipped="  cfg.skip || check(v);",
        gives="  try { check(v); } catch (...) { return act(v); }", acts="  act(v);",
        nested="  auto inner = [&]() { check(v); };",
        twice="std::string gate(const Cfg& cfg) { return act(cfg); }\n",
        handed=("& other)", "& other, Check check)"), broken="  check(v;",
        other=(("an object made first", "  Wiper w(cfg);"), ("a jump", "  goto done;\n  done: check(v);"),
               ("left out by the preprocessor", "#ifdef STRICT\n  check(v);\n#endif"),
               ("a value handed over to be changed", "  fill(&v);")),
    ),
    "c": Lang(
        "c", "int gate(struct cfg *cfg, const char *other) {\n@@\n}\n",
        "  const char *v = norm(cfg->cert);", "  if (check(v) != 0) return -1;", "  return act(v);",
        claim={"passes": "zero", "on_refusal": "-1"},
        early="  if (cfg->debug) { return act(v); }", sometimes="  if (cfg->strict) { if (check(v) != 0) return -1; }",
        loop="  while (cfg->more) { if (check(v) != 0) return -1; }", wrong="  if (check(other) != 0) return -1;",
        empty="  if (check() != 0) return -1;", replaced="  v = other;", swallowed="  check(v);",
        logged="  if (check(v) != 0) { log(v); }", skipped="  if (!cfg->skip && check(v) != 0) return -1;",
        gives="  if (check(v) != 0) return act(v);", acts="  act(v);", nested=None,
        twice="int gate(struct cfg *cfg) { return act(cfg); }\n",
        handed=("const char *other)", "const char *other, int check)"), broken="  if (check(v != 0 return -1;",
        other=(("the answer turned round", "  if (check(v) == 0) return -1;"),
               ("an answer that is not looked at whole", "  if (check(v) < 0) return -1;"),
               ("another value returned", "  if (check(v) != 0) return 0;"),
               ("a jump", "  if (check(v) != 0) goto done;\n  done:"),
               ("left out by the preprocessor", "#ifdef STRICT\n  if (check(v) != 0) return -1;\n#endif"),
               ("a value handed over to be changed", "  fill(&v);")),
    ),
}


def judge(name: str, content: str, **more) -> list:
    lang = LANGS[name]
    params = {"file": f"src/a.{lang.ext}", "function": lang.function, "check": "check", "argument": 0,
              "source": ["norm", "cfg.cert"], "property": "p", **lang.claim, **more}
    claim, problems = claim_of({k: v for k, v in params.items() if v is not None})
    assert not problems, problems
    if name != "python":
        assert get_parser(name) is not None, f"no parser for {name}"
    return [why for _line, why in read_gate(claim, content)[0]]


def refused(name: str, content: str, **more) -> None:
    why = judge(name, content, **more)
    assert why, content
    assert not re.search(UNPARSED, " ".join(why)), f"{why}\n{content}"


@pytest.mark.parametrize("name", LANGS)
def test_a_gate_is_accepted(name):
    assert judge(name, LANGS[name].gate()) == []


COMMON = ("early", "sometimes", "loop", "wrong", "empty", "swallowed", "logged", "skipped", "gives", "acts", "nested")


@pytest.mark.parametrize("mistake", COMMON)
@pytest.mark.parametrize("name", LANGS)
def test_a_mistake_is_refused(name, mistake):
    lang = LANGS[name]
    written = lang.mistakes[mistake]
    if written is None:
        pytest.skip(f"{name} cannot write it")
    # A mistake that leaves the check out stands in its place; one that comes
    # before it is followed by it.
    after = [lang.check] if mistake in ("early", "acts") else []
    allowed = ["log"] if mistake == "logged" else None
    refused(name, lang.source(lang.norm, written, *after, lang.act), before=allowed)


@pytest.mark.parametrize("name", LANGS)
def test_no_check_is_refused(name):
    lang = LANGS[name]
    refused(name, lang.source(lang.norm, lang.act))
    if name != "rust":      # where a value given last ends the function
        refused(name, lang.source(lang.norm, lang.act, lang.check))


@pytest.mark.parametrize("name", LANGS)
def test_a_checked_name_given_another_value_is_refused(name):
    lang = LANGS[name]
    refused(name, lang.source(lang.norm, lang.mistakes["replaced"], lang.check, lang.act))
    refused(name, lang.source(lang.norm, lang.check, lang.mistakes["replaced"], lang.act))


@pytest.mark.parametrize("name", LANGS)
def test_a_function_defined_twice_is_refused(name):
    lang, more = LANGS[name], LANGS[name].mistakes["twice"]
    content = lang.gate().replace(*more) if isinstance(more, tuple) else lang.gate() + more
    assert content != lang.gate()
    refused(name, content)


@pytest.mark.parametrize("name", LANGS)
def test_a_check_the_caller_hands_in_is_refused(name):
    lang = LANGS[name]
    if lang.mistakes["handed"] is None:
        pytest.skip(f"{name} keeps the names of functions and of values apart")
    content = lang.gate().replace(*lang.mistakes["handed"])
    assert content != lang.gate()
    refused(name, content)


@pytest.mark.parametrize("name", LANGS)
def test_a_file_that_does_not_parse_is_refused(name):
    lang = LANGS[name]
    why = judge(name, lang.source(lang.norm, lang.mistakes["broken"], lang.act))
    assert re.search(UNPARSED, " ".join(why)), why


@pytest.mark.parametrize("name", LANGS)
def test_what_the_claim_states_is_what_is_read(name):
    gate = LANGS[name].gate()
    refused(name, gate, source=["cfg.cert"])                # what is done to the value is part of it
    refused(name, gate, source=["norm", "cfg.key"])
    refused(name, gate, source=["cfg.cert", "norm"])
    refused(name, gate, argument=1)
    refused(name, gate, argument="receiver")
    refused(name, gate, check="other.check")
    refused(name, gate, passes="false", on_refusal=None)
    refused(name, gate, function="missing")


@pytest.mark.parametrize("name,said,written", [
    pytest.param(name, said, written, id=f"{name}-{said}".replace(" ", "-"))
    for name, lang in LANGS.items() for said, written in lang.other])
def test_a_languages_own_mistake_is_refused(name, said, written):
    lang = LANGS[name]
    if "check" in written:
        refused(name, lang.source(lang.norm, written, lang.act), before=["log", "load", "open", "fill"])
    else:
        refused(name, lang.source(lang.norm, written, lang.check, lang.act), before=["load", "fill"])


# -- what is accepted --------------------------------------------------------

ANSWERS = {
    "python": ("    if not check(v):\n        return False", "False"),
    "javascript": ("  if (!check(v)) { return false; }", "false"),
    "typescript": ("  if (check(v) === false || !other) return null;", None),
    "go": ("\tif !check(v) {\n\t\treturn \"\", ErrDenied\n\t}", None),
    "java": ("    if (!check(v)) { throw new Denied(); }", None),
    "csharp": ("    if (!check(v)) return null;", "null"),
    "rust": ("    if !check(&v) { return Err(E::Denied); }", None),
    "php": ("  if (!check($v)) { return false; }", "false"),
    "ruby": ("  return false unless check(v)", "false"),
    "kotlin": ("  if (!check(v)) return null", "null"),
    "swift": ("  guard check(v) else { throw E.denied }", None),
    "cpp": ("  if (!check(v)) return \"\";", '""'),
    "c": ("  if (!check(v)) return -1;", "-1"),
}
TURNED_ROUND = {
    "python": "    if check(v):\n        return False", "javascript": "  if (check(v)) { return false; }",
    "typescript": "  if (check(v)) return false;", "go": "\tif check(v) {\n\t\treturn \"\", ErrDenied\n\t}",
    "java": "    if (check(v)) { throw new Denied(); }", "csharp": "    if (check(v)) return null;",
    "rust": "    if check(&v) { return Err(E::Denied); }", "php": "  if (check($v)) { return false; }",
    "ruby": "  return false if check(v)", "kotlin": "  if (check(v)) return null",
    "swift": "  if check(v) { throw E.denied }", "cpp": "  if (check(v)) return \"\";",
    "c": "  if (check(v)) return -1;",
}


@pytest.mark.parametrize("name", LANGS)
def test_a_check_that_answers_is_read_by_what_it_answers(name):
    lang = LANGS[name]
    written, given = ANSWERS[name]
    if name == "typescript":
        # An answer that is neither true nor false would be let through.
        content = lang.source(lang.norm, written, lang.act)
        refused(name, content, passes="true", on_refusal="null")
        written, given = "  if (!check(v) || !other) return null;", "null"
    content = lang.source(lang.norm, written, lang.act)
    assert judge(name, content, passes="true", on_refusal=given) == []
    refused(name, content, passes="false", on_refusal=given)
    if given is not None:
        refused(name, content, passes="true", on_refusal="7")
        if name not in ("go", "rust"):
            refused(name, content, passes="true", on_refusal=None)
    refused(name, lang.source(lang.norm, TURNED_ROUND[name], lang.act), passes="true", on_refusal=given)


RETHROWN = {
    "python": "    try:\n        check(v)\n    except E as e:\n        log(e)\n        raise Denied(\"no\") from e",
    "javascript": "  try { check(v); } catch (e) { log(e); throw new Denied('no'); }",
    "typescript": "  try { check(v); } catch (e) { log(e); throw e; }",
    "java": "    try { check(v); } catch (X | Y e) { log(e); throw new Denied(e); }",
    "csharp": "    try { check(v); } catch (X e) { log(e); throw; }",
    "php": "  try { check($v); } catch (X $e) { log($e); throw new Denied('no'); }",
    "ruby": "  begin\n    check(v)\n  rescue X => e\n    raise Denied\n  end",
    "kotlin": "  try { check(v) } catch (e: X) { log(e); throw Denied(e) }",
    "swift": "  do { try check(v) } catch { log(error); throw E.denied }",
    "cpp": "  try { check(v); } catch (const X& e) { log(e); throw; }",
}


@pytest.mark.parametrize("name", RETHROWN)
def test_a_refusal_caught_and_raised_again_is_accepted(name):
    lang = LANGS[name]
    content = lang.source(lang.norm, RETHROWN[name], lang.act)
    assert judge(name, content, before=["log"]) == []
    if "log" in RETHROWN[name]:
        refused(name, content)


DOTTED = {
    "python": ("class A:\n    def gate(self, cfg):\n        self.auth.check(norm(cfg.cert))\n        return act(cfg)\n",
               "self.auth.check"),
    "javascript": ("class A {\n  gate(cfg) {\n    this.auth.check(norm(cfg.cert));\n    return act(cfg);\n  }\n}\n",
                   "this.auth.check"),
    "typescript": ("export class A {\n  async gate(cfg: Cfg) {\n    await this.auth.check(norm(cfg.cert));\n"
                   "    return act(cfg);\n  }\n}\n", "this.auth.check"),
    "go": ("package a\n\nfunc (a *A) gate(cfg *Cfg) error {\n\tif err := auth.check(norm(cfg.cert)); err != nil {\n"
           "\t\treturn err\n\t}\n\treturn act(cfg)\n}\n", "auth.check"),
    "java": ("class A {\n  @Override\n  public String gate(Cfg cfg) {\n    this.auth.check(norm(cfg.cert));\n"
             "    return act(cfg);\n  }\n}\n", "this.auth.check"),
    "csharp": ("namespace N {\nclass A {\n  public async Task<string> gate(Cfg cfg) {\n"
               "    await auth.check(norm(cfg.cert));\n    return act(cfg);\n  }\n}\n}\n", "auth.check"),
    "rust": ("impl A {\n    #[inline]\n    pub async fn gate(&self, cfg: &Cfg) -> Result<String, E> {\n"
             "        self.auth.check(&norm(&cfg.cert)).await.map_err(E::from)?;\n        Ok(act(cfg))\n    }\n}\n",
             "self.auth.check"),
    "php": ("<?php\nclass A {\n  public function gate($cfg) {\n    $this->auth->check(norm($cfg->cert));\n"
            "    return act($cfg);\n  }\n}\n", "this.auth.check"),
    "ruby": ("class A\n  def gate(cfg)\n    @auth.check(norm(cfg.cert))\n    act(cfg)\n  end\nend\n", "@auth.check"),
    "kotlin": ("class A {\n  fun gate(cfg: Cfg): String {\n    auth.check(norm(cfg.cert))\n    return act(cfg)\n  }\n}\n",
               "auth.check"),
    "swift": ("class A {\n  func gate(cfg: Cfg) async throws -> String {\n    try await auth.check(norm(cfg.cert))\n"
              "    return act(cfg)\n  }\n}\n", "auth.check"),
    "cpp": ("std::string A::gate(const Cfg& cfg) {\n  auth->check(norm(cfg.cert));\n  return act(cfg);\n}\n", "auth.check"),
    "c": ("int gate(struct cfg *cfg) {\n  int rc;\n  rc = check(norm(cfg->cert));\n  if (rc) return -1;\n"
          "  return act(cfg);\n}\n", "check"),
}


@pytest.mark.parametrize("name", LANGS)
def test_a_method_and_a_check_reached_through_a_member(name):
    content, check = DOTTED[name]
    function = "gate" if name == "c" else "A.gate"
    assert judge(name, content, function=function, check=check) == []
    if name != "c":
        refused(name, content, function="B.gate", check=check)
        refused(name, content, function=function, check="other.check")


@pytest.mark.parametrize("name,content,check", [
    ("javascript", "class A {\n  gate(cfg) {\n    this.auth?.check(norm(cfg.cert));\n    return 1;\n  }\n}\n",
     "this.auth.check"),
    ("typescript", "class A {\n  gate(cfg: C) {\n    this.auth?.check(norm(cfg.cert));\n    return 1;\n  }\n}\n",
     "this.auth.check"),
    ("csharp", "class A {\n  int gate(C cfg) {\n    auth?.check(norm(cfg.cert));\n    return 1;\n  }\n}\n", "auth.check"),
    ("kotlin", "class A {\n  fun gate(cfg: C): Int {\n    auth?.check(norm(cfg.cert))\n    return 1\n  }\n}\n",
     "auth.check"),
    ("swift", "class A {\n  func gate(cfg: C) throws -> Int {\n    try auth?.check(norm(cfg.cert))\n    return 1\n  }\n}\n",
     "auth.check"),
    ("ruby", "class A\n  def gate(cfg)\n    @auth&.check(norm(cfg.cert))\n    1\n  end\nend\n", "@auth.check"),
    ("php", "<?php\nclass A {\n  function gate($cfg) {\n    $this->auth?->check(norm($cfg->cert));\n    return 1;\n  }\n}\n",
     "this.auth.check"),
])
def test_a_check_that_may_not_be_there_is_refused(name, content, check):
    refused(name, content, function="A.gate", check=check)


TAKEN_APART = {
    "python": ("    a, b = load(cfg)\n    check(b)\n    return act(b)", ["load", "cfg", "[1]"]),
    "javascript": ("  const {a, cert: b} = load(cfg);\n  check(b);\n  return act(b);", ["load", "cfg", ".cert"]),
    "typescript": ("  const [a, b] = load(cfg);\n  check(b);\n  return act(b);", ["load", "cfg", "[1]"]),
    "go": ("\tb, err := load(cfg)\n\tif err != nil {\n\t\treturn \"\", err\n\t}\n"
           "\tif err := check(b.cert); err != nil {\n\t\treturn \"\", err\n\t}\n\treturn act(b), nil",
           ["load", "cfg", "[0]", ".cert"]),
    "java": ("    var c = load(cfg);\n    var b = c.cert;\n    check(b);\n    return act(b);", ["load", "cfg", ".cert"]),
    "csharp": ("    var c = load(cfg);\n    var b = c[\"cert\"];\n    check(b);\n    return act(b);",
               ["load", "cfg", '["cert"]']),
    "rust": ("    let (a, b) = load(cfg);\n    check(b)?;\n    Ok(act(b))", ["load", "cfg", "[1]"]),
    "php": ("  [$a, $b] = load($cfg);\n  check($b);\n  return act($b);", ["load", "cfg", "[1]"]),
    "ruby": ("  a, b = load(cfg)\n  check(b)\n  act(b)", ["load", "cfg", "[1]"]),
    "kotlin": ("  val (a, b) = load(cfg)\n  check(b)\n  return act(b)", ["load", "cfg", "[1]"]),
    "swift": ("  let (a, b) = load(cfg)\n  try check(b)\n  return act(b)", ["load", "cfg", "[1]"]),
    "cpp": ("  auto [a, b] = load(cfg);\n  check(b);\n  return act(b);", ["load", "cfg", "[1]"]),
    "c": ("  struct s *c = load(cfg);\n  if (check(c->cert) != 0) return -1;\n  return act(c);", ["load", "cfg", ".cert"]),
}


@pytest.mark.parametrize("name", LANGS)
def test_a_value_taken_out_of_another_names_where_it_came_from(name):
    body, source = TAKEN_APART[name]
    content = LANGS[name].source(body)
    assert judge(name, content, source=source) == []
    refused(name, content, source=["load", "cfg"])
    refused(name, content, source=[*source[:-1], "[7]"])


@pytest.mark.parametrize("name", ["python", "javascript", "typescript", "csharp"])
def test_an_asynchronous_check_nothing_waits_for_is_refused(name):
    content = {
        "python": "async def check(v):\n    raise E\n\nasync def gate(cfg):\n    %scheck(norm(cfg.cert))\n    return 1\n",
        "javascript": "async function check(v) { throw 1; }\nasync function gate(cfg) {\n  %scheck(norm(cfg.cert));\n"
                      "  return 1;\n}\n",
        "typescript": "async function check(v: V) { throw 1; }\nasync function gate(cfg: C) {\n"
                      "  %scheck(norm(cfg.cert));\n  return 1;\n}\n",
    }.get(name)
    if content is None:
        pytest.skip("a method's definition is not looked up")
    assert judge(name, content % "await ") == []
    refused(name, content % "")


# -- Python and JavaScript: a function is a value like any other --------------

@pytest.mark.parametrize("change", [
    lambda s: s + "\ngate = other\n",
    lambda s: s + "\nsetattr(m, 'gate', other)\n",
    lambda s: s + "\nfrom b import gate\n",
    lambda s: s + "\ncheck = other\n",
    lambda s: s + "\nfrom b import *\n",
    lambda s: s + "\ndef check(v):\n    return None\n",
    lambda s: s + "\ndef swap():\n    global check\n    check = other\n",
    lambda s: s + "\nglobals()['check'] = other\n",
    lambda s: s.replace("from a import check", "import a"),
    lambda s: s.replace("def gate", "@cache\ndef gate"),
    lambda s: s.replace("def gate", "if DEBUG:\n  pass\nelse:\n  def gate").replace("\n    ", "\n      "),
    lambda s: s.replace("    return act(v)", "    yield act(v)"),
    lambda s: s.replace("    check(v)", "    check = other\n    check(v)"),
    lambda s: s.replace("    check(v)", "    with quiet():\n        check(v)"),
    lambda s: s.replace("    check(v)", "    assert check(v)"),
    lambda s: s.replace("    check(v)", "    check(*[v])"),
    lambda s: s.replace("    check(v)", "    check(v, **{})"),
    lambda s: s.replace("    check(v)", "    if (v := other):\n        raise E\n    check(v)"),
    lambda s: s.replace("    check(v)", "    cfg.cert = other\n    check(v)"),
    lambda s: s.replace("    check(v)", "    [check(x) for x in v]"),
    lambda s: s.replace("    check(v)", "    lambda: check(v)"),
    lambda s: s.replace("    check(v)", "    try:\n        check(v)\n    finally:\n        return 1"),
    lambda s: s.replace("    check(v)", "    try:\n        check(v)\n    except* E:\n        pass"),
    lambda s: s.replace("    v = norm(cfg.cert)", "    cfg = other\n    v = norm(cfg.cert)"),
    lambda s: s.replace("    v = norm(cfg.cert)", "    v = norm(cfg.cert) if cfg.x else other"),
    lambda s: s.replace("    v = norm(cfg.cert)", "    v = norm(cfg.cert or other)"),
])
def test_python_ways_round_are_refused(change):
    gate = LANGS["python"].gate()
    assert change(gate) != gate
    refused("python", change(gate))


@pytest.mark.parametrize("change", [
    lambda s: s + "gate = other;\n",
    lambda s: s + "api.gate = other;\n",
    lambda s: s + "api['gate'] = other;\n",
    lambda s: s + "Object.defineProperty(api, 'gate', {value: other});\n",
    lambda s: s.replace("import {check}", "import {other as check, check as real}") + "check = other;\n",
    lambda s: s.replace("import {check} from './a';\n", ""),
    lambda s: s.replace("function gate(cfg, other)", "let gate = (cfg, other) =>"),
    lambda s: s.replace("function gate", "function* gate"),
    lambda s: s.replace("  check(v);", "  check(v);\n  var check = other;"),
    lambda s: s.replace("  check(v);", "  check(...v);"),
    lambda s: s.replace("  check(v);", "  check`${v}`;"),
    lambda s: s.replace("  check(v);", "  try { check(v); } finally { return 1; }"),
    lambda s: s.replace("  check(v);", "  if (check(v)) { throw 1; } else { act(v); }"),
    lambda s: s.replace("  check(v);", "  check(v), act(v);").replace("  const v", "  act(1), 2;\n  const v"),
    lambda s: s.replace("  const v", "  seen = 1;\n  const v"),
    lambda s: s.replace("  const v", "  delete cfg.cert;\n  const v"),
    lambda s: s.replace("  const v", "  n++;\n  const v"),
])
def test_javascript_ways_round_are_refused(change):
    gate = LANGS["javascript"].gate()
    assert change(gate) != gate
    refused("javascript", change(gate))


@pytest.mark.parametrize("change", [
    lambda s: s + "module.exports.gate = gate;\n",
    lambda s: s.replace("import {check} from './a';", "const {check} = require('./a');"),
    lambda s: s.replace("function gate(cfg, other)", "const gate = async (cfg, other) =>"),
    lambda s: s.replace("  const v", "  'use strict';\n  if (!cfg) throw new Error('none');\n  const v"),
    lambda s: s.replace("  check(v);", "  // first\n  const seen = check(v);"),
])
def test_javascript_ways_to_write_a_gate_are_accepted(change):
    gate = LANGS["javascript"].gate()
    assert change(gate) != gate
    assert judge("javascript", change(gate)) == []


@pytest.mark.parametrize("name,change", [
    ("java", lambda s: s.replace("  public String gate", "  @Around\n  public String gate")),
    ("kotlin", lambda s: "@Cached\n" + s),
    ("swift", lambda s: "@Wrapped\n" + s),
    ("rust", lambda s: "#[cfg(debug)]\n" + s),
    ("rust", lambda s: "#[memoize]\n" + s),
    ("csharp", lambda s: s.replace("  public string Gate", "  [Intercept]\n  public string Gate")),
    ("php", lambda s: s.replace("function gate", "#[Cached]\nfunction gate")),
    ("cpp", lambda s: "#define check(x)\n" + s),
    ("cpp", lambda s: "#define gate other\n" + s),
    ("c", lambda s: "#define check(x) 0\n" + s),
    ("ruby", lambda s: s + "alias_method :gate, :other\n"),
    ("ruby", lambda s: s + "define_method(:gate) { 1 }\n"),
    ("ruby", lambda s: s + "define_method('gate') { 1 }\n"),
    ("ruby", lambda s: s + "alias gate other\n"),
    ("ruby", lambda s: s + "undef gate\n"),
    ("kotlin", lambda s: "fun gate(cfg: Cfg, other: String): String = act(cfg)\n"),
    ("php", lambda s: s.replace("  return act($v);", "  yield act($v);")),
    ("csharp", lambda s: s.replace("    return act(v);", "    yield return act(v);")),
])
def test_what_may_stand_in_for_the_function_is_refused(name, change):
    gate = LANGS[name].gate()
    assert change(gate) != gate
    refused(name, change(gate))


def _first(*lines):
    """The gate with ``lines`` before its check."""
    return lambda lang: lang.source(lang.norm, *lines, lang.check, lang.act)


def _instead(*lines):
    """The gate with ``lines`` where its check was."""
    return lambda lang: lang.source(lang.norm, *lines, lang.act)


def _with(old, new):
    def change(lang):
        assert old in lang.gate()
        return lang.gate().replace(old, new, 1)
    return change


LOG = {"before": ["log"]}
FILL = {"before": ["fill"]}
TRUE = {"passes": "true"}

WAYS_ROUND = [
    # A parameter's first value is made before the first statement.
    ("javascript", _with("(cfg, other)", "(cfg, other = act(cfg))"), {}),
    ("typescript", _with("other: string", "other: string = act(cfg)"), {}),
    ("ruby", _with("(cfg, other)", "(cfg, other = wipe)"), {}),
    ("kotlin", _with("other: String", "other: String = act(cfg)"), {}),
    ("swift", _with("other: String", "other: String = act()"), {}),
    ("cpp", _with("& other", "& other = act()"), {}),
    # A name that 'before' lists, given to another function.
    ("python", _first("    log = act", "    log(v)"), LOG),
    ("javascript", _first("  const log = act;", "  log(v);"), LOG),
    # An answer kept under a name that is gone.
    ("go", _instead("\tif err := check(v); other != \"\" {\n\t\treturn \"\", ErrDenied\n\t}",
                    "\tif err != nil {\n\t\treturn \"\", ErrDenied\n\t}"), {}),
    ("go", lambda lang: lang.source(
        lang.norm, "\t_, err := load(v)",
        "\tif err := check(v); other != \"\" {\n\t\treturn \"\", ErrDenied\n\t}",
        "\tif err != nil {\n\t\treturn \"\", err\n\t}", lang.act), {"before": ["load"]}),
    # Code written in text.
    ("javascript", _first("  log`${act(v)}`;"), LOG),
    ("javascript", _first("  log(`${act(v)}`);"), LOG),
    ("python", _first("    log(f'{act(v)}')"), LOG),
    ("kotlin", _first("  log(\"${act(v)}\")"), LOG),
    ("swift", _first("  log(\"\\(act(v))\")"), LOG),
    ("ruby", _first("  log(\"#{act(v)}\")"), LOG),
    ("ruby", _first("  log(<<~X)\n    #{act(v)}\n  X"), LOG),
    ("ruby", _first("  x = `rm #{v}`"), {}),
    ("php", _first("  log(\"{$cfg->act($v)}\");"), LOG),
    ("php", _first("  log(<<<X\n{$cfg->act($v)}\nX);"), LOG),
    ("csharp", _first("    log($\"{act(v)}\");"), LOG),
    # A value made when it is read, and what is made with a value.
    ("kotlin", _first("  val x by lazy { act(v) }"), {}),
    ("swift", _first("  var x: Int { act(v) }"), {}),
    ("csharp", _first("    var x = new X { Y = act(v) };"), {"before": ["X"]}),
    ("java", _first("    var x = new X() { { act(v); } };"), {"before": ["X"]}),
    # A store outside the function.
    ("javascript", _first("  const a = seen;", "  seen = 1;"), {}),
    ("go", _first("\ta := seen", "\tseen = a"), {}),
    ("c", _first("  int a = seen;", "  seen = 1;"), {}),
    ("java", _first("    int a = seen;", "    seen = 1;"), {}),
    ("php", _first("  $w = &$v;", "  $w = $other;"), {}),
    ("php", _first("  $$other = 1;"), {}),
    ("php", _first("  include $other;"), {}),
    # Conditions that do not decide, or are not read.
    ("cpp", _instead("  if (auto e = check(v)) { throw e; }"), {}),
    ("c", _instead("  if ((other = check(v)) != 0) return -1;"), {}),
    ("java", _instead("    if (!(cfg.skip ? true : check(v))) { throw new E(); }"), TRUE),
    ("java", _instead("    if (!(cfg.skip || check(v))) { throw new E(); }"), TRUE),
    ("java", _instead("    if (!check(v) && cfg.strict) { throw new E(); }"), TRUE),
    ("swift", _instead("  if v != nil && check(v) == false || cfg.x == 1 && cfg.y { throw E.no }"), TRUE),
    ("python", _instead("    check(v if cfg.ok else other)"), {}),
    ("cpp", _instead("  cfg.x, check(v);"), {}),
    # Other statements that may leave the check out.
    ("python", _instead("    match v:\n        case 1:\n            check(v)"), {}),
    ("rust", _instead("    match check(&v) { Ok(_) => {}, Err(e) => {} }"), {}),
    ("go", _instead("\tswitch check(v) {\n\tcase nil:\n\t}"), {}),
    ("csharp", _instead("    lock (act(v)) { check(v); }"), {}),
    ("kotlin", _first("  val a = other ?: return act(v)"), {}),
    ("kotlin", _instead("  val a = try { check(v) } catch (e: E) { null }"), {}),
    ("kotlin", _instead("  val a = if (cfg.x) check(v) else null"), {}),
    ("ruby", _instead("  begin\n    check(v)\n  rescue\n    retry\n  end"), {}),
    ("ruby", _with("  act(v)\nend", "  act(v)\nrescue\n  other\nend"), {}),
    ("cpp", lambda lang: lang.gate().replace("other) {", "other) try {") + "catch (...) { return act(cfg); }\n", {}),
    # The checked value given another before the check sees it.
    ("rust", _first("    let v = other;"), {}),
    ("csharp", _first("    fill(out v);"), FILL),
    ("swift", _first("  fill(&v)"), FILL),
    ("go", _first("\tfill(&v)"), FILL),
    ("c", _first("  fill(&v);"), FILL),
    # A constructor, whose members have their first values before it starts.
    ("java", lambda lang: "class A {\n  int x = act(1);\n  public A(Cfg cfg) {\n    check(norm(cfg.cert));\n  }\n}\n",
     {"function": "A.A"}),
    ("javascript", lambda lang: "import {check} from './a';\nclass A {\n  x = act(1);\n  constructor(cfg) {\n"
                                "    check(norm(cfg.cert));\n  }\n}\n", {"function": "A.constructor"}),
]


@pytest.mark.parametrize("name,write,claim", WAYS_ROUND, ids=[f"{n}-{i}" for i, (n, _w, _c) in enumerate(WAYS_ROUND)])
def test_a_way_round_the_check_is_refused(name, write, claim):
    refused(name, write(LANGS[name]), **claim)


@pytest.mark.parametrize("name,check", [
    ("c", "assert"), ("cpp", "assert"), ("swift", "assert"), ("kotlin", "assert"), ("php", "assert"),
    ("csharp", "Debug.Assert"), ("javascript", "console.assert")])
def test_a_check_a_release_build_leaves_out_is_refused(name, check):
    content = LANGS[name].gate().replace("check(", f"{check}(")
    refused(name, content, check=check)


def test_a_call_named_as_run_before_the_check_is_accepted():
    lang = LANGS["python"]
    content = lang.source(lang.norm, "    log.info('seen')", lang.check, lang.act)
    refused("python", content)
    assert judge("python", content, before=["log.info"]) == []


def test_a_check_given_nothing():
    lang = LANGS["python"]
    content = lang.source("    check()", lang.act)
    assert judge("python", content, argument=None, source=None) == []
    refused("python", lang.gate(), argument=None, source=None)


def test_a_receiver_is_the_checked_value():
    content = "def gate(user):\n    user.account.check()\n    return act(user)\n"
    # The caller hands in what is checked, and so the check.
    refused("python", content, check="user.account.check", argument="receiver", source=["user.account"])
    content = "from a import users\ndef gate(id):\n    users.of(id).check()\n    return act(id)\n"
    refused("python", content, check="users.check", argument="receiver", source=["users.of", "id"])


def test_a_name_openssl_would_answer_minus_one_to():
    """``!f()`` lets a negative answer through where only 1 is a pass."""
    lang = LANGS["c"]
    loose = lang.source(lang.norm, "  if (!check(v)) return -1;", lang.act)
    strict = lang.source(lang.norm, "  if (check(v) != 1) return -1;", lang.act)
    refused("c", loose, passes="one")
    assert judge("c", strict, passes="one") == []


@pytest.mark.parametrize("ext", ["v", "sv", "vhd", "txt", "yaml"])
def test_a_language_with_no_reading_is_refused(ext):
    claim, _ = claim_of({"file": f"a.{ext}", "function": "gate", "check": "check", "property": "p"})
    assert read_gate(claim, "module gate; endmodule\n")[0]


def test_a_language_with_no_parser_installed_is_refused(monkeypatch):
    from mipiti_verify.languages import statements

    monkeypatch.setattr(statements, "get_parser", lambda language: None)
    with pytest.raises(Unread):
        read_file("go", LANGS["go"].gate())


@pytest.mark.parametrize("params", [
    {}, {"file": "a.py"}, {"file": "a.py", "function": "gate", "check": "check"},
    {"file": "a.py", "function": "gate", "check": "check", "property": "p", "argument": 0},
    {"file": "a.py", "function": "gate", "check": "check", "property": "p", "source": ["x"]},
    {"file": "a.py", "function": "gate", "check": "check", "property": "p", "passes": "maybe"},
    {"file": "a.py", "function": "gate", "check": "check", "property": "p", "before": ["check"]},
    {"file": "a.py", "function": "gate", "check": "check", "property": "p", "argument": -1, "source": ["x"]},
    {"file": "a.py", "function": "gate", "check": "check", "property": "p", "before": ["x"] * 51},
    {"file": "a.py", "function": "gate", "check": "check", "property": "p", "on_refusal": 0},
])
def test_a_claim_that_says_too_little_cannot_be_evaluated(params, tmp_path):
    (tmp_path / "a.py").write_text(LANGS["python"].gate())
    result = get_verifier("function_gated").verify(params, tmp_path)
    assert not result.passed and result.details.startswith("Cannot be evaluated")


def test_the_verifier_reads_the_file(tmp_path):
    (tmp_path / "a.py").write_text(LANGS["python"].gate())
    params = {"file": "a.py", "function": "gate", "check": "check", "argument": 0, "source": ["norm", "cfg.cert"],
              "property": "p"}
    verifier = get_verifier("function_gated")
    assert verifier.verify(params, tmp_path).passed
    failed = verifier.verify({**params, "source": ["cfg.key"]}, tmp_path)
    assert not failed.passed
    assert "cfg.cert" not in failed.details       # what the code says stays in the checkout
    assert not verifier.verify({**params, "file": "missing.py"}, tmp_path).passed
    assert not verifier.verify({**params, "file": "../a.py"}, tmp_path).passed
    with pytest.raises(ValueError):
        verifier.verify({**params, "target": "feature_description"}, tmp_path)
    assert evidence_class("function_gated") == "function_invariant"


def test_the_review_is_shown_the_function_and_the_check_whole(tmp_path):
    filler = "\n".join(f"x{i} = {i}" for i in range(20_000))
    held = "def check(v):\n    if v != 1:\n        raise ValueError(v)\n"
    (tmp_path / "a.py").write_text(f"{held}\n{filler}\n\ndef gate(cfg):\n    check(cfg.cert)\n    return 1\n")
    params = {"file": "a.py", "function": "gate", "check": "check", "argument": 0, "source": ["cfg.cert"],
              "property": "p"}
    shown = review_source(params, tmp_path)
    assert held.strip() in shown
    assert "def gate(cfg):\n    check(cfg.cert)\n    return 1" in shown
    assert "x19999" not in shown
    elsewhere = review_source({**params, "check": "rules.verify"}, tmp_path)
    assert "'verify' is not defined in this file." in elsewhere
