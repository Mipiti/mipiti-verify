"""A reviewed exception is for the call the reviewer read
(``formal/ExceptionPlace.tla``): it stays with that call wherever its function
is moved, it names nothing once the function is changed, and no other call
can use it. ``mipiti-verify sites`` prints the entry for each flagged call.
"""

from __future__ import annotations

import json

import pytest
from click.testing import CliRunner

from mipiti_verify.cli import main
from mipiti_verify.code_refs import SITE
from mipiti_verify.verifiers.sound import MODE_DEFAULT_DENY, MODE_TYPED_BOUNDARY, open_sites, run_engine

from .test_sound_names import CALLED_ON, GOOD, NAMED, _flat, _in_function

PARAMS = {"scope": ["src"], "sinks": [{"callee": "run", "positions": [0]}], "safe_forms": ["literal"]}
SAFE = {"src/ok.py": "run('fixed')\n"}
#: One flagged call in a function, and what stands around it.
READ = {
    "py": ("class A(Base):\n", "    @once\n    def f(self, x):\n        y = x\n        run(y)\n", ""),
    "js": ("class A extends Base {\n", "  f(x) {\n    const y = x;\n    run(y);\n  }\n", "}\n"),
    "ts": ("class A extends Base {\n", "  f(x: T) {\n    const y = x;\n    run(y);\n  }\n", "}\n"),
    "java": ("class A extends Base {\n", "  void f(T x) {\n    T y = x;\n    run(y);\n  }\n", "}\n"),
    "cs": ("class A : Base {\n", "  void F(T x) {\n    T y = x;\n    run(y);\n  }\n", "}\n"),
    "kt": ("class A : Base() {\n", "  fun f(x: T) {\n    val y = x\n    run(y)\n  }\n", "}\n"),
    "swift": ("class A: Base {\n", "  func f(x: T) {\n    let y = x\n    run(y)\n  }\n", "}\n"),
    "rs": ("impl A for Base {\n", "  fn f(x: T) {\n    let y = x;\n    run(y);\n  }\n", "}\n"),
    "php": ("<?php\nclass A extends Base {\n", "  function f($x) {\n    $y = $x;\n    run($y);\n  }\n", "}\n"),
    "rb": ("class A < Base\n", "  def f(x)\n    y = x\n    run(y)\n  end\n", "end\n"),
    "cpp": ("struct A : Base {\n", "  void f(T x) {\n    T y = x;\n    run(y);\n  }\n", "};\n"),
    "go": ("package a\n", "func f(x T) {\n\ty := x\n\trun(y)\n}\n", ""),
    "c": ("", "void f(T x) {\n  T y = x;\n  run(y);\n}\n", ""),
    "sv": ("module m;\n", "  task f(input int x);\n    y = x;\n    run(y);\n  endtask\n", "endmodule\n"),
    "vhd": ("package body p is\n",
            "  procedure f(x : integer) is\n    variable y : integer := x;\n  begin\n    run(y);\n  end procedure;\n",
            "end package body;\n"),
}


def _write(root, files: dict) -> None:
    for name, text in {**SAFE, **files}.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text, encoding="utf-8")


def _check(root, files: dict, entries: list):
    _write(root, files)
    return run_engine({**PARAMS, "allowlist": entries}, root, MODE_DEFAULT_DENY)


def _reviewed(root, files: dict) -> list:
    """Every flagged call of ``files``, excepted by a reviewer."""
    return [{**entry, "reason": "every caller is judged", "reviewed_by": "a.reviewer"}
            for entry, _line, _why in open_sites(_check(root, files, []))]


def _comment(language: str) -> str:
    return {"py": "# note\n", "rb": "# note\n", "vhd": "-- note\n"}.get(language, "// note\n")


@pytest.mark.parametrize("language", READ)
def test_an_exception_stays_with_its_call_and_names_no_other(tmp_path, language):
    name, (head, function, tail) = f"src/a.{language}", READ[language]
    entries = _reviewed(tmp_path, {name: head + function + tail})
    assert len(entries) == 1 and SITE.fullmatch(entries[0]["site"])

    def passes(text: str) -> bool:
        return _check(tmp_path, {name: text}, entries).passed

    assert passes(head + function + tail)
    opening, _, rest = head.rpartition("\n")[0].rpartition("\n")
    below = (opening + "\n" if opening else "") + _comment(language) * 3 + rest + "\n"
    if head:
        assert passes(below + function + tail), "the code above it grew"
        assert passes(head + _comment(language) + function + tail), "it moved down in its class"
    other = function.replace("run(", "stop(")
    assert passes(head + other + function + tail), "another function was written above it"
    assert passes(head + function + other + tail), "and below it"
    assert passes(head + function.replace("\n", "  \n") + tail), "blanks at the ends of lines"
    # What the call is given is decided elsewhere in the function.
    changed = function.replace("= x", "= other").replace("= $x", "= $other")
    assert changed != function and not passes(head + changed + tail)
    # Another call, on the line the reviewed one stood on.
    assert not passes(head + function.replace("run(y)", "run(z)").replace("run($y)", "run($z)") + tail)
    if "Base" in head:
        assert not passes(head.replace("Base", "Other") + function + tail), "the same text in another class"


@pytest.mark.parametrize("language", READ)
def test_the_same_code_written_twice_needs_two_exceptions(tmp_path, language):
    name, (head, function, tail) = f"src/a.{language}", READ[language]
    entries = _reviewed(tmp_path, {name: head + function + tail})
    twice = {name: head + function + function + tail}
    assert not _check(tmp_path, twice, entries).passed
    assert len(open_sites(_check(tmp_path, twice, []))) == 2
    assert _check(tmp_path, twice, entries * 2).passed
    assert not _check(tmp_path, {name: head + function + tail}, entries * 2).passed


def test_the_same_call_in_another_file_is_another_call(tmp_path):
    text = "def f(x):\n    run(x)\n"
    entries = _reviewed(tmp_path, {"src/a.py": text})
    assert _check(tmp_path, {}, entries).passed
    assert not _check(tmp_path, {"src/b.py": text}, entries).passed


def test_a_call_outside_any_function_is_named_by_its_whole_statement(tmp_path):
    entries = _reviewed(tmp_path, {"src/a.py": "if ready:\n    x = 1\n    run(x)\n"})
    assert _check(tmp_path, {"src/a.py": "import os\n\nif ready:\n    x = 1\n    run(x)\n"}, entries).passed
    assert not _check(tmp_path, {"src/a.py": "if ready:\n    x = 2\n    run(x)\n"}, entries).passed


def test_a_call_in_a_nested_function_is_named_by_the_outermost(tmp_path):
    """The outer function gives the name the inner one reads."""
    text = "def f(q):\n    x = q\n    def g():\n        run(x)\n    return g\n"
    entries = _reviewed(tmp_path, {"src/a.py": text})
    assert _check(tmp_path, {"src/a.py": "\n" + text}, entries).passed
    assert not _check(tmp_path, {"src/a.py": text.replace("x = q", "x = input()")}, entries).passed


def test_a_line_ended_by_a_lone_carriage_return_is_part_of_the_name(tmp_path):
    def entries(text: str) -> list:
        (tmp_path / "src").mkdir(exist_ok=True)
        (tmp_path / "src/a.py").write_bytes(text.encode())
        return [e["site"] for e, *_ in open_sites(run_engine(PARAMS, tmp_path, MODE_DEFAULT_DENY))]

    first = entries("a = 1\rb = 2\rdef f(x):\r    y = x\r    run(y)\r")
    assert len(first) == 1 and first != entries("a = 1\rb = 2\rdef f(x):\r    y = z\r    run(y)\r")


@pytest.mark.parametrize("language, line", _flat(CALLED_ON) + _flat(NAMED))
def test_whatever_is_flagged_can_be_excepted_as_it_is_printed(tmp_path, language, line):
    (tmp_path / f"a.{language}").write_text(_in_function(language, line), encoding="utf-8")
    (tmp_path / "ok.py").write_text(GOOD, encoding="utf-8")
    params = {"scope": [f"a.{language}", "ok.py"], "sinks": [{"callee": "verify", "positions": [1]}],
              "boundary_type": "Pinned", "constructors": ["pinned"], "property": "p"}
    found = open_sites(run_engine(params, tmp_path, MODE_TYPED_BOUNDARY))
    assert found
    entries = [{**e, "reason": "r", "reviewed_by": "a.reviewer"} for e, *_ in found]
    result = run_engine({**params, "allowlist": entries}, tmp_path, MODE_TYPED_BOUNDARY)
    assert not open_sites(result) and not result.facts["stale_allowlist"], result.details


def _sites(root, held, *options):
    (root / "a.json").write_text(json.dumps(held), encoding="utf-8")
    return CliRunner().invoke(main, ["sites", str(root / "a.json"), "--project-root", str(root), *options])


def test_the_command_prints_what_a_review_completes(tmp_path):
    _write(tmp_path, {"src/a.py": "def f(x):\n    run(x)\n"})
    held = {"type": "sink_default_deny", "params": PARAMS}
    out = _sites(tmp_path, held)
    assert out.exit_code == 0, out.output
    entries = json.loads(out.stdout)
    assert [(e["file"], e["callee"], e["reason"], e["reviewed_by"]) for e in entries] == [("src/a.py", "run", "", "")]
    assert "src/a.py:2 run:" in out.stderr
    # As printed it excepts nothing: a review adds why and who.
    refused = _check(tmp_path, {}, entries)
    assert not refused.passed and "no reason or no reviewed_by" in refused.details
    entries[0].update(reason="every caller is judged", reviewed_by="a.reviewer")
    assert _check(tmp_path, {}, entries).passed
    again = _sites(tmp_path, [{**held, "params": {**PARAMS, "allowlist": entries}}])
    assert json.loads(again.stdout) == []
    _write(tmp_path, {"src/a.py": "def f(x):\n    run(x + 1)\n"})
    after = _sites(tmp_path, {**held, "params": {**PARAMS, "allowlist": entries}})
    assert len(json.loads(after.stdout)) == 1 and "take them out" in after.stderr


def test_the_callers_of_an_excepted_call_are_listed_next(tmp_path):
    files = {"src/a.py": "def f(x):\n    run(x)\n\n\ndef g(y):\n    f(y)\n"}
    first = _reviewed(tmp_path, files)
    assert [e["callee"] for e in first] == ["run"]
    second = [e for e, *_ in open_sites(_check(tmp_path, files, first))]
    assert [e["callee"] for e in second] == ["f"]
    second[0].update(reason="g is given fixed values", reviewed_by="a.reviewer")
    assert _check(tmp_path, files, first + second).passed


@pytest.mark.parametrize("held", [
    [], {}, "x", {"type": "function_exists", "params": {}}, {"type": "sink_default_deny"},
    {"type": "sink_default_deny", "params": {"scope": ["none"], "sinks": [{"callee": "run"}]}}])
def test_the_command_says_why_it_has_nothing_to_print(tmp_path, held):
    out = _sites(tmp_path, held)
    assert out.exit_code == 1 and "Error:" in out.stderr and not out.stdout


def test_the_command_keeps_to_the_limits_on_a_scope(tmp_path):
    _write(tmp_path, {"src/a.py": "run(x)\n"})
    out = _sites(tmp_path, {"type": "sink_default_deny", "params": PARAMS}, "--scope-max-files", "1")
    assert out.exit_code == 1 and "more than 1" in out.stderr, out.stderr
