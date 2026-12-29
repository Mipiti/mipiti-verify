"""``typed_boundary`` with a sink that names its library.

Each program is a small repository whose one safe call is ``app/safe.py``'s.
What reaches the library any other way is a flagged line or a refused run; a
method of the same name on anything else is neither.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from mipiti_verify.verifiers import library_trace as L
from mipiti_verify.verifiers import scope_total_size
from mipiti_verify.verifiers.sound import (
    MODE_DEFAULT_DENY,
    MODE_TYPED_BOUNDARY,
    files_quoted,
    flagged_sites,
    render_inventory,
    run_engine,
)

SAFE = ("from siglib import Verifier, BadSignature\n"
        "def check(raw, config):\n"
        "    cert = config.pinned()\n"
        "    try:\n"
        "        return Verifier().verify(raw, cert=cert)\n"
        "    except BadSignature:\n"
        "        return None\n")
SINK = {"callee": "verify", "library": "siglib", "access": ["Verifier"],
        "no_access": ["BadSignature"], "positions": ["cert"]}


def _params(**over) -> dict:
    return {"scope": ["app/**/*.py"], "sinks": [SINK], "boundary_type": "Pinned",
            "constructors": ["pinned"], "property": "Signatures are checked against the pinned certificate.",
            **over}


def _write(root: Path, files: dict) -> None:
    for rel, text in {"app/safe.py": SAFE, **files}.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text, encoding="utf-8")


def _run(root: Path, files: dict, mode: str = MODE_TYPED_BOUNDARY, **over):
    _write(root, files)
    return run_engine(_params(**over), root, mode)


@pytest.mark.parametrize("files", [
    {},
    # The same method name on what the library did not give.
    {"app/other.py": "def f(token, password):\n    hasher.verify(password)\n    return token.verify\n"},
    {"app/other.py": "verify = 1\nregister(verify)\n"},
    # Kept under other names, in the file and across files.
    {"app/safe.py": SAFE + "V = Verifier\ndef g(raw, config):\n    v = V()\n"
                           "    pin = config.pinned()\n    return v.verify(raw, cert=pin)\n"},
    {"app/other.py": "from .safe import Verifier as W\ndef g(raw, config):\n    pin = config.pinned()\n"
                     "    return W().verify(raw, cert=pin)\n"},
    {"app/other.py": "import siglib as s\ndef g(raw, config):\n    pin = config.pinned()\n"
                     "    return s.Verifier().verify(raw, cert=pin)\n"},
    {"app/other.py": "def g(raw, config):\n    import siglib\n    pin = config.pinned()\n"
                     "    with siglib.Verifier() as v:\n        return v.verify(raw, cert=pin)\n"},
    # Asked for, never taken.
    {"app/other.py": "import siglib\nif siglib.Verifier is not None:\n    pass\nif not siglib:\n    pass\n"},
    # A module looked up by a name in the text, the file's own, or put in place.
    {"app/other.py": "import sys\nif 'app.safe' in sys.modules:\n    pass\nm = sys.modules.get('json')\n"
                     "start(sys.modules[__name__])\nsys.modules[name] = object()\n"},
    # The certificate's name is another function's parameter.
    {"app/safe.py": SAFE + "def normalise(cert):\n    return cert.strip()\n"},
], ids=str)
def test_what_is_safe_or_another_library_s_passes(tmp_path, files):
    report = _run(tmp_path, files)
    assert report.passed, report.details


@pytest.mark.parametrize("text, line", [
    # The call itself, however the library is named.
    ("from siglib import Verifier\ndef g(raw, c):\n    return Verifier().verify(raw, cert=c)\n", 3),
    ("from siglib import Verifier as V\ndef g(raw, c):\n    v = V()\n    return v.verify(raw, cert=c)\n", 4),
    ("import siglib as s\ndef g(raw, c):\n    return s.Verifier().verify(raw, cert=c)\n", 3),
    ("from siglib import verify\ndef g(raw, c):\n    return verify(raw, cert=c)\n", 3),
    ("from siglib import Verifier\ndef g(raw):\n    m = Verifier().verify\n    return m(raw, cert=1)\n", 4),
    ("from siglib import Verifier\ndef g(raw, **o):\n    return Verifier().verify(raw, **o)\n", 3),
    ("from siglib import Verifier\ndef g(raw):\n    return Verifier().verify(raw, ca='x')\n", 3),
    ("from app.safe import Verifier\ndef g(raw, c):\n    return Verifier().verify(raw, cert=c)\n", 3),
    ("from . import safe\ndef g(raw, c):\n    return safe.Verifier().verify(raw, cert=c)\n", 3),
    ("from .safe import *\ndef g(raw, c):\n    return Verifier().verify(raw, cert=c)\n", 3),
    ("import importlib\ndef g(raw, c):\n    return importlib.import_module('siglib').Verifier()"
     ".verify(raw, cert=c)\n", 3),
    ("import sys\ndef g(raw, c):\n    return sys.modules['siglib'].Verifier().verify(raw, cert=c)\n", 3),
    ("from siglib import Verifier\nasync def g(raw, c):\n    v = await Verifier()\n"
     "    return v.verify(raw, cert=c)\n", 4),
    ("from siglib import Verifier\ndef g(raw, c):\n    global v\n    v = Verifier()\n"
     "def h(raw, c):\n    v.verify(raw, cert=c)\n", 6),
    # The object leaving the names.
    ("from siglib import Verifier\nregister(Verifier)\n", 2),
    ("from siglib import Verifier\ndef g():\n    return Verifier()\n", 3),
    ("from siglib import Verifier\nclass K:\n    def __init__(self):\n        self.v = Verifier()\n", 4),
    ("from siglib import Verifier\nALL = [Verifier]\n", 2),
    ("from siglib import Verifier\nclass K(Verifier):\n    pass\n", 2),
    ("from siglib import Verifier\nclass K:\n    v = Verifier()\n", 3),
    ("from siglib import Verifier\nv = Verifier() or None\n", 2),
    ("from siglib import Verifier\nf = lambda: Verifier()\n", 2),
    ("from siglib import Verifier\ndef g():\n    yield Verifier()\n", 3),
    ("from siglib import Verifier\n(a, b) = Verifier(), 1\n", 2),
    ("import siglib\ng = getattr(siglib, 'Verifier')\n", 2),
    ("from siglib import Verifier\nv = Verifier()\nd = v.verify.__func__\n", 3),
    ("from siglib import Verifier\nk = Verifier().__class__\n", 2),
    ("from siglib import Verifier\nn = globals()\n", 2),
    ("from . import safe\nregister(safe)\n", 2),
    # A name of the library the declaration does not list, or lists as harmless.
    ("from siglib import Other\n", 1),
    ("from siglib import *\n", 1),
    ("import siglib\nx = siglib.make()\n", 2),
    ("from siglib import BadSignature\nBadSignature().verify(1)\n", 2),
    # Names the source does not show.
    ("import importlib\nm = importlib.import_module(name)\n", 2),
    ("m = __import__('sig' + 'lib')\n", 1),
    ("from importlib import import_module as load\n", 1),
    ("import importlib\nregister(importlib.import_module)\n", 2),
    ("exec(text)\n", 1),
    ("import builtins as b\nb.eval(text)\n", 2),
    ("import builtins\nregister(builtins)\n", 2),
    ("import sys as s\nm = s.modules[name]\n", 2),
    ("import sys\nm = sys.modules['__main__']\n", 2),
    ("import sys\nregister(sys.modules)\n", 2),
    ("from sys import modules\n", 1),
    ("import sys\nm = getattr(sys, 'modules')\n", 2),
    ("import importlib\nm = getattr(importlib, name)\n", 2),
    ("from importlib.util import spec_from_file_location\n", 1),
    ("def f(): pass\ng = f.__globals__\n", 2),
])
def test_every_other_way_to_the_library_is_flagged(tmp_path, text, line):
    report = _run(tmp_path, {"app/other.py": text})
    assert not report.passed
    assert f"app/other.py:{line}" in flagged_sites(report), report.details


@pytest.mark.parametrize("text, line", [
    (SAFE.replace("config.pinned()", "config.cert"), 5),
    (SAFE.replace("    try:", "    cert = config.cert\n    try:"), 6),
    (SAFE.replace("def check(raw, config):", "def check(raw, config, cert):"), 5),
    (SAFE.replace("    try:", "    def swap():\n        nonlocal cert\n        cert = 1\n    try:"), 8),
])
def test_a_certificate_that_may_be_another_is_flagged(tmp_path, text, line):
    report = _run(tmp_path, {"app/safe.py": text})
    assert f"app/safe.py:{line}" in flagged_sites(report), report.details


@pytest.mark.parametrize("call, passes", [
    # The object first, so the certificate is one place further on.
    ("Verifier.verify(raw, pin, c)", False),
    ("Verifier.verify(raw, pin, pin)", True),
    ("m(raw, pin, c)", False),
    ("m(raw, pin, pin)", True),
    # Nothing is written there, so the keyword may be the certificate.
    ("Verifier.verify(raw, pin, cert=c)", False),
    ("Verifier.verify(raw, pin)", True),
    # The object itself handed on is refused whatever else is passed.
    ("Verifier.verify(v, pin, pin)", False),
    ("Verifier().verify(raw, pin, c)", True),
    ("v.verify(raw, pin, c)", True),
])
def test_a_method_called_on_its_class_is_judged_one_place_further_too(tmp_path, call, passes):
    text = ("from siglib import Verifier\ndef g(raw, c, config):\n    pin = config.pinned()\n"
            f"    v = Verifier()\n    m = Verifier.verify\n    return {call}\n")
    report = _run(tmp_path, {"app/safe.py": text}, sinks=[{**SINK, "positions": [1]}])
    assert report.passed is passes, report.details


@pytest.mark.parametrize("text", [
    'S = "x"\ndef f(q=run(S)):\n    S = "y"\n',
    'S = "x"\n@run(S)\ndef f():\n    S = "y"\n',
])
def test_a_function_s_defaults_and_decorators_are_read_outside_it(tmp_path, text):
    """The file's constant, not the function's local of the same name."""
    (tmp_path / "a.py").write_text(text, encoding="utf-8")
    params = {"scope": ["a.py"], "sinks": [{"callee": "run", "positions": [0]}],
              "safe_forms": ["named_constant"], "property": "p"}
    assert run_engine(params, tmp_path, MODE_DEFAULT_DENY).passed
    (tmp_path / "a.py").write_text(text.replace('S = "x"', "S = q", 1), encoding="utf-8")
    assert not run_engine(params, tmp_path, MODE_DEFAULT_DENY).passed


@pytest.mark.parametrize("files, named", [
    # In one file: the module, or an object of it.
    ({"app/b.py": "import siglib as s\nfrom siglib import Verifier\n\n"
                  "def f(raw, c):\n    s = Verifier()\n    s.quick(raw, c)\n"}, "app/b.py"),
    # In two files, taken by a third.
    ({"app/a.py": "import siglib as s\n", "app/b.py": "from siglib import Verifier\ns = Verifier()\n",
      "app/c.py": "from .a import s\ndef f(raw, c):\n    s.quick(raw, c)\n"}, "app/"),
    # A file named like what it holds.
    ({"app/checker.py": "import siglib as s\nchecker = s.Verifier()\n",
      "app/c.py": "from . import checker\ndef f(raw, c):\n    checker.s.quick(raw, c)\n"}, "app/c.py:3"),
    ({"app/checker.py": "import siglib\nchecker = siglib.Verifier()\n",
      "app/c.py": "from . import checker\ndef f(raw, c):\n    checker.siglib.quick(raw, c)\n"}, "app/c.py:3"),
])
def test_a_name_that_holds_the_library_or_an_object_of_it_hides_neither(tmp_path, files, named):
    report = _run(tmp_path, files)
    assert not report.passed and named in report.details, report.details


def test_a_name_two_files_give_the_same_kind_of_object_passes(tmp_path):
    text = ("from siglib import Verifier\nchecker = Verifier()\n\n"
            "def f(raw, config):\n    cert = config.pinned()\n    return checker.verify(raw, cert=cert)\n")
    report = _run(tmp_path, {"app/a.py": text, "app/b.py": text})
    assert report.passed, report.details


def test_a_chain_of_files_is_followed_to_its_end(tmp_path):
    files = {"app/m0.py": "from .safe import Verifier as N0\n"}
    for i in range(1, 6):
        files[f"app/m{i}.py"] = f"from .m{i - 1} import N{i - 1} as N{i}\n"
    files["app/end.py"] = "from .m5 import N5\ndef g(raw, c):\n    return N5().verify(raw, cert=c)\n"
    assert "app/end.py:3" in flagged_sites(_run(tmp_path, files))
    longer = {f"app/m{i}.py": f"from .m{i - 1} import N{i - 1} as N{i}\n" for i in range(6, L.MAX_ROUNDS + 3)}
    report = _run(tmp_path, {**files, **longer})
    assert not report.passed and "more than" in report.problems[0]


# ---------------------------------------------------------------------------
# Files outside the scope
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("files, named", [
    # A file the scope imports that uses the library, itself or further on.
    ({"app/a.py": "from lib.help import go\n", "lib/help.py": "import siglib\n"}, "lib/help.py"),
    ({"app/a.py": "import lib.help\n", "lib/help.py": "from lib import deep\n",
      "lib/deep.py": "from siglib import Verifier\n"}, "lib/deep.py"),
    # One that takes what the scope holds.
    ({"tool.py": "from app.safe import Verifier\n"}, "tool.py"),
    ({"tool.py": "from app import safe\nsafe.Verifier()\n"}, "tool.py"),
    # One the scope runs that hides a name, or cannot be read.
    ({"app/a.py": "import lib.help\n", "lib/help.py": "import importlib\nimportlib.import_module(n)\n"},
     "lib/help.py"),
    ({"app/a.py": "import lib.help\n", "lib/help.py": "def (\n"}, "lib/help.py"),
])
def test_a_file_the_scope_needs_is_asked_for(tmp_path, files, named):
    report = _run(tmp_path, files)
    assert not report.passed
    assert report.problems and named in report.problems[0] and "add it to the scope" in report.problems[0]
    assert report.quoted == (named,)


@pytest.mark.parametrize("files", [
    {"tests/test_a.py": "import importlib\nfrom app.safe import check\nimportlib.import_module(n)\n"},
    {"elsewhere.py": "import siglib\n"},
    {"app/a.py": "import lib.help\n", "lib/help.py": "def go():\n    return 1\n"},
])
def test_a_file_the_scope_does_not_need_changes_nothing(tmp_path, files):
    report = _run(tmp_path, files)
    assert report.passed, report.details


def test_the_whole_repository_is_read_from_a_directory_below_its_root(tmp_path):
    _write(tmp_path / "part", {"app/a.py": "from shared.help import go\n"})
    _write(tmp_path, {"shared/help.py": "import siglib\n"})
    (tmp_path / ".git").mkdir()
    report = run_engine(_params(), tmp_path / "part", MODE_TYPED_BOUNDARY)
    assert not report.passed and "../shared/help.py" in report.problems[0]


# ---------------------------------------------------------------------------
# What a run refuses, records and shows
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("sink, why", [
    ({**SINK, "library": "siglib.core"}, "one name"),
    ({**SINK, "library": ""}, "one name"),
    ({**SINK, "library": 3}, "one name"),
    ({**SINK, "access": []}, "access must list"),
    ({k: v for k, v in SINK.items() if k != "access"}, "access must list"),
    ({**SINK, "access": "Verifier"}, "list of names"),
    ({**SINK, "access": ["a.b"]}, "plain names"),
    ({**SINK, "access": ["__dict__"]}, "plain names"),
    ({**SINK, "no_access": ["Verifier"]}, "either gives access"),
    ({**SINK, "no_access": ["verify"]}, "either gives access"),
    ({**SINK, "callee": "Verifier.verify"}, "without a path"),
    ({**SINK, "kind": "assign"}, "alone"),
    ({k: v for k, v in SINK.items() if k != "library"}, "beside library"),
])
def test_a_declaration_the_run_cannot_follow_is_refused(tmp_path, sink, why):
    report = _run(tmp_path, {}, sinks=[sink])
    assert not report.passed and why in report.details


def test_sinks_with_and_without_a_library_are_separate_checks(tmp_path):
    report = _run(tmp_path, {}, sinks=[SINK, {"callee": "run"}])
    assert not report.passed and "none does" in report.details


def test_a_default_deny_check_takes_no_library(tmp_path):
    params = {"scope": ["app/**/*.py"], "sinks": [SINK], "safe_forms": ["literal"], "property": "p"}
    _write(tmp_path, {})
    report = run_engine(params, tmp_path, MODE_DEFAULT_DENY)
    assert not report.passed and "typed_boundary alone" in report.details


def test_another_language_in_the_scope_is_refused(tmp_path):
    report = _run(tmp_path, {"app/x.js": "verify();\n"}, scope=["app/safe.py", "app/x.js"])
    assert not report.passed and "Python alone" in report.details


def test_a_file_that_does_not_parse_is_refused(tmp_path):
    report = _run(tmp_path, {"app/bad.py": "def (\n"})
    assert not report.passed and "app/bad.py" in report.problems[0]


def test_a_scope_that_never_uses_the_library_establishes_nothing(tmp_path):
    report = _run(tmp_path, {"app/safe.py": "def pinned():\n    return 1\npinned()\nhasher.verify(1)\n"})
    assert not report.passed


def test_the_evidence_covers_the_declaration_and_the_files_outside(tmp_path):
    files = {"app/a.py": "import lib.help\n", "lib/help.py": "x = 1\n"}
    first = _run(tmp_path, files).evidence_hash
    assert _run(tmp_path, files).evidence_hash == first
    assert _run(tmp_path, {**files, "lib/help.py": "x = 2\n"}).evidence_hash != first
    assert _run(tmp_path, files, sinks=[{**SINK, "no_access": []}]).evidence_hash != first


def test_the_reviewer_and_the_report_see_the_declaration(tmp_path):
    report = _run(tmp_path, {"app/other.py": "from siglib import Verifier\nv = Verifier()\nv.verify_all()\n"})
    shown = render_inventory(report)
    for text in ("siglib", "Verifier", "BadSignature", "verify_all"):
        assert text in shown
    facts = report.facts
    assert facts["files"] == 2
    assert facts["libraries"][0]["imported_at"] == ["app/other.py:1", "app/safe.py:1"]
    assert "computed name" in facts["assumptions"]["outside_the_reading"]


def test_an_allowlisted_place_is_a_reviewed_exception(tmp_path):
    files = {"app/other.py": "import importlib\nm = importlib.import_module(name)\n"}
    found = _run(tmp_path, files)
    site = next(s for r in found.files for s in r.escapes)
    entry = {"file": "app/other.py", "site": site.line, "callee": site.path,
             "reason": "loads a plug-in from a fixed list", "reviewed_by": "a reviewer"}
    report = _run(tmp_path, files, allowlist=[entry])
    assert report.passed, report.details
    assert report.facts["allowlisted"] == 1


def test_a_library_scope_has_its_own_bound_and_names_the_files_it_speaks_of(tmp_path):
    assert scope_total_size(_params()) > scope_total_size(_params(sinks=[{"callee": "verify"}]))
    _write(tmp_path, {"app/plain.py": "secret = 1\n"})
    root = tmp_path.resolve()
    assert files_quoted(_params(), tmp_path, MODE_TYPED_BOUNDARY) == [root / "app/safe.py"]


def test_the_trees_kept_are_bounded(tmp_path, monkeypatch):
    monkeypatch.setattr("mipiti_verify.verifiers.SCOPE_MAX_TOTAL_SIZE", 10)
    report = _run(tmp_path, {"app/bound.py": "x = 'read for this test alone'\n"})
    assert not report.passed and "narrow the scope" in report.problems[0]
