"""Formal verification of the sound-witness engine: the flagged set is a
superset of what is unsafe.

The engine behind ``sink_default_deny`` and ``typed_boundary`` reports one
thing: over a declared scope, every site where a value reaches a declared
sink takes a form the declaration admits. That claim is only worth
something in one direction -- the flagged set must CONTAIN every unsafe
site. A false alarm costs a reviewer an allowlist entry; a missed site
makes the witness a lie.

This checker states that direction over a grammar of small programs, one
per construct the engine must see through, in Python (its own parser) and
in languages read by tree-sitter. The grammar is
fixed: every program runs on every invocation. A build that cannot read one
of the languages fails the checker rather than dropping its programs, so
the verdict always covers the whole claim and never a subset of it. Each program
declares its own ground truth -- the sites that are unsafe by
construction -- and the checker asserts:

  S1  every ground-truth site is flagged                      (soundness)
  S2  the verdict is PASS exactly on the programs whose ground truth is
      empty, whose scope the engine can read, and whose safety does not
      rest on a fact the engine does not read                  (usefulness)
  S3  a refusal says which of the fixed refusal reasons it is  (no silent
      pass through an unreadable scope, a vacuous sink list, a stale
      allowlist entry, a sink that is stored into or placed rather than
      called, software and a hardware description in one scope, or a file
      whose compiled text a condition or a macro leaves in doubt)
  S4  a program that is safe only by a fact about the callee -- what it
      does with a value it accepts -- is refused, and the report says
      what to declare instead. These programs are named here so the
      conservatism is a stated property: a build that starts passing one
      of them has moved the decision from the value to the position, and
      this checker fails.

and then self-validates: each of the engine's three enumeration features
(alias tracking, wrapper discovery, escape hatches) is switched off in turn, and the harness FAILS unless the mutant
loses a site S1 requires. A property no mutant can break is a property
that was never being checked.

Usage:
    python formal/check_sound.py
"""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
from pathlib import Path
from typing import List, Tuple

_ROOT = Path(os.path.dirname(os.path.abspath(__file__))).parent
sys.path.insert(0, str(_ROOT / "src"))

from mipiti_verify.verifiers.sound import (  # noqa: E402
    FEATURE_ALIASES,
    FEATURE_ESCAPES,
    FEATURE_WRAPPERS,
    MODE_DEFAULT_DENY,
    MODE_TYPED_BOUNDARY,
    SinkEngine,
    _engine_params,
    flagged_sites,
)

_ALL_SAFE = ["literal", "named_constant", "literal_concat", "parameter_binding"]


class Case:
    """One program, its ground truth, and what the engine must say about it.

    ``unsafe`` is the set of ``file:line`` sites that are unsafe by
    construction of the program -- written by the author of the fixture,
    never read back from the engine. ``expect`` is the verdict; ``refusal``
    is a phrase a refusal must state. ``over_approximated`` marks a program
    that is safe by construction and is still not passed, and carries the
    sentence the report must give the operator instead; S4 holds those
    three facts together. ``needs`` names the enumeration features without
    which the ground truth cannot be reached, which is what the
    self-validation pass uses.
    """

    def __init__(self, label, files, params, *, mode=MODE_DEFAULT_DENY, unsafe=(),
                 expect="fail", refusal="", over_approximated="", needs=(), language=""):
        self.label = label
        self.files = files
        self.params = params
        self.mode = mode
        self.unsafe = set(unsafe)
        self.expect = expect
        self.refusal = refusal
        self.over_approximated = over_approximated
        self.needs = tuple(needs)
        self.language = language


def _sink(callee, **kw):
    return dict(callee=callee, **kw)


def _excused(site, callee, file="src/a.py"):
    return {"file": file, "site": site, "callee": callee, "reason": "every caller is judged",
            "reviewed_by": "a.reviewer"}


# ---------------------------------------------------------------------------
# The grammar of programs
# ---------------------------------------------------------------------------

_PY_SINKS = [_sink("execute", positions=[0])]


def _cases() -> List[Case]:
    cases: List[Case] = [
        Case(
            "python: a literal at the guarded position",
            {"src/a.py": "def go(conn):\n    conn.execute(\"SELECT 1\")\n"},
            {"scope": ["src/a.py"], "sinks": _PY_SINKS, "safe_forms": ["literal"],
             "property": "Every statement is a literal."},
            expect="pass",
        ),
        Case(
            "python: a name bound once at module scope to a literal",
            {"src/a.py": "Q = \"SELECT 1\"\n\ndef go(conn):\n    conn.execute(Q)\n"},
            {"scope": ["src/a.py"], "sinks": _PY_SINKS, "safe_forms": ["literal", "named_constant"],
             "property": "Every statement is a constant."},
            expect="pass",
        ),
        Case(
            "python: a name rebound elsewhere is not a constant",
            {"src/a.py": "Q = \"SELECT 1\"\n\ndef reset(v):\n    global Q\n    Q = v\n\n"
                         "def go(conn):\n    conn.execute(Q)\n"},
            {"scope": ["src/a.py"], "sinks": _PY_SINKS, "safe_forms": ["literal", "named_constant"],
             "property": "Every statement is a constant."},
            unsafe={"src/a.py:8"},
        ),
        Case(
            "python: concatenation with a variable operand",
            {"src/a.py": "def go(conn, name):\n    conn.execute(\"SELECT \" + name)\n"},
            {"scope": ["src/a.py"], "sinks": _PY_SINKS, "safe_forms": ["literal", "literal_concat"],
             "property": "No statement is built from data."},
            unsafe={"src/a.py:2"},
        ),
        Case(
            "python: a template with an expression part",
            {"src/a.py": "def go(conn, uid):\n    conn.execute(f\"SELECT {uid}\")\n"},
            {"scope": ["src/a.py"], "sinks": _PY_SINKS, "safe_forms": _ALL_SAFE,
             "property": "No statement is built from data."},
            unsafe={"src/a.py:2"},
        ),
        Case(
            # Safe against a driver that binds its second argument, unsafe
            # against a callee that runs an element of it. Which one this is
            # is a fact about the callee, and the engine reads programs, not
            # callees, so it refuses and says how to declare the shape.
            "python: a runtime value inside a structure at a guarded position",
            {"src/a.py": "def go(conn, uid):\n    conn.execute(\"SELECT ?\", (uid,))\n"},
            {"scope": ["src/a.py"], "sinks": [_sink("execute")],
             "safe_forms": ["literal", "parameter_binding"],
             "property": "Data is bound, never interpolated."},
            over_approximated="name the statement position in 'positions'",
        ),
        Case(
            "python: the same sink with the statement position declared",
            {"src/a.py": "def go(conn, uid):\n    conn.execute(\"SELECT ?\", (uid,))\n"},
            {"scope": ["src/a.py"], "sinks": _PY_SINKS,
             "safe_forms": ["literal"],
             "property": "Every statement is a literal."},
            expect="pass",
        ),
        Case(
            "python: a structure of constants at a guarded position",
            {"src/a.py": "SHELL = \"/bin/sh\"\nFLAG = \"-c\"\n\n"
                         "def go(runner):\n    runner.spawn([SHELL, FLAG])\n"},
            {"scope": ["src/a.py"], "sinks": [_sink("spawn")],
             "safe_forms": ["named_constant", "parameter_binding"],
             "property": "Only fixed arguments are spawned."},
            expect="pass",
        ),
        Case(
            "python: an argument vector holding a statement built from a parameter",
            {"src/a.py": "import os\n\n"
                         "def go(user):\n    os.execv(\"/bin/sh\", [\"sh\", \"-c\", \"rm -rf \" + user])\n"},
            {"scope": ["src/a.py"], "sinks": [_sink("execv")],
             "safe_forms": ["literal", "parameter_binding"],
             "property": "No command is built from data."},
            unsafe={"src/a.py:4"},
        ),
        Case(
            "python: an argument vector holding a bare parameter",
            {"src/a.py": "import os\n\n"
                         "def go(user):\n    os.execv(\"/bin/sh\", [\"sh\", \"-c\", user])\n"},
            {"scope": ["src/a.py"], "sinks": [_sink("execv")],
             "safe_forms": ["literal", "parameter_binding"],
             "property": "No command is built from data."},
            unsafe={"src/a.py:4"},
        ),
        Case(
            "python: a structure nested inside a structure",
            {"src/a.py": "import os\n\n"
                         "def go(user):\n    os.execv(\"/bin/sh\", [\"sh\", [\"-c\", user]])\n"},
            {"scope": ["src/a.py"], "sinks": [_sink("execv")],
             "safe_forms": ["literal", "parameter_binding"],
             "property": "No command is built from data."},
            unsafe={"src/a.py:4"},
        ),
        Case(
            "python: a statement fragment beside a literal statement",
            {"src/a.py": "def go(conn, tail):\n    conn.execute(\"SELECT 1\", \"UNION \" + tail)\n"},
            {"scope": ["src/a.py"], "sinks": [_sink("execute")],
             "safe_forms": ["literal", "parameter_binding"],
             "property": "Data is bound, never interpolated."},
            unsafe={"src/a.py:2"},
        ),
        Case(
            "python: a bare name beside a literal statement is not bound data",
            {"src/a.py": "def go(conn, rest):\n    conn.execute(\"SELECT 1\", rest)\n"},
            {"scope": ["src/a.py"], "sinks": [_sink("execute")],
             "safe_forms": ["literal", "parameter_binding"],
             "property": "Data is bound, never interpolated."},
            unsafe={"src/a.py:2"},
        ),
        Case(
            "python: a guarded keyword position",
            {"src/a.py": "def go(conn, uid):\n    conn.execute(sql=uid)\n"},
            {"scope": ["src/a.py"], "sinks": [_sink("execute", positions=["sql"])],
             "safe_forms": ["literal"], "property": "The sql keyword is a literal."},
            unsafe={"src/a.py:2"},
        ),
        Case(
            "python: reached through an import alias",
            {"src/a.py": "from db import execute as run_it\n\ndef go(name):\n    run_it(name)\n"},
            {"scope": ["src/a.py"], "sinks": _PY_SINKS, "safe_forms": ["literal"],
             "property": "Every statement is a literal."},
            unsafe={"src/a.py:4"}, needs=(FEATURE_ALIASES,),
        ),
        Case(
            "python: reached through an assignment alias",
            {"src/a.py": "def go(conn, name):\n    runner = conn.execute\n    runner(name)\n"},
            {"scope": ["src/a.py"], "sinks": _PY_SINKS, "safe_forms": ["literal"],
             "property": "Every statement is a literal."},
            unsafe={"src/a.py:3"}, needs=(FEATURE_ALIASES,),
        ),
        Case(
            "python: a wrapper forwarding a parameter into a guarded position",
            {"src/a.py": "def query(conn, sql):\n    conn.execute(sql)\n\n"
                         "def go(conn, name):\n    query(conn, name)\n"},
            {"scope": ["src/a.py"], "sinks": _PY_SINKS, "safe_forms": ["literal"],
             "property": "Every statement is a literal.",
             "allowlist": [_excused("2", "execute")]},
            unsafe={"src/a.py:5"}, needs=(FEATURE_WRAPPERS,),
        ),
        Case(
            "python: a forwarded parameter no exception excuses fails where it is",
            {"src/a.py": "def query(conn, sql):\n    conn.execute(sql)\n\n"
                         "def go(conn):\n    query(conn, \"SELECT 1\")\n"},
            {"scope": ["src/a.py"], "sinks": _PY_SINKS, "safe_forms": ["literal"],
             "property": "Every statement is a literal."},
            unsafe={"src/a.py:2"},
        ),
        Case(
            "python: a wrapper two levels deep",
            {"src/a.py": "def query(conn, sql):\n    conn.execute(sql)\n\n"
                         "def outer(conn, sql):\n    query(conn, sql)\n\n"
                         "def go(conn, name):\n    outer(conn, name)\n"},
            {"scope": ["src/a.py"], "sinks": _PY_SINKS, "safe_forms": ["literal"],
             "property": "Every statement is a literal.",
             "allowlist": [_excused("2", "execute"), _excused("5", "query")]},
            unsafe={"src/a.py:8"}, needs=(FEATURE_WRAPPERS,),
        ),
        Case(
            "python: a name resolved by reflection",
            {"src/a.py": "def go(conn, name):\n    conn.execute(\"SELECT 1\")\n"
                         "    return getattr(conn, name)\n"},
            {"scope": ["src/a.py"], "sinks": _PY_SINKS, "safe_forms": ["literal"],
             "property": "Every statement is a literal."},
            unsafe={"src/a.py:3"}, needs=(FEATURE_ESCAPES,),
        ),
        Case(
            "python: a sink called on the result of another call",
            {"src/a.py": "def go(pool, name):\n    conn = pool\n    conn.execute(\"SELECT 1\")\n"
                         "    pool.get(name).execute(name)\n"},
            {"scope": ["src/a.py"], "sinks": _PY_SINKS, "safe_forms": ["literal"],
             "property": "Every statement is a literal."},
            unsafe={"src/a.py:4"},
        ),
        Case(
            "python: the sink's name put together from pieces of text",
            {"src/a.py": "def go(conn, name):\n    conn.execute(\"SELECT 1\")\n"
                         "    getattr(conn, \"exe\" + \"cute\")(name)\n"},
            {"scope": ["src/a.py"], "sinks": _PY_SINKS, "safe_forms": ["literal"],
             "property": "Every statement is a literal."},
            unsafe={"src/a.py:3"}, needs=(FEATURE_ESCAPES,),
        ),
        Case(
            "python: a name looked up among texts that are all written and none the sink's",
            {"src/a.py": "def go(conn):\n    conn.execute(\"SELECT 1\")\n"
                         "    for step in (\"commit\", \"close\"):\n        getattr(conn, step)()\n"},
            {"scope": ["src/a.py"], "sinks": _PY_SINKS, "safe_forms": ["literal"],
             "property": "Every statement is a literal."},
            expect="pass",
        ),
        Case(
            "python: a new name for the sink, used in another file",
            {"src/a.py": "from driver import execute as run\n\nexecute(\"SELECT 1\")\n",
             "src/b.py": "from a import run\n\ndef go(name):\n    run(name)\n"},
            {"scope": ["src/a.py", "src/b.py"], "sinks": _PY_SINKS, "safe_forms": ["literal"],
             "property": "Every statement is a literal."},
            unsafe={"src/b.py:4"}, needs=(FEATURE_ALIASES,),
        ),
        Case(
            "javascript: a sink called on the result of another call",
            {"src/a.js": "db.execute(\"SELECT 1\");\npool.get(n).execute(name);\n"},
            {"scope": ["src/a.js"], "sinks": _PY_SINKS, "safe_forms": ["literal"],
             "property": "Every statement is a literal."},
            unsafe={"src/a.js:2"}, language="javascript",
        ),
        Case(
            "javascript: a member called by a name the source does not show",
            {"src/a.js": "db.execute(\"SELECT 1\");\ndb[key](name);\n"},
            {"scope": ["src/a.js"], "sinks": _PY_SINKS, "safe_forms": ["literal"],
             "property": "Every statement is a literal."},
            unsafe={"src/a.js:2"}, needs=(FEATURE_ESCAPES,), language="javascript",
        ),
        Case(
            "python: the sink handed on as a value",
            {"src/a.py": "def go(conn):\n    conn.execute(\"SELECT 1\")\n    return conn.execute\n"},
            {"scope": ["src/a.py"], "sinks": _PY_SINKS, "safe_forms": ["literal"],
             "property": "Every statement is a literal."},
            unsafe={"src/a.py:3"}, needs=(FEATURE_ESCAPES,),
        ),
        Case(
            "python: a reviewed exception beside sites the run admits",
            {"src/a.py": "def go(conn, name):\n    conn.execute(name)\n\n"
                         "def fixed(conn):\n    conn.execute(\"SELECT 1\")\n"},
            {"scope": ["src/a.py"], "sinks": _PY_SINKS, "safe_forms": ["literal"],
             "property": "Every statement is a literal.",
             "allowlist": [{"file": "src/a.py", "site": "2", "callee": "execute",
                            "reason": "the caller passes a value from a closed enum",
                            "reviewed_by": "a.reviewer"}]},
            expect="pass",
        ),
        Case(
            "python: every flagged site is a reviewed exception",
            {"src/a.py": "def go(conn, name):\n    conn.execute(name)\n"},
            {"scope": ["src/a.py"], "sinks": _PY_SINKS, "safe_forms": ["literal"],
             "property": "Every statement is a literal.",
             "allowlist": [{"file": "src/a.py", "site": "2", "callee": "execute",
                            "reason": "the caller passes a value from a closed enum",
                            "reviewed_by": "a.reviewer"}]},
            refusal="establishes nothing over this scope",
        ),
        Case(
            "python: more exceptions than sites examined",
            {"src/a.py": "def go(conn, name):\n    conn.execute(name)\n"},
            {"scope": ["src/a.py"], "sinks": _PY_SINKS, "safe_forms": ["literal"],
             "property": "Every statement is a literal.",
             "allowlist": [{"file": "src/a.py", "site": "2", "callee": callee,
                            "reason": "reviewed once", "reviewed_by": "a.reviewer"}
                           for callee in ("execute", "conn.execute")]},
            refusal="cannot be longer than the sites in scope",
        ),
        Case(
            "python: an exception that matches no flagged site",
            {"src/a.py": "def go(conn):\n    conn.execute(\"SELECT 1\")\n"},
            {"scope": ["src/a.py"], "sinks": _PY_SINKS, "safe_forms": ["literal"],
             "property": "Every statement is a literal.",
             "allowlist": [{"file": "src/a.py", "site": "9", "callee": "execute",
                            "reason": "reviewed once", "reviewed_by": "a.reviewer"}]},
            refusal="matches no flagged site",
        ),
        Case(
            "python: a site whose arguments could not be read",
            {"src/a.py": "def go(conn):\n    conn.execute()\n"},
            {"scope": ["src/a.py"], "sinks": _PY_SINKS, "safe_forms": ["literal"],
             "property": "Every statement is a literal."},
            unsafe={"src/a.py:2"},
        ),
        Case(
            "scope: matches no file",
            {"src/a.py": "x = 1\n"},
            {"scope": ["nothing/**/*.py"], "sinks": _PY_SINKS, "safe_forms": ["literal"],
             "property": "Every statement is a literal."},
            refusal="scope matched no files",
        ),
        Case(
            "scope: a file whose extension names no language",
            {"src/a.py": "x = 1\n", "src/notes.txt": "nothing to parse\n"},
            {"scope": ["src"], "sinks": _PY_SINKS, "safe_forms": ["literal"],
             "property": "Every statement is a literal."},
            refusal="unclassifiable file in scope",
        ),
        Case(
            "scope: a file the parser rejects",
            {"src/a.py": "def go(conn:\n    conn.execute(\n"},
            {"scope": ["src/a.py"], "sinks": _PY_SINKS, "safe_forms": ["literal"],
             "property": "Every statement is a literal."},
            refusal="unparsed",
        ),
        Case(
            "scope: an entry that climbs out of the checkout",
            {"src/a.py": "x = 1\n"},
            {"scope": ["../elsewhere/*.py"], "sinks": _PY_SINKS, "safe_forms": ["literal"],
             "property": "Every statement is a literal."},
            refusal="scope refused",
        ),
        Case(
            "vacuity: a declared sink that does not occur",
            {"src/a.py": "def go(conn):\n    conn.commit()\n"},
            {"scope": ["src/a.py"], "sinks": _PY_SINKS, "safe_forms": ["literal"],
             "property": "Every statement is a literal."},
            refusal="do not occur in scope",
        ),
        Case(
            "typed_boundary: every value built through a declared constructor",
            {"src/a.py": "from safe import SafeSql\n\nQ = SafeSql.literal(\"SELECT 1\")\n\n"
                         "def go(conn):\n    conn.execute(Q)\n"
                         "    conn.execute(SafeSql.literal(\"SELECT 2\"))\n"},
            {"scope": ["src/a.py"], "sinks": _PY_SINKS, "boundary_type": "SafeSql",
             "constructors": ["SafeSql.literal"],
             "property": "The driver accepts only SafeSql."},
            mode=MODE_TYPED_BOUNDARY, expect="pass",
        ),
        Case(
            "typed_boundary: a value that is not a construction",
            {"src/a.py": "from safe import SafeSql\n\ndef go(conn, raw):\n    conn.execute(raw)\n"
                         "    conn.execute(SafeSql.literal(\"SELECT 1\"))\n"},
            {"scope": ["src/a.py"], "sinks": _PY_SINKS, "boundary_type": "SafeSql",
             "constructors": ["SafeSql.literal"],
             "property": "The driver accepts only SafeSql."},
            mode=MODE_TYPED_BOUNDARY, unsafe={"src/a.py:4"},
        ),
        Case(
            "typed_boundary: a construction from something that is not a literal",
            {"src/a.py": "from safe import SafeSql\n\ndef go(conn, raw):\n"
                         "    conn.execute(SafeSql.literal(raw))\n"},
            {"scope": ["src/a.py"], "sinks": _PY_SINKS, "boundary_type": "SafeSql",
             "constructors": ["SafeSql.literal"],
             "property": "The driver accepts only SafeSql."},
            mode=MODE_TYPED_BOUNDARY, unsafe={"src/a.py:4"},
        ),
        Case(
            "typed_boundary: a value built by an undeclared constructor",
            {"src/a.py": "from safe import SafeSql, Other\n\ndef go(conn):\n"
                         "    conn.execute(Other.make('SELECT 1'))\n"
                         "    conn.execute(SafeSql.literal('SELECT 2'))\n"},
            {"scope": ["src/a.py"], "sinks": _PY_SINKS, "boundary_type": "SafeSql",
             "constructors": ["SafeSql.literal"],
             "property": "The driver accepts only SafeSql."},
            mode=MODE_TYPED_BOUNDARY, unsafe={"src/a.py:4"},
        ),
        Case(
            "python: a wrapper the check cannot see, declared",
            {"src/a.py": "from helpers import query\n\ndef go(conn, name):\n    query(conn, name)\n"},
            {"scope": ["src/a.py"], "sinks": _PY_SINKS, "safe_forms": ["literal"],
             "wrappers": ["query"],
             "property": "Every statement is a literal."},
            unsafe={"src/a.py:4"},
        ),
        Case(
            "python: a constructor sink",
            {"src/a.py": "from db import Query\n\ndef go(name):\n    return Query(name)\n"},
            {"scope": ["src/a.py"], "sinks": [_sink("Query", kind="constructor", positions=[0])],
             "safe_forms": ["literal"], "property": "Every query is a literal."},
            unsafe={"src/a.py:4"},
        ),
    ]

    safe_sql = {"boundary_type": "SafeSql", "constructors": ["SafeSql.literal"],
                "property": "The driver accepts only SafeSql."}
    cases += [
        Case(
            "python: a parameter of the same name as a constant",
            {"src/a.py": "Q = \"SELECT 1\"\n\ndef go(conn, Q):\n    conn.execute(Q)\n"},
            {"scope": ["src/a.py"], "sinks": _PY_SINKS, "safe_forms": ["literal", "named_constant"],
             "property": "Every statement is a constant."},
            unsafe={"src/a.py:4"},
        ),
        Case(
            "python: a caught error of the same name as a constant",
            {"src/a.py": "Q = \"SELECT 1\"\n\ndef go(conn):\n    try:\n        conn.commit()\n"
                         "    except ValueError as Q:\n        conn.execute(Q)\n"},
            {"scope": ["src/a.py"], "sinks": _PY_SINKS, "safe_forms": ["literal", "named_constant"],
             "property": "Every statement is a constant."},
            unsafe={"src/a.py:7"},
        ),
        Case(
            "typed_boundary: a parameter of the same name as a construction",
            {"src/a.py": "def fixed(conn):\n    ok = SafeSql.literal(\"SELECT 1\")\n    conn.execute(ok)\n\n"
                         "def go(conn, ok):\n    conn.execute(ok)\n"},
            {"scope": ["src/a.py"], "sinks": _PY_SINKS, **safe_sql},
            mode=MODE_TYPED_BOUNDARY, unsafe={"src/a.py:6"},
        ),
        Case(
            "typed_boundary: a constructed value changed before it is passed",
            {"src/a.py": "def go(conn, raw):\n    ok = SafeSql.literal(\"SELECT 1\")\n    ok.text = raw\n"
                         "    conn.execute(ok)\n"},
            {"scope": ["src/a.py"], "sinks": _PY_SINKS, **safe_sql},
            mode=MODE_TYPED_BOUNDARY, unsafe={"src/a.py:4"},
        ),
        Case(
            "python: unpacked arguments before the guarded index",
            {"src/a.py": "def go(conn, rest):\n    conn.run(*rest, \"SELECT 1\")\n"},
            {"scope": ["src/a.py"], "sinks": [_sink("run", positions=[1])], "safe_forms": ["literal"],
             "property": "The statement is a literal."},
            unsafe={"src/a.py:2"},
        ),
        Case(
            "python: a guarded index filled by a keyword",
            {"src/a.py": "def go(conn, raw):\n    conn.execute(params=\"x\", sql=raw)\n"},
            {"scope": ["src/a.py"], "sinks": _PY_SINKS, "safe_forms": ["literal"],
             "property": "The statement is a literal."},
            unsafe={"src/a.py:2"},
        ),
        Case(
            "python: a guarded keyword passed by its place",
            {"src/a.py": "def go(conn, raw):\n    conn.execute(raw, mode=\"r\")\n"},
            {"scope": ["src/a.py"], "sinks": [_sink("execute", positions=["sql", "mode"])],
             "safe_forms": ["literal"], "property": "The statement is a literal."},
            unsafe={"src/a.py:2"},
        ),
        Case(
            "javascript: a parameter of the same name as a constant",
            {"src/a.js": "const Q = \"SELECT 1\";\nfunction go(db, Q) {\n  db.query(Q);\n}\n"},
            {"scope": ["src/a.js"], "sinks": [_sink("query", positions=[0])],
             "safe_forms": ["literal", "named_constant"], "property": "Every statement is a constant."},
            unsafe={"src/a.js:3"}, language="javascript",
        ),
        Case(
            "javascript: unpacked arguments before the guarded index",
            {"src/a.js": "function go(db, rest) {\n  db.query(...rest, \"SELECT 1\");\n}\n"},
            {"scope": ["src/a.js"], "sinks": [_sink("query", positions=[1])],
             "safe_forms": ["literal"], "property": "The statement is a literal."},
            unsafe={"src/a.js:2"}, language="javascript",
        ),
        Case(
            "go: a parameter of the same name as a constant",
            {"src/a.go": "package a\n\nconst Q = \"SELECT 1\"\n\nfunc Run(db *DB, Q string) {\n\tdb.Query(Q)\n}\n"},
            {"scope": ["src/a.go"], "sinks": [_sink("Query", positions=[0])],
             "safe_forms": ["literal", "named_constant"], "property": "Every statement is a constant."},
            unsafe={"src/a.go:6"}, language="go",
        ),
    ]

    cases += [
        Case(
            "javascript: a template literal with a substitution",
            {"src/a.js": "function go(db, name) {\n  db.query(`SELECT ${name}`);\n}\n"},
            {"scope": ["src/a.js"], "sinks": [_sink("query", positions=[0])],
             "safe_forms": ["literal", "literal_concat"],
             "property": "No statement is built from data."},
            unsafe={"src/a.js:2"}, language="javascript",
        ),
        Case(
            "javascript: a literal template",
            {"src/a.js": "function go(db) {\n  db.query(`SELECT 1`);\n}\n"},
            {"scope": ["src/a.js"], "sinks": [_sink("query", positions=[0])],
             "safe_forms": ["literal", "literal_concat"],
             "property": "No statement is built from data."},
            expect="pass", language="javascript",
        ),
        Case(
            "javascript: a runtime value inside an array at a guarded position",
            {"src/a.js": "function go(db, uid) {\n  db.query(\"SELECT ?\", [uid]);\n}\n"},
            {"scope": ["src/a.js"], "sinks": [_sink("query")],
             "safe_forms": ["literal", "parameter_binding"],
             "property": "Data is bound, never interpolated."},
            over_approximated="name the statement position in 'positions'",
            language="javascript",
        ),
        Case(
            "javascript: an array holding a statement built from a parameter",
            {"src/a.js": "function go(runner, user) {\n"
                         "  runner.spawn([\"sh\", \"-c\", \"rm -rf \" + user]);\n}\n"},
            {"scope": ["src/a.js"], "sinks": [_sink("spawn")],
             "safe_forms": ["literal", "parameter_binding"],
             "property": "No command is built from data."},
            unsafe={"src/a.js:2"}, language="javascript",
        ),
        Case(
            "javascript: an array of literals at a guarded position",
            {"src/a.js": "function go(runner) {\n  runner.spawn([\"ls\", \"-l\"]);\n}\n"},
            {"scope": ["src/a.js"], "sinks": [_sink("spawn")],
             "safe_forms": ["literal", "parameter_binding"],
             "property": "Only fixed arguments are spawned."},
            expect="pass", language="javascript",
        ),
        Case(
            "javascript: a statement fragment beside a literal statement",
            {"src/a.js": "function go(db, tail) {\n  db.query(\"SELECT 1\", \"UNION \" + tail);\n}\n"},
            {"scope": ["src/a.js"], "sinks": [_sink("query")],
             "safe_forms": ["literal", "parameter_binding"],
             "property": "Data is bound, never interpolated."},
            unsafe={"src/a.js:2"}, language="javascript",
        ),
    ]

    cases += [
        Case(
            "rust: a macro sink",
            {"src/a.rs": "fn go(name: &str) {\n    query!(name);\n}\n"},
            {"scope": ["src/a.rs"], "sinks": [_sink("query", kind="macro", positions=[0])],
             "safe_forms": ["literal"], "property": "Every statement is a literal."},
            unsafe={"src/a.rs:2"}, language="rust",
        ),
    ]

    cases += [
        Case(
            "go: a constant at the guarded position",
            {"src/a.go": "package a\n\nconst Q = \"SELECT 1\"\n\n"
                         "func Run(db *DB) {\n\tdb.Query(Q)\n}\n"},
            {"scope": ["src/a.go"], "sinks": [_sink("Query", positions=[0])],
             "safe_forms": ["literal", "named_constant"],
             "property": "Every statement is a constant."},
            expect="pass", language="go",
        ),
        Case(
            "go: a parameter at the guarded position",
            {"src/a.go": "package a\n\nfunc Run(db *DB, name string) {\n\tdb.Query(name)\n}\n"},
            {"scope": ["src/a.go"], "sinks": [_sink("Query", positions=[0])],
             "safe_forms": ["literal", "named_constant"],
             "property": "Every statement is a constant."},
            unsafe={"src/a.go:4"}, language="go",
        ),
    ]

    cases += [
        # Every value written here is a literal, and none is judged: the
        # refusal is of the question, not of the program.
        Case(
            "a sink that is stored into",
            {"src/a.py": "def go(page):\n    page.html = \"\"\n"},
            {"scope": ["src/a.py"], "sinks": [_sink("html", kind="assign")],
             "safe_forms": ["literal"], "property": "The page shows only fixed text."},
            refusal="a place that is stored into cannot be judged",
        ),
        Case(
            "a sink that is placed rather than called",
            {"src/a.py": "def go(page):\n    page.show(\"\")\n"},
            {"scope": ["src/a.py"], "sinks": [_sink("aes_core", kind="instantiate")],
             "safe_forms": ["literal"], "property": "The key port is tied to a constant."},
            refusal="a module placed in a design cannot be judged",
        ),
        *(Case(
            f"a call beside the hardware description {name}",
            {"src/a.py": "def go(conn):\n    conn.execute(\"SELECT 1\")\n", name: text},
            {"scope": ["src/a.py", name], "sinks": _PY_SINKS, "safe_forms": ["literal"],
             "property": "Every statement is a literal."},
            refusal="the scope holds software and a hardware description",
        ) for name, text in (
            ("rtl/a.v", "module m;\nendmodule\n"),
            ("rtl/a.sv", "module m;\nendmodule\n"),
            ("rtl/a.vhd", "entity m is\nend entity;\n"))),
    ]

    # A compiler reads another call in each of these than the text shows, so
    # the text is not judged at all.
    cases += [
        Case(
            f"a file its compiler reads otherwise: {how}",
            {name: text}, {"scope": [name], "sinks": _PY_SINKS, "safe_forms": ["literal"],
                           "property": "Every statement is a literal."},
            refusal=why, language=language,
        ) for how, name, language, why, text in (
            ("another encoding", "src/a.py", "python", "it names its own encoding",
             "# coding: utf-7\ndef go(c, x):\n    c.execute(\"a\")\n    # +AAoAIAAgACAAIA-c.execute(x)\n"),
            ("a line ended by a character's number", "src/a.java", "java", "a character is written by its number",
             "class A { void go(C c, String x) { c.execute(\"a\");\n// n \\u000a c.execute(x);\n} }\n"),
            ("a name with a character that is left out", "src/a.js", "javascript", "compilers leave out",
             "function go(c, x) { c.execute(\"a\"); c.exe\u200dcute(x); }\n"),
            ("a name joined from two lines", "src/a.c", "c", "may join two halves of a name",
             "void go(char *x) { execute(\"a\");\nexe\\\ncute(x);\n}\n"),
            ("a quote that takes in the start of a comment", "src/a.c", "c", "can be read two ways",
             "#define A \"a/*\"\nvoid f(char *x) { execute(x); }\n/* */\nvoid go(void) { execute(\"a\"); }\n"),
            ("code in the hole of a text", "src/a.kt", "kotlin", "takes for letters",
             "fun go(c: C, x: String) {\n    c.execute(\"a\")\n    val b = \"\"\"\\${c.execute(x)}\"\"\"\n}\n"),
            ("one pattern read into the next", "src/a.swift", "swift", "can be read two ways",
             "func go(c: C, x: String) {\n    c.execute(\"a\")\n    let a = #/\"/#; c.execute(x); let b = #/\"/#\n}\n"),
            ("a comment in lines a condition leaves out", "src/a.cs", "csharp", "a condition stands inside",
             "class A { void Go(C c, string x) { c.execute(\"a\");\n#if false\n/*\n#endif\nc.execute(x);\n#if false\n*/\n"
             "#endif\n} }\n"),
            ("a mark some settings read", "src/a.php", "php", "only some settings of PHP",
             "<?php $c->execute(\"a\"); ?>\n<? /* ?>\n<?php $c->execute($x); /* */ ?>\n"),
            ("code in a comment", "src/a.go", "go", "it imports C",
             "package a\n/*\nvoid g(char *x) { execute(x); }\n*/\nimport \"C\"\nfunc f(c C, x string) { c.execute(\"a\"); C.g(x) }\n"),
            ("text that a variable makes a sum", "src/a.rb", "ruby", "only where the name is no variable",
             "def go(c, x)\n  c.execute(\"a\")\n  x <<A\n  c.execute(x)\nA\nend\n"),
        )
    ]

    cases += [
        Case("cpp: a call that is a declaration where another file says so", {"src/a.cpp":
             "void go(char *x) {\n    execute(\"a\");\n    ready && execute(x);\n    ready * execute(x);\n}\n"},
             {"scope": ["src/a.cpp"], "sinks": _PY_SINKS, "safe_forms": ["literal"],
              "property": "Every statement is a literal."},
             unsafe=frozenset({"src/a.cpp:3", "src/a.cpp:4"}), language="cpp"),
    ]

    # In a hardware description a sink is a signal or a port, and every value
    # it is given is judged. The unsafe lines are written from the language's
    # own rules for what drives a name.
    def signal(label, files, *, sinks=("key",), **expected):
        return Case(label, files, {
            "scope": sorted(files), "sinks": [_sink(s, kind="assign") for s in sinks],
            "safe_forms": ["literal", "named_constant", "literal_concat"],
            "property": "The signal holds only fixed values."}, **expected)

    fixed = "module other;\n  logic key;\n  assign key = 1'b0;\nendmodule\n"
    cases += [
        signal("systemverilog: fixed values, a constant and a read",
               {"rtl/a.sv": "module m(input clk, output logic q);\n  localparam K = 1'b1;\n  logic key;\n"
                            "  always_ff @(posedge clk) if (q) key <= K; else key <= 1'b0;\n  assign q = key;\nendmodule\n"},
               expect="pass", language="systemverilog"),
        *(signal(f"systemverilog: a signal given another value by {how}",
                 {"rtl/a.sv": f"module m(input x);\n  logic key, b;\n  {line}\nendmodule\n", "rtl/z.sv": fixed,
                  "rtl/s.sv": "module drives(input i, output o);\n  assign o = i;\nendmodule\n"},
                 unsafe={"rtl/a.sv:3"}, language="systemverilog")
          for how, line in (("an assignment", "assign key = x;"), ("a part of it", "assign {b, key} = {x, x};"),
                            ("a force", "initial force key = x;"), ("a gate", "buf g(key, x);"),
                            ("a port", "drives u(.o(key), .i(x));"), ("a port by position", "drives u(x, key);"),
                            ("a system call", "initial $deposit(key, x);"),
                            ("what no file holds", "vendor u(.a(key));"))),
        signal("systemverilog: an input given another value where its module is placed",
               {"rtl/a.sv": "module m(input x);\n  core u(.key(x));\n  core v(.key(1'b0));\nendmodule\n",
                "rtl/c.sv": "module core(input key);\nendmodule\n"},
               unsafe={"rtl/a.sv:2"}, language="systemverilog"),
        signal("systemverilog: one definition of a macro is not fixed",
               {"rtl/a.sv": "`ifdef FAST\n`define V x\n`else\n`define V 1'b0\n`endif\nmodule m(input x);\n  logic key;\n"
                            "  assign key = `V;\nendmodule\n"},
               unsafe={"rtl/a.sv:8"}, language="systemverilog"),
        signal("systemverilog: a condition that takes part of a statement",
               {"rtl/a.sv": "module m(input x);\n  logic key, b;\n  always_comb begin\n`ifdef FAST\n    b =\n`endif\n"
                            "    key <= x;\n  end\nendmodule\n", "rtl/z.sv": fixed},
               refusal="decides on part of a statement", language="systemverilog"),
        signal("systemverilog: a macro no file defines",
               {"rtl/a.sv": "module m;\n  logic key;\n  assign key = `V;\nendmodule\n"},
               refusal="is defined in no file of the scope", language="systemverilog"),
        signal("vhdl: a quote after a name, then what looks like a comment",
               {"rtl/a.vhd": "entity m is port(x : in bit); end m;\narchitecture r of m is\n  signal key : bit;\n"
                             "  signal s : string(1 to 3);\nbegin\n  s <= character'('\"') & \"/*\"; key <= x; s <= \"*/\";\n"
                             "end r;\n",
                "rtl/z.vhd": "entity z is end z;\narchitecture r of z is\n  signal key : bit;\nbegin\n  key <= '0';\nend r;\n"},
               unsafe={"rtl/a.vhd:6"}, language="vhdl"),
        signal("vhdl: a character two readings of the file would take for one",
               {"rtl/a.vhd": "entity m is port(c : in character); end m;\narchitecture r of m is\n  signal key : bit;\n"
                             "begin\n  key <= '1' when c = '\u00e9' else '0';\nend r;\n"},
               refusal="stands outside the comments", language="vhdl"),
        signal("systemverilog: what another declared signal holds",
               {"rtl/a.sv": "module m(input x);\n  logic key, held;\n  assign key = held;\n  assign held = 1'b0;\nendmodule\n"},
               sinks=("key", "held"), expect="pass", language="systemverilog"),
        signal("systemverilog: another declared signal given another value",
               {"rtl/a.sv": "module m(input x);\n  logic key, held;\n  assign key = held;\n  assign held = x;\nendmodule\n"},
               sinks=("key", "held"), unsafe={"rtl/a.sv:4"}, language="systemverilog"),
        signal("vhdl: fixed values and a read",
               {"rtl/a.vhd": "entity m is port(x : in bit); end m;\narchitecture r of m is\n  signal key, b : bit;\nbegin\n"
                             "  key <= '1' when x = '1' else '0';\n  b <= key;\nend r;\n"},
               expect="pass", language="vhdl"),
        *(signal(f"vhdl: a signal given another value by {how}",
                 {"rtl/a.vhd": f"entity m is port(x : in bit); end m;\narchitecture r of m is\n  signal key, b : bit;\n"
                               f"begin\n  {line}\nend r;\n",
                  "rtl/z.vhd": "entity z is end z;\narchitecture r of z is\n  signal key : bit;\nbegin\n  key <= '0';\nend r;\n"},
                 unsafe={"rtl/a.vhd:5"}, language="vhdl")
          for how, line in (("an assignment", "key <= x;"), ("a procedure", "p(key);"),
                            ("an entity no file holds", "u: entity work.v port map (a => key);"))),
    ]
    return cases


# ---------------------------------------------------------------------------
# Running one case
# ---------------------------------------------------------------------------

def _materialise(files: dict) -> Path:
    root = Path(tempfile.mkdtemp())
    for rel, content in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    return root


def _at_lines(root: Path, params: dict, mode: str) -> dict:
    """The params with each exception, which a case writes by the line of its
    call, naming the call the way the engine reads one. A line that holds no
    such call names nothing."""
    entries = params.get("allowlist")
    if not entries:
        return params
    looked = {**params, "sinks": [*params["sinks"], *(_sink(e["callee"]) for e in entries)], "allowlist": []}
    found = [s for f in SinkEngine(root, _engine_params(looked, mode)[0]).run().files
             for s in (*f.sites, *f.escapes, *f.constructions)]
    return {**params, "allowlist": [{**e, "site": next(
        (s.site for s in found if s.file == e["file"] and s.line == int(e["site"])
         and e["callee"] in (s.callee, s.path)), "0" * 64 + "@1.0-1.1")} for e in entries]}


def _run(case: Case, features: frozenset):
    root = _materialise(case.files)
    try:
        spec, problem = _engine_params(_at_lines(root, case.params, case.mode), case.mode)
        if spec is None:
            return None, problem
        report = SinkEngine(root, spec, features=features).run()
        return report, ""
    finally:
        shutil.rmtree(root, ignore_errors=True)


def check_cases(cases: List[Case]) -> Tuple[int, List[str]]:
    violations: List[str] = []
    checked = 0
    for case in cases:
        report, problem = _run(case, frozenset())
        checked += 1
        if report is None:
            if not case.refusal or case.refusal not in problem or case.expect == "pass":
                violations.append(f"S0 {case.label}: params refused ({problem})")
            continue
        flagged = flagged_sites(report)
        missed = sorted(case.unsafe - flagged)
        if missed:
            violations.append(f"S1 {case.label}: unsafe site(s) not flagged: {missed}")
        checked += 1
        if report.passed != (case.expect == "pass"):
            violations.append(
                f"S2 {case.label}: expected {case.expect.upper()}, got "
                f"{'PASS' if report.passed else 'FAIL'} ({report.details.splitlines()[0]})")
        if case.refusal:
            checked += 1
            if case.refusal not in report.details:
                violations.append(
                    f"S3 {case.label}: refusal does not state {case.refusal!r} "
                    f"({report.details.splitlines()[0]})")
        if case.over_approximated:
            checked += 3
            if case.unsafe:
                violations.append(
                    f"S4 {case.label}: declared an over-approximation but carries ground truth "
                    f"{sorted(case.unsafe)}; a program with an unsafe site is covered by S1")
            if report.passed:
                violations.append(
                    f"S4 {case.label}: passed a program whose safety rests on what the callee "
                    f"does with the value; the decision has moved off the value")
            if case.over_approximated not in report.details:
                violations.append(
                    f"S4 {case.label}: the report does not say {case.over_approximated!r} "
                    f"({report.details.splitlines()[0]})")
    return checked, violations


def check_self_validation(cases: List[Case]) -> Tuple[int, List[str]]:
    """Each enumeration feature, switched off, must lose a site S1 requires."""
    violations: List[str] = []
    checked = 0
    features = (FEATURE_ALIASES, FEATURE_WRAPPERS, FEATURE_ESCAPES)
    caught: dict = {f: 0 for f in features}
    for feature in features:
        for case in cases:
            if feature not in case.needs:
                continue
            checked += 1
            report, _problem = _run(case, frozenset({feature}))
            if report is None:
                continue
            if case.unsafe - flagged_sites(report):
                caught[feature] += 1
            else:
                violations.append(
                    f"R {case.label}: still flags every unsafe site with {feature!r} "
                    f"disabled, so the case does not exercise it")
    for feature in features:
        checked += 1
        if not caught[feature]:
            violations.append(
                f"R {feature!r}: no case loses a site when it is disabled; the "
                f"feature is not covered by any program in the grammar")
    return checked, violations


def main() -> int:
    print("=" * 70)
    print("SOUND WITNESS ENGINE")
    print("=" * 70)
    cases = _cases()
    languages = sorted({c.language or "python" for c in cases})
    print(f"\nPrograms: {len(cases)} across {', '.join(languages)}")

    all_pass = True
    count, violations = check_cases(cases)
    print(f"S1-S4 superset, verdict, refusal, over-approximation ({count} checks): ", end="")
    if violations:
        all_pass = False
        print(f"FAILED ({len(violations)})")
        for v in violations:
            print(f"  {v}")
    else:
        print("VERIFIED")

    count, violations = check_self_validation(cases)
    caught = count - len(violations)
    print(f"Regression self-validation ({count} checks): ", end="")
    if violations:
        all_pass = False
        print(f"FAILED ({len(violations)})")
        for v in violations:
            print(f"  {v}")
    else:
        print(f"{caught}/{count} caught")

    print(f"\n{'=' * 70}")
    if not all_pass:
        print("SOUND WITNESS PROPERTIES: FAILED")
        return 1
    print("ALL SOUND WITNESS PROPERTIES VERIFIED")
    print(f"{'=' * 70}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
