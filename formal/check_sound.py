"""Formal verification of the sound-witness engine: the flagged set is a
superset of what is unsafe.

The engine behind ``sink_default_deny`` and ``typed_boundary`` reports one
thing: over a declared scope, every site where a value reaches a declared
sink takes a form the declaration admits. That claim is only worth
something in one direction -- the flagged set must CONTAIN every unsafe
site. A false alarm costs a reviewer an allowlist entry; a missed site
makes the witness a lie.

This checker states that direction over a grammar of small programs, one
per construct the engine must see through, in Python (its own parser), a
tree-sitter language and a hardware description language. The grammar is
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
      pass through an unreadable scope, a vacuous sink list, or a stale
      allowlist entry)
  S4  a program that is safe only by a fact about the callee -- what it
      does with a value it accepts -- is refused, and the report says
      what to declare instead. These programs are named here so the
      conservatism is a stated property: a build that starts passing one
      of them has moved the decision from the value to the position, and
      this checker fails.

and then self-validates: each of the engine's eight enumeration features
(alias tracking, wrapper discovery, escape hatches, stores to a named
target and, for a sink that names its library, rebindings, names taken
from other files, places the object is handed on, and names computed when
the program runs) is switched off in turn, and the harness FAILS unless the
mutant loses a site S1 requires. A property no mutant can break is a property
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

from mipiti_verify.verifiers.library_trace import (  # noqa: E402
    FEATURE_COMPUTED,
    FEATURE_EXPORTS,
    FEATURE_PLACES,
    FEATURE_REBINDINGS,
)
from mipiti_verify.verifiers.sound import (  # noqa: E402
    FEATURE_ALIASES,
    FEATURE_ASSIGN_SINKS,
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
        Case(
            "systemverilog: a port of the same name as another module's constant",
            {"rtl/a.sv": "module a;\n  localparam KEY = 8'h00;\nendmodule\n"
                         "module b (input logic clk, input logic [7:0] KEY);\n  logic [7:0] cfg_reg;\n"
                         "  always_ff @(posedge clk) begin\n    cfg_reg <= KEY;\n  end\nendmodule\n"},
            {"scope": ["rtl/a.sv"], "sinks": [_sink("cfg_reg", kind="assign")],
             "safe_forms": ["literal", "named_constant"],
             "property": "The configuration register takes only constants."},
            unsafe={"rtl/a.sv:7"}, language="systemverilog",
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
        Case(
            "systemverilog: a store to a named target from a literal",
            {"rtl/a.sv": "module m (input logic clk);\n  logic [7:0] cfg_reg;\n"
                         "  always_ff @(posedge clk) begin\n    cfg_reg <= 8'h00;\n"
                         "  end\nendmodule\n"},
            {"scope": ["rtl/a.sv"], "sinks": [_sink("cfg_reg", kind="assign")],
             "safe_forms": ["literal", "named_constant"],
             "property": "The configuration register takes only constants."},
            expect="pass", language="systemverilog",
        ),
        Case(
            "systemverilog: a store to a named target from a signal",
            {"rtl/a.sv": "module m (input logic clk, input logic [7:0] key_in);\n"
                         "  logic [7:0] cfg_reg;\n"
                         "  always_ff @(posedge clk) begin\n    cfg_reg <= key_in;\n"
                         "  end\nendmodule\n"},
            {"scope": ["rtl/a.sv"], "sinks": [_sink("cfg_reg", kind="assign")],
             "safe_forms": ["literal", "named_constant"],
             "property": "The configuration register takes only constants."},
            unsafe={"rtl/a.sv:4"}, needs=(FEATURE_ASSIGN_SINKS,), language="systemverilog",
        ),
        Case(
            "systemverilog: an instantiation port driven by a signal",
            {"rtl/a.sv": "module m (input logic clk, input logic [7:0] key_in);\n"
                         "  aes_core u_aes (.clk(clk), .key_in(key_in));\n"
                         "endmodule\n"},
            {"scope": ["rtl/a.sv"], "sinks": [_sink("aes_core", kind="instantiate",
                                                    positions=["key_in"])],
             "safe_forms": ["literal", "named_constant"],
             "property": "The key port is tied to a constant."},
            unsafe={"rtl/a.sv:2"}, language="systemverilog",
        ),
    ]

    cases += [
        Case(
            "vhdl: a signal assignment from a declared constant",
            {"rtl/a.vhd": "library ieee;\nuse ieee.std_logic_1164.all;\n\n"
                          "entity guard is\n  port (clk : in std_logic);\nend entity;\n\n"
                          "architecture rtl of guard is\n"
                          "  constant DEFAULT : std_logic_vector(7 downto 0) := \"00000000\";\n"
                          "  signal cfg_reg : std_logic_vector(7 downto 0);\n"
                          "begin\n  cfg_reg <= DEFAULT;\nend architecture;\n"},
            {"scope": ["rtl/a.vhd"], "sinks": [_sink("cfg_reg", kind="assign")],
             "safe_forms": ["literal", "named_constant"],
             "property": "The configuration register takes only constants."},
            expect="pass", language="vhdl",
        ),
    ]

    # A sink that names its library: only calls on what the library gave.
    safe = ("from siglib import Verifier\ndef check(raw, config):\n"
            "    cert = config.pinned()\n    return Verifier().verify(raw, cert=cert)\n")
    params = {"scope": ["src"], "sinks": [_sink("verify", library="siglib", access=["Verifier"],
                                                no_access=["BadSignature"], positions=["cert"])],
              "boundary_type": "Pinned", "constructors": ["pinned"],
              "property": "Signatures are checked against the pinned certificate."}

    by_index = {**params, "sinks": [{**params["sinks"][0], "positions": [1]}]}

    def library(label, files, params=params, **kw):
        return Case(f"python, by library: {label}", {"src/safe.py": safe, **files}, params,
                    mode=MODE_TYPED_BOUNDARY, **kw)

    cases += [
        library("the pinned certificate, beside another object's method of the same name",
                {"src/b.py": "def f(password):\n    hasher.verify(password)\n    return hasher.verify\n"},
                expect="pass"),
        library("another certificate", {"src/b.py": "import siglib as s\ndef f(raw, c):\n"
                                                    "    return s.Verifier().verify(raw, cert=c)\n"},
                unsafe={"src/b.py:3"}),
        library("the object kept under another name",
                {"src/b.py": "from siglib import Verifier\nV = Verifier\ndef f(raw, c):\n"
                             "    v = V()\n    return v.verify(raw, cert=c)\n"},
                unsafe={"src/b.py:5"}, needs=(FEATURE_REBINDINGS,)),
        library("taken from another file of the scope under another name",
                {"src/a.py": "from siglib import Verifier as Checker\n",
                 "src/b.py": "from .a import Checker\ndef f(raw, c):\n    return Checker().verify(raw, cert=c)\n"},
                unsafe={"src/b.py:3"}, needs=(FEATURE_EXPORTS,)),
        library("handed to code the run does not follow",
                {"src/b.py": "from siglib import Verifier\ndef f():\n    return Verifier()\n"},
                unsafe={"src/b.py:3"}, needs=(FEATURE_PLACES,)),
        library("imported by a name computed when it runs",
                {"src/b.py": "import importlib\ndef f(raw, c, name, kind):\n"
                             "    return getattr(importlib.import_module(name), kind)().verify(raw, cert=c)\n"},
                unsafe={"src/b.py:3"}, needs=(FEATURE_COMPUTED,)),
        library("a name of the library the declaration leaves out",
                {"src/b.py": "import siglib\ndef f(raw, c):\n    return siglib.quick(raw, c)\n"},
                unsafe={"src/b.py:3"}),
        library("called on its class, the object first, so a declared index is one place further",
                {"src/b.py": "from siglib import Verifier\ndef f(one, c, config):\n"
                             "    pin = config.pinned()\n    return Verifier.verify(one, pin, c)\n"},
                params=by_index, unsafe={"src/b.py:4"}),
        library("a file outside the scope that uses it, imported by the scope",
                {"src/b.py": "import lib.help\n", "lib/help.py": "import siglib\n"},
                refusal="add it to the scope"),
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


def _run(case: Case, features: frozenset):
    root = _materialise(case.files)
    try:
        spec, problem = _engine_params(case.params, case.mode)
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
    features = (FEATURE_ALIASES, FEATURE_WRAPPERS, FEATURE_ESCAPES, FEATURE_ASSIGN_SINKS,
                FEATURE_REBINDINGS, FEATURE_EXPORTS, FEATURE_PLACES, FEATURE_COMPUTED)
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
