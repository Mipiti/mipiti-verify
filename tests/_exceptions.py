"""Reviewed exceptions written by the line their call stands on.

A test reads better naming a line; the entry a check takes names the code
around the call. ``at_lines`` turns the first into the second.
"""

from __future__ import annotations

from pathlib import Path

from mipiti_verify.verifiers.sound import MODE_DEFAULT_DENY, run_engine

#: The name of a site no code has.
NOWHERE = "0" * 64 + "@1.0-1.1"


def at_lines(root: Path, params: dict, mode: str = MODE_DEFAULT_DENY) -> dict:
    """``params`` with each exception's ``site`` given as the line of a call
    replaced by the name of that call, or by one no code has where the line
    holds no such call. Every callee is looked for as a sink of its own, so a
    call the check reaches only through others is found too."""
    entries = params.get("allowlist") or []
    found = [s for f in run_engine(
        {**params, "sinks": [*params["sinks"], *({"callee": e["callee"]} for e in entries)], "allowlist": []},
        root, mode).files for s in (*f.sites, *f.escapes, *f.constructions)]
    return {**params, "allowlist": [{**e, "site": next(
        (s.site for s in found if s.file == e["file"] and s.line == int(e["site"])
         and e["callee"] in (s.callee, s.path)), NOWHERE)} for e in entries]}
