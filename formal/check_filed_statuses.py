"""What an audit takes from the statuses a package files is FiledStatuses.tla.

``FiledStatusesProofs.tla`` proves the module's properties; this checker ties
the shipped code to the module.

- **The audit** (``evidence_ties.standing``): every state of ``SpecAny`` at
  the constants of ``FiledStatuses_any.cfg``, its count equal to TLC's. States
  that differ only in what the package does not hold are one package. Each
  package is built with its statements packed as a run packs them, and what
  the code finds contradicted, not shown and passing must be the module's
  ``Contradicted``, ``NotShown`` and ``Passes``.
- **The run** (``Runner.run``): every run the module lets the shipped code
  make (``Shipped``), with real path keys, the check's evidence held under the
  same key, another one or none. The rows it submits must carry the module's
  result, fingerprint and ``restates`` for each tier, and one time, read
  before anything was asked for.

Then regressions of the code, each of which must be caught.

Run from the repository root: ``python formal/check_filed_statuses.py``.
"""

from __future__ import annotations

import base64
import contextlib
import gzip
import itertools
import json
import sys
from collections import Counter
from dataclasses import replace
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from mipiti_verify import evidence_ties as E  # noqa: E402
from mipiti_verify import runner as N  # noqa: E402
from mipiti_verify.code_refs import PathKey, PathKeys  # noqa: E402

#: TLC's distinct states of FiledStatuses_any.cfg.
STATES = 5_683_456
RUNS, TIERS = (1, 2), (1, 2)
FILED, OTHER, NONE = "filed", "other", "none"
PRINTS = ("a1", "a2", "b1")
ANY_PRINT = (*PRINTS, NONE)
RESULTS = ("none", "pass", "fail", "not_run")
STATUSES = ("pass", "fail", "pending", "unfiled")
NO_RUN = 0


# --- the module, transcribed -----------------------------------------------------------

def same(p, q) -> bool:
    return p != NONE and q != NONE and (p == q or {p, q} == {"a1", "a2"})


def made_space(checks=(FILED, OTHER)):
    """``(one, two, found, was, check)``: ``Honest`` and ``Told``."""
    for one, two, found, was, check in itertools.product(
            RESULTS, RESULTS, ANY_PRINT, ANY_PRINT, checks):
        honest = was == NONE or same(found, was)
        told = ((was == NONE or was != found)
                and (not {one, two} <= {"none", "not_run"} or found == NONE)
                and (check == FILED or found == NONE))
        if honest and told:
            yield one, two, found, was, check


def claims_space():
    """``(status, named)`` of the two tiers."""
    one = [(s, n) for s in STATUSES for n in ((NO_RUN, *RUNS) if s in ("pass", "fail")
                                              else (NO_RUN,))]
    for (s1, n1), (s2, n2) in itertools.product(one, one):
        yield (s1, s2), (n1, n2)


def said_by(view):
    """``{(run, tier): (result, found, was, check)}`` of a package's rows."""
    return {(r, t): row for r, t, *row in view}


def held(rows, named, t) -> bool:
    return named[t - 1] != NO_RUN and (named[t - 1], t) in rows


def contradicted(rows, status, named, t) -> bool:
    if status[t - 1] not in ("pass", "fail") or not held(rows, named, t):
        return False
    own = (named[t - 1], t)
    if rows[own][0] != status[t - 1]:
        return True
    since = named[0] if status[0] in ("pass", "fail") and held(rows, named, 1) else named[t - 1]
    return any(
        (q[1] == t and row[0] in {"pass", "fail"} - {status[t - 1]} and q[0] >= named[t - 1])
        or (row[0] == "not_run" and q[0] >= since)
        for q, row in rows.items() if q != own)


def not_shown(rows, status, named, t) -> bool:
    if status[t - 1] != "pass":
        return status[t - 1] == "unfiled"
    if not held(rows, named, t):
        return True
    _result, judged, _was, check = rows[(named[t - 1], t)]
    if check != FILED:
        return True
    if t == 1 or status[0] == "fail":
        return False
    if status[0] == "pending":
        return judged != NONE
    if status[0] != "pass" or not held(rows, named, 1):
        return True
    _result, found, was, _check = rows[(named[0], 1)]
    return not (judged == found or (was != NONE and judged == was))


# --- the audit -------------------------------------------------------------------------

def when(run: int) -> str:
    return f"2026-05-{run:02d}T00:00:00+00:00"


CHECK = {"id": "x", "type": "function_exists", "description": "It is there.",
         "params": {"file": "app.py", "name": "f"}}
CHECKS = {FILED: CHECK, OTHER: {**CHECK, "params": {"file": "app.py", "name": "g"}}}


@lru_cache(maxsize=None)
def statement(run, tier, result, found, was, check) -> dict:
    """One tier's submission as its run signs it."""
    row = {"assertion_id": "x", "tier": tier, "result": result, "signed_at": when(run)}
    if result == "not_run":
        row.update(result="skipped", not_run="not_approved")
    if found != NONE:
        row["evidence_hash"] = found
    if was != NONE and tier == 1:
        row["restates"] = was
    packed = gzip.compress(json.dumps(
        {"assertions": [CHECKS[check]], "results": [row]}).encode())
    return {"model_id": "m1", "encoding": "gzip+base64",
            "compressed_payload": base64.b64encode(packed).decode()}


@lru_cache(maxsize=None)
def package(status, named) -> dict:
    filed = dict(CHECK)
    for t in TIERS:
        if status[t - 1] != "unfiled":
            filed.update({f"tier{t}_status": status[t - 1],
                          f"tier{t}_run_id": f"r{named[t - 1]}" if named[t - 1] else ""})
    return {"model": {"id": "m1"},
            "controls": [{"id": "C1", "description": "d", "assertions": [filed]}]}


def views() -> Counter:
    """How many of the module's ``(made, shown)`` each package's rows stand
    for: what a held row does not say, the audit is not given."""
    made = list(made_space())
    halves: Counter = Counter()
    for m in made:
        one, two, found, was, check = m
        rows = [(t, (res, found, was if t == 1 else NONE, check))
                for t, res in ((1, one), (2, two)) if res != "none"]
        for n in range(len(rows) + 1):
            for kept in itertools.combinations(rows, n):
                halves[tuple((t, *row) for t, row in kept)] += 1
    out: Counter = Counter()
    for (a, i), (b, j) in itertools.product(halves.items(), halves.items()):
        out[tuple((1, *r) for r in a) + tuple((2, *r) for r in b)] += i * j
    return out


VIEWS = views()
CLAIMS = list(claims_space())


def check_audit(quick: bool):
    parse = lru_cache(maxsize=None)(lambda packed: E_ROWS({"compressed_payload": packed}))
    with patch.object(E, "rows", lambda p: parse(p["compressed_payload"])):
        for view in VIEWS:
            rows = said_by(view)
            runs = [(f"r{r}", statement(r, t, *row)) for (r, t), row in rows.items()]
            for status, named in CLAIMS:
                got = E.standing(package(status, named), runs)
                bad = any(contradicted(rows, status, named, t) for t in TIERS)
                unseen = any(not_shown(rows, status, named, t) for t in TIERS)
                passes = not bad and not unseen and "fail" not in status and "pass" in status
                want = (bad, unseen, passes)
                if (bool(got.contradicted), bool(got.not_shown), bool(got.passing)) != want:
                    yield (f"audit: {view} filed {status} of {named}: contradicted, not shown, "
                           f"passing = {bool(got.contradicted)}, {bool(got.not_shown)}, "
                           f"{bool(got.passing)}; the module {want}")


E_ROWS = E.rows


# --- the run ---------------------------------------------------------------------------

OLD, NEW = PathKey(b"\x01" * 64), PathKey(b"\x02" * 64)
CONTENT = {"a1": "sha256:" + "a" * 64, "a2": "sha256:" + "a" * 64, "b1": "sha256:" + "b" * 64}
#: The key each fingerprint is made with.
KEY_OF = {"a1": OLD, "a2": NEW, "b1": NEW}


def printed(name: str) -> str:
    return "" if name == NONE else PathKeys((KEY_OF[name],)).fingerprint(CONTENT[name])


class Checkout:
    """A repository whose CI takes the check in the tiers the run is made of."""

    readers: list = []

    def __init__(self, made) -> None:
        self.made, self.tier = made, 0
        first = KEY_OF.get(made[2], NEW)
        self.keys = PathKeys((first, OLD if first is NEW else NEW))

    def admit(self, model_id, served):
        if self.made[self.tier - 1] == "not_run":
            return None, "not_approved", "Not run."
        return {**served, "params": dict(served["params"])}, "", ""

    def sources(self, params, root):
        return []

    def outbound(self, opened, sources):
        return MagicMock(explanation=str)


class Client:
    """The platform: it serves the check with the fingerprint it holds, and
    keeps what is sent."""

    key_scope = "verifier"

    def __init__(self, made, checkout) -> None:
        self.made, self.checkout = made, checkout
        self.asked: str = ""
        self.sent: list = []
        self.tier = 0

    def get_all_assertions(self, model_id, repo=""):
        self.asked = self.asked or datetime.now(timezone.utc).isoformat(timespec="microseconds")
        self.tier += 1
        self.checkout.tier = self.tier
        if self.made[self.tier - 1] == "none":
            return {"controls": {}}
        return {"controls": {"C1": [{**CHECK, "evidence_hash": printed(self.made[3])}]}}

    def submit_results(self, *args, **kw):
        self.sent += kw["results"]
        return {"run_id": f"s{len(self.sent)}"}

    def get_verification_report(self, model_id):
        return {}


def rows_of(made) -> tuple[Client, dict]:
    """The rows the real runner submits, by tier."""
    checkout = Checkout(made)
    client = Client(made, checkout)
    runner = N.Runner(client=client, project_root=".", repo="acme/widgets")
    runner.checkout = checkout
    runner._choose_attestation = lambda **kw: ("", "")
    runner._report_cited_spans = lambda *a: {}
    runner._resolve_component_path = lambda model_id: None
    evidence = {"evidence_hash": CONTENT[made[2]]} if made[2] != NONE else {}

    def judged(opened, shown):
        return {"status": made[1], "details": "", "reviewer": "x"}
    runner._verify_tier1 = lambda opened: {
        "status": made[0] if made[0] in ("pass", "fail") else "pass", "details": "", **evidence}
    runner._verify_tier2 = judged
    with patch.object(N, "_source_digest", lambda *a: ""), \
            patch.object(N, "facts", lambda *a: {}):
        runner.run("m1")
    return client, {r["tier"]: r for r in client.sent}


def check_run(quick: bool):
    for made in made_space((FILED,)):
        one, two, found, was, _check = made
        client, sent = rows_of(made)
        want = {t: res for t, res in ((1, one), (2, two)) if res != "none"}
        got = {t: "not_run" if r.get("not_run") else r["result"] for t, r in sent.items()}
        if got != want:
            yield f"run {made}: sent {got}"
            continue
        times = {r["signed_at"] for r in sent.values()}
        if len(times) > 1 or any(at > client.asked for at in times):
            yield f"run {made}: signed at {sorted(times)}, first asked at {client.asked}"
        for t, r in sent.items():
            if want[t] == "not_run":
                continue
            if r.get("evidence_hash", "") != printed(found):
                yield f"run {made}: tier {t} names {r.get('evidence_hash')!r}"
            if t == 1 and r.get("restates", "") != printed(was):
                yield f"run {made}: restates {r.get('restates')!r}"


# --- regressions -----------------------------------------------------------------------

_SUBMIT, _OUTGOING, _FOUND = N.Runner._submit_tier, N.Runner._outgoing, N.Runner._evidence_found
_DENIED, _MISSING, _NAMED = E._denied, E._missing, E._named


def _own_time(self, model_id, tier, assertions, results, pipeline, signed_at):
    return _SUBMIT(self, model_id, tier, assertions, results, pipeline,
                   datetime.now(timezone.utc).isoformat(timespec="microseconds"))


def _unsaid(self, served, tier, result):
    row = _OUTGOING(self, served, tier, result)
    if tier == 2:
        row.pop("evidence_hash", None)
    return row


def _only_if_run(self, a_id, opened):
    return self._found.get(a_id, "")


def _restates_unsaid(self, served, tier, result):
    row = _OUTGOING(self, served, tier, result)
    row.pop("restates", None)
    return row


def _denied_without(*said):
    return lambda tier, status, named, signed: _DENIED(
        tier, status, named, [(k, r) for k, r in signed if r.said not in said])


def _own_run_only(tier, status, named, signed):
    return _DENIED(tier, status, named, [])


def _result_unread(tier, status, named, signed):
    row = named[tier]
    told = {**named, tier: None if row is None else replace(row, said=status[tier])}
    return _DENIED(tier, status, told, [(k, told[tier] if r is row else r) for k, r in signed])


def _strictly_later(tier, status, named, signed):
    row = named[tier]
    return _DENIED(tier, status, named, [
        (k, r) for k, r in signed if row is None or r is row or r.at != row.at])


def _missing_but(phrase):
    def missing(tier, a, status, named):
        why = _MISSING(tier, a, status, named)
        return "" if phrase in why else why
    return missing


def _tied_whatever_restated(tier, a, status, named):
    first = named[1]
    if first is not None and first.restates:
        named = {**named, 1: replace(first, restates="")}
    return _MISSING(tier, a, status, named)


MUTANTS = {
    "time_per_tier": (N.Runner, "_submit_tier", _own_time),
    "judged_unsaid": (N.Runner, "_outgoing", _unsaid),
    "judged_said_only_after_a_first_tier": (N.Runner, "_evidence_found", _only_if_run),
    "restates_unsaid": (N.Runner, "_outgoing", _restates_unsaid),
    "result_unread": (E, "_denied", _result_unread),
    "later_unread": (E, "_denied", _denied_without("pass", "fail")),
    "not_run_unread": (E, "_denied", _denied_without("not_run")),
    "others_unread": (E, "_denied", _own_run_only),
    "same_time_is_earlier": (E, "_denied", _strictly_later),
    "evidence_unread": (E, "_missing", _missing_but("does not judge")),
    "restated_unread": (E, "_missing", _tied_whatever_restated),
    "unfiled_unsaid": (E, "_missing", _missing_but("filed with no tier")),
    "missing_unsaid": (E, "_missing", _missing_but("no verified run")),
    "unnamed_unsaid": (E, "_missing", _missing_but("names no run")),
    "check_unread": (E, "_missing", _missing_but("another check")),
}


def problems(quick: bool) -> list[str]:
    """What differs from the module: all of it, or the first where ``quick``."""
    found = itertools.chain(check_run(quick), check_audit(quick))
    return list(itertools.islice(found, 1 if quick else 20))


def main() -> int:
    states = sum(VIEWS.values()) * len(CLAIMS)
    found = problems(quick=False)
    if states != STATES:
        found.append(f"{states} states, TLC has {STATES}")
    print(f"any package: {states} states, {len(VIEWS) * len(CLAIMS)} packages")
    print(f"runs of the shipped code: {len(list(made_space((FILED,))))}")
    caught = 0
    for name, (owner, attribute, regression) in MUTANTS.items():
        with contextlib.ExitStack() as stack:
            stack.enter_context(patch.object(owner, attribute, regression))
            if problems(quick=True):
                caught += 1
            else:
                found.append(f"regression {name} was not caught")
    print(f"filed statuses: {caught}/{len(MUTANTS)} regressions caught, {len(found)} problems")
    for p in found:
        print("  " + p)
    if not found:
        print("WHAT AN AUDIT PASSES WAS SIGNED")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
