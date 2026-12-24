"""What each piece of evidence in an audit package was approved for.

A run signs the assertions it was served, each with its approval, and it runs
one only where a key the repository lists approved it. So a signed row that
passed or failed shows that the customer's side approved that check as
evidence for the subject its approval names, with the text it had then.

:func:`check` compares that with the control, assumption or functional test
the package files the assertion under, and that subject's text in the
package. A difference is not a failure of the evidence: controls are merged
and refined. It is said, so that nobody reads the filing as the customer's.

:func:`shown_problem` compares what a package shows of a run with what that
run signed. There a difference is a failure: the copy is the server's word,
and only the statement is the customer's.
"""

from __future__ import annotations

import base64
import gzip
import io
import json
import zlib
from dataclasses import dataclass, field
from typing import Any, Iterable, Optional

from .approvals import approved_params, tie_problem

#: The most a signed statement's rows may unpack to.
MAX_ROWS_BYTES = 64 * 1024 * 1024
#: Results that say the run accepted the assertion's approval.
_RAN = frozenset({"pass", "fail"})
_SECTIONS = ("controls", "assumptions", "functional_tests")


@dataclass(frozen=True)
class Filed:
    assertion_id: str
    subject: str
    #: How its approval differs from its filing; empty where it does not.
    problem: str = ""


@dataclass
class Report:
    confirmed: list = field(default_factory=list)
    differing: list = field(default_factory=list)
    #: No verified run in the package signs an approval for them.
    unseen: list = field(default_factory=list)

    @property
    def total(self) -> int:
        return len(self.confirmed) + len(self.differing) + len(self.unseen)


def rows(predicate: Any) -> tuple[list, list]:
    """The assertions and the results a verified statement signs, both empty
    where it holds none this version reads."""
    if not isinstance(predicate, dict):
        return [], []
    held: Any = predicate
    packed = predicate.get("compressed_payload")
    if isinstance(packed, str):
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(base64.b64decode(packed))) as fh:
                raw = fh.read(MAX_ROWS_BYTES + 1)
            held = json.loads(raw) if len(raw) <= MAX_ROWS_BYTES else {}
        except (OSError, EOFError, ValueError, RecursionError, zlib.error):
            held = {}
    if not isinstance(held, dict):
        return [], []
    return tuple([r for r in held.get(k) or [] if isinstance(r, dict)]  # type: ignore[return-value]
                 if isinstance(held.get(k), list) else [] for k in ("assertions", "results"))


#: What a shown row must say exactly as signed: which check it is of, how it
#: ended, and whether it ran.
_EXACT = ("assertion_id", "tier", "result", "not_run")
#: What the server adds to a row it shows: where the assertion is filed. Any
#: other field may be left out of a shown row, never changed or added.
_FILING = frozenset({"control_id", "assumption_id"})
_PIPELINE = ("provider", "run_id", "run_url", "commit_sha", "branch", "source_digest")


def _same(shown: Any, signed: Any) -> bool:
    """Equal, an empty value and an absent one alike; ``True`` is not 1."""
    return (not shown and not signed) or (type(shown) is type(signed) and shown == signed)


def shown_problem(predicate: Any, *, model_id: Any, results: Any, pipeline: Any = None) -> str:
    """How a run a package shows differs from the one its verified statement
    signs, or ``""``: another model's, a row changed, added, left out or
    moved, or another pipeline (compared where one is given)."""
    if not isinstance(predicate, dict) or not model_id or predicate.get("model_id") != model_id:
        return "it signs a run of another model"
    signed = rows(predicate)[1]
    if not isinstance(results, list) or len(results) != len(signed):
        shown = len(results) if isinstance(results, list) else 0
        return f"it signs {len(signed)} result(s), and {shown} are shown"
    for said, held in zip(results, signed):
        if not isinstance(said, dict) or not all(
                _same(said.get(k), held.get(k)) for k in _EXACT):
            return f"the result shown for {held.get('assertion_id')} is not the one it signs"
        for k in sorted(set(said) - _FILING):
            if said[k] and not _same(said[k], held.get(k)):
                return f"the {k} shown for {held.get('assertion_id')} is not what it signs"
    if pipeline is not None:
        ran = predicate.get("pipeline")
        ran = ran if isinstance(ran, dict) else {}
        for k in _PIPELINE:
            if not isinstance(pipeline, dict) or not _same(pipeline.get(k), ran.get(k)):
                return f"the pipeline's {k} shown is not the one it signs"
    return ""


_FLAT = ("assertions_by_control", "assertions_by_assumption", "assertions_by_functional_test")


def copies_problem(pkg: dict, results: Any) -> str:
    """Where a package repeats a run's result beside an assertion, whether
    the copy is another than the ``results`` it shows, or ``""``."""
    held: dict[str, list] = {}
    for r in (r for r in (results if isinstance(results, list) else []) if isinstance(r, dict)):
        held.setdefault(str(r.get("assertion_id")), []).append(r)
    filed = [s.get("assertions") for k in _SECTIONS if isinstance(pkg.get(k), list)
             for s in pkg[k] if isinstance(s, dict)]
    filed += [v for k in _FLAT if isinstance(pkg.get(k), dict) for v in pkg[k].values()]
    for a in (a for some in filed if isinstance(some, list) for a in some):
        copies = a.get("results") if isinstance(a, dict) else None
        if not isinstance(copies, list):
            continue
        own = held.get(str(a.get("id")), [])
        if len(copies) != len(own) or not all(
                isinstance(c, dict) and all(_same(v, o.get(k)) for k, v in c.items())
                for c, o in zip(copies, own)):
            return f"the result filed beside {a.get('id')} is not its run's"
    return ""


def _content(a: dict) -> tuple:
    params = a.get("params") if isinstance(a.get("params"), dict) else {}
    return (a.get("type"), a.get("description") or "",
            json.dumps(approved_params(params), sort_keys=True))


def check(pkg: Any, predicates: Iterable[Any]) -> Optional[Report]:
    """Each live assertion the package files under a subject, against the
    approvals the verified ``predicates`` sign for this model. None where no
    verified run signs an approval, so there is nothing to compare."""
    if not isinstance(pkg, dict):
        return None
    model = pkg.get("model") if isinstance(pkg.get("model"), dict) else {}
    signed: dict[str, list] = {}
    for predicate in predicates:
        if not isinstance(predicate, dict) or predicate.get("model_id") != model.get("id"):
            continue
        assertions, results = rows(predicate)
        ran = {str(r.get("assertion_id")) for r in results if str(r.get("result")) in _RAN}
        for a in assertions:
            if a.get("id") and str(a["id"]) in ran and a.get("approval"):
                signed.setdefault(str(a["id"]), []).append(a)
    if not signed:
        return None
    report = Report()
    for section in _SECTIONS:
        subjects = pkg.get(section)
        for subject in subjects if isinstance(subjects, list) else []:
            if not isinstance(subject, dict) or subject.get("deleted"):
                continue
            sid, text = str(subject.get("id") or ""), str(subject.get("description") or "")
            held = subject.get("assertions")
            for a in held if isinstance(held, list) else []:
                if not isinstance(a, dict) or a.get("deleted"):
                    continue
                aid = str(a.get("id") or "")
                said = [tie_problem(s["approval"], sid, text) for s in signed.get(aid, [])
                        if _content(s) == _content(a)]
                if not said:
                    report.unseen.append(Filed(aid, sid))
                elif "" in said:
                    report.confirmed.append(Filed(aid, sid))
                else:
                    report.differing.append(Filed(aid, sid, said[0]))
    return report


__all__ = ["Filed", "Report", "check", "copies_problem", "rows", "shown_problem"]
