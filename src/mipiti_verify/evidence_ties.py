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

:func:`standing` holds each status the package files to the signed result it
names, and to every other signed result the package holds of that assertion.
"""

from __future__ import annotations

import base64
import gzip
import io
import json
import zlib
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Iterable, Optional

from .approvals import approved_params, tie_problem

#: The most a signed statement's rows may unpack to.
MAX_ROWS_BYTES = 64 * 1024 * 1024
#: Results that say the run accepted the assertion's approval.
_RAN = frozenset({"pass", "fail"})
#: Where a package files assertions; the first three have a flat map too.
_SECTIONS = ("controls", "assumptions", "functional_tests", "node_assertions")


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


@dataclass(frozen=True)
class _Row:
    """One signed result, with the check its run signed it for."""
    tier: int
    #: The result, or ``not_run`` where the run did not run the check.
    said: str
    #: When its run began; None where it does not say.
    at: Optional[datetime]
    evidence: str
    restates: str
    content: Optional[tuple]


@dataclass
class Standing:
    """What the statuses a package files are worth, assertion by assertion."""
    #: ``(assertion id, section, subject id)`` of every live filing.
    filed: list = field(default_factory=list)
    #: The filings with a tier filed as passing and none otherwise than passing
    #: or pending, contradicted or not shown.
    passing: list = field(default_factory=list)
    #: A tier is filed as failed or undecided, or CI did not run the check.
    failing: list = field(default_factory=list)
    #: A tier is filed as pending.
    pending: list = field(default_factory=list)
    #: A signed result the package holds says otherwise than the status filed.
    contradicted: list = field(default_factory=list)
    #: Filed as passing, or with no status, and no signed result shows it.
    not_shown: list = field(default_factory=list)


def _time(value: Any) -> Optional[datetime]:
    try:
        at = datetime.fromisoformat(value) if isinstance(value, str) else None
    except ValueError:
        return None
    return at if at is not None and at.utcoffset() is not None else None


def _signed_rows(predicate: Any, run_id: str, held: dict) -> None:
    """Adds a statement's rows to ``held``, by assertion: ``(run id, row)``."""
    assertions, results = rows(predicate)
    checks: dict[str, Optional[tuple]] = {}
    for a in assertions:
        aid, content = str(a.get("id") or ""), _content(a)
        # One statement signing two checks under one id shows neither.
        checks[aid] = content if checks.get(aid, content) == content else None
    for r in results:
        aid = str(r.get("assertion_id") or "")
        tier = r.get("tier")
        if not aid or type(tier) is not int or tier not in (1, 2):
            continue
        held.setdefault(aid, []).append((run_id, _Row(
            tier, "not_run" if r.get("not_run") else str(r.get("result") or ""),
            _time(r.get("signed_at")), str(r.get("evidence_hash") or ""),
            str(r.get("restates") or ""), checks.get(aid))))


def _filings(pkg: dict) -> Iterable[tuple]:
    """``(section, subject id, assertion)`` of every live assertion the package
    files, in its sections and its flat maps; one filed alike in several places
    is given once. An entry that is no record is given as one with no status."""
    seen: set = set()
    places: list = []
    retired: set = set()
    for section in _SECTIONS:
        subjects = pkg.get(section)
        for s in subjects if isinstance(subjects, list) else []:
            if not isinstance(s, dict):
                continue
            if s.get("deleted"):
                retired.add((section, str(s.get("id") or "")))
            else:
                places.append((section, str(s.get("id") or ""), s.get("assertions")))
    for section, flat in zip(_SECTIONS, _FLAT):
        by_subject = pkg.get(flat)
        for sid, held in by_subject.items() if isinstance(by_subject, dict) else ():
            if (section, str(sid)) not in retired:
                places.append((section, str(sid), held))
    for section, sid, held in places:
        for a in held if isinstance(held, list) else []:
            if not isinstance(a, dict):
                a = {"id": a}
            if a.get("deleted") or a.get("superseded"):
                continue
            key = (section, sid, json.dumps([a.get(k) for k in _STATUS], sort_keys=True,
                                            default=str), _content(a))
            if key not in seen:
                seen.add(key)
                yield section, sid, a


_STATUS = ("id", "tier1_status", "tier1_run_id", "tier2_status", "tier2_run_id",
           "not_run", "not_run_run_id")
_CLAIMS = frozenset({"pass", "fail", "skipped"})


def _known(pkg: dict) -> set:
    """Every assertion id the package files anywhere, retired ones included."""
    held = [s.get("assertions") for k in _SECTIONS if isinstance(pkg.get(k), list)
            for s in pkg[k] if isinstance(s, dict)]
    held += [v for k in _FLAT if isinstance(pkg.get(k), dict) for v in pkg[k].values()]
    return {str(a.get("id") if isinstance(a, dict) else a)
            for some in held if isinstance(some, list) for a in some}


def standing(pkg: Any, runs: Iterable[tuple], reported: Iterable[Any] = ()) -> Standing:
    """Each live assertion's filed statuses, held to the signed results of the
    verified ``runs`` (``(run id, predicate)``), as
    ``formal/FiledStatuses.tla`` has it (`Contradicted`, `NotShown`). One of
    the ``reported`` ids that the package files nowhere is not shown either:
    leaving an assertion out hides no result shown of it.

    The run ids are the server's labels and no statement signs them, so a
    label settles which result a status rests on and nothing else: every other
    signed result of the assertion may still deny it."""
    out = Standing()
    if not isinstance(pkg, dict):
        return out
    model = pkg.get("model") if isinstance(pkg.get("model"), dict) else {}
    held: dict[str, list] = {}
    for run_id, predicate in runs:
        if isinstance(predicate, dict) and predicate.get("model_id") == model.get("id"):
            _signed_rows(predicate, str(run_id), held)
    for section, sid, a in _filings(pkg):
        aid = str(a.get("id") or "")
        out.filed.append((aid, section, sid))
        status = {t: s if isinstance(s := a.get(f"tier{t}_status"), str) else ""
                  for t in (1, 2)}
        signed = held.get(aid, [])
        named = {t: _named(signed, t, a.get(f"tier{t}_run_id"))
                 if status[t] in _CLAIMS else None for t in (1, 2)}
        denied = next(filter(None, (_denied(t, status, named, signed) for t in (1, 2))), "")
        missing = next(filter(None, (_missing(t, a, status, named) for t in (1, 2))), "")
        if denied:
            out.contradicted.append(Filed(aid, sid, denied))
        if missing:
            out.not_shown.append(Filed(aid, sid, missing))
        entry = (aid, section, sid)
        failed = bool(a.get("not_run")) or any(s in ("fail", "skipped") for s in status.values())
        if failed:
            out.failing.append(entry)
        if "pending" in status.values():
            out.pending.append(entry)
        if "pass" in status.values() and not (failed or denied or missing):
            out.passing.append(entry)
    for aid in sorted({str(r) for r in reported} - _known(pkg)):
        out.not_shown.append(Filed(aid, "", "the latest run reports on it, and the package "
                                            "files it nowhere"))
    return out


def _named(signed: list, tier: int, run_id: Any) -> Optional[_Row]:
    """The result a tier's status names: of the tier's under that run id, the
    one signed last."""
    own = [r for label, r in signed if run_id and label == str(run_id) and r.tier == tier]
    timed = [r for r in own if r.at is not None]
    return max(timed, key=lambda r: r.at) if timed else (own[0] if own else None)


def _denied(tier: int, status: dict, named: dict, signed: list) -> str:
    row = named[tier]
    if row is None:
        return ""
    if row.said != status[tier]:
        return (f"tier {tier} is filed as {status[tier]}, and the run it names signed "
                f"{row.said or 'no result'}")
    # From when a run that did not run the check counts: a first tier that ran
    # it since ends that.
    since = named[1].at if named[1] is not None else row.at
    for _label, other in signed:
        if other is row or other.at is None:
            continue
        if other.said == "not_run":
            if since is not None and other.at >= since:
                return f"tier {tier} is filed as {status[tier]}, and a later run did not run it"
        elif other.tier == tier and other.said != status[tier] \
                and row.at is not None and other.at >= row.at:
            return (f"tier {tier} is filed as {status[tier]}, and a run signed no earlier "
                    f"says {other.said or 'no result'}")
    return ""


def _missing(tier: int, a: dict, status: dict, named: dict) -> str:
    if status[tier] in ("pending", "fail", "skipped"):
        return ""
    if status[tier] != "pass":
        return f"it is filed with no tier-{tier} status"
    row = named[tier]
    if row is None:
        return (f"no verified run in the package signs the tier-{tier} result it is filed with"
                if a.get(f"tier{tier}_run_id") else f"its tier-{tier} result names no run")
    if row.at is None:
        return f"its tier-{tier} result does not say when it was signed"
    if row.content is None or row.content != _content(a):
        return f"its tier-{tier} result was signed for another check than the one filed"
    if tier == 1 or status[1] in ("fail", "skipped"):
        return ""
    first = named[1]
    if status[1] == "pending":
        tied = not row.evidence
    else:
        tied = first is not None and (row.evidence == first.evidence
                                      or bool(first.restates) and row.evidence == first.restates)
    return "" if tied else ("its tier-2 result does not judge the evidence its tier-1 "
                            "result found")


__all__ = ["Filed", "Report", "Standing", "check", "copies_problem", "rows",
           "shown_problem", "standing"]
