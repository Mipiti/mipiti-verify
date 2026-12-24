"""What each piece of evidence in an audit package was approved for.

A run signs the assertions it was served, each with its approval, and it runs
one only where a key the repository lists approved it. So a signed row that
passed or failed shows that the customer's side approved that check as
evidence for the subject its approval names, with the text it had then.

:func:`check` compares that with the control, assumption or functional test
the package files the assertion under, and that subject's text in the
package. A difference is not a failure of the evidence: controls are merged
and refined. It is said, so that nobody reads the filing as the customer's.
"""

from __future__ import annotations

import base64
import gzip
import io
import json
import zlib
from dataclasses import dataclass, field
from typing import Any, Iterable, Optional

from .approvals import SERVER_PARAMS, tie_problem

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


def _content(a: dict) -> tuple:
    params = a.get("params") if isinstance(a.get("params"), dict) else {}
    return (a.get("type"), a.get("description") or "",
            json.dumps({k: v for k, v in params.items() if k not in SERVER_PARAMS},
                       sort_keys=True))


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


__all__ = ["Filed", "Report", "check", "rows"]
