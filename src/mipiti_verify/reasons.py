"""What a first-tier result says once it leaves CI: one of these sentences.

A verifier's own words may quote a path, a value or a hash, so none of them is
sent. They stay in CI's report. What is sent is chosen here from the result,
the check's type and whether the files it names may be read and are there,
and nothing read from the repository is part of any of it.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .code_refs import PATH_PARAMS
from .file_access import refusal

REASONS = {
    "holds": "The check holds.",
    "does_not_hold": "The check does not hold. CI's own report says why.",
    "file_refused": "A file the check names may not be read. CI's own report says which.",
    "file_missing": "A file the check names is not in the repository. CI's own report "
                    "says which.",
    "not_attested": "No signed statement in the checkout shows the test passing. CI's own "
                    "report says why.",
    "unknown_type": "This version of mipiti-verify has no check of this type.",
    "stopped": "The check stopped on an error. CI's own report says which.",
}


def reason(type_: str, params: dict[str, Any], root: Path, result: dict[str, Any]) -> str:
    """The key in :data:`REASONS` of a first-tier ``result`` of a check whose
    ``params`` are opened."""
    if result.get("stopped"):
        return "stopped"
    if result["status"] == "pass":
        return "holds"
    if result["status"] != "fail":
        return "unknown_type"
    if type_ == "test_attested":
        return "not_attested"
    try:
        named = [str(params[f]) for f in PATH_PARAMS if params.get(f)]
        if any(refusal(root, n) for n in named):
            return "file_refused"
        if not all((root / n).is_file() for n in named):
            return "file_missing"
    except (OSError, ValueError):
        return "file_refused"
    return "does_not_hold"


__all__ = ["REASONS", "reason"]
