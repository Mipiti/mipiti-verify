"""Whether the code an answer cites still says what it said.

An answer to a question about a model's behaviour may cite the lines of code
it was read from: a repository path, a line range and the digest of those
lines, computed on the customer's side (:func:`cite`, ``mipiti-verify cite``)
so the code is never sent to the platform, not even to be hashed. On each run
the verifier reads every cited span on the checkout and reports it:

- ``unchanged``: the lines at the recorded range hash to the digest;
- ``moved``: the same lines, by their digest, stand elsewhere in the file;
  reported with their new range;
- ``changed``: the file stands and the lines are nowhere in it;
- ``missing``: no file stands at the path;
- ``refused``: the file-access rule refuses the file (``file_access``: a
  secret-bearing file, a link resolving outside the project root, a file
  the checkout's VCS reports ignored or untracked, a file past
  :data:`MAX_FILE_BYTES`), so it is not read;
- ``unverifiable``: the span carries no digest to compare against;
- ``unchecked``: past the cap of spans read in one run.

**What leaves the checkout.** Only those statuses, and the new citation of a
span that moved, or that an earlier key made, encrypted
(:func:`check_sealed`): the platform sees neither the
path, the lines nor the digest, and never any text of the code. Each status
answers one question an encrypted citation asks: are those lines still there.
The platform cannot make a citation, so it cannot use a run to learn what a
file holds, and a file the file-access rule refuses is never read.

The digest is SHA-256 of the cited lines joined by ``\\n``, each with its
trailing whitespace stripped.
"""

from __future__ import annotations

import re
from collections import Counter
from pathlib import Path
from typing import Any

# The one digest of cited code and the citation made from it live with the
# file-access rule, a module mipiti-mcp carries verbatim.
from .code_refs import PathKeys, RefError
from .file_access import CiteRefused, cite, digest_lines, refusal

#: The largest file read to look for a span (bytes): a larger file is
#: refused, not read.
MAX_FILE_BYTES = 8 * 1024 * 1024

#: The most spans read in one run; the rest are reported ``unchecked``.
MAX_SPANS_PER_RUN = 500

_DIGEST = re.compile(r"[0-9a-f]{64}")


def _check(root: Path, span: dict[str, Any]) -> tuple[dict[str, Any], str]:
    """The report item for ``span``, and the rule that refused it, if any."""
    sid = span.get("span_id", "")
    recorded = str(span.get("digest") or "")
    if not _DIGEST.fullmatch(recorded):
        return {"span_id": sid, "status": "unverifiable"}, ""
    rel = str(span.get("path") or "")
    rule = refusal(root, rel, MAX_FILE_BYTES)
    if rule:
        return {"span_id": sid, "status": "refused"}, rule
    path = root / rel
    if not path.is_file():
        return {"span_id": sid, "status": "missing"}, ""
    lines = span.get("lines") or [0, 0]
    start, end = int(lines[0]), int(lines[1])
    length = end - start + 1
    text = path.read_text(encoding="utf-8", errors="replace").split("\n")
    at = text[start - 1:end] if start >= 1 else []
    if len(at) == length and digest_lines(at) == recorded:
        return {"span_id": sid, "status": "unchanged"}, ""
    for i in range(0, max(0, len(text) - length + 1)):
        if digest_lines(text[i:i + length]) == recorded:
            return {"span_id": sid, "status": "moved", "lines": f"{i + 1}-{i + length}"}, ""
    return {"span_id": sid, "status": "changed"}, ""


def check_span(root: Path, span: dict[str, Any]) -> dict[str, Any]:
    """What the checkout at ``root`` holds at ``span`` (``{span_id, path,
    lines: [start, end], digest}``), as the report item for it: a status and,
    for a moved span, its new range. Never a digest, never text."""
    return _check(root, span)[0]


def check_all(root: Path, spans: list[dict[str, Any]],
              notes: list[str] | None = None) -> list[dict[str, Any]]:
    """The report of every span: the first :data:`MAX_SPANS_PER_RUN` read,
    the rest ``unchecked``. Each rule that refused a span, and the cap, is
    appended to ``notes`` once, with how many spans it held back."""
    spans = [s for s in spans if isinstance(s, dict)]
    out = []
    refused: dict[str, int] = {}
    for i, s in enumerate(spans):
        if i >= MAX_SPANS_PER_RUN:
            out.append({"span_id": s.get("span_id", ""), "status": "unchecked"})
            continue
        item, rule = _check(root, s)
        if rule:
            refused[rule] = refused.get(rule, 0) + 1
        out.append(item)
    if notes is not None:
        for rule, n in refused.items():
            notes.append(f"{n} cited span(s) not read: file refused by {rule}")
        if len(spans) > MAX_SPANS_PER_RUN:
            notes.append(f"{len(spans) - MAX_SPANS_PER_RUN} cited span(s) past the cap of "
                         f"{MAX_SPANS_PER_RUN} one run reads were not read")
    return out


def check_sealed(root: Path, spans: list[dict[str, Any]], keys: PathKeys,
                 notes: list[str] | None = None) -> list[dict[str, Any]]:
    """The report of the spans a model holds for this repository, each served
    as ``{span_id, cite}`` with the citation encrypted. One that does not open
    with this repository's keys is another repository's, and is not reported:
    its own run answers for it. A moved span comes back as a new citation, and
    so does an unchanged one an earlier key made, as the key in use writes it:
    only a run can say that both name the same lines. An id served twice names
    no one span, so nothing is reported under it."""
    opened: list[dict[str, Any]] = []
    cites: dict[str, dict[str, str]] = {}
    served: dict[str, str] = {}
    foreign = 0
    named = Counter(str(s.get("span_id", "")) for s in spans if isinstance(s, dict))
    twice = sorted(sid for sid, n in named.items() if n > 1)
    if twice and notes is not None:
        notes.append(f"{len(twice)} span id(s) were served more than once and were not "
                     f"reported: {', '.join(twice[:5])}")
    for s in spans:
        if not isinstance(s, dict):
            continue
        sid = str(s.get("span_id", ""))
        if named[sid] > 1:
            continue
        try:
            held = keys.open_cite(str(s.get("cite") or ""))
        except RefError:
            foreign += 1
            continue
        start, _, end = held["lines"].partition("-")
        cites[sid], served[sid] = held, str(s["cite"])
        opened.append({"span_id": sid, "path": held["path"], "digest": held["digest"],
                       "lines": [int(start), int(end or start)]})
    report = check_all(root, opened, notes)
    for item in report:
        if "lines" in item:
            item["cite"] = keys.seal_cite({**cites[item["span_id"]], "lines": item.pop("lines")})
        elif item["status"] == "unchanged":
            renewed = keys.seal_cite(cites[item["span_id"]])
            if renewed != served[item["span_id"]]:
                item["cite"] = renewed
    if foreign and notes is not None:
        notes.append(f"{foreign} cited span(s) do not open with this repository's keys and "
                     "were not reported: another repository's, or not yet encrypted "
                     "('mipiti-verify protect')")
    return report


__all__ = ["MAX_FILE_BYTES", "MAX_SPANS_PER_RUN", "CiteRefused", "check_all", "check_sealed",
           "check_span", "cite", "digest_lines"]
