"""Whether the code an answer cites still says what it said.

An answer to a question about a model's behaviour may cite the lines of code
it was read from: a repository path, a line range and the digest of those
lines, which the platform computed from the text the answer sent. On each run
the verifier reads every cited span on the checkout and reports it:

- ``unchanged``: the lines at the recorded range hash to the digest;
- ``moved``: the same lines, by their digest, stand elsewhere in the file;
  reported with their new range;
- ``changed``: the file stands and the lines are nowhere in it;
- ``missing``: the path names no file git tracks at the checkout (gone,
  untracked, ignored, a link, outside the tree);
- ``unverifiable``: the span carries no digest to compare against;
- ``unchecked``: past the cap of spans read in one run.

**What leaves the checkout.** Only those statuses, and a moved span's new
range: the verifier never sends a digest or any text of the code. Each
status answers one question about code the platform already holds the digest
of: are those lines still there. A span without a digest is never hashed,
whatever path it names, so the platform cannot use a run to learn what a file
holds; files git does not track (a ``.env``, build output) are never read,
and neither is a file past :data:`MAX_FILE_BYTES`.

The digest is SHA-256 of the cited lines joined by ``\\n``, each with its
trailing whitespace stripped.
"""

from __future__ import annotations

import hashlib
import re
import subprocess
from pathlib import Path
from typing import Any

#: The largest file read to look for a span (bytes): a larger file is not
#: read, and its spans read ``changed``.
MAX_FILE_BYTES = 8 * 1024 * 1024

#: The most spans read in one run; the rest are reported ``unchecked``.
MAX_SPANS_PER_RUN = 500

_DIGEST = re.compile(r"[0-9a-f]{64}")


def digest_lines(lines: list[str]) -> str:
    text = "\n".join(line.rstrip() for line in lines)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def tracked_files(root: Path) -> frozenset[str] | None:
    """The paths git tracks at the checkout ``root`` (repository-relative,
    forward slashes), or None where ``root`` is not a git checkout: then no
    span is read."""
    try:
        out = subprocess.run(["git", "-C", str(root), "ls-files", "-z"],
                             capture_output=True, check=True, timeout=60)
    except (OSError, subprocess.SubprocessError):
        return None
    return frozenset(p for p in out.stdout.decode("utf-8", "replace").split("\0") if p)


def _readable(root: Path, rel: str, tracked: frozenset[str]) -> Path | None:
    """The file ``rel`` names under ``root``, where git tracks it, it is a
    regular file inside the tree (no link) and within the size cap; else
    None."""
    if not rel or rel.startswith("/") or ".." in rel.split("/") or rel not in tracked:
        return None
    path = root / rel
    try:
        if path.is_symlink() or not path.is_file():
            return None
        path.resolve().relative_to(root.resolve())
    except (OSError, ValueError):
        return None
    return path


def check_span(root: Path, span: dict[str, Any], tracked: frozenset[str]) -> dict[str, Any]:
    """What the checkout at ``root`` holds at ``span`` (``{span_id, path,
    lines: [start, end], digest}``), as the report item for it: a status and,
    for a moved span, its new range. Never a digest, never text."""
    sid = span.get("span_id", "")
    recorded = str(span.get("digest") or "")
    if not _DIGEST.fullmatch(recorded):
        return {"span_id": sid, "status": "unverifiable"}
    lines = span.get("lines") or [0, 0]
    start, end = int(lines[0]), int(lines[1])
    length = end - start + 1
    path = _readable(root, str(span.get("path") or ""), tracked)
    if path is None:
        return {"span_id": sid, "status": "missing"}
    if path.stat().st_size > MAX_FILE_BYTES:
        return {"span_id": sid, "status": "changed"}
    text = path.read_text(encoding="utf-8", errors="replace").split("\n")
    at = text[start - 1:end] if start >= 1 else []
    if len(at) == length and digest_lines(at) == recorded:
        return {"span_id": sid, "status": "unchanged"}
    for i in range(0, max(0, len(text) - length + 1)):
        if digest_lines(text[i:i + length]) == recorded:
            return {"span_id": sid, "status": "moved", "lines": f"{i + 1}-{i + length}"}
    return {"span_id": sid, "status": "changed"}


def check_all(root: Path, spans: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The report of every span: the first :data:`MAX_SPANS_PER_RUN` read,
    the rest ``unchecked``. Outside a git checkout nothing is read and every
    span reads ``missing``."""
    spans = [s for s in spans if isinstance(s, dict)]
    tracked = tracked_files(root)
    out = []
    for i, s in enumerate(spans):
        if i >= MAX_SPANS_PER_RUN:
            out.append({"span_id": s.get("span_id", ""), "status": "unchecked"})
        elif tracked is None:
            out.append({"span_id": s.get("span_id", ""), "status": "missing"})
        else:
            out.append(check_span(root, s, tracked))
    return out


__all__ = ["MAX_FILE_BYTES", "MAX_SPANS_PER_RUN", "check_all", "check_span", "digest_lines",
           "tracked_files"]
