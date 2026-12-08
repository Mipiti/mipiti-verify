"""Whether the code an answer cites still says what it said.

An answer to a question about a model's behaviour may cite the lines of code
it was read from: a repository path, a line range and a digest of those
lines. On each run the verifier reads every cited span on the checkout and
reports it:

- ``unchanged``: the lines at the recorded range hash to the digest (a span
  recorded without a digest is reported with the digest of what is there);
- ``moved``: the same lines, by their digest, stand elsewhere in the file;
  reported with their new range;
- ``changed``: the file stands and the lines are nowhere in it;
- ``missing``: the file is gone.

An answer whose cited code changed or went is then asked again of whoever
answers the model's questions.

The digest is SHA-256 of the cited lines joined by ``\\n``, each with its
trailing whitespace stripped.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

#: The largest file read to look for a span (bytes): a larger file is read as
#: changed rather than loaded whole.
MAX_FILE_BYTES = 8 * 1024 * 1024


def digest_lines(lines: list[str]) -> str:
    text = "\n".join(line.rstrip() for line in lines)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _inside(root: Path, rel: str) -> Path | None:
    """``rel`` under ``root``, or None where it would leave it."""
    if not rel or rel.startswith("/") or ".." in rel.split("/"):
        return None
    path = (root / rel).resolve()
    try:
        path.relative_to(root.resolve())
    except ValueError:
        return None
    return path


def check_span(root: Path, span: dict[str, Any]) -> dict[str, Any]:
    """What the checkout at ``root`` holds at ``span`` (``{span_id, path,
    lines: [start, end], digest}``), as the report item for it."""
    sid = span.get("span_id", "")
    lines = span.get("lines") or [0, 0]
    start, end = int(lines[0]), int(lines[1])
    length = end - start + 1
    path = _inside(root, str(span.get("path") or ""))
    if path is None or not path.is_file():
        return {"span_id": sid, "status": "missing"}
    if path.stat().st_size > MAX_FILE_BYTES:
        return {"span_id": sid, "status": "changed"}
    text = path.read_text(encoding="utf-8", errors="replace").split("\n")
    recorded = str(span.get("digest") or "")
    at = text[start - 1:end] if start >= 1 else []
    if not recorded:
        # The first report fills the digest from what stands at the range.
        if len(at) == length:
            return {"span_id": sid, "status": "unchanged", "digest": digest_lines(at)}
        return {"span_id": sid, "status": "changed"}
    if len(at) == length and digest_lines(at) == recorded:
        return {"span_id": sid, "status": "unchanged"}
    for i in range(0, max(0, len(text) - length + 1)):
        if digest_lines(text[i:i + length]) == recorded:
            return {"span_id": sid, "status": "moved", "lines": f"{i + 1}-{i + length}"}
    return {"span_id": sid, "status": "changed"}


def check_all(root: Path, spans: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [check_span(root, s) for s in spans if isinstance(s, dict)]


__all__ = ["check_all", "check_span", "digest_lines"]
