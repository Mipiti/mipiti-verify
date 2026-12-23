"""What only the checkout can say about where a check looks.

The server holds encrypted paths and can compare them only for equality. What
it needs to know of the paths themselves, CI states in the signed result:

- ``target_is_test``: the file the check names is a test file. A test file can
  never be the mechanism a test is anchored to.
- ``in_components``: the components whose directory holds that file.
- ``covers_components``: for a check over a scope, whether the scope ranges
  over each component's whole directory: ``true``, ``false``, or ``null`` where
  the pattern does not settle it.

A component is named with the path token it had, so a fact about a component
that has moved since is a fact about nothing. A component whose path does not
open here belongs to another repository and is not spoken of; one with no path
is the whole repository, which the server knows by itself.
"""

from __future__ import annotations

import fnmatch
import re
from collections.abc import Iterable, Sequence
from typing import Any

from .code_refs import PathKeys, RefError, normalise

_WILD = "*?["
#: A last segment that takes every file, or every file of one type.
_FILE_TYPE = re.compile(r"\*(\.[^.]+)?")

_TEST_PATH_MARKERS = ("/tests/", "/test/", "/__tests__/")
_TEST_BASENAME_MARKERS = ("_test.", "_spec.", ".test.", ".spec.")


def is_test_file(path: str, pattern: re.Pattern[str] | None = None) -> bool:
    """Whether a repository-relative path is a test file.

    The layout heuristic always applies; ``pattern`` (from
    ``--test-file-pattern``) marks additional paths for repositories whose
    tests live outside the conventional layouts.
    """
    rel = str(path or "").replace("\\", "/")
    if pattern is not None and pattern.search(rel):
        return True
    text = "/" + rel.lstrip("/")
    if any(marker in text for marker in _TEST_PATH_MARKERS):
        return True
    base = text.rsplit("/", 1)[-1]
    if base.startswith("test_") or base.startswith("conftest"):
        return True
    return any(marker in base for marker in _TEST_BASENAME_MARKERS)


def holds(directory: str, path: str) -> bool:
    """Whether ``path`` is ``directory`` or lies beneath it."""
    directory, path = normalise(directory), normalise(path)
    return not directory or path == directory or path.startswith(directory + "/")


def _segments(text: str) -> list[str]:
    return [s for s in text.split("/") if s]


def _matches(pattern: Sequence[str], path: Sequence[str]) -> bool:
    """Glob match, segment by segment, ``**`` absorbing any number of them:
    ``*`` never crosses a ``/``."""
    if not pattern:
        return not path
    head, rest = pattern[0], pattern[1:]
    if head == "**":
        return any(_matches(rest, path[i:]) for i in range(len(path) + 1))
    if not path:
        return False
    return fnmatch.fnmatchcase(path[0], head) and _matches(rest, path[1:])


def ranges_over(entry: str, path: str) -> bool | None:
    """Whether a scope entry ranges over every site under ``path``.

    The answer is of the pattern, not of today's tree: a file added tomorrow
    anywhere under ``path`` has to be in the scope too. A plain directory is
    walked whole, so it covers itself and what is beneath it. A pattern covers
    ``path`` where it descends (``**``) from it or from a directory above it,
    and then takes every file or every file of one type. ``services/*.py``
    names files of one directory; ``**/api`` names a directory a pattern does
    not enter. A pattern that takes only some names (``**/test_*.py``) is
    ``None``: whether the rest matter is not settled by the path.
    """
    if not any(c in entry for c in _WILD):
        return holds(entry, path)
    segments, here, every = _segments(normalise(entry)), _segments(normalise(path)), True
    if segments[-1] != "**":
        every = _FILE_TYPE.fullmatch(segments[-1]) is not None
        if not any(c in segments[-1] for c in _WILD):
            return False
        segments = segments[:-1]
    # ``**/*`` and ``*/**`` take the same directories: the descent goes last.
    for i in range(len(segments)):
        while i and segments[i] == "*" and segments[i - 1] == "**":
            segments[i - 1], segments[i] = "*", "**"
            i -= 1
    if not segments or segments[-1] != "**":
        return False
    if not any(_matches(segments[:-1], here[:i]) for i in range(len(here) + 1)):
        return False
    return True if every else None


def scope_covers(entries: Iterable[str], path: str) -> bool | None:
    """Whether some entry of a scope ranges over ``path``; ``None`` where none
    does and one might."""
    answers = [ranges_over(e, path) for e in entries]
    if any(a is True for a in answers):
        return True
    return None if any(a is None for a in answers) else False


def facts(params: dict[str, Any], components: Iterable[dict[str, Any]], keys: PathKeys,
          prefix: str = "", pattern: re.Pattern[str] | None = None) -> dict[str, Any]:
    """The facts of one check, its parameters opened. ``prefix`` is the
    directory the parameters are relative to, from the repository's root."""
    def full(path: str) -> str:
        return f"{prefix}/{normalise(path)}" if prefix else normalise(path)

    places: list[tuple[str, str, str]] = []
    for c in components:
        token = str(c.get("path") or "") if isinstance(c, dict) else ""
        if not token or not c.get("id"):
            continue
        try:
            places.append((str(c["id"]), token, keys.open_path(token)))
        except RefError:
            continue
    out: dict[str, Any] = {}
    file = params.get("file") or params.get("manifest")
    if file:
        out["target_is_test"] = is_test_file(full(str(file)), pattern)
        out["in_components"] = {cid: token for cid, token, path in places
                                if holds(path, full(str(file)))}
    scope = params.get("scope")
    entries = [scope] if isinstance(scope, str) else scope
    if isinstance(entries, list) and entries:
        whole = [full(str(e)) for e in entries]
        out["covers_components"] = {cid: [token, scope_covers(whole, path)]
                                    for cid, token, path in places}
    return out


__all__ = ["facts", "holds", "is_test_file", "ranges_over", "scope_covers"]
