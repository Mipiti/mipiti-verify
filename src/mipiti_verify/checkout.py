"""What the repository itself says about a run: its path keys, who may approve
a check, who may read the originals, and the files it holds.

Read from the checkout at the run's commit and from nowhere else, so the
server can neither add a key nor name a file CI did not find itself.
"""

from __future__ import annotations

import os
from functools import cached_property
from pathlib import Path
from typing import Any

from .approvals import APPROVERS_FILE, parse_approvers, problem
from .code_refs import PathKeys, RefError, load_keys
from .file_access import _run, _working_copy, refusal
from .originals import READERS_FILE, Reader, parse_readers
from .outbound import Outbound, is_config

#: Why an assertion was not run.
NOT_APPROVED = "not_approved"
UNREADABLE = "unreadable_reference"

#: The most source text one result's filter compares against. Past it the
#: text is withheld rather than sent half checked.
MAX_SOURCE = 16 * 1024 * 1024


def repository_root(project_root: Path) -> Path:
    """The working copy holding ``project_root``, else ``project_root``."""
    found = _working_copy(Path(project_root).resolve())
    return found[1] if found else Path(project_root).resolve()


class Checkout:
    def __init__(self, project_root: Path) -> None:
        self.project_root = Path(project_root).resolve()
        self.root = repository_root(self.project_root)

    def _read(self, name: str) -> bytes | None:
        try:
            return (self.root / name).read_bytes()
        except FileNotFoundError:
            return None

    @cached_property
    def keys(self) -> PathKeys:
        return load_keys(self.root)

    @cached_property
    def approvers(self) -> list:
        return parse_approvers(self._read(APPROVERS_FILE))

    @cached_property
    def readers(self) -> list[Reader]:
        return parse_readers(self._read(READERS_FILE))

    @cached_property
    def files(self) -> frozenset[str]:
        """Every file of the repository, by its path from the root and, below
        a project root that is not the root, from there too."""
        found: set[str] = set()
        listed = _run(["git", "-c", f"safe.directory={self.root}", "-C", str(self.root),
                       "ls-files", "-z"])
        if listed is not None:
            found.update(p for p in listed.decode("utf-8", "replace").split("\0") if p)
        else:
            for base, dirs, names in os.walk(self.root):
                dirs[:] = [d for d in dirs if d not in (".git", ".hg", ".svn", "node_modules")]
                found.update((Path(base) / n).relative_to(self.root).as_posix() for n in names)
        if self.project_root != self.root:
            below = self.project_root.relative_to(self.root).as_posix() + "/"
            found.update([p[len(below):] for p in found if p.startswith(below)])
        return frozenset(found)

    # -- what CI runs

    def admit(self, model_id: str, served: dict[str, Any]) \
            -> tuple[dict[str, Any] | None, str, str]:
        """``(the assertion to verify, "", "")``, its references opened, or
        ``(None, why, in words)`` for one CI does not run. The approval is
        checked over the assertion as it was served, before anything of it is
        opened. A repository with no path key stops the run
        (:class:`RefError`)."""
        type_ = str(served.get("type") or "")
        params = served.get("params") or {}
        refused = problem(served.get("approval"), self.approvers, model_id, type_, params,
                          str(served.get("description") or ""))
        if refused:
            return None, NOT_APPROVED, f"Not run: {refused}."
        keys = self.keys
        try:
            opened = keys.open_params(type_, params)
        except RefError as e:
            return None, UNREADABLE, f"Not run: {e}."
        return {**served, "params": opened}, "", ""

    # -- what CI says

    def outbound(self, assertion: dict[str, Any],
                 sources: list[tuple[str, bool]]) -> Outbound:
        """The text filter of one result of ``assertion`` (its references
        opened) over the texts its check read."""
        params = assertion.get("params") or {}
        stated = [str(assertion.get("description") or "")]
        for name, value in params.items():
            if name not in ("target_content", "file", "scope_file", "manifest", "scope",
                            "expected_hash", "allowlist"):
                stated.append(str(value))
        if sum(len(text) for text, _ in sources) > MAX_SOURCE:
            raise RefError("too much source to compare the text with")
        return Outbound(sources, stated=stated, files=self.files)

    def sources(self, params: dict[str, Any], root: Path) -> list[tuple[str, bool]]:
        """The texts of the files ``params`` (opened) names, for the filter.
        A file the file-access rule refuses was never read by the check."""
        from .verifiers import PathTraversalError, resolve_scope_files

        names = [str(params[f]) for f in ("file", "scope_file", "manifest") if params.get(f)]
        mechanism = str(params.get("mechanism") or "")
        if "::" in mechanism:
            names.append(mechanism.partition("::")[0])
        scope = params.get("scope")
        entries = [scope] if isinstance(scope, str) else scope
        paths = [root / n for n in names if refusal(root, n) is None]
        try:
            if isinstance(entries, list) and entries:
                paths += resolve_scope_files(root, [str(e) for e in entries])
        except (PathTraversalError, ValueError, OSError):
            pass  # The check itself refused the scope, so it read none of it.
        out, size = [], 0
        for path in dict.fromkeys(paths):
            if not path.is_file():
                continue
            size += path.stat().st_size
            if size > MAX_SOURCE:
                raise RefError("too much source to compare the text with")
            out.append((path.read_text(encoding="utf-8", errors="replace"),
                        is_config(path.name)))
        return out


__all__ = ["Checkout", "MAX_SOURCE", "NOT_APPROVED", "UNREADABLE", "repository_root"]
