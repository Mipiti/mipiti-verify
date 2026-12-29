"""What the repository itself says about a run: its path keys, who may approve
a check, who may read the originals, and the files it holds.

Read from the checkout at the run's commit and from nowhere else, so the
server can neither add a key nor name a file CI did not find itself.
"""

from __future__ import annotations

import json
import re
from functools import cached_property
from pathlib import Path
from typing import Any

from .approvals import APPROVERS_FILE, parse_approvers, problem
from .code_refs import KINDS, TOKEN, PathKeys, RefError
from .file_access import refusal, repository_files, repository_root
from .originals import READERS_FILE, Reader, parse_readers
from .outbound import Outbound, is_config
from .path_key import load_keys

#: Why an assertion was not run.
NOT_APPROVED = "not_approved"
UNREADABLE = "unreadable_reference"

#: The most source text one result's filter compares against. Past it the
#: text is withheld rather than sent half checked. No less than a scope may
#: hold (``verifiers.SCOPE_MAX_TOTAL_SIZE``), so a check that ran is explained.
MAX_SOURCE = 32 * 1024 * 1024


def committed_readers(root: Path) -> list[Reader]:
    """The readers the repository's default branch lists at its head, as its
    ``origin`` answers now: who may be given what CI already encrypted. The
    working tree and other branches are not asked, since nobody reviewed
    them. Moves no branch and writes no file of the checkout."""
    from .seen_check import SeenError, _git  # noqa: PLC0415

    said = _git(root, "ls-remote", "--symref", "origin", "HEAD").decode("utf-8", "replace")
    head = next((sha for sha, _, ref in (line.partition("\t") for line in said.splitlines())
                 if ref == "HEAD" and re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", sha)), "")
    if not head:
        raise SeenError("the repository's origin names no default branch")
    if not _git(root, "rev-parse", "-q", "--verify", f"{head}^{{commit}}", check=False):
        _git(root, "fetch", "-q", "--no-tags", "--no-write-fetch-head", "origin", head)
    if not _git(root, "ls-tree", head, "--", READERS_FILE):
        return []
    return parse_readers(_git(root, "show", f"{head}:{READERS_FILE}"))


class Checkout:
    def __init__(self, project_root: Path) -> None:
        self.project_root = Path(project_root).resolve()
        self.root = repository_root(self.project_root)

    @property
    def below(self) -> str:
        """The project root's own path from the repository's root, ``""``
        where they are one."""
        path = self.project_root.relative_to(self.root).as_posix()
        return "" if path == "." else path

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
        found = set(repository_files(self.root))
        if self.below:
            found.update([p[len(self.below) + 1:] for p in found
                          if p.startswith(self.below + "/")])
        return frozenset(found)

    # -- what CI runs

    def admit(self, model_id: str, served: dict[str, Any]) \
            -> tuple[dict[str, Any] | None, str, str]:
        """``(the assertion to verify, "", "")``, its references opened, or
        ``(None, why, in words)`` for one CI does not run. The approval is
        checked over the assertion as it was served, before anything of it is
        opened. What is verified holds what was approved, the id it is
        answered under and the verdict stored for it, which has a check of its
        own (``Runner._own_verdict``): nothing else served with it reaches a
        verifier. A repository with no path key stops the run
        (:class:`RefError`)."""
        type_ = str(served.get("type") or "")
        params = served.get("params") or {}
        description = str(served.get("description") or "")
        refused = problem(served.get("approval"), self.approvers, model_id, type_, params,
                          description)
        if refused:
            return None, NOT_APPROVED, f"Not run: {refused}."
        keys = self.keys
        try:
            opened = keys.open_params(type_, params)
        except RefError as e:
            return None, UNREADABLE, f"Not run: {e}."
        return {"id": served.get("id", ""), "type": type_, "params": opened,
                "description": description, "tier2_cached": served.get("tier2_cached")}, "", ""

    # -- what CI says

    def outbound(self, served: dict[str, Any],
                 sources: list[tuple[str, bool]]) -> Outbound:
        """The text filter of one result of an assertion, as it was
        ``served``, over the texts its check read. What it states is taken as
        the server holds it, so a value it holds encrypted is never among
        what may be repeated, and is one of those removed."""
        params = {k: v for k, v in (served.get("params") or {}).items()
                  if k != "target_content"}
        stated = [str(served.get("description") or ""), *(str(v) for v in params.values())]
        if sum(len(text) for text, _ in sources) > MAX_SOURCE:
            raise RefError("too much source to compare the text with")
        return Outbound(sources, stated=stated, files=self.files, hidden=self.hidden(served))

    def hidden(self, served: dict[str, Any]) -> list[str]:
        """Every value a served assertion holds as a token of this
        repository's, opened: what the server is not to learn."""
        found: list[str] = []
        for token in dict.fromkeys(TOKEN.findall(json.dumps(served.get("params") or {}))):
            for kind in KINDS:
                if not self.keys.opens(token, kind):
                    continue
                if kind == "cite":
                    found += self.keys.open_cite(token).values()
                else:
                    found.append(self.keys.open_text(token, kind))
        return found

    def sources(self, params: dict[str, Any], root: Path) -> list[tuple[str, bool]]:
        """The texts of the files ``params`` (opened) names, for the filter.
        A file the file-access rule refuses was never read by the check."""
        from .verifiers import PathTraversalError, names_a_library, resolve_scope_files
        from .verifiers.sound import MODE_TYPED_BOUNDARY, files_quoted

        names = [str(params[f]) for f in ("file", "scope_file", "manifest") if params.get(f)]
        mechanism = str(params.get("mechanism") or "")
        if "::" in mechanism:
            names.append(mechanism.partition("::")[0])
        scope = params.get("scope")
        entries = [scope] if isinstance(scope, str) else scope
        paths = [root / n for n in names if refusal(root, n) is None]
        try:
            if names_a_library(params):
                # Read whole, one file at a time; a result says something of
                # these files alone, so no other's text can be in it.
                paths += files_quoted(params, root, MODE_TYPED_BOUNDARY)
            elif isinstance(entries, list) and entries:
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


__all__ = ["Checkout", "MAX_SOURCE", "NOT_APPROVED", "UNREADABLE", "committed_readers",
           "repository_root"]
