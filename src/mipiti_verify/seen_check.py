"""The check of what the model has not seen, on a git checkout.

The same check runs in CI (``mipiti-verify seen --report``) and in a coding
agent's checkout (``mipiti-verify seen``), so both cut and hash identically.
It reads from the platform the model's components, its baselines, the marks
for the files it examines and the paths the model points at; it reads only
the files that changed since every baseline it uses, each through the
verifier's file-access rule; and it computes, per component, the units at
HEAD no baseline holds and no reconcile marked.

What it sends, with the customer's key: the commit, the baselines it used,
the key's fingerprint, and per component each unseen unit as
``{path_token, unit_token, lines, kind}``. Without a key: the commit, the
baselines and how many files changed per component, nothing else.
"""

from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from . import file_access
from .seen import CHUNKER_VERSION, END, START, SeenKey, Unit, file_units, marker_unit

#: Where a repository declares its exclusions (gitignore syntax).
EXCLUDE_FILE = ".mipiti/seen-exclude"

#: The report's caps (docs/code-seen-spec.md §12): units and files beyond
#: them are counted, not listed.
MAX_UNITS = 5000
MAX_FILES = 1000

#: How many path tokens one read of the marks names.
MARKS_PAGE = 2000


class SeenError(RuntimeError):
    """The check cannot run: no git checkout, git missing, a baseline the
    history cannot place."""


def _git(root: Path, *args: str, data: bytes | None = None, check: bool = True) -> bytes:
    try:
        out = subprocess.run(["git", "-c", f"safe.directory={root}", "-C", str(root), *args],
                             input=data, capture_output=True, timeout=600,
                             env={**os.environ, "LC_ALL": "C", "GIT_TERMINAL_PROMPT": "0"})
    except (OSError, subprocess.SubprocessError) as e:
        raise SeenError(f"git {args[0]}: {e}") from e
    if check and out.returncode != 0:
        raise SeenError(f"git {' '.join(args[:3])}: {out.stderr.decode('utf-8', 'replace')[:300]}")
    return out.stdout if out.returncode == 0 else b""


def repo_identity(root: Path, env: dict[str, str] | None = None) -> str:
    """The repository as components name it: ``host/owner/name``, lowercased,
    from ``GITHUB_REPOSITORY`` in Actions, else the ``origin`` remote."""
    env = env if env is not None else dict(os.environ)
    gh = env.get("GITHUB_REPOSITORY", "").strip()
    if gh:
        host = env.get("GITHUB_SERVER_URL", "https://github.com").split("://")[-1].strip("/")
        return f"{host}/{gh}".lower()
    url = _git(root, "remote", "get-url", "origin", check=False).decode().strip()
    return normalise_repo(url)


def normalise_repo(url: str) -> str:
    """``https://github.com/O/N.git``, ``git@github.com:O/N`` and
    ``github.com/O/N`` all read ``github.com/o/n``."""
    text = (url or "").strip()
    if "://" in text:
        text = text.split("://", 1)[1]
        if "@" in text.split("/", 1)[0]:
            text = text.split("@", 1)[1]
    elif "@" in text and ":" in text:
        text = text.split("@", 1)[1].replace(":", "/", 1)
    text = text.strip("/")
    if text.endswith(".git"):
        text = text[:-4]
    return text.lower()


@dataclass(frozen=True)
class Component:
    id: str
    repo: str
    path: str

    def holds(self, repo: str, rel: str) -> bool:
        if normalise_repo(self.repo) != repo:
            return False
        prefix = self.path.strip("/")
        return not prefix or rel == prefix or rel.startswith(prefix + "/")


def components_of(seen_state: dict[str, Any], repo: str) -> tuple[list[Component], bool]:
    """The model's components naming ``repo``, and whether the model's scope
    is the whole repository because none names it (spec SC1)."""
    comps = [Component(str(c.get("id")), str(c.get("repo_url") or ""), str(c.get("path") or ""))
             for c in seen_state.get("components") or []]
    named = [c for c in comps if c.repo and normalise_repo(c.repo) == repo]
    if named:
        return named, False
    return [Component("", repo, "")], True


def component_of(comps: list[Component], repo: str, rel: str) -> str | None:
    """The most specific component holding ``rel``, or ``None``."""
    best: Component | None = None
    for c in comps:
        if c.holds(repo, rel) and (best is None or len(c.path) > len(best.path)):
            best = c
    return None if best is None else best.id


# --- history ------------------------------------------------------------------------


def head_commit(root: Path) -> str:
    return _git(root, "rev-parse", "HEAD").decode().strip()


def ensure_history(root: Path) -> None:
    """A shallow checkout is deepened, without blobs (commits and trees only),
    so ancestry can be decided; a blob is fetched when a file is read."""
    if _git(root, "rev-parse", "--is-shallow-repository").decode().strip() == "true":
        _git(root, "fetch", "--quiet", "--unshallow", "--filter=blob:none", "origin",
             check=False)


def _ok(root: Path, *args: str) -> bool:
    try:
        return subprocess.run(["git", "-c", f"safe.directory={root}", "-C", str(root), *args],
                              capture_output=True, timeout=600).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def has_commit(root: Path, sha: str) -> bool:
    """Whether the checkout holds commit ``sha``, fetching it (without
    blobs) where it does not."""
    if _ok(root, "cat-file", "-e", f"{sha}^{{commit}}"):
        return True
    _ok(root, "fetch", "--quiet", "--filter=blob:none", "origin", sha)
    return _ok(root, "cat-file", "-e", f"{sha}^{{commit}}")


def is_ancestor(root: Path, older: str, newer: str) -> bool:
    return _ok(root, "merge-base", "--is-ancestor", older, newer)


def maximal_ancestors(root: Path, baselines: Iterable[str], head: str) -> list[str]:
    """The baselines that are ancestors of ``head``, keeping only those no
    other such baseline descends from (spec B2)."""
    usable = [b for b in dict.fromkeys(baselines) if has_commit(root, b)
              and is_ancestor(root, b, head)]
    return [b for b in usable
            if not any(o != b and is_ancestor(root, b, o) for o in usable)]


@dataclass(frozen=True)
class Change:
    """A path whose entry differs between a baseline and HEAD."""

    path: str
    old_mode: str
    new_mode: str
    old_blob: str
    new_blob: str


def changes(root: Path, base: str, working_tree: bool) -> dict[str, Change]:
    """Every path whose entry differs from ``base`` at HEAD (or, with
    ``working_tree``, in the working tree), renames read as a removal and an
    addition."""
    args = ["diff", "--raw", "-z", "--no-renames", "--abbrev=40", base]
    if not working_tree:
        args.append("HEAD")
    out = _git(root, *args).split(b"\0")
    found: dict[str, Change] = {}
    i = 0
    while i + 1 < len(out):
        meta = out[i].decode("utf-8", "replace")
        if not meta.startswith(":"):
            i += 1
            continue
        path = out[i + 1].decode("utf-8", "surrogateescape")
        old_mode, new_mode, old_blob, new_blob, _status = meta[1:].split(" ")[:5]
        found[path] = Change(path, old_mode, new_mode, old_blob, new_blob)
        i += 2
    return found


def blob_at(root: Path, rev: str, path: str) -> bytes | None:
    out = subprocess.run(["git", "-C", str(root), "cat-file", "blob", f"{rev}:{path}"],
                         capture_output=True)
    return out.stdout if out.returncode == 0 else None


def entry_at(root: Path, rev: str, path: str) -> tuple[str, str] | None:
    """``(mode, object id)`` of ``path`` at ``rev``, or ``None``."""
    out = _git(root, "ls-tree", "-z", rev, "--", path, check=False).split(b"\0")[0]
    if not out:
        return None
    meta = out.split(b"\t", 1)[0].decode().split(" ")
    return meta[0], meta[2]


# --- units of a path at a revision ------------------------------------------------


def units_at(root: Path, rev: str | None, path: str, mode: str, oid: str) -> list[Unit]:
    """The units of ``path`` as ``rev`` holds it (``None``: the working
    tree). A deleted path has its one ``deleted`` unit; a submodule its
    commit; a symlink its target; any other file its content's units and,
    where executable, a ``mode`` unit."""
    if not mode or mode == "000000":
        return [marker_unit("deleted")]
    if mode == "160000":
        return [marker_unit("submodule", oid)]
    if mode == "120000":
        target = (blob_at(root, rev, path) if rev else
                  os.readlink(root / path).encode()) or b""
        return [marker_unit("symlink", target.decode("utf-8", "replace"))]
    data = blob_at(root, rev, path) if rev else (root / path).read_bytes()
    units = file_units(data or b"")
    if mode == "100755":
        units.append(marker_unit("mode", mode))
    return units


# --- exclusions --------------------------------------------------------------------


def attribute_excluded(root: Path, paths: list[str]) -> set[str]:
    """Paths git attributes mark ``linguist-generated`` or
    ``linguist-vendored`` (spec E1)."""
    if not paths:
        return set()
    out = _git(root, "check-attr", "-z", "--stdin", "linguist-generated", "linguist-vendored",
               data="\0".join(paths).encode() + b"\0", check=False).split(b"\0")
    hit: set[str] = set()
    for i in range(0, len(out) - 2, 3):
        value = out[i + 2].decode()
        if value in ("set", "true"):
            hit.add(out[i].decode("utf-8", "surrogateescape"))
    return hit


def declared_excluded(root: Path, rev: str | None, paths: list[str]) -> set[str]:
    """Paths the repository's exclusion file at ``rev`` (the working tree
    where ``None``) matches, in gitignore syntax (spec E2)."""
    data = blob_at(root, rev, EXCLUDE_FILE) if rev else (
        (root / EXCLUDE_FILE).read_bytes() if (root / EXCLUDE_FILE).is_file() else None)
    if not data or not paths:
        return set()
    patterns = root / ".git" / "mipiti-seen-exclude"
    try:
        patterns = Path(_git(root, "rev-parse", "--git-path", "mipiti-seen-exclude")
                        .decode().strip())
        if not patterns.is_absolute():
            patterns = root / patterns
    except SeenError:
        pass
    patterns.write_bytes(data)
    # ls-files with --exclude-from reads the declared patterns alone, not the
    # repository's own .gitignore files.
    listed =_git(root, "ls-files", "-z", "--cached", "--ignored",
                  f"--exclude-from={patterns}", "--", *paths, check=False).split(b"\0")
    return {p.decode("utf-8", "surrogateescape") for p in listed if p}


# --- the check ---------------------------------------------------------------------


@dataclass
class Item:
    component: str
    path: str
    unit: Unit
    kind: str


@dataclass
class Result:
    commit: str
    repo: str
    baselines: list[str]
    whole_repo: bool
    no_baseline: bool = False
    items: list[Item] = field(default_factory=list)
    changed_files: dict[str, int] = field(default_factory=dict)
    outside: int = 0
    refused: list[tuple[str, str]] = field(default_factory=list)
    conflicts: list[str] = field(default_factory=list)


def _kind(unit: Unit, seen_units: set[tuple[bytes, bytes, int]], seen_chunks: set[bytes],
          seen_order: dict[bytes, int]) -> str:
    """Why a unit is unseen: new content, a duplication of a seen pair, a
    reorder of seen chunks, or the seam a deletion left."""
    if unit.prev.startswith(b"\x00") and unit.prev not in (START,):
        return {b"\x00deleted": "deleted_path", b"\x00mode": "mode",
                b"\x00submodule": "submodule", b"\x00symlink": "mode",
                b"\x00BINARY": "binary", b"\x00refused": "refused"}.get(unit.prev, "added")
    if unit.cur not in seen_chunks and unit.cur != END:
        return "added"
    if (unit.prev, unit.cur, 1) in seen_units:
        return "duplicated"
    a, b = seen_order.get(unit.prev), seen_order.get(unit.cur)
    if a is not None and b is not None and a > b:
        return "reordered"
    return "joined"


def check(root: Path, seen_state: dict[str, Any], key: SeenKey | None, *,
          working_tree: bool = False, marks_for: Any = None,
          env: dict[str, str] | None = None) -> Result:
    """What the model has not seen at this checkout. ``seen_state`` is the
    platform's read (components, baselines, protected paths); ``marks_for``
    answers ``{path_token: [unit_token, ...]}`` for a list of path tokens."""
    root = Path(root)
    repo = repo_identity(root, env)
    head = head_commit(root)
    comps, whole = components_of(seen_state, repo)
    ensure_history(root)
    declared = [str(b.get("commit")) for b in seen_state.get("baselines") or []
                if normalise_repo(str(b.get("repo") or repo)) == repo]
    bases = maximal_ancestors(root, declared, head)
    result = Result(commit=head, repo=repo, baselines=bases, whole_repo=whole)
    if not bases:
        result.no_baseline = True
        return result
    per_base = [changes(root, b, working_tree) for b in bases]
    # A file equal to its state at any maximal baseline is entirely seen.
    changed = set(per_base[0])
    for c in per_base[1:]:
        changed &= set(c)
    paths = sorted(changed)
    protected = {str(p).strip("/") for p in seen_state.get("protected_paths") or []}
    excluded = attribute_excluded(root, paths)
    scoped: list[tuple[str, str]] = []
    for rel in paths:
        comp = component_of(comps, repo, rel)
        if comp is None:
            result.outside += 1
            continue
        result.changed_files[comp] = result.changed_files.get(comp, 0) + 1
        scoped.append((comp, rel))
    if key is None:
        return result
    marks = _read_marks(key, [rel for _, rel in scoped] + [EXCLUDE_FILE], marks_for)
    # The exclusion file counts only once its own change is seen (spec E2).
    exclusion_seen = _path_seen(root, key, bases, EXCLUDE_FILE, working_tree, marks)
    declared_ex = declared_excluded(root, None if working_tree else head, paths) \
        if exclusion_seen else set()
    for comp, rel in scoped:
        if rel in protected and (rel in excluded or rel in declared_ex):
            result.conflicts.append(rel)
        elif rel in excluded or rel in declared_ex:
            continue
        refusal = file_access.refusal(root, rel) if working_tree or (root / rel).exists() else None
        if refusal and (root / rel).exists():
            result.refused.append((rel, refusal))
            unit = marker_unit("refused")
            if key.unit_token(rel, unit) not in marks.get(key.path_token(rel), set()):
                result.items.append(Item(comp, rel, unit, "refused"))
            continue
        _compare(root, key, bases, per_base, rel, comp, working_tree, marks, result)
    return result


def _read_marks(key: SeenKey, paths: list[str], marks_for: Any) -> dict[str, set[str]]:
    tokens = [key.path_token(p) for p in dict.fromkeys(paths)]
    found: dict[str, set[str]] = {}
    if marks_for is None:
        return found
    for i in range(0, len(tokens), MARKS_PAGE):
        page = marks_for(tokens[i:i + MARKS_PAGE]) or {}
        for pt, units in page.items():
            found.setdefault(pt, set()).update(units)
    return found


def _head_units(root: Path, rel: str, working_tree: bool) -> list[Unit]:
    if working_tree:
        full = root / rel
        if not full.exists() and not full.is_symlink():
            return [marker_unit("deleted")]
        if full.is_symlink():
            return [marker_unit("symlink", os.readlink(full))]
        units = file_units(full.read_bytes())
        if os.access(full, os.X_OK):
            units.append(marker_unit("mode", "100755"))
        return units
    entry = entry_at(root, "HEAD", rel)
    if entry is None:
        return [marker_unit("deleted")]
    return units_at(root, "HEAD", rel, entry[0], entry[1])


def _path_seen(root: Path, key: SeenKey, bases: list[str], rel: str, working_tree: bool,
               marks: dict[str, set[str]]) -> bool:
    head_units = _head_units(root, rel, working_tree)
    seen = set(marks.get(key.path_token(rel), set()))
    for b in bases:
        entry = entry_at(root, b, rel)
        if entry:
            seen |= {key.unit_token(rel, u) for u in units_at(root, b, rel, *entry)}
        else:
            seen.add(key.unit_token(rel, marker_unit("deleted")))
    return all(key.unit_token(rel, u) in seen for u in head_units)


def _compare(root: Path, key: SeenKey, bases: list[str], per_base: list[dict[str, Change]],
             rel: str, comp: str, working_tree: bool, marks: dict[str, set[str]],
             result: Result) -> None:
    head_units = _head_units(root, rel, working_tree)
    seen_tokens = set(marks.get(key.path_token(rel), set()))
    seen_units: set[tuple[bytes, bytes, int]] = set()
    seen_chunks: set[bytes] = set()
    seen_order: dict[bytes, int] = {}
    for b in bases:
        entry = entry_at(root, b, rel)
        base_units = units_at(root, b, rel, *entry) if entry else [marker_unit("deleted")]
        for i, u in enumerate(base_units):
            seen_tokens.add(key.unit_token(rel, u))
            seen_units.add((u.prev, u.cur, u.k))
            seen_chunks.add(u.cur)
            seen_order.setdefault(u.cur, i)
    for u in head_units:
        if key.unit_token(rel, u) in seen_tokens:
            continue
        result.items.append(Item(comp, rel, u, _kind(u, seen_units, seen_chunks, seen_order)))


def report_body(result: Result, key: SeenKey | None, *, ref: str) -> dict[str, Any]:
    """The report sent to the platform (spec §12). Without a key it carries
    no path and no token."""
    body: dict[str, Any] = {
        "commit": result.commit, "ref": ref, "repo": result.repo,
        "chunker_version": CHUNKER_VERSION, "baselines": result.baselines,
        "no_baseline": result.no_baseline, "whole_repo": result.whole_repo,
        "changed_files": result.changed_files, "outside_files": result.outside,
    }
    if key is None:
        body["keyed"] = False
        return body
    body["keyed"] = True
    body["key_fingerprint"] = key.fingerprint
    listed: dict[str, list[dict[str, str]]] = {}
    files: set[str] = set()
    over = 0
    for n, item in enumerate(result.items):
        if n >= MAX_UNITS or (item.path not in files and len(files) >= MAX_FILES):
            over += 1
            continue
        files.add(item.path)
        listed.setdefault(item.component, []).append({
            "path_token": key.path_token(item.path),
            "unit_token": key.unit_token(item.path, item.unit),
            "lines": item.unit.lines, "kind": item.kind})
    body["unseen"] = listed
    body["unseen_over_caps"] = over
    body["conflicts"] = [key.path_token(p) for p in result.conflicts]
    return body


__all__ = ["Change", "Component", "EXCLUDE_FILE", "Item", "Result", "SeenError", "check",
           "component_of", "components_of", "normalise_repo", "repo_identity", "report_body"]
