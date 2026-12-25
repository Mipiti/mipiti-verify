"""The check of what the model has not seen, on a git checkout, run in CI.

It reads from the platform the model's components, its baselines, the marks
for the files it examines and the paths the model points at; it reads only
the files that changed since every baseline it uses, each through the
verifier's file-access rule; and it computes, per component, the units at
HEAD no baseline holds and no reconcile marked. Only CI computes tokens: an
agent reads what a report lists (``mipiti-verify seen --open``).

What it sends, with CI's token key: the commit, the baselines it used, the
key's fingerprint, per component each unseen unit as ``{path_token,
unit_token, kind}``, and the units' locations sealed to the agents the
repository lists at this commit (:mod:`mipiti_verify.seen_locations`).
Without a key: the commit, the baselines and how many files changed per
component. After a new path key it also says, with either, which components
are where they were when a baseline was taken, by the encrypted path the
platform served.
"""

from __future__ import annotations

import os
import re
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from . import file_access
from .seen import CHUNKER_VERSION, END, START, SeenKey, Unit, file_units, marker_unit
from .seen_locations import (AGENTS_FILE, FILE_SLOT, MAX_PLAINTEXT, Agent, LocationsError,
                             associated_data, padded_size, parse_roster, path_slots, seal,
                             unit_order)

#: Where a repository declares its exclusions (gitignore syntax).
EXCLUDE_FILE = ".mipiti/seen-exclude"
ATTRIBUTES_FILE = ".gitattributes"


def is_exclusion_source(rel: str) -> bool:
    """A file that excludes others: the exclusion file and every git
    attributes file. Each is in every model's scope and excludes nothing
    until its own change is seen."""
    return (rel == EXCLUDE_FILE or rel == ATTRIBUTES_FILE
            or rel.endswith("/" + ATTRIBUTES_FILE))

#: The report's caps, as the platform takes them: units and files beyond
#: them are counted, not listed.
MAX_UNITS = 5000
MAX_FILES = 1000

#: How many path tokens one read of the marks names.
MARKS_PAGE = 2000

_COMMIT = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")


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
    """``https://github.com/O/N.git``, ``git@github.com:O/N``,
    ``ssh://git@github.com:22/O/N`` and ``github.com/O/N`` all read
    ``github.com/o/n``: the port of an SSH address is the SSH service's."""
    text = (url or "").strip()
    if "://" in text:
        scheme, text = text.split("://", 1)
        if "@" in text.split("/", 1)[0]:
            text = text.split("@", 1)[1]
        if "ssh" in scheme.lower():
            text = re.sub(r"^([^/]*):\d+(?=/|$)", r"\1", text)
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
    is the whole repository because none names it."""
    comps = [Component(str(c.get("id")), str(c.get("repo_url") or ""), str(c.get("path") or ""))
             for c in seen_state.get("components") or []]
    named = [c for c in comps if c.repo and normalise_repo(c.repo) == repo]
    if named:
        return named, False
    return [Component("*", repo, "")], True


def opened_state(seen_state: dict[str, Any], root: Path, repo: str) -> dict[str, Any]:
    """The platform's read with its encrypted paths opened by this
    repository's keys (``.mipiti/path-key``), which are read only where it
    holds one. A component of the model naming ``repo`` whose path does not
    open stops the check: without it the scope would be a guess. One of
    another model is left out, so its files count as in no model. A path the
    model points at that does not open is another repository's.

    A baseline answers for a component where the component is now. One whose
    path was encrypted again since is served beside the baseline as it was
    recorded (``restated``), and only this checkout can tell that both are
    one place: the baseline covers it where they are. ``restated`` is left
    naming those, each with the reference the component has now, which is what
    the run says of them."""
    from .checkout import Checkout
    from .code_refs import is_token, normalise

    checkout = Checkout(root)

    def here(c: dict[str, Any]) -> bool:
        return bool(c.get("path")) and normalise_repo(str(c.get("repo_url") or "")) == repo

    comps, others, named = [], [], []
    for c in seen_state.get("components") or []:
        if here(c):
            try:
                c = {**c, "path": checkout.keys.open_path(str(c["path"]))}
            except ValueError as e:
                raise SeenError(f"component {c.get('id')}: {e}") from e
        comps.append(c)
    for c in seen_state.get("other_components") or []:
        if here(c):
            try:
                c = {**c, "path": checkout.keys.open_path(str(c["path"]))}
            except ValueError:
                continue
        others.append(c)
    for token in seen_state.get("protected_paths") or []:
        try:
            named.append(checkout.keys.open_place(str(token)))
        except ValueError:
            continue
    now = {str(c.get("id")): normalise(str(c["path"])) for c in comps if here(c)}

    def same_place(cid: str, was: Any) -> bool:
        try:
            path = checkout.keys.open_path(str(was)) if is_token(was) else normalise(str(was))
        except ValueError:
            return False
        return bool(path) and now.get(cid) == path

    refs = {str(c.get("id")): c.get("path") for c in seen_state.get("components") or []}
    baselines = []
    for b in seen_state.get("baselines") or []:
        restated = b.get("restated") if isinstance(b, dict) else None
        if restated is not None:
            same = {c: refs[c] for c, was in restated.items() if same_place(c, was)} \
                if isinstance(restated, dict) else {}
            b = {**b, "components": [*(b.get("components") or []), *same],
                 "restated": {c: ref for c, ref in same.items() if is_token(ref)}}
        baselines.append(b)
    return {**seen_state, "components": comps, "other_components": others,
            "baselines": baselines,
            "protected_paths": [p for p in named if p and not any(c in p for c in "*?[")]}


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
    so ancestry can be decided; a blob is fetched when a file is read. One
    that stays shallow (no remote, no credentials, a history it cannot write)
    is refused: a baseline missing from a cut history would read as no
    baseline at all."""
    def shallow() -> bool:
        return _git(root, "rev-parse", "--is-shallow-repository").decode().strip() == "true"

    if shallow():
        _git(root, "fetch", "--quiet", "--unshallow", "--filter=blob:none", "origin",
             check=False)
        if shallow():
            raise SeenError("the checkout's history is shallow and could not be deepened: "
                            "check out the whole history (actions/checkout with "
                            "fetch-depth: 0)")


def _ok(root: Path, *args: str) -> bool:
    try:
        return subprocess.run(["git", "-c", f"safe.directory={root}", "-C", str(root), *args],
                              capture_output=True, timeout=600).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def has_commit(root: Path, sha: str) -> bool:
    """Whether the checkout holds commit ``sha``, fetching it (without
    blobs) where it does not. The server names it, so only a whole commit id
    is given to git: anything else could be an option, or a ref to write."""
    if not _COMMIT.fullmatch(sha):
        return False
    if _ok(root, "cat-file", "-e", f"{sha}^{{commit}}"):
        return True
    _ok(root, "fetch", "--quiet", "--filter=blob:none", "origin", sha)
    return _ok(root, "cat-file", "-e", f"{sha}^{{commit}}")


def is_ancestor(root: Path, older: str, newer: str) -> bool:
    return _ok(root, "merge-base", "--is-ancestor", older, newer)


def maximal_ancestors(root: Path, baselines: Iterable[str], head: str) -> list[str]:
    """The baselines that are ancestors of ``head``, keeping only those no
    other such baseline descends from: every branch merged in keeps the
    baseline it advanced, which a newest-by-date pick (dates can be forged)
    would drop."""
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


def changes(root: Path, base: str) -> dict[str, Change]:
    """Every path whose entry differs from ``base`` at HEAD, renames read as
    a removal and an addition."""
    out = _git(root, "diff", "--raw", "-z", "--no-renames", "--abbrev=40", base, "HEAD").split(b"\0")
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


def units_at(root: Path, rev: str, path: str, mode: str, oid: str) -> list[Unit]:
    """The units of ``path`` as ``rev`` holds it. A deleted path has its one
    ``deleted`` unit; a submodule its commit; a symlink its target; any other
    file its content's units and, where executable, a ``mode`` unit."""
    if not mode or mode == "000000":
        return [marker_unit("deleted")]
    if mode == "160000":
        return [marker_unit("submodule", oid)]
    if mode == "120000":
        target = blob_at(root, rev, path) or b""
        return [marker_unit("symlink", target.decode("utf-8", "replace"))]
    units = file_units(blob_at(root, rev, path) or b"")
    if mode == "100755":
        units.append(marker_unit("mode", mode))
    return units


# --- exclusions --------------------------------------------------------------------


def names_at(root: Path, rev: str) -> list[str]:
    """Every path ``rev`` holds."""
    out = _git(root, "ls-tree", "-r", "-z", "--name-only", rev)
    return sorted({p.decode("utf-8", "surrogateescape") for p in out.split(b"\0") if p})


class AttributesUnreadable(SeenError):
    """This git cannot read attributes as a commit held them
    (``check-attr --source`` needs git 2.40)."""


def attribute_excluded(root: Path, rev: str, paths: list[str]) -> set[str]:
    """Paths git attributes at ``rev`` mark ``linguist-generated`` or
    ``linguist-vendored``."""
    if not paths:
        return set()
    args = ["check-attr", f"--source={rev}", "-z", "--stdin"]
    try:
        out = _git(root, *args, "linguist-generated", "linguist-vendored",
                   data="\0".join(paths).encode() + b"\0").split(b"\0")
    except SeenError as e:
        raise AttributesUnreadable(str(e)) from e
    hit: set[str] = set()
    for i in range(0, len(out) - 2, 3):
        if out[i + 2].decode() in ("set", "true"):
            hit.add(out[i].decode("utf-8", "surrogateescape"))
    return hit


def pattern_matches(patterns: bytes, paths: list[str]) -> set[str]:
    """The paths gitignore-syntax ``patterns`` match, read by git itself in a
    scratch repository so nothing but the patterns applies."""
    if not patterns or not paths:
        return set()
    with tempfile.TemporaryDirectory(prefix="mipiti-seen-") as tmp:
        scratch = Path(tmp)
        (scratch / "patterns").write_bytes(patterns)
        _git(scratch, "init", "-q")
        out = subprocess.run(
            ["git", "-C", str(scratch), "-c", f"core.excludesFile={scratch / 'patterns'}",
             "check-ignore", "--no-index", "-z", "--stdin"],
            input="\0".join(paths).encode() + b"\0", capture_output=True, timeout=600)
        if out.returncode not in (0, 1):
            raise SeenError(f"git check-ignore: {out.stderr.decode('utf-8', 'replace')[:300]}")
        return {p.decode("utf-8", "surrogateescape") for p in out.stdout.split(b"\0") if p}


def declared_excluded(root: Path, rev: str, paths: list[str]) -> set[str]:
    """Paths the repository's exclusion file at ``rev`` matches, in gitignore
    syntax."""
    data = blob_at(root, rev, EXCLUDE_FILE)
    return pattern_matches(data or b"", [p for p in paths if p != EXCLUDE_FILE])


# --- the check ---------------------------------------------------------------------


@dataclass
class Item:
    component: str
    path: str
    unit: Unit
    kind: str


#: A baseline taken with no component naming the repository covers all of it.
WHOLE = "*"


@dataclass(frozen=True)
class Base:
    """A baseline: its commit, the components it was taken in scope of
    (``{"*"}``: the whole repository), and the paths excluded there."""

    commit: str
    components: frozenset[str]
    excluded: frozenset[str] = frozenset()

    def covers(self, comp: str, rel: str) -> bool:
        """Whether this baseline answers for ``rel`` in ``comp``: in its scope
        (an exclusion source always is) and not excluded there."""
        if rel in self.excluded:
            return False
        return (is_exclusion_source(rel) or WHOLE in self.components
                or comp in self.components)


@dataclass
class Result:
    commit: str
    repo: str
    baselines: list[str]
    whole_repo: bool
    scope: list[str] = field(default_factory=list)
    no_baseline: bool = False
    items: list[Item] = field(default_factory=list)
    changed_files: dict[str, int] = field(default_factory=dict)
    outside: int = 0
    # Of the files outside the model, those no other model of the workspace
    # holds either.
    in_no_model: int = 0
    refused: list[tuple[str, str]] = field(default_factory=list)
    conflicts: list[str] = field(default_factory=list)
    # Of the baselines used, the components found where they were when it was
    # taken, each by the reference it has now (``opened_state``).
    restated: dict[str, dict[str, str]] = field(default_factory=dict)
    # Which scope the platform served: the report says what it read, so a
    # component moved meanwhile is not taken as read where it is.
    scope_id: str = ""
    # The agents the repository lists at this commit: the report's locations
    # are sealed to them alone.
    agents: list[Agent] = field(default_factory=list)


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
          marks_for: Any = None, env: dict[str, str] | None = None) -> Result:
    """What the model has not seen at this checkout's HEAD. ``seen_state`` is
    the platform's read (components, baselines, protected paths);
    ``marks_for`` answers ``{path_token: [unit_token, ...]}`` for a list of
    path tokens. The agents are read from HEAD's own roster, whatever the
    platform serves."""
    root = Path(root)
    repo = repo_identity(root, env)
    head = head_commit(root)
    comps, whole = components_of(seen_state, repo)
    ensure_history(root)
    try:
        agents = parse_roster(blob_at(root, head, AGENTS_FILE))
    except LocationsError as e:
        raise SeenError(str(e)) from e
    offered: dict[str, set[str]] = {}
    restated: dict[str, dict[str, str]] = {}
    for b in seen_state.get("baselines") or []:
        if normalise_repo(str(b.get("repo") or repo)) == repo and b.get("commit"):
            offered.setdefault(str(b["commit"]), set()).update(
                str(c) for c in b.get("components") or [])
            restated.setdefault(str(b["commit"]), {}).update(b.get("restated") or {})
    commits = maximal_ancestors(root, list(offered), head)
    result = Result(commit=head, repo=repo, baselines=commits, whole_repo=whole,
                    scope=[WHOLE] if whole else sorted(c.id for c in comps), agents=agents,
                    restated={c: restated[c] for c in commits if restated[c]},
                    scope_id=str(seen_state.get("scope_id") or ""))
    if not commits:
        result.no_baseline = True
        return result
    rev = "HEAD"
    here = names_at(root, rev)
    # Attributes are read as each commit held them where this git can; where
    # it cannot, no attribute excludes anything, here or at a baseline, so
    # nothing is hidden that should not be.
    use_attributes = True
    bases: list[Base] = []
    for c in commits:
        excluded: set[str] = set()
        there = names_at(root, c)
        excluded |= declared_excluded(root, c, there)
        if use_attributes:
            try:
                excluded |= attribute_excluded(root, c, there)
            except AttributesUnreadable:
                use_attributes = False
        bases.append(Base(c, frozenset(offered[c]), frozenset(excluded)))
    if not use_attributes:
        bases = [Base(b.commit, b.components, frozenset(declared_excluded(
            root, b.commit, names_at(root, b.commit)))) for b in bases]

    def comp_of(rel: str) -> str | None:
        return "" if is_exclusion_source(rel) else component_of(comps, repo, rel)

    # A file is wholly seen where some baseline answers for it and holds it
    # as it is here; every other file is examined.
    candidates: set[str] | None = None
    for b in bases:
        changed = set(changes(root, b.commit))
        uncovered = {p for p in here
                     if (c := comp_of(p)) is not None and not b.covers(c, p)}
        open_here = changed | uncovered | {p for p in b.excluded if comp_of(p) is not None}
        candidates = open_here if candidates is None else candidates & open_here
    paths = sorted(candidates or ())
    # What an exclusion may not hide: a path the model's answers
    # cite or its assertions name, and everything under a directory one
    # names; and a component's own path where it names one file.
    named = {str(p).strip("/") for p in seen_state.get("protected_paths") or []} - {""}
    component_paths = {c.path.strip("/") for c in comps}

    def is_protected(rel: str) -> bool:
        return rel in component_paths or any(rel == p or rel.startswith(p + "/")
                                             for p in named)
    # The components of the workspace's other models naming this repository:
    # a file outside this model and all of them is code no model covers.
    others = [Component(str(c.get("id")), str(c.get("repo_url") or ""), str(c.get("path") or ""))
              for c in seen_state.get("other_components") or []]
    scoped: list[tuple[str, str]] = []
    for rel in paths:
        comp = comp_of(rel)
        if comp is None:
            result.outside += 1
            if component_of(others, repo, rel) is None:
                result.in_no_model += 1
            continue
        result.changed_files[comp] = result.changed_files.get(comp, 0) + 1
        scoped.append((comp, rel))
    if key is None:
        return result
    marks = _read_marks(key, [rel for _, rel in scoped] + [EXCLUDE_FILE], marks_for)
    # The exclusion file counts only once its own change is seen, and git's
    # attributes only once every attributes file changed since the baselines
    # is: otherwise a change could exclude its own code.
    exclusion_seen = _path_seen(root, key, bases, EXCLUDE_FILE, marks)
    attributes_seen = all(_path_seen(root, key, bases, rel, marks)
                          for rel in paths
                          if is_exclusion_source(rel) and rel != EXCLUDE_FILE)
    scoped_paths = [rel for _, rel in scoped]
    excluded_here = (attribute_excluded(root, rev, scoped_paths)
                     if use_attributes and attributes_seen else set())
    if exclusion_seen:
        excluded_here |= declared_excluded(root, rev, scoped_paths)
    for comp, rel in scoped:
        if rel in excluded_here:
            if is_protected(rel):
                result.conflicts.append(rel)
            else:
                continue
        refusal = file_access.refusal(root, rel) if (root / rel).exists() else None
        if refusal:
            result.refused.append((rel, refusal))
            unit = marker_unit("refused")
            if key.unit_token(rel, unit) not in marks.get(key.path_token(rel), set()):
                result.items.append(Item(comp, rel, unit, "refused"))
            continue
        _compare(root, key, [b for b in bases if b.covers(comp, rel)], rel, comp, marks, result)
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


def _head_units(root: Path, rel: str) -> list[Unit]:
    entry = entry_at(root, "HEAD", rel)
    if entry is None:
        return [marker_unit("deleted")]
    return units_at(root, "HEAD", rel, entry[0], entry[1])


def _path_seen(root: Path, key: SeenKey, bases: list[Base], rel: str,
               marks: dict[str, set[str]]) -> bool:
    head_units = _head_units(root, rel)
    seen = set(marks.get(key.path_token(rel), set()))
    for b in bases:
        if not b.covers("", rel):
            continue
        entry = entry_at(root, b.commit, rel)
        if entry:
            seen |= {key.unit_token(rel, u) for u in units_at(root, b.commit, rel, *entry)}
        else:
            seen.add(key.unit_token(rel, marker_unit("deleted")))
    return all(key.unit_token(rel, u) in seen for u in head_units)


def _compare(root: Path, key: SeenKey, bases: list[Base], rel: str, comp: str,
             marks: dict[str, set[str]], result: Result) -> None:
    """The units of ``rel`` here that no baseline answering for it holds and
    no reconcile marked."""
    head_units = _head_units(root, rel)
    seen_tokens = set(marks.get(key.path_token(rel), set()))
    seen_units: set[tuple[bytes, bytes, int]] = set()
    seen_chunks: set[bytes] = set()
    seen_order: dict[bytes, int] = {}
    for b in bases:
        entry = entry_at(root, b.commit, rel)
        base_units = units_at(root, b.commit, rel, *entry) if entry else [marker_unit("deleted")]
        for i, u in enumerate(base_units):
            seen_tokens.add(key.unit_token(rel, u))
            seen_units.add((u.prev, u.cur, u.k))
            seen_chunks.add(u.cur)
            seen_order.setdefault(u.cur, i)
    for u in head_units:
        if key.unit_token(rel, u) in seen_tokens:
            continue
        result.items.append(Item(comp, rel, u, _kind(u, seen_units, seen_chunks, seen_order)))


def report_body(result: Result, key: SeenKey | None, *, ref: str,
                model_id: str = "") -> dict[str, Any]:
    """The report sent to the platform. Without a key it carries no path and
    no unit; with one, no path or line range in the clear: the locations
    are sealed to the agents the repository lists (none listed, none sent).
    The model id and the locations are part of what a run signs, so a report
    signed for one model is not taken for another, nor its locations
    changed. ``restated`` names a component's encrypted path as the platform
    served it, so what a baseline covers no longer needs the key it was
    recorded with."""
    body: dict[str, Any] = {
        "model_id": model_id, "commit": result.commit, "ref": ref, "repo": result.repo,
        "chunker_version": CHUNKER_VERSION, "baselines": result.baselines,
        "no_baseline": result.no_baseline, "whole_repo": result.whole_repo,
        "scope": result.scope,
        "changed_files": result.changed_files, "outside_files": result.outside,
        "in_no_model": result.in_no_model,
    }
    if result.restated:
        body["restated"] = result.restated
    if result.scope_id:
        body["scope_id"] = result.scope_id
    if key is None:
        body["keyed"] = False
        return body
    body["keyed"] = True
    body["key_fingerprint"] = key.fingerprint
    listed: dict[str, list[dict[str, str]]] = {}
    where: dict[str, tuple[str, str]] = {}
    files: set[str] = set()
    slots = 0
    over = 0
    for item in result.items:
        new_file = item.path not in files
        grown = slots + (path_slots(item.path) if new_file else 0)
        units = sum(map(len, listed.values())) + 1
        # The units past the caps, or past what one report's locations hold
        # (long paths take more than their slot), are counted, not listed.
        if (units > MAX_UNITS or (new_file and len(files) >= MAX_FILES)
                or padded_size(len(files) + new_file, units, FILE_SLOT * grown + 16 * units)
                > MAX_PLAINTEXT):
            over += 1
            continue
        files.add(item.path)
        slots = grown
        unit_token = key.unit_token(item.path, item.unit)
        listed.setdefault(item.component, []).append({
            "path_token": key.path_token(item.path), "unit_token": unit_token,
            "kind": item.kind})
        where[unit_token] = (item.path, item.unit.lines)
    body["unseen"] = listed
    body["unseen_over_caps"] = over
    body["conflicts"] = [key.path_token(p) for p in result.conflicts]
    order = unit_order(listed)
    body["locations"] = (seal([where[t] for t in order], result.agents, associated_data(
        model_id=model_id, repo=result.repo, ref=ref, commit=result.commit,
        chunker_version=CHUNKER_VERSION, key_fingerprint=key.fingerprint, unit_tokens=order))
        if result.agents and order else None)
    return body


__all__ = ["Change", "Component", "EXCLUDE_FILE", "Item", "Result", "SeenError", "check",
           "component_of", "components_of", "normalise_repo", "opened_state", "repo_identity",
           "report_body"]
