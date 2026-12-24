"""Which files the verifier reads on the platform's behalf.

One rule for every file a run reads because the platform named it: an
assertion's file, a scope's files, a glob's matches, a mechanism's file, the
files the source digest hashes, and the code a model's answers cite. A file
the rule refuses is never opened, hashed or sent.

1. **Inside its root.** The path, and what it resolves to through any link,
   lies under the root it is taken from: the repository's root for cited code
   and a component's directory, else the project root or that directory. A
   file over the reader's size cap is not read.
2. **Not a secret-bearing file.** :data:`REFUSED` names the files that hold
   credentials by convention (``.env`` and every ``.env*`` beside it, key and
   keystore files, SSH private keys, package-registry and cloud credential
   files, kubeconfig). Matched, case-insensitively, against the path named and
   the path it resolves to, so a link cannot reach one under another name.
   Every ``.env*`` file is refused, ``.env.example`` included: which of them
   is a template is a judgement no rule makes, and verifying behaviour never
   needs one read.
3. **Not ignored or untracked, where a VCS can say.** Where the checkout is
   a git, Mercurial or Subversion working copy and that tool's command is
   installed, a file it reports ignored or untracked is refused too. This
   only ever refuses more: without a VCS, or where it fails, rules 1 and 2
   alone apply and nothing else changes. Directories like ``.github`` stay
   readable.

``refusal`` answers which rule refuses a path, or ``None``; every reader asks
it before it opens anything. ``formal/RepoContainment.tla`` states the rule
over every source of reads.

This module also holds the one digest of cited code (``digest_lines``) and
the citation made from it on the customer's side (``cite``), so the code an
answer cites never leaves the machine it is read on. It imports nothing but
the standard library: mipiti-mcp carries this file verbatim, and a test of
the platform repository, which holds both packages, keeps the copies equal.
"""

from __future__ import annotations

import fnmatch
import hashlib
import os
import subprocess
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

#: The secret-bearing files refused by name: ``(label, pattern)``. A pattern
#: without ``/`` matches a file's name; one with ``/`` matches the path's
#: trailing segments. Lowercase; matched against the lowercased path.
REFUSED: tuple[tuple[str, str], ...] = (
    ("environment file", ".env*"),
    ("PEM file", "*.pem"),
    ("key file", "*.key"),
    ("PKCS#12 keystore", "*.p12"),
    ("PKCS#12 keystore", "*.pfx"),
    ("Java keystore", "*.jks"),
    ("Java keystore", "*.keystore"),
    ("SSH private key", "id_rsa*"),
    ("SSH private key", "id_dsa*"),
    ("SSH private key", "id_ecdsa*"),
    ("SSH private key", "id_ed25519*"),
    ("npm credentials", ".npmrc"),
    ("PyPI credentials", ".pypirc"),
    ("netrc credentials", ".netrc"),
    ("netrc credentials", "_netrc"),
    ("git credentials", ".git-credentials"),
    ("Docker credentials", ".docker/config.json"),
    ("GitHub Actions cloud credentials", "gha-creds-*.json"),
    ("Google Cloud credentials", "application_default_credentials.json"),
    ("AWS credentials", ".aws/credentials"),
    ("AWS credentials", ".aws/credentials.json"),
    ("Google Cloud credentials", ".gcp/credentials.json"),
    ("Azure credentials", ".azure/credentials.json"),
    ("Azure credentials", ".azure/accesstokens.json"),
    ("kubeconfig", "kubeconfig"),
    ("kubeconfig", "*.kubeconfig"),
    ("kubeconfig", ".kube/config"),
)

OUTSIDE = "the project-root rule"
SIZE = "the size cap"


def listed(rel: str) -> str | None:
    """The secret-file rule refusing the repository-relative path ``rel``
    (``"the secret-file list (<label>, <pattern>)"``), or ``None``."""
    text = str(rel or "").replace("\\", "/").strip("/").lower()
    if not text:
        return None
    segments = text.split("/")
    for label, pattern in REFUSED:
        parts = pattern.split("/")
        if len(parts) > len(segments):
            continue
        tail = segments[-len(parts):]
        if all(fnmatch.fnmatchcase(seg, part) for seg, part in zip(tail, parts)):
            return f"the secret-file list ({label}, {pattern})"
    return None


@dataclass(frozen=True)
class VcsView:
    """What a VCS said of the checkout: its name, and the root-relative files
    and directories (each ending ``/``) it reports ignored or untracked."""

    name: str
    files: frozenset[str]
    dirs: tuple[str, ...]

    def excludes(self, rel: str) -> bool:
        return rel in self.files or any(rel.startswith(d) for d in self.dirs)


def _run(argv: list[str], cwd: Path | None = None) -> bytes | None:
    try:
        out = subprocess.run(argv, cwd=cwd, capture_output=True, timeout=120,
                             env={**os.environ, "HGPLAIN": "1", "LC_ALL": "C"})
    except (OSError, subprocess.SubprocessError):
        return None
    if out.returncode != 0 or not isinstance(out.stdout, bytes):
        return None
    return out.stdout


def _working_copy(top: Path) -> tuple[str, Path] | None:
    """The nearest VCS working copy holding ``top``: ``(kind, its root)``."""
    for here in (top, *top.parents):
        for kind, marker in (("git", ".git"), ("hg", ".hg"), ("svn", ".svn")):
            if (here / marker).exists():
                return kind, here
    return None


def repository_root(project_root: Path) -> Path:
    """The working copy holding ``project_root``, else ``project_root``."""
    top = Path(project_root).resolve()
    found = _working_copy(top)
    return found[1] if found else top


#: Directories no listing of a repository's files enters.
_NOT_LISTED = frozenset({".git", ".hg", ".svn", "node_modules"})


def is_repository(root: Path) -> bool:
    """Whether ``root`` is a working copy, or holds a repository's own
    ``.mipiti`` files without being one."""
    return _working_copy(root) is not None or (root / ".mipiti").is_dir()


def repository_files(root: Path) -> list[str]:
    """The repository's files, by their paths from ``root``: those git tracks,
    those new and not ignored, and the same of every submodule checked out in
    it; where git cannot say, every file on the disk."""
    git = ["git", "-c", f"safe.directory={root}", "-C", str(root), "ls-files", "-z"]
    tracked = _run([*git, "--stage"])
    new = _run([*git, "--others", "--exclude-standard"])
    found: list[str] = []
    if tracked is not None and new is not None:
        for entry in tracked.decode("utf-8", "replace").split("\0"):
            mode, _, path = entry.partition("\t")
            if mode.startswith("160000 ") and (root / path / ".git").exists():
                found += [f"{path}/{below}" for below in repository_files(root / path)]
            elif path:
                found.append(path)
        return found + [p for p in new.decode("utf-8", "replace").split("\0") if p]
    for base, dirs, names in os.walk(root):
        dirs[:] = [d for d in dirs if d not in _NOT_LISTED]
        found += [(Path(base) / n).relative_to(root).as_posix() for n in names]
    return found


def repository_name(root: Path) -> str:
    """``owner/name`` of the ``origin`` remote, lowercased, or ``""``."""
    out = _run(["git", "-c", f"safe.directory={root}", "-C", str(root), "remote", "get-url",
                "origin"])
    url = (out or b"").decode("utf-8", "replace").strip().lower().removesuffix(".git")
    return "/".join(url.replace(":", "/").split("/")[-2:]) if url else ""


def _view(kind: str, wc: Path, top: Path) -> VcsView | None:
    """Ask the working copy's own tool, with paths made relative to ``top``."""
    files: set[str] = set()
    dirs: list[str] = []

    def add(rel: str) -> None:
        rel = rel.replace("\\", "/")
        if rel.endswith("/"):
            dirs.append(rel)
        elif rel:
            files.add(rel)

    if kind == "git":
        # Untracked files, ignored ones included (no exclude rules given),
        # with wholly untracked directories collapsed to ``dir/``. The
        # checkout is named safe, it alone: in a container it belongs to
        # another user, and git otherwise refuses to read it.
        out = _run(["git", "-c", f"safe.directory={wc}", "-C", str(top), "ls-files", "-z",
                    "--others", "--directory"])
        if out is None:
            return None
        for item in out.decode("utf-8", "replace").split("\0"):
            add(item)
        return VcsView("git", frozenset(files), tuple(dirs))
    prefix = top.relative_to(wc).as_posix()
    prefix = "" if prefix == "." else prefix + "/"
    if kind == "hg":
        out = _run(["hg", "--cwd", str(wc), "status", "--unknown", "--ignored", "--no-status",
                    "--print0"])
        if out is None:
            return None
        for item in out.decode("utf-8", "replace").split("\0"):
            if item and item.startswith(prefix):
                add(item[len(prefix):])
        return VcsView("hg", frozenset(files), tuple(dirs))
    if kind == "svn":
        out = _run(["svn", "status", "--no-ignore", "--non-interactive", str(top)])
        if out is None:
            return None
        for line in out.decode("utf-8", "replace").splitlines():
            if len(line) < 9 or line[0] not in "?I":
                continue
            path = Path(line[8:].strip())
            try:
                rel = path.relative_to(top).as_posix()
            except ValueError:
                continue
            add(rel + "/" if path.is_dir() else rel)
        return VcsView("svn", frozenset(files), tuple(dirs))
    return None


@lru_cache(maxsize=64)
def _vcs_view_of(top: str) -> VcsView | None:
    root = Path(top)
    found = _working_copy(root)
    if found is None:
        return None
    return _view(found[0], found[1], root)


def vcs_view(project_root: Path) -> VcsView | None:
    """What the checkout's VCS reports ignored or untracked, or ``None`` where
    there is no VCS, its command is not installed or it fails. Asked once per
    project root in a process."""
    return _vcs_view_of(str(Path(project_root).resolve()))


def clear_cache() -> None:
    _vcs_view_of.cache_clear()


def refusal(project_root: Path, rel: str, max_bytes: int | None = None) -> str | None:
    """The rule refusing a read of ``rel`` under ``project_root``, or ``None``
    where it may be read. A directory is refused only for leaving the root;
    the secret-file list applies to every other path, existing or not; the
    VCS rule and the size cap to an existing file."""
    text = str(rel or "").replace("\\", "/").strip()
    if not text:
        return f"{OUTSIDE} (no path)"
    root = Path(project_root).resolve()
    path = Path(project_root) / text
    try:
        resolved = path.resolve()
        inside = resolved.relative_to(root).as_posix()
    except (OSError, ValueError):
        return f"{OUTSIDE} (resolves outside the project root)"
    if resolved.is_dir():
        return None
    rule = listed(text) or listed(inside)
    if rule:
        return rule
    if not resolved.is_file():
        return None
    view = vcs_view(root)
    if view is not None and (view.excludes(inside) or view.excludes(text.strip("/"))):
        return f"{view.name} (ignored or untracked)"
    if max_bytes is not None:
        try:
            if resolved.stat().st_size > max_bytes:
                return f"{SIZE} ({max_bytes} bytes)"
        except OSError:
            return None
    return None


#: The largest file a citation reads (bytes).
CITE_MAX_BYTES = 8 * 1024 * 1024


def digest_lines(lines: list[str]) -> str:
    """The digest of cited code: SHA-256 of the lines, each with its trailing
    whitespace stripped, joined by ``\\n``."""
    text = "\n".join(line.rstrip() for line in lines)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class CiteRefused(ValueError):
    """A citation that cannot be made: the file-access rule refuses the file,
    it is not there, or the range is not one it holds."""


def cite(project_root: Path, spec: str) -> dict[str, str]:
    """The citation of ``<path>:<N>`` or ``<path>:<N-M>`` on the checkout at
    ``project_root``: ``{path, lines, digest}``. Computed here, on the
    customer's side, so the code itself is never sent anywhere; the
    file-access rule applies, so a refused file is never hashed. Raises
    :class:`CiteRefused`."""
    path, sep, rng = str(spec or "").rpartition(":")
    if not sep or not path:
        raise CiteRefused(f"cite {spec!r} as <path>:<N> or <path>:<N-M>")
    start_s, _, end_s = rng.partition("-")
    try:
        start, end = int(start_s), int(end_s or start_s)
    except ValueError:
        raise CiteRefused(f"lines {rng!r} are not N or N-M") from None
    if start < 1 or end < start:
        raise CiteRefused(f"lines {rng!r} are not a range from 1")
    rel = path.replace("\\", "/")
    while rel.startswith("./"):
        rel = rel[2:]
    root = Path(project_root)
    rule = refusal(root, rel, CITE_MAX_BYTES)
    if rule:
        raise CiteRefused(f"{rel}: file refused by {rule}")
    target = root / rel
    if not target.is_file():
        raise CiteRefused(f"{rel}: no such file")
    text = target.read_text(encoding="utf-8", errors="replace").split("\n")
    held = len(text) - (1 if text and text[-1] == "" else 0)
    if end > held:
        raise CiteRefused(f"{rel} has {held} line(s), not {end}")
    lines = f"{start}" if start == end else f"{start}-{end}"
    return {"path": rel, "lines": lines, "digest": digest_lines(text[start - 1:end])}


__all__ = ["CITE_MAX_BYTES", "CiteRefused", "OUTSIDE", "REFUSED", "SIZE", "VcsView",
           "clear_cache", "cite", "digest_lines", "is_repository", "listed", "refusal",
           "repository_files", "repository_name", "repository_root", "vcs_view"]
