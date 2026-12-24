"""Encrypting and approving what a repository's side sends.

Two uses. :func:`seal_request` takes a request as an agent wrote it, with
plain paths, and returns it as it may be sent: every reference encrypted,
every check approved. :func:`read_items` and :func:`protect` do the same for
what a model already holds, listed whole for the person who confirms it.

A text that names one of the repository's files by its path is refused with the
word named: nothing downstream can encrypt a path inside a sentence. Only the
model's own words, given back, are sent unread. A repository's address is sent
as the repository alone.

mipiti-mcp carries this file verbatim; it imports the modules beside it that
mipiti-mcp carries too, the standard library and ``cryptography`` only.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from functools import cache, cached_property
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .approvals import (
    APPROVERS_FILE, ApprovalError, Tie, approve, listed_key, parse_approvers, text_hash,
)
from .code_refs import (
    KINDS, PATH_PARAMS, PREFIX, TOKEN, PathKeys, RefError, is_token,
)
from .file_access import (
    CiteRefused, cite, is_repository, repository_files, repository_name, repository_root,
)
from .path_key import load_keys

#: Fields that are one path, by the name they have in a request.
_PATH_FIELDS = frozenset({"file_path", "path"})
#: Fields that hold paths only inside the object named.
_WITHIN = {"evidence": ("paths",)}
#: Fields that say which repository is meant.
_ADDRESSES = frozenset({"repo", "repo_url"})
#: Says what a request's assertions are evidence for, ``{id, text}``: signed
#: with each and never sent, since the address of the request says it too.
EVIDENCE_FOR = "evidence_for"
#: Where a host puts a page inside a repository, after its name.
_INSIDE = re.compile(r"/(?:-|tree|blob|blame|raw|edit|commits?|browse|src/(?:branch|commit|tag))"
                     r"(?:/.*)?$", re.IGNORECASE)
#: Hosts where a repository is always ``owner/name``.
_TWO_PARTS = ("github.com", "bitbucket.org", "codeberg.org")


def repository_of(url: Any) -> str:
    """The repository a URL names, less anything that names a place in it, or
    who may read it: a link copied from a browser may point at a directory.
    The server cuts an address the same way, and is sent it cut."""
    text = re.split(r"[?#]", str(url or "").strip(), maxsplit=1)[0]
    scheme, sep, rest = text.rpartition("://")
    if sep:
        authority, slash, path = rest.partition("/")
        rest = authority.rpartition("@")[2] + slash + path
    host, slash, path = rest.partition("/")
    if not sep and not re.search(r"[.:@]", host):
        # Written without its host: what stands first is the owner.
        host, slash, path = "", "", rest
    if host.lower().removeprefix("www.") in _TWO_PARTS:
        path = "/".join([p for p in path.split("/") if p][:2])
    else:
        # The name is at least owner/name, which may themselves be such words.
        owner, more, name = path.partition("/")
        name, inside, beyond = name.partition("/")
        path = owner + more + name + (_INSIDE.sub("", inside + beyond) if inside else "")
    return scheme + sep + host + slash + path


class FileNames:
    """The repository's files, asked whether a word names one: by its path
    from the root, by the end of that path with a directory in it, as a path
    from a component's directory is written, or by a longer path that ends in
    it, as a path from the disk's root is. Case is ignored, and either slash
    is one."""

    def __init__(self, files: Iterable[str]) -> None:
        self._by_name: dict[str, list[str]] = {}
        for path in files:
            path = path.lower()
            self._by_name.setdefault(path.rpartition("/")[2], []).append(path)

    def __contains__(self, word: str) -> bool:
        path = word.replace("\\", "/").lower()
        while path.startswith("./"):
            path = path[2:]
        if "/" not in path and "." not in path:
            return False
        held = self._by_name.get(path.rpartition("/")[2], ())
        return any(f == path or ("/" in path and f.endswith("/" + path))
                   or ("/" in f and path.endswith("/" + f)) for f in held)


def named_files(text: str, files: Iterable[str] | FileNames, repo: str = "") -> list[str]:
    """The repository's files ``text`` names, each as it is written. A bare
    word is a file only where it has a ``/`` or a ``.``, whatever a ``:`` or
    a ``#`` joins to it (a line and a column, a function, a revision before
    it); a link is one where it leads into the repository itself (``repo``,
    ``owner/name``) or into this disk. A name with a space in it, or a file's
    own name without its directory, is not told from other words."""
    held = files if isinstance(files, FileNames) else FileNames(files)
    out = []
    for word in re.findall(r"[^\s\"'`()\[\]{}<>,;=|]+", text):
        word = re.sub(r"(:\d+(-\d+)?)*[.:!?]*$", "", word)
        place = re.sub(r"^file://", "", word, flags=re.I)
        named = "://" not in place and any(p in held for p in re.split(r"[:#]", place))
        if not named and repo and f"/{repo}/" in word.lower():
            tail = re.split(r"[?#]", word[word.lower().index(f"/{repo}/") + len(repo) + 2:])[0]
            parts = tail.split("/")
            named = any("/".join(parts[i:]) in held for i in range(len(parts)))
        if named and word not in out:
            out.append(word)
    return out


@dataclass
class Repository:
    """What encrypting a request needs of the machine it is written on, each
    asked only where the request calls for it: a request naming no place needs
    no key, and one holding no assertion no approval key."""

    root: Path
    keys: Callable[[], PathKeys]
    approval_key: Callable[[], Ed25519PrivateKey]
    files: Callable[[], frozenset[str]]
    name: str = ""


def repository_at(project_root: Path,
                  approval_key: Callable[[], Ed25519PrivateKey]) -> Repository:
    """The repository holding ``project_root``. A directory that is none, such
    as the one a desktop application starts a server in, has no files to
    name, and its disk is not walked for them. A key the repository does not
    list approves nothing: an approval by one would be sent, kept, and run
    by no CI."""
    root = repository_root(project_root)

    def approver() -> Ed25519PrivateKey:
        try:
            text = (root / APPROVERS_FILE).read_bytes()
        except FileNotFoundError:
            text = None
        return listed_key(approval_key(), parse_approvers(text))

    return Repository(
        root=root, keys=cache(lambda: load_keys(root)), approval_key=cache(approver),
        files=cache(lambda: frozenset(repository_files(root) if is_repository(root) else ())),
        name=repository_name(root))


class _Sealer:
    def __init__(self, repository: Repository, model_id: str, tie: Tie | None) -> None:
        self.repository, self.root, self.model_id = repository, repository.root, model_id
        self.tie = tie

    @property
    def keys(self) -> PathKeys:
        return self.repository.keys()

    def _cite(self, value: dict[str, Any], where: str) -> str:
        lines = str(value.get("lines") or value.get("line") or "")
        value = {**value, "lines": lines}
        if not value.get("digest"):
            try:
                value = cite(self.root, f"{value.get('path')}:{lines}")
            except CiteRefused as e:
                raise RefError(f"{where}: {e}") from e
        return self.keys.seal_cite(value)

    def _assertion(self, value: dict[str, Any], where: str) -> dict[str, Any]:
        type_, description = str(value["type"]), str(value.get("description") or "")
        params = self.keys.seal_params(type_, value["params"])
        self._readable(params, f"{where}.params")
        out = {**self._fields({k: v for k, v in value.items() if k != "params"}, where),
               "params": params}
        if not self.model_id:
            raise RefError(f"{where}: an assertion is approved for one model: name it")
        if self.tie is None:
            raise RefError(f"{where}: an assertion is approved as evidence for one control, "
                           f"assumption or test: name it in {EVIDENCE_FOR}, as id and text")
        try:
            out["approval"] = approve(self.repository.approval_key(), self.model_id, type_,
                                      params, description, self.tie)
        except ApprovalError as e:
            raise RefError(f"{where}: {e}") from e
        return out

    @cached_property
    def _files(self) -> FileNames:
        return FileNames(self.repository.files())

    def _prose(self, text: str, where: str) -> None:
        named = named_files(text, self._files, self.repository.name)
        if named:
            raise RefError(f"{where} names a file of the repository ({', '.join(named[:3])}): "
                           "say what the code does, and cite the file in the field for it")

    def _readable(self, value: Any, where: str) -> None:
        """What stays readable of a check's parameters (names and patterns)
        holds no path with its directory, a pattern read as it matches. The
        file's own name is one of the names that stay."""
        if isinstance(value, dict):
            for key, held in value.items():
                self._readable(key, where)
                self._readable(held, f"{where}.{key}")
        elif isinstance(value, list):
            for held in value:
                self._readable(held, where)
        elif isinstance(value, str) and not is_token(value):
            matched = re.sub(r"\\(\W)|\\\w|[$^*+?]", lambda m: m.group(1) or " ", value)
            named = [n for text in (value, matched)
                     for n in named_files(text, self._files, self.repository.name)
                     if "/" in n or "\\" in n]
            if named:
                raise RefError(f"{where} names a file of the repository ({named[0]}), and is "
                               "sent readable: use the file's name without its directory")

    def _location(self, value: dict[str, Any], where: str) -> dict[str, Any]:
        """Where a scan looked: the file and the lines, each encrypted."""
        if value.get("snippet"):
            raise RefError(f"{where}: a location carries no code; remove the snippet")
        start = value.get("start_line")
        lines = value.get("lines") or (
            f"{start}-{value['end_line']}" if start and value.get("end_line") else start)
        out = {"file": self.keys.seal_path(str(value.get("file") or ""))}
        return {**out, "lines": self.keys.seal_lines(str(lines))} if lines else out

    def walk(self, value: Any, where: str = "", name: str = "") -> Any:
        if isinstance(value, list):
            return [self.walk(v, f"{where}[{i}]", name) for i, v in enumerate(value)]
        if isinstance(value, str):
            if name in _ADDRESSES:
                return self._address(value, where)
            if not is_token(value):
                self._prose(value, where or "the text")
            return value
        if not isinstance(value, dict):
            return value
        if value.get("kind") == "quote" and isinstance(value.get("text"), str):
            # The text is the model's own, given back word for word.
            rest = self._fields({k: v for k, v in value.items() if k != "text"}, where)
            return {**rest, "text": value["text"]}
        if isinstance(value.get("type"), str) and isinstance(value.get("params"), dict):
            return self._assertion(value, where or "the assertion")
        if value.get("path") and any(value.get(k) for k in ("lines", "line")):
            token = self._cite(value, where)
            rest = {k: v for k, v in value.items()
                    if k not in ("path", "lines", "line", "digest")}
            # A citation alone is its token; one with more to say keeps it.
            return {**self._fields(rest, where, placed=True), "cite": token} if rest else token
        if name == "checked_locations":
            return self._location(value, where)
        return self._fields(value, where, name)

    def _address(self, value: str, where: str) -> str:
        """A repository's address as the repository alone; one that still
        leads to a file of this one, on a host laid out another way, is
        refused."""
        address = repository_of(value)
        self._prose(address if "://" in address else f"https://{address}", where)
        return address

    def _fields(self, value: dict[str, Any], where: str, name: str = "",
                placed: bool = False) -> dict[str, Any]:
        """``value`` field by field. A ``quote`` is the model's own words,
        unless the object it stands in names a place (``placed``: one taken
        out of it already), whose words it then is."""
        placed = placed or name == "claim" or any(value.get(k) for k in (*_PATH_FIELDS, "cite"))
        out: dict[str, Any] = {}
        for key, held in value.items():
            at = f"{where}.{key}" if where else key
            self._prose(key, f"{where or 'the request'}, in a field's own name,")
            fields = _WITHIN.get(name, ())
            if (key in _PATH_FIELDS or key in fields) and isinstance(held, str):
                out[key] = self.keys.seal_path(held) if held else held
            elif key in fields and isinstance(held, list):
                out[key] = [self.keys.seal_path(p) for p in held]
            elif key == "quote" and isinstance(held, str) and not placed:
                out[key] = held
            else:
                out[key] = self.walk(held, at, key)
        return out


def seal_request(value: Any, repository: Repository, model_id: str = "") -> Any:
    """``value`` as it may be sent. Raises :class:`RefError` for a path that
    cannot be encrypted, a citation that cannot be made, or a free text that
    names a file."""
    tie = None
    if isinstance(value, dict):
        model_id = model_id or str(value.get("model_id") or "")
        named = value.get(EVIDENCE_FOR)
        if isinstance(named, dict) and named.get("id"):
            tie = Tie(str(named["id"]), text_hash(str(named.get("text") or "")))
        value = {k: v for k, v in value.items() if k != EVIDENCE_FOR}
    return _Sealer(repository, model_id, tie).walk(value)


def open_references(value: Any, keys: Callable[[], PathKeys]) -> Any:
    """``value``, as the server sent it, with every reference this
    repository's keys open written out: a citation as ``{path, lines,
    digest}``, or ``path:lines`` inside a text. One they do not open, another
    repository's, stays as it is, and so does everything where this machine
    opens no key, which is asked once. For reading on this side only."""
    @cache
    def held() -> PathKeys | None:
        try:
            return keys()
        except RefError:
            return None

    return _written_out(value, held)


def _written_out(value: Any, held: Callable[[], PathKeys | None]) -> Any:
    def one(token: str) -> Any:
        keys = held()
        for kind in KINDS if keys is not None else ():
            try:
                if kind == "cite":
                    return keys.open_cite(token)
                return keys.open_path(token, kind) if kind in ("path", "glob") \
                    else keys.open_text(token, kind)
            except RefError:
                continue
        return token

    def written(m: re.Match[str]) -> str:
        got = one(m.group())
        return f"{got['path']}:{got['lines']}" if isinstance(got, dict) else got

    if isinstance(value, dict):
        return {k: _written_out(v, held) for k, v in value.items()}
    if isinstance(value, list):
        return [_written_out(v, held) for v in value]
    if not isinstance(value, str) or PREFIX not in value:
        return value
    return one(value) if is_token(value) else TOKEN.sub(written, value)


# --- what a model already holds --------------------------------------------------


@dataclass
class Item:
    """One thing a model holds for this repository, as the server served it."""

    ref: str
    etag: str
    label: str
    kind: str
    held: dict[str, Any]
    #: As a person reads it: references opened.
    shown: dict[str, Any] = field(default_factory=dict)
    #: What replaces it, empty where nothing changes.
    now: dict[str, Any] = field(default_factory=dict)
    #: Why it cannot be protected, if it cannot.
    problem: str = ""
    #: Another repository's: its own machines answer for it.
    elsewhere: bool = False


def _span(held: dict[str, Any]) -> dict[str, str]:
    lines = held.get("lines")
    if isinstance(lines, list) and lines:
        lines = str(lines[0]) if lines[0] == lines[-1] else f"{lines[0]}-{lines[-1]}"
    return {"path": str(held.get("path") or ""), "lines": str(lines or ""),
            "digest": str(held.get("digest") or "")}


def _plain(keys: PathKeys, type_: str, params: dict[str, Any]) -> dict[str, Any]:
    """The parameters opened, whichever of them are encrypted: sealing
    refuses a token that is another repository's."""
    return keys.open_params(type_, keys.seal_params(type_, params))


def read_items(served: Iterable[dict[str, Any]], keys: PathKeys, model_id: str,
               private: Ed25519PrivateKey, unapproved: Any = None,
               files: Callable[[], frozenset[str]] = frozenset) -> list[Item]:
    """What the server holds for this repository, each with what replaces
    it: a reference in clear is encrypted, and one an earlier key wrote is
    written again with the key in use. ``unapproved(item)`` says whether an
    assertion's approval does not stand; one whose references change is
    approved again whatever it says. One the
    server marks ``unplaced`` may be another repository's: it is taken for
    this one's where it names a file of ``files``, and otherwise left with
    the problem said, since encrypting it here would hide it from its own;
    one whose references are all under keys not held here is another's."""
    out = []
    for s in served:
        if not isinstance(s, dict):
            out.append(Item("", "", "one item", "", {}, problem="the server sent it garbled"))
            continue
        item = Item(str(s.get("ref")), str(s.get("etag")), str(s.get("label") or ""),
                    str(s.get("kind")), s)
        out.append(item)
        try:
            if item.kind == "assertion":
                type_, params = str(s.get("type")), s.get("params") or {}
                description = str(s.get("description") or "")
                sealed = keys.seal_params(type_, params)
                subject, text = str(s.get("subject") or ""), str(s.get("subject_text") or "")
                item.shown = {"type": type_, "params": _plain(keys, type_, params),
                              "description": description,
                              "evidence for": f"{subject}: {text}" if text else subject}
                if sealed != params or (unapproved is not None and unapproved(s)):
                    if not subject:
                        raise RefError("the server does not say what it is evidence for")
                    item.now = {"params": sealed, "approval": approve(
                        private, model_id, type_, sealed, description,
                        Tie(subject, text_hash(text)))}
            elif item.kind == "cite":
                cited = str(s.get("cite") or "")
                token = keys.renew_cite(cited) if cited else keys.seal_cite(_span(s))
                item.shown = dict(keys.open_cite(token))
                if token != cited:
                    item.now = {"value": token}
            elif item.kind == "place":
                held = str(s.get("value") or "")
                token = keys.renew_place(held)
                item.shown = {"path": keys.open_place(token)}
                if token != held:
                    item.now = {"value": token}
            elif item.kind not in KINDS:
                raise RefError("this version does not know what it is")
            else:
                held = str(s.get("value") or "")
                token = keys.seal_path(held, item.kind)
                item.shown = {"path": keys.open_path(token, item.kind)}
                if token != held:
                    item.now = {"value": token}
        except (RefError, ApprovalError) as e:
            item.problem = str(e)
            held_ids = {t.split(".")[1] for t in TOKEN.findall(json.dumps(s))}
            item.elsewhere = bool(s.get("unplaced")) and bool(held_ids) and \
                held_ids.isdisjoint(k.key_id for k in keys.keys)
        if item.now and s.get("unplaced") and _clear(s) and not _here(item, files()):
            item.now = {}
            item.problem = ("it names no file of this repository, and the model does not say "
                            "which repository it is of")
    return out


def _clear(held: dict[str, Any]) -> bool:
    """Whether the item names its place in clear: a reference this
    repository's key opened is this repository's."""
    return TOKEN.search(json.dumps(held)) is None


def _here(item: Item, files: frozenset[str]) -> bool:
    """Whether a path the item shows is a file of the repository, or a
    directory holding one (for a pattern, the directory it starts in)."""
    params = item.shown.get("params") or {}
    named = [item.shown.get("path"), *(params.get(k) for k in PATH_PARAMS)]
    for path in named:
        if not isinstance(path, str) or not path:
            continue
        fixed = re.split(r"[*?\[{]", path, maxsplit=1)[0]
        if fixed != path:
            fixed = fixed.rpartition("/")[0]
        if fixed and (fixed in files or any(f.startswith(fixed.rstrip("/") + "/")
                                            for f in files)):
            return True
    return False


def changes(items: Iterable[Item]) -> list[dict[str, Any]]:
    """The request that applies them."""
    return [{"ref": i.ref, "etag": i.etag, **i.now} for i in items if i.now]


def digest(items: Iterable[Item]) -> str:
    """The digest of a printed list, which a confirmation given ahead names:
    a list that changed since it was read is not the one confirmed. It covers
    all that is printed, and is whole: the server writes much of the list, and
    could look for two that a short digest does not tell apart."""
    listed = [[i.ref, i.label, i.kind, i.shown] for i in items if i.now]
    raw = json.dumps(listed, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(raw.encode("utf-8", "surrogatepass")).hexdigest()


__all__ = ["EVIDENCE_FOR", "Item", "Repository", "changes", "digest", "named_files",
           "open_references", "read_items", "repository_at", "repository_of", "seal_request"]
