"""Encrypting and approving what a repository's side sends.

Two uses. :func:`seal_request` takes a request as an agent wrote it, with
plain paths, and returns it as it may be sent: every reference encrypted,
every check approved. :func:`read_items` and :func:`protect` do the same for
what a model already holds, listed whole for the person who confirms it.

A text that names one of the repository's files by its path is refused with the
word named: nothing downstream can encrypt a path inside a sentence. A quote of
the model's own words is a text like any other, since the server writes what is
quoted. A repository's address is sent as the repository alone.

mipiti-mcp carries this file verbatim; it imports the modules beside it that
mipiti-mcp carries too, the standard library and ``cryptography`` only.
"""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from functools import cache, cached_property
from pathlib import Path
from typing import Any
from urllib.parse import unquote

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


#: A link to a page. One of any other scheme (``file:``, an editor's) leads to
#: this disk, and is read as a path.
_LINK = re.compile(r"(?i)\bhttps?://[a-z0-9._~:/?#@!$&*+%=\\\-]+")
#: Characters that show nothing, which could stand unseen inside a path.
_UNSEEN = re.compile("[\u00ad\u200b-\u200f\u2060\ufeff]")
#: What a name goes on with: beside a file at the root, whose path is one
#: word, another name (``docs-README.md``); ends with, it may be emphasis.
_NAME_BEFORE = re.compile(r"(?:^|[^a-z0-9._\-])[._\-]*$")
_NAME_AFTER = re.compile(r"[._\-]*(?:$|[^a-z0-9._\-])")
#: What a path that is not from a root may begin with.
_FROM = re.compile(r"(?:^|[^a-z0-9.])(?:\.\.?|~|@)$")
#: What a file at the root may be written from: this directory or one below.
_HERE = re.compile(r"(?:^|[^a-z0-9.])\.\.?$")


def _as_compared(path: str) -> str:
    return unicodedata.normalize("NFC", path).lower()


def _joins(text: str, at: int) -> bool:
    """Whether a letter or a digit stands at ``at``, so that a name beside it
    is a part of another word. Everything else (a bracket, a quote, an arrow,
    emphasis, a letter of another script) ends a name."""
    return 0 <= at < len(text) and text[at].isascii() and text[at].isalnum()


class FileNames:
    """The repository's files, found in a word whatever stands around them:
    by the path from the root, by the end of that path with a directory in
    it, as a path from a component's directory is written, or by a longer
    path that ends in it, as a path from the disk's root is. Case is ignored,
    either slash is one, and so are several."""

    def __init__(self, files: Iterable[str]) -> None:
        self._by_name: dict[str, list[list[str]]] = {}
        for path in files:
            parts = _as_compared(path).split("/")
            self._by_name.setdefault(parts[-1], []).append(parts)
        self._longest = max(map(len, self._by_name), default=0)

    def named_in(self, word: str, link: bool = False) -> list[str]:
        """The files a word holding no space names, each as it is written.
        ``link``: the word is what follows the repository in a link, where a
        file at the root stands after the revision."""
        written, word = word, _as_compared(word)
        if len(written) != len(word):
            written = word
        steps = [m for m in re.finditer(r"[^/\\]+", word) if m.group() != "."]
        out = []
        for i, step in enumerate(steps):
            text = step.group()
            for at in range(len(text)):
                if at and _joins(text, at - 1):
                    continue
                for end in range(at + 1, min(len(text), at + self._longest) + 1):
                    if _joins(text, end) or text[at:end] not in self._by_name:
                        continue
                    start = self._start(word, steps, i, at, end, link)
                    if start is not None:
                        out.append(written[start:step.start() + end])
        return list(dict.fromkeys(out))

    def _start(self, word: str, steps: list[re.Match[str]], i: int, at: int, end: int,
               link: bool) -> int | None:
        """Where the path ending in the name at ``at:end`` of step ``i``
        begins, where it is a file's; else None."""
        step = steps[i]
        for parts in self._by_name[step.group()[at:end]]:
            if len(parts) == 1:
                # A file at the root: one word, told from others by its dot.
                alone = link or at or (_HERE.search(steps[i - 1].group()) if i
                                       else not word.startswith(("/", "\\")))
                if alone and "." in parts[0] and _NAME_BEFORE.search(step.group()[:at]) \
                        and _NAME_AFTER.match(step.group(), end):
                    return step.start() + at
            elif at == 0 and (start := self._led(word, steps, i, parts)) is not None:
                return start
        return None

    @staticmethod
    def _led(word: str, steps: list[re.Match[str]], i: int, parts: list[str]) -> int | None:
        for back, part in enumerate(reversed(parts[:-1]), 1):
            if back > i:
                # The word begins here: the end of the file's path, unless
                # it is a path from another root.
                return steps[0].start() if back > 1 and not word.startswith(("/", "\\")) else None
            text, start = steps[i - back].group(), steps[i - back].start()
            if text == part:
                continue
            if text.endswith(part) and not _joins(text, len(text) - len(part) - 1):
                return start + len(text) - len(part)
            # Written from another place: this one, the one above, a home.
            return steps[i - back + 1].start() if back > 1 and _FROM.search(text) else None
        return steps[i - len(parts) + 1].start()


def named_files(text: str, files: Iterable[str] | FileNames, repo: str = "") -> list[str]:
    """The repository's files ``text`` names, each as it is written. A link
    names one where it leads into the repository itself (``repo``,
    ``owner/name``), its scheme written or not. A name with a space in it, a
    directory, or a file's own name without its directory, is not told from
    other words."""
    held = files if isinstance(files, FileNames) else FileNames(files)
    text = _UNSEEN.sub("", text)

    def leads_in(link: str) -> bool:
        tail = link.lower().partition(f"/{repo.lower()}/")[2] if repo else ""
        return bool(held.named_in(unquote(tail), link=True))

    out = [link for m in _LINK.finditer(text) if leads_in(link := m.group().rstrip(".:!?*_~"))]
    for word in _LINK.sub(" ", text).split():
        for said in dict.fromkeys((word, unquote(word))):
            out += held.named_in(said) or ([word] if leads_in(said) else [])
    return list(dict.fromkeys(out))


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
                           "say what the code does, and cite the file in the field for it; "
                           "quote a part that does not name it")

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
        if isinstance(value.get("type"), str) and isinstance(value.get("params"), dict):
            return self._assertion(value, where or "the assertion")
        if value.get("path") and any(value.get(k) for k in ("lines", "line")):
            token = self._cite(value, where)
            rest = {k: v for k, v in value.items()
                    if k not in ("path", "lines", "line", "digest")}
            # A citation alone is its token; one with more to say keeps it.
            return {**self._fields(rest, where), "cite": token} if rest else token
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

    def _fields(self, value: dict[str, Any], where: str, name: str = "") -> dict[str, Any]:
        """``value`` field by field."""
        out: dict[str, Any] = {}
        for key, held in value.items():
            at = f"{where}.{key}" if where else key
            self._prose(key, f"{where or 'the request'}, in a field's own name,")
            fields = _WITHIN.get(name, ())
            if (key in _PATH_FIELDS or key in fields) and isinstance(held, str):
                out[key] = self.keys.seal_path(held) if held else held
            elif key in fields and isinstance(held, list):
                out[key] = [self.keys.seal_path(p) for p in held]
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
    digest}``, a path before the ``::`` of a name in it. One they do not open,
    another repository's, stays as it is, and so does everything where this
    machine opens no key, which is asked once.

    One inside a sentence stays encrypted: the server writes the sentence, and
    a line, a hash or a directory opened there would be sent back in clear by
    whoever repeats it. For reading on this side only."""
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

    if isinstance(value, dict):
        return {k: _written_out(v, held) for k, v in value.items()}
    if isinstance(value, list):
        return [_written_out(v, held) for v in value]
    if not isinstance(value, str) or PREFIX not in value:
        return value
    if is_token(value):
        return one(value)
    place, joined, name = value.partition("::")
    if joined and is_token(place) and not re.search(r"\s", name):
        opened = one(place)
        return f"{opened}::{name}" if isinstance(opened, str) else value
    return value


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
                # In clear: a run writes again what an earlier key encrypted.
                token = keys.seal_cite(_span(s))
                item.shown, item.now = dict(keys.open_cite(token)), {"value": token}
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
