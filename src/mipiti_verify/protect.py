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
import html
import json
import re
import unicodedata
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from functools import cache, cached_property, partial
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


#: Characters that stand for a slash or a dot; the full-width ones become
#: theirs when a character is written in its plain form.
_STANDS_FOR = {**dict.fromkeys("\\\u2044\u2215\u2216\u2571\u2572\u27cb\u27cd\u29f5\u29f8\u29f9", "/"),
               "\u3002": "."}


class _Reading(dict[int, str]):
    """:func:`_kept` as a table for ``str.translate``."""

    def __missing__(self, code: int) -> str:
        self[code] = _kept(chr(code))
        return self[code]


_READING = _Reading()


@cache
def _kept(char: str) -> str:
    """What a character is in the reading of a text: a letter or a digit in
    its plain form without case or accents, a dot or a slash. Everything else
    (emphasis, brackets, dashes, spaces, what shows nothing) is left out."""
    kept = ""
    for c in unicodedata.normalize("NFKD", char):
        c = _STANDS_FOR.get(c, c)
        if c in "./":
            kept += c
        elif c.isalnum():
            kept += "".join(filter(str.isalnum, unicodedata.normalize("NFKD", c.casefold())))
    return kept


@dataclass
class _Step:
    """What stands between two slashes: what is kept of it, and where in the
    text each kept character is."""

    kept: str = ""
    places: list[int] = field(default_factory=list)
    #: Whether marks stand before the slash it follows, as a directory whose
    #: name is marks alone does.
    after_marks: bool = False


def _steps(text: str) -> list[_Step]:
    out, step, last, marks = [], _Step(), -1, False
    for i, char in enumerate(text + "/"):
        for c in _kept(char):
            if c != "/":
                step.kept += c
                step.places.append(i)
            else:
                ends_in_marks = bool(text[last + 1:i].strip())
                if step.kept in ("", "."):
                    # No step of its own: ``//``, ``/./``, or marks alone.
                    marks = marks or ends_in_marks
                else:
                    step.after_marks = marks
                    out.append(step)
                    marks = ends_in_marks
                step = _Step()
            last = i
    return out


class _Way:
    """The steps of a text in a row, and the name of the repository in them."""

    def __init__(self, text: str, steps: list[_Step], repo: str) -> None:
        self.text, self.steps = text, steps
        self.read = "/".join(s.kept for s in steps)
        self.places = [p for s in steps for p in (*s.places, -1)]
        self._repo = repo

    def own(self, at: int, name: str) -> bool:
        """Whether the name at ``at`` is the last part of the repository's,
        written after the rest of it."""
        owner, slash, last = self._repo.rpartition("/")
        first = at - len(owner + slash)
        return bool(slash) and name == last and first >= 0 and \
            self.read.startswith(owner + slash, first) and \
            not _joined(self.text, self.places[first] - 1)


def _straight(steps: list[_Step]) -> list[_Step]:
    """The steps without the ways into a directory and back out of it."""
    out: list[_Step] = []
    for step in steps:
        if step.kept == ".." and out and out[-1].kept != "..":
            out.pop()
        else:
            out.append(step)
    return out


def _of_bytes(raw: bytes) -> str:
    """The text of some bytes; one that is no UTF-8 is a character by itself."""
    return re.sub("[\udc80-\udcff]", lambda m: chr(ord(m.group()) - 0xDC00),
                  raw.decode("utf-8", "surrogateescape"))


_ESCAPES = re.compile(r"\\u\{[0-9A-Fa-f]{1,6}\}|[\\%]u[0-9A-Fa-f]{4}|\\U[0-9A-Fa-f]{8}"
                      r"|(?:\\x[0-9A-Fa-f]{2}|\\[0-7]{3})+|\\[abfnrtv0]")


def _escape(m: re.Match[str]) -> str:
    said = m.group()
    if said[1] in "uU":
        code = int(said[2:].strip("{}"), 16)
        return chr(code) if code < 0x110000 else " "
    if len(said) == 2:
        return " "
    return _of_bytes(bytes(int(b[1:], 16) if b[0] == "x" else int(b, 8) & 255
                           for b in said.split("\\")[1:]))


def _without_escapes(text: str) -> str:
    """The escapes of programs and of Git as their characters, one written as
    two halves included."""
    return re.sub("[\ud800-\udbff][\udc00-\udfff]",
                  lambda m: m.group().encode("utf-16", "surrogatepass").decode("utf-16"),
                  _ESCAPES.sub(_escape, text))


def _entity(m: re.Match[str]) -> str:
    """One entity's character, a control character (which HTML has none for)
    included."""
    decimal, hexadecimal = m.groups()
    if not decimal and not hexadecimal:
        return html.unescape(m.group())
    code = int(decimal) if decimal else int(hexadecimal, 16)
    return html.unescape(f"&#{code};") or (chr(code) if code < 0x110000 else "")


_TARGET = r"\](?:\((?:[^()]|\([^()]*\))*\)|\[[^\[\]]*\])"


def _without_targets(text: str) -> str:
    """Markdown's links as their texts; of one whose text holds a bracket, the
    opening one stays."""
    return re.sub(_TARGET, "", re.sub(rf"\[([^\[\]]*){_TARGET}", r"\1", text))


#: What undoes one layer of each way of writing a text over: percent signs,
#: the escapes of programs and of Git, Markdown's backslashes, tags, the
#: targets of links, a terminal's colours; and HTML's entities.
_UNDO: tuple[Callable[[str], str], ...] = (
    partial(re.compile(r"(?:%[0-9A-Fa-f]{2})+").sub,
            lambda m: _of_bytes(bytes.fromhex(m.group().replace("%", "")))),
    _without_escapes,
    partial(re.compile(r"\\([\W_])").sub, r"\1"),
    partial(re.compile(r"<[^<>]*>").sub, ""),
    _without_targets,
    partial(re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)").sub, ""),
    partial(re.compile(r"&(?:#0*([0-9]{1,8})|#[xX]0*([0-9A-Fa-f]{1,7})|[A-Za-z][A-Za-z0-9]{0,31});?")
            .sub, _entity),
)
#: How many forms a text may have, one undone from another. A long one written
#: in every way at once, each once, has some two hundred.
_FORMS = 1000


def _forms(text: str) -> Iterator[str]:
    """``text``, then every text it is when what it is written in is undone,
    in any order, each once and none kept."""
    def mark(form: str) -> bytes:
        return hashlib.sha256(form.encode("utf-8", "surrogatepass")).digest()

    seen = {mark(text)}
    waiting = [text]
    while waiting:
        form = waiting.pop()
        yield form
        for undo in _UNDO:
            plain = undo(form)
            if (known := mark(plain)) not in seen:
                seen.add(known)
                waiting.append(plain)
        if len(seen) > _FORMS:
            raise RefError("it is encoded more deeply than can be read; write it plainly")


def _joined(text: str, at: int) -> bool:
    """Whether a letter or a digit stands at ``at``, so that a name beside it
    is a part of another word."""
    return 0 <= at < len(text) and text[at].isascii() and text[at].isalnum()


class FileNames:
    """The repository's files, as a text is searched for them: each by its
    last directory and its name, which every longer way to write its path ends
    with, and one at the root by its name."""

    def __init__(self, files: Iterable[str]) -> None:
        #: Name to the last directories of the files that have it, ``""`` for
        #: a directory whose name is marks alone.
        self._placed: dict[str, set[str]] = {}
        #: The name of a file at the root, to whether it holds a space.
        self._rooted: dict[str, bool] = {}
        #: Those whose name is marks alone, looked for as they are written.
        self._marks: list[str] = []
        for path in files:
            path = path.replace("\\", "/")
            last = path.rpartition("/")[2]
            *above, name = "".join(map(_kept, path)).split("/")
            if not name.strip("."):
                self._marks += re.findall(r"[^/]+/[^/]+$", path)
            elif above:
                directory = above[-1]
                self._placed.setdefault(name, set()).add("" if directory == "." else directory)
            else:
                self._rooted[name] = self._rooted.get(name, False) or bool(re.search(r"\s", last))
        self._lengths = sorted(set(map(len, self._placed)))

    def _may_be_in(self, text: str) -> bool:
        """Whether a file's name stands after a slash in the text's reading,
        or one of the root's anywhere: where none does, no file is named, and
        a long text is not taken apart to find it."""
        read = text.translate(_READING)
        return any(name in read for name in self._rooted) or any(
            read[m.end():m.end() + n] in self._placed
            for m in re.finditer("/", read) for n in self._lengths)

    def named_in(self, text: str, repo: str = "") -> list[tuple[str, bool]]:
        """Each file ``text`` names, as it is written there, and whether with
        its directory. The name of the repository ``repo`` is no file's."""
        steps = _steps(text) if self._may_be_in(text) else []
        ways = [steps]
        if any(s.kept == ".." for s in steps):
            ways.append(_straight(steps))
        out: list[tuple[str, bool]] = []
        for way in (_Way(text, steps, "".join(map(_kept, repo))) for steps in ways):
            out += [(said, True) for said in self._placed_in(way)]
            out += [(said, False) for said in self._rooted_in(way)]
        for tail in self._marks:
            out += [(m.group(), True) for m in re.finditer(
                rf"(?i)(?<![a-z0-9]){re.escape(tail)}(?![a-z0-9])", text.replace("\\", "/"))]
        return list(dict.fromkeys(out))

    def _placed_in(self, way: _Way) -> Iterator[str]:
        """The files named with their last directory: the name begins its step,
        and the directory ends the one before."""
        text, begins = way.text, 0
        for before, step in zip([_Step(), *way.steps], way.steps):
            for name in (step.kept[:n] for n in self._lengths if n <= len(step.kept)):
                last = step.places[len(name) - 1]
                for directory in self._placed.get(name, ()):
                    if directory:
                        first = before.places[-len(directory)] \
                            if before.kept.endswith(directory) else None
                    else:
                        first = step.places[0] if step.after_marks else None
                    if first is not None and not _joined(text, first - 1) \
                            and not _joined(text, last + 1) and not way.own(begins, name):
                        yield text[first:last + 1]
            begins += len(step.kept) + 1

    def _rooted_in(self, way: _Way) -> Iterator[str]:
        """The files at the root: a name with no dot is a word like any
        other, unless it is written as a path."""
        text = way.text
        for name, spaced in self._rooted.items():
            at = way.read.find(name)
            while at >= 0:
                first, last = way.places[at], way.places[at + len(name) - 1]
                said = text[first:last + 1]
                if not _joined(text, first - 1) and not _joined(text, last + 1) \
                        and (spaced or not re.search(r"\s", said)) \
                        and ("." in name or _as_a_path(text, first, last)) \
                        and not way.own(at, name):
                    yield said
                at = way.read.find(name, at + 1)


def _as_a_path(text: str, first: int, last: int) -> bool:
    """Whether the word at ``first`` to ``last``, which holds no dot, is
    written as a path: after a slash or a revision's colon, or with a line."""
    before = re.search(r"\S*$", text[max(0, first - 50):first])
    led = [c for char in (before.group() if before else "") for c in (_kept(char) or char)]
    while led and led[-1] not in "/:" and not led[-1].isalnum():
        led.pop()
    return bool(led and (led[-1] == "/" or (led[-1] == ":" and len(led) > 1))) or \
        re.match(r"[^\w\s/]{0,4}?(?::|#L)[0-9]", text[last + 1:last + 10]) is not None


def named_files(text: str, files: Iterable[str] | FileNames, repo: str = "",
                placed: bool = False) -> list[str]:
    """The repository's files ``text`` names, each as it is written: by any
    way to write a path that ends with a file's last directory and its name,
    or with the name of a file at the root, whatever stands around it or
    inside it that is no letter, digit, dot or slash, and whatever it is
    encoded in. Only a letter or a digit joined to it makes it another word.
    ``placed``: only those written with their directory.

    Not told from other words: a file's name without its directory, a
    directory, and the name of a file at the root that has no dot, alone. The
    name of the repository ``repo`` (``owner/name``) is no file's.

    Raises :class:`RefError` for a text encoded more deeply than it undoes."""
    held = files if isinstance(files, FileNames) else FileNames(files)
    for form in _forms(text):
        said = [s for s, with_directory in held.named_in(form, repo) if with_directory or not placed]
        if said:
            return list(dict.fromkeys(said))
    return []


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

    def _named(self, text: str, where: str, repo: str = "", placed: bool = False) -> list[str]:
        try:
            return named_files(text, self._files, repo or self.repository.name, placed)
        except RefError as e:
            raise RefError(f"{where}: {e}") from e

    def _prose(self, text: str, where: str, repo: str = "") -> None:
        named = self._named(text, where, repo)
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
            named = [n for text in (value, matched) for n in self._named(text, where, placed=True)]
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
        refused. Another repository may have the name of a file at the root of
        this one that has no dot, and is addressed all the same."""
        address = repository_of(value)
        _scheme, sep, rest = address.rpartition("://")
        name = rest.partition("/")[2] if sep else re.sub(r"^[^/]*:", "", rest)
        name = re.sub(r"\.git$", "", name.strip("/"), flags=re.IGNORECASE)
        own = self.repository.name.lower()
        inside = own and f"/{name}/".lower().find(f"/{own}/") >= 0
        self._prose(address, where, "" if inside or "." in name.rpartition("/")[2] else name)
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
