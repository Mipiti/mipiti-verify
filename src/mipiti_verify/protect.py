"""Encrypting and approving what a repository's side sends.

Two uses. :func:`seal_request` takes a request as an agent wrote it, with
plain paths, and returns it as it may be sent: every reference encrypted,
every check approved. :func:`read_items` and :func:`protect` do the same for
what a model already holds, listed whole for the person who confirms it.

Free text, and the names and patterns of a check, are sent as they are written:
whoever writes them is told to name no file there, and nothing here looks for
one. A repository's address is sent as the repository alone.

mipiti-mcp carries this file verbatim; it imports the modules beside it that
mipiti-mcp carries too, the standard library and ``cryptography`` only.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from functools import cache
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .approvals import (
    APPROVERS_FILE, ApprovalError, Tie, approve, listed_key, parse_approvers, text_hash,
)
from .code_refs import (
    KINDS, PATH_PARAMS, PREFIX, TOKEN, PathKeys, RefError, is_token,
)
from .file_access import CiteRefused, cite, repository_root
from .path_key import load_keys

#: Fields that are one path, by the name they have in a request.
_PATH_FIELDS = frozenset({"file_path", "path"})
#: Fields that hold paths only inside the object named.
_WITHIN = {"evidence": ("paths",)}
#: Fields that hold references, or nothing, once a request is encrypted.
_REFERENCES = _PATH_FIELDS | {*PATH_PARAMS, "paths", "cite", "cites", "changed_paths"}
#: Fields that say which lines. Beside a ``url`` they are a page's.
_LINES = frozenset({"line", "lines", "start_line", "end_line"})
#: Fields sent as they are, whatever the names inside: a behavioural element is
#: the model's own, and a choice between two values is not the value.
_NOT_PLACES = frozenset({"edits", "structured", "field_resolutions",
                         "attached_state_resolutions"})
#: All an assertion is made of. Anything else beside these is refused: the
#: server would drop it, and nothing would have encrypted it.
_ASSERTION = frozenset({"type", "params", "description", "repo", "covers", "approval"})
#: The checks there are. Which parameters name a place depends on the type.
CHECK_TYPES = frozenset({
    "class_exists", "config_key_exists", "config_value_matches", "decorator_present",
    "dependency_exists", "dependency_version", "env_var_referenced", "error_handled",
    "file_exists", "file_hash", "function_calls", "function_exists", "function_gated", "http_header_set",
    "import_present", "middleware_registered", "module_exists", "module_instantiated",
    "no_plaintext_secret", "parameter_defined", "parameter_validated", "pattern_absent",
    "pattern_matches", "port_exists", "register_reset", "signal_exists", "sink_default_deny",
    "sva_assertion_present", "test_attested", "test_exists", "typed_boundary"})
#: All a location a scan looked at is made of.
_LOCATION = frozenset({"file", "lines", "start_line", "end_line"})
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


@dataclass
class Repository:
    """What encrypting a request needs of the machine it is written on, each
    asked only where the request calls for it: a request naming no place needs
    no key, and one holding no assertion no approval key."""

    root: Path
    keys: Callable[[], PathKeys]
    approval_key: Callable[[], Ed25519PrivateKey]


def repository_at(project_root: Path,
                  approval_key: Callable[[], Ed25519PrivateKey]) -> Repository:
    """The repository holding ``project_root``. A key the repository does not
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
        root=root, keys=cache(lambda: load_keys(root)), approval_key=cache(approver))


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
        if type_ not in CHECK_TYPES:
            raise RefError(f"{where}: its type is none this version knows, so nothing says which "
                           "of its parameters are paths")
        if not set(value) <= _ASSERTION:
            raise RefError(f"{where}: an assertion is its type, params, description, repo and "
                           "covers, and nothing else: what its check reads goes in params")
        params = self.keys.seal_params(type_, value["params"])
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

    def _location(self, value: dict[str, Any], where: str) -> dict[str, Any]:
        """Where a scan looked: the file and the lines, each encrypted."""
        if value.get("snippet"):
            raise RefError(f"{where}: a location carries no code; remove the snippet")
        if "file" not in value:
            raise RefError(f"{where}: a location names its file, as file")
        start, end, lines = (value.get(k) for k in ("start_line", "end_line", "lines"))
        if any(v and k not in _LOCATION for k, v in value.items()) or (end and not start) \
                or (lines and start):
            raise RefError(f"{where}: a location is its file and, where it has them, start_line "
                           "and end_line, or lines as N or N-M; nothing else would be kept")
        lines = lines or (f"{start}-{end}" if end else start)
        out = {"file": self.keys.seal_path(value["file"] or "")}
        return {**out, "lines": self.keys.seal_lines(str(lines))} if lines else out

    def walk(self, value: Any, where: str = "", name: str = "") -> Any:
        if isinstance(value, list):
            return [self.walk(v, f"{where}[{i}]", name) for i, v in enumerate(value)]
        if isinstance(value, str):
            return repository_of(value) if name in _ADDRESSES else value
        if not isinstance(value, dict):
            return value
        params = value.get("params")
        if isinstance(params, dict) or name == "assertions" or (
                params and isinstance(value.get("type"), str)):
            if not isinstance(params, dict) or not isinstance(value.get("type"), str):
                raise RefError(f"{where or 'the assertion'}: name its type, which says which "
                               "of its parameters are paths, and give them as one object")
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

    def _fields(self, value: dict[str, Any], where: str, name: str = "") -> dict[str, Any]:
        """``value`` field by field."""
        out: dict[str, Any] = {}
        for key, held in value.items():
            at = f"{where}.{key}" if where else key
            is_path = key in _PATH_FIELDS or key in _WITHIN.get(name, ())
            if key in _NOT_PLACES:
                out[key] = held
            elif is_path and isinstance(held, str):
                out[key] = self.keys.seal_path(held) if held else held
            elif is_path and isinstance(held, list):
                out[key] = [self.keys.seal_path(p) if isinstance(p, str) else p for p in held]
            else:
                out[key] = self.walk(held, at, key)
        return out


def _refuse_clear(value: Any, where: str = "") -> None:
    """Raise :class:`RefError` where a field that names a place in the code
    holds anything but references. Read on what would be sent, by the field's
    name alone, so a place written in a shape nothing above reads is refused
    and not passed on. The message names the field, never what it holds."""
    if isinstance(value, list):
        for i, held in enumerate(value):
            _refuse_clear(held, f"{where}[{i}]")
        return
    if not isinstance(value, dict):
        return
    for key, held in value.items():
        given = held if isinstance(held, list) else [held]
        if key in _REFERENCES or (key in _LINES and not value.get("url")):
            clear = any(v and not is_token(v) for v in given)
        elif key == "assertions":
            clear = any(v and not isinstance(v, dict) for v in given)
        elif key == "checked_locations":
            clear = any(v and not (isinstance(v, dict) and set(v) <= {"file", "lines"})
                        for v in given)
        else:
            clear = False
        if clear:
            raise RefError(
                f"{where or 'the request'}: '{key}' names a place in the code, and is not in a "
                "form that can be encrypted. A place is cited as {\"path\", \"lines\"}, those a scan "
                "looked at are listed in \"checked_locations\", each {\"file\", \"start_line\", "
                "\"end_line\"}, and a check's are in its params")
        if key not in _NOT_PLACES:
            _refuse_clear(held, f"{where}.{key}" if where else key)


def seal_request(value: Any, repository: Repository, model_id: str = "") -> Any:
    """``value`` as it may be sent, its free text as it is written. Raises
    :class:`RefError` for a path that cannot be encrypted, a citation that
    cannot be made, or a place given in a shape that is neither."""
    tie = None
    if isinstance(value, dict):
        model_id = model_id or str(value.get("model_id") or "")
        named = value.get(EVIDENCE_FOR)
        if isinstance(named, dict) and named.get("id"):
            tie = Tie(str(named["id"]), text_hash(str(named.get("text") or "")))
        value = {k: v for k, v in value.items() if k != EVIDENCE_FOR}
    sealed = _Sealer(repository, model_id, tie).walk(value)
    _refuse_clear(sealed)
    return sealed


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


__all__ = ["EVIDENCE_FOR", "Item", "Repository", "changes", "digest", "open_references",
           "read_items", "repository_at", "repository_of", "seal_request"]
