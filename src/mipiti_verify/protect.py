"""Encrypting and approving what a repository's side sends.

Two uses. :func:`seal_request` takes a request as an agent wrote it, with
plain paths, and returns it as it may be sent: every reference encrypted,
every check approved. :func:`read_items` and :func:`protect` do the same for
what a model already holds, listed whole for the person who confirms it.

A free text that names one of the repository's files is refused with the word
named: nothing downstream can encrypt a path inside a sentence.

mipiti-mcp carries this file verbatim; it imports the modules beside it that
mipiti-mcp carries too, the standard library and ``cryptography`` only.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .approvals import approve
from .code_refs import PathKeys, RefError, is_token
from .file_access import CiteRefused, cite

#: Fields that are one path, by the name they have in a request.
_PATH_FIELDS = frozenset({"file_path", "path"})
#: Fields that hold paths only inside the object named.
_WITHIN = {"evidence": ("paths",)}
#: Fields whose text is not prose: a check's own names and patterns.
_NOT_PROSE = frozenset({"model_id", "repo", "repo_url", "commit", "commit_sha", "quote", "id"})


def named_files(text: str, files: Iterable[str]) -> list[str]:
    """The repository's files ``text`` names, each as it is written. A bare
    word is a file only where it has a ``/`` or a ``.``."""
    held = files if isinstance(files, (set, frozenset)) else set(files)
    out = []
    for word in re.findall(r"[^\s\"'`()\[\]{}<>,;]+", text):
        word = re.sub(r"(:\d+(-\d+)?)?[.:!?]*$", "", word)
        path = word[2:] if word.startswith("./") else word
        if ("/" in path or "." in path) and path in held and word not in out:
            out.append(word)
    return out


class _Sealer:
    def __init__(self, keys: PathKeys, root: Path, files: frozenset[str],
                 private: Ed25519PrivateKey | None, model_id: str) -> None:
        self.keys, self.root, self.files = keys, root, files
        self.private, self.model_id = private, model_id

    def _cite(self, value: dict[str, Any], where: str) -> str:
        if not value.get("digest"):
            lines = value.get("lines") or value.get("line")
            try:
                value = cite(self.root, f"{value.get('path')}:{lines}")
            except CiteRefused as e:
                raise RefError(f"{where}: {e}") from e
        return self.keys.seal_cite(value)

    def _assertion(self, value: dict[str, Any], where: str) -> dict[str, Any]:
        type_, description = str(value["type"]), str(value.get("description") or "")
        self._prose(description, f"{where}.description")
        params = self.keys.seal_params(type_, value["params"])
        out = {**value, "params": params}
        if self.private is None or not self.model_id:
            raise RefError(f"{where}: an assertion is approved for one model: name it")
        out["approval"] = approve(self.private, self.model_id, type_, params, description)
        return out

    def _prose(self, text: str, where: str) -> None:
        named = named_files(text, self.files)
        if named:
            raise RefError(f"{where} names a file of the repository ({', '.join(named[:3])}): "
                           "say what the code does, and cite the file in the field for it")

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
            if not is_token(value) and name not in _NOT_PROSE:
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
            return {**self.walk(rest, where), "cite": token} if rest else token
        if name == "checked_locations":
            return self._location(value, where)
        out: dict[str, Any] = {}
        for key, held in value.items():
            at = f"{where}.{key}" if where else key
            fields = _WITHIN.get(name, ())
            if (key in _PATH_FIELDS or key in fields) and isinstance(held, str):
                out[key] = self.keys.seal_path(held)
            elif key in fields and isinstance(held, list):
                out[key] = [self.keys.seal_path(p) for p in held]
            else:
                out[key] = self.walk(held, at, key)
        return out


def seal_request(value: Any, *, keys: PathKeys, root: Path, files: Iterable[str] = (),
                 private: Ed25519PrivateKey | None = None, model_id: str = "") -> Any:
    """``value`` as it may be sent. Raises :class:`RefError` for a path that
    cannot be encrypted, a citation that cannot be made, or a free text that
    names a file."""
    if not model_id and isinstance(value, dict):
        model_id = str(value.get("model_id") or "")
    return _Sealer(keys, Path(root), frozenset(files), private, model_id).walk(value)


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


def _span(held: dict[str, Any]) -> dict[str, str]:
    lines = held.get("lines")
    if isinstance(lines, list):
        lines = str(lines[0]) if lines[0] == lines[-1] else f"{lines[0]}-{lines[-1]}"
    return {"path": str(held.get("path") or ""), "lines": str(lines or ""),
            "digest": str(held.get("digest") or "")}


def _plain(keys: PathKeys, type_: str, params: dict[str, Any]) -> dict[str, Any]:
    """The parameters opened, whichever of them are encrypted: sealing
    refuses a token that is another repository's, and leaves its own."""
    return keys.open_params(type_, keys.seal_params(type_, params))


def read_items(served: Iterable[dict[str, Any]], keys: PathKeys, model_id: str,
               private: Ed25519PrivateKey, unapproved: Any = None) -> list[Item]:
    """What the server holds for this repository, each with what replaces
    it. ``unapproved(item)`` says whether an assertion's approval does not
    stand; without it, only what holds a clear reference is replaced."""
    out = []
    for s in served:
        item = Item(str(s.get("ref")), str(s.get("etag")), str(s.get("label") or ""),
                    str(s.get("kind")), s)
        out.append(item)
        try:
            if item.kind == "assertion":
                type_, params = str(s.get("type")), s.get("params") or {}
                description = str(s.get("description") or "")
                sealed = keys.seal_params(type_, params)
                item.shown = {"type": type_, "params": _plain(keys, type_, params),
                              "description": description}
                if sealed != params or (unapproved is not None and unapproved(s)):
                    item.now = {"params": sealed, "approval": approve(
                        private, model_id, type_, sealed, description)}
            elif item.kind == "cite":
                token = s.get("cite") or keys.seal_cite(_span(s))
                item.shown = dict(keys.open_cite(token))
                if not s.get("cite"):
                    item.now = {"value": token}
            else:
                held = str(s.get("value") or "")
                token = keys.seal_path(held, item.kind)
                item.shown = {"path": keys.open_path(token, item.kind)}
                if token != held:
                    item.now = {"value": token}
        except RefError as e:
            item.problem = str(e)
    return out


def changes(items: Iterable[Item]) -> list[dict[str, Any]]:
    """The request that applies them."""
    return [{"ref": i.ref, "etag": i.etag, **i.now} for i in items if i.now]


def digest(items: Iterable[Item]) -> str:
    """The digest of a printed list, which a confirmation given ahead names:
    a list that changed since it was read is not the one confirmed."""
    listed = [[i.ref, i.kind, i.shown] for i in items if i.now]
    raw = json.dumps(listed, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


__all__ = ["Item", "changes", "digest", "named_files", "read_items", "seal_request"]
