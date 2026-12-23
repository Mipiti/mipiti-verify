"""References to code, encrypted before they leave the customer's side.

A reference names a place in the repository: a file, a glob, a cited range of
lines, an expected hash. The server only needs to tell whether two references
are the same, so it is sent each one encrypted under a key the repository
holds (``.mipiti/path-key``):

    mp1.<key id>.<base64url of AES-SIV over the padded value>

The encryption is deterministic (one value gives one token under one key) and
authenticated (a token nobody with the key made does not open), and a token
of one kind does not open as another. The value is padded, so its length says
little. Whoever has the repository can make and open tokens; no list of paths
is kept anywhere.

mipiti-mcp carries this file verbatim; it imports the standard library,
``cryptography`` and ``file_access`` only.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESSIV

from .file_access import listed

PATH_KEY_FILE = ".mipiti/path-key"
PREFIX = "mp1."
KEY_BYTES = 64
MAX_KEYS = 50
#: A value is padded to a multiple of this many bytes.
BLOCK = 64
#: ``name`` is a name that spells out a file or module (a test's qualifier, a
#: relative import); ``line`` a line number.
KINDS = ("path", "glob", "hash", "cite", "name", "line")
FINGERPRINT_PREFIX = "hk1:"
#: The assertion parameters that are one path, whatever the type.
PATH_PARAMS = ("file", "scope_file", "manifest")

TOKEN = re.compile(r"mp1\.[0-9a-f]{8}\.[A-Za-z0-9_-]{16,}")


class RefError(ValueError):
    """A key file, a reference or a token that cannot be used. The message
    never holds the clear value."""


@dataclass(frozen=True)
class PathKey:
    raw: bytes

    @property
    def key_id(self) -> str:
        return hashlib.sha256(self.raw).hexdigest()[:8]


def is_token(value: Any) -> bool:
    return isinstance(value, str) and TOKEN.fullmatch(value) is not None


def normalise(path: str) -> str:
    """The one spelling of a repository path: forward slashes, no leading
    ``./`` or ``/``, no trailing ``/``, Unicode NFC. Case is kept."""
    text = unicodedata.normalize("NFC", str(path)).strip().replace("\\", "/")
    while text.startswith("./"):
        text = text[2:]
    text = text.strip("/")
    return "" if text == "." else text


def _check(path: str, what: str) -> None:
    """Refuse a path that leaves the repository or names a secret file."""
    raw = str(path).strip().replace("\\", "/")
    if raw.startswith("/") or re.match(r"[A-Za-z]:", raw):
        raise RefError(f"{what} is an absolute path; give it from the repository's root")
    if ".." in raw.split("/"):
        raise RefError(f"{what} climbs out of a directory ('..')")
    if any(ord(c) < 32 for c in raw):
        raise RefError(f"{what} holds a control character")
    rule = listed(raw)
    if rule:
        raise RefError(f"{what} is refused by {rule}")


def _pad(data: bytes) -> bytes:
    data += b"\x80"
    return data + b"\0" * (-len(data) % BLOCK)


def _unpad(data: bytes) -> bytes:
    body, mark, _ = data.rpartition(b"\x80")
    if not mark:
        raise RefError("a reference is malformed")
    return body


# --- the repository's keys -------------------------------------------------------


@dataclass(frozen=True)
class PathKeys:
    """The repository's keys: the first encrypts, every one decrypts."""

    keys: tuple[PathKey, ...]

    # -- making tokens

    def _seal(self, kind: str, value: str) -> str:
        key = self.keys[0]
        sealed = AESSIV(key.raw).encrypt(_pad(value.encode("utf-8")),
                                         [b"mipiti", kind.encode("ascii")])
        return f"{PREFIX}{key.key_id}." + base64.urlsafe_b64encode(sealed).decode().rstrip("=")

    def seal_path(self, path: str, kind: str = "path") -> str:
        """The token of a path or a glob; the empty path, which names the
        whole repository, stays empty. A token is returned as it is once it
        opens."""
        if is_token(path):
            self.open_path(path, kind)
            return path
        _check(path, "the path")
        text = normalise(path)
        return self._seal(kind, text) if text else ""

    def seal_hash(self, value: str) -> str:
        if is_token(value):
            self._open("hash", value)
            return value
        return self._seal("hash", str(value).strip().lower())

    def seal_cite(self, cite: dict[str, Any]) -> str:
        """The token of ``{path, lines, digest}``, whole: the server sees
        neither the lines nor the digest, which could be guessed."""
        path, lines, digest = (str(cite.get(k) or "") for k in ("path", "lines", "digest"))
        _check(path, "the cited path")
        path = normalise(path)
        if not path or not re.fullmatch(r"[1-9]\d*(-[1-9]\d*)?", lines) \
                or not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise RefError("a citation is {path, lines: N or N-M, digest: 64 hex digits}")
        return self._seal("cite", json.dumps([path, lines, digest], separators=(",", ":"),
                                             ensure_ascii=False))

    def seal_lines(self, lines: str) -> str:
        """The token of a line number or a range, ``N`` or ``N-M``."""
        if not is_token(lines) and not re.fullmatch(r"[1-9]\d*(-[1-9]\d*)?", lines):
            raise RefError("lines are N or N-M")
        return self._seal_plain("line", lines)

    # -- opening them

    def _open(self, kind: str, token: str) -> str:
        if not is_token(token):
            raise RefError(f"a {kind} is not encrypted for this repository; "
                           "run 'mipiti-verify protect'")
        _, key_id, body = token.split(".")
        raw = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
        for key in self.keys:
            if key.key_id != key_id:
                continue
            try:
                return _unpad(AESSIV(key.raw).decrypt(
                    raw, [b"mipiti", kind.encode("ascii")])).decode("utf-8")
            except (InvalidTag, ValueError):
                continue
        raise RefError(f"a {kind} does not open with this repository's keys "
                       f"({PATH_KEY_FILE}): it was made for another repository, or altered")

    def open_path(self, token: str, kind: str = "path") -> str:
        """The path of a token, checked again: whoever made it, a path that
        leaves the repository or names a secret file is refused."""
        if token == "":
            return ""
        path = self._open(kind, token)
        _check(path, "the path")
        return path

    def open_hash(self, token: str) -> str:
        return self._open("hash", token)

    def open_text(self, token: str, kind: str) -> str:
        """The value of a ``hash``, ``name`` or ``line`` token."""
        return self._open(kind, token)

    def open_cite(self, token: str) -> dict[str, str]:
        try:
            path, lines, digest = json.loads(self._open("cite", token))
        except (ValueError, TypeError) as e:
            if isinstance(e, RefError):
                raise
            raise RefError("a citation is malformed") from e
        _check(path, "the cited path")
        return {"path": path, "lines": lines, "digest": digest}

    def open_place(self, token: str) -> str:
        """The path or glob a token of any kind naming one holds: what an
        exclusion may not hide, whichever field it came from."""
        for kind in ("path", "glob"):
            if self.opens(token, kind):
                return self.open_path(token, kind)
        return self.open_cite(token)["path"]

    def _seal_plain(self, kind: str, value: str) -> str:
        if is_token(value):
            self._open(kind, value)
            return value
        return self._seal(kind, value)

    # -- an assertion's parameters

    def _params(self, type_: str, params: dict[str, Any], seal: bool) -> dict[str, Any]:
        """``params`` with every reference sealed, or opened. The two walk
        the same fields, so what one hides the other finds."""
        def path(value: Any, kind: str = "path") -> Any:
            if not isinstance(value, str):
                raise RefError(f"a {kind} is not text")
            return self.seal_path(value, kind) if seal else self.open_path(value, kind)

        def plain(value: Any, kind: str) -> Any:
            return self._seal_plain(kind, str(value)) if seal else self._open(kind, str(value))

        def qualified(value: Any, kind: str) -> Any:
            """``<place>::<name>``: the place is hidden, the name stays."""
            text = str(value)
            place, sep, name = text.rpartition("::") if kind == "name" else text.partition("::")
            if not sep:
                hides = is_token(text) or "/" in text or "\\" in text
                return plain(text, kind) if hides else value
            if not place:
                return value
            return (path(place) if kind == "path" else plain(place, kind)) + sep + name

        out = dict(params)
        for field in PATH_PARAMS:
            if out.get(field):
                out[field] = path(out[field])
        if out.get("scope"):
            entries = out["scope"]
            out["scope"] = [path(e, "glob") for e in entries] if isinstance(entries, list) \
                else path(entries, "glob")
        if out.get("expected_hash"):
            out["expected_hash"] = plain(str(out["expected_hash"]).strip().lower()
                                         if seal and not is_token(out["expected_hash"])
                                         else out["expected_hash"], "hash")
        if out.get("mechanism"):
            out["mechanism"] = qualified(out["mechanism"], "path")
        if type_ == "test_exists" and out.get("pattern"):
            out["pattern"] = path(out["pattern"], "glob")
        if type_ == "test_attested":
            for field in ("test", "pattern"):
                if out.get(field):
                    out[field] = qualified(out[field], "name")
        if type_ == "import_present" and out.get("module") and \
                (str(out["module"]).startswith(".") or is_token(out["module"])):
            out["module"] = plain(out["module"], "name")
        if isinstance(out.get("allowlist"), list):
            out["allowlist"] = [
                {**e, **({"file": path(e["file"])} if e.get("file") else {}),
                 **({"site": plain(e["site"], "line")} if e.get("site") else {})}
                if isinstance(e, dict) else e for e in out["allowlist"]]
        return out

    def seal_params(self, type_: str, params: dict[str, Any] | None) -> dict[str, Any]:
        """An assertion's parameters as they are sent and approved."""
        return self._params(type_, params or {}, True)

    def open_params(self, type_: str, params: dict[str, Any] | None) -> dict[str, Any]:
        """The parameters CI verifies with; a reference that is not
        encrypted, or not for this repository, raises :class:`RefError`."""
        return self._params(type_, params or {}, False)

    def opens(self, token: str, kind: str = "path") -> bool:
        try:
            self._open(kind, token)
        except RefError:
            return False
        return True

    # -- fingerprints

    def fingerprint(self, digest: str) -> str:
        """A content hash as the server is sent it: keyed, since the plain
        hash of a short file can be guessed. Empty stays empty."""
        if not digest or digest.startswith(FINGERPRINT_PREFIX):
            return digest
        mac = hmac.new(self.keys[0].raw, b"mipiti fingerprint v1\0" + digest.encode("utf-8"),
                       hashlib.sha256)
        return FINGERPRINT_PREFIX + mac.hexdigest()

    def same_fingerprint(self, held: str, digest: str) -> bool:
        """Whether ``held`` (keyed under any of the keys, or a plain hash kept
        from before) is the fingerprint of ``digest``."""
        if not held or not digest:
            return False
        if not held.startswith(FINGERPRINT_PREFIX):
            return hmac.compare_digest(held, digest)
        return any(hmac.compare_digest(held, PathKeys((k,)).fingerprint(digest))
                   for k in self.keys)


def parse_keys(text: str | bytes) -> PathKeys:
    """The keys of a key file: ``v1:<base64 of 64 bytes>`` a line, ``#``
    starting a comment. A line that is not one refuses the whole file."""
    if isinstance(text, bytes):
        text = text.decode("utf-8", "replace")
    keys: list[PathKey] = []
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        version, _, body = line.partition(":")
        try:
            key = base64.b64decode(body, validate=True) if version == "v1" else b""
        except ValueError:
            key = b""
        if len(key) != KEY_BYTES:
            raise RefError(f"{PATH_KEY_FILE} line {n}: expected 'v1:<base64 of 64 bytes>'")
        if PathKey(key) in keys:
            raise RefError(f"{PATH_KEY_FILE} line {n}: the key is listed twice")
        keys.append(PathKey(key))
    if not keys:
        raise RefError(f"{PATH_KEY_FILE} holds no key")
    if len(keys) > MAX_KEYS:
        raise RefError(f"{PATH_KEY_FILE} holds {len(keys)} keys; at most {MAX_KEYS} are taken")
    return PathKeys(tuple(keys))


def load_keys(project_root: Path) -> PathKeys:
    """The checkout's keys. Without them nothing is encrypted or run: there is
    no fallback to clear paths."""
    path = Path(project_root) / PATH_KEY_FILE
    try:
        return parse_keys(path.read_bytes())
    except FileNotFoundError as e:
        raise RefError(f"this repository has no {PATH_KEY_FILE}: run 'mipiti-verify init' "
                       "and commit it") from e


def new_key_line() -> str:
    return "v1:" + base64.b64encode(os.urandom(KEY_BYTES)).decode("ascii")


__all__ = ["BLOCK", "FINGERPRINT_PREFIX", "KINDS", "PATH_KEY_FILE", "PATH_PARAMS", "PREFIX",
           "TOKEN", "PathKey", "PathKeys", "RefError", "is_token", "load_keys", "new_key_line",
           "normalise", "parse_keys"]
