"""CI runs only the checks the customer's side approved.

An assertion tells CI what to read or run. Each carries an approval: an
Ed25519 signature, made on a developer's machine, over exactly what CI would
do. CI checks it against the keys the repository lists in
``.mipiti/approvers`` at the commit it runs on, and does nothing for an
assertion without one.

What is signed is the model, the type, the parameters (references encrypted,
as they are sent), the description, and what the assertion was submitted as
evidence for: the id of the control, assumption or functional test, and a hash
of its text then. An assertion about a text the server holds names it in
``target``, and what the server then fills in (:data:`SERVER_PARAMS`) is left
out. One that names no target is signed whole: a text added to it would be
judged in place of the repository's own files. The repository is not named,
since a reference opens only with the key of the repository it was made for.

The approval carries what it was given for (:func:`tie_of`), so evidence filed
elsewhere since, or under a control reworded since, is told apart
(:func:`tie_problem`). That does not stop the check: it asks CI nothing new,
and controls are merged and refined for good reasons. It is reported until the
assertion is approved again.

mipiti-mcp carries this file verbatim; it imports the standard library and
``cryptography`` only.
"""

from __future__ import annotations

import base64
import hashlib
import json
import unicodedata
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

APPROVERS_FILE = ".mipiti/approvers"
ALGORITHM = "ed25519"
VERSION = 1
MAX_APPROVERS = 50
#: Parameters the server adds to an assertion that names a ``target``, a text
#: the server holds. Any other assertion carrying one is not as approved.
SERVER_PARAMS = frozenset({"target_content", "target_model_version", "submitted_at_version"})
_DOMAIN = b"mipiti assertion approval v1\0"


class ApprovalError(ValueError):
    """An approvers file or a key that cannot be used."""


@dataclass(frozen=True)
class Approver:
    name: str
    public: bytes

    @property
    def key_id(self) -> str:
        return hashlib.sha256(self.public).hexdigest()[:16]


@dataclass(frozen=True)
class Tie:
    """What an assertion was approved as evidence for."""

    subject: str
    #: :func:`text_hash` of the subject's text then; empty where the approver
    #: was not shown it.
    text: str = ""


def text_hash(text: str) -> str:
    """The hash of a subject's text, whatever its spacing. Half a surrogate
    pair, which JSON can carry and no encoding holds, is hashed as it is."""
    words = " ".join(unicodedata.normalize("NFC", text).split())
    return _b64(hashlib.sha256(words.encode("utf-8", "surrogatepass")).digest()) if words else ""


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _unb64(text: str) -> bytes:
    raw = base64.b64decode(text + "=" * (-len(text) % 4), altchars=b"-_", validate=True)
    if _b64(raw) != text:
        raise ValueError("not in its one form")
    return raw


def approver_line(name: str, public: bytes) -> str:
    return f"{name} {ALGORITHM}:{base64.b64encode(public).decode('ascii')}"


def parse_approvers(text: str | bytes | None) -> list[Approver]:
    """The keys a repository lists: ``name ed25519:<base64>`` a line, ``#``
    starting a comment. A malformed line, or a name or key listed twice,
    refuses the whole file."""
    if text is None:
        return []
    if isinstance(text, bytes):
        text = text.decode("utf-8", "replace")
    found: list[Approver] = []
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        public = b""
        if len(parts) == 2 and parts[1].startswith(ALGORITHM + ":"):
            try:
                public = base64.b64decode(parts[1].split(":", 1)[1], validate=True)
            except ValueError:
                public = b""
        if len(public) != 32:
            raise ApprovalError(f"{APPROVERS_FILE} line {n}: expected 'name {ALGORITHM}:<key>'")
        approver = Approver(parts[0], public)
        if any(a.name == approver.name or a.public == public for a in found):
            raise ApprovalError(f"{APPROVERS_FILE} line {n}: the name or key is listed twice")
        found.append(approver)
    if len(found) > MAX_APPROVERS:
        raise ApprovalError(f"{APPROVERS_FILE} lists {len(found)} keys; at most "
                            f"{MAX_APPROVERS} are taken")
    return found


def listed_key(private: Ed25519PrivateKey, approvers: list[Approver]) -> Ed25519PrivateKey:
    """``private``, where the repository lists it: what any other key signs,
    CI does not run."""
    public = private.public_key().public_bytes_raw()
    if all(a.public != public for a in approvers):
        raise ApprovalError(f"{APPROVERS_FILE} does not list this machine's key: run "
                            "'mipiti-verify init'")
    return private


def approved_params(params: dict[str, Any] | None) -> dict[str, Any]:
    """The parameters an approval speaks of: all of them, less what the
    server fills in for a ``target``."""
    held = dict(params or {})
    if held.get("target"):
        held = {k: v for k, v in held.items() if k not in SERVER_PARAMS}
    return held


def signed_bytes(model_id: str, type_: str, params: dict[str, Any] | None,
                 description: str, tie: Tie) -> bytes:
    """The bytes an approval covers."""
    return _DOMAIN + json.dumps(
        {"v": VERSION, "model_id": model_id, "type": type_, "params": approved_params(params),
         "description": description or "", "for": {"id": tie.subject, "text": tie.text}},
        sort_keys=True, separators=(",", ":"), ensure_ascii=False,
        allow_nan=False).encode("utf-8")


def approve(private: Ed25519PrivateKey, model_id: str, type_: str,
            params: dict[str, Any] | None, description: str, tie: Tie) -> str:
    """The approval an assertion carries:
    ``v1.<key id>.<subject, base64url>.<text hash>.<signature, base64url>``."""
    if not tie.subject:
        raise ApprovalError("an approval names what the assertion is evidence for")
    public = private.public_key().public_bytes_raw()
    try:
        signature = private.sign(signed_bytes(model_id, type_, params, description, tie))
        subject = _b64(tie.subject.encode("utf-8"))
    except (ValueError, TypeError, RecursionError) as e:
        raise ApprovalError("the assertion holds a value no approval can cover") from e
    return ".".join(("v1", Approver("", public).key_id, subject, tie.text, _b64(signature)))


def tie_of(approval: Any) -> Tie | None:
    """What ``approval`` says it was given for, or None for one not in a form
    this version reads. True only of an approval :func:`problem` accepts."""
    parts = approval.split(".") if isinstance(approval, str) else []
    if len(parts) != 5 or parts[0] != "v1":
        return None
    try:
        subject = _unb64(parts[2]).decode("utf-8")
        whole = bool(subject) and (not parts[3] or len(_unb64(parts[3])) == 32)
    except ValueError:
        return None
    return Tie(subject, parts[3]) if whole else None


def problem(approval: Any, approvers: list[Approver], model_id: str, type_: str,
            params: dict[str, Any] | None, description: str) -> str:
    """Why CI does not run this assertion, or ``""`` where a listed key
    approved exactly it."""
    if not approvers:
        return f"{APPROVERS_FILE} lists no approver"
    if not approval:
        return "not approved: run 'mipiti-verify approve'"
    tie = tie_of(approval)
    if tie is None:
        return "its approval is not in a form this version reads"
    parts = approval.split(".")
    signer = next((a for a in approvers if a.key_id == parts[1]), None)
    if signer is None:
        return f"approved by a key {APPROVERS_FILE} does not list"
    try:
        Ed25519PublicKey.from_public_bytes(signer.public).verify(
            _unb64(parts[4]), signed_bytes(model_id, type_, params, description, tie))
    except (InvalidSignature, ValueError, TypeError, RecursionError):
        return "changed since it was approved"
    return ""


def tie_problem(approval: Any, subject: str, text: str) -> str:
    """How what an accepted approval was given for differs from the subject
    the assertion is filed under now, whose text is ``text``; ``""`` where it
    does not."""
    tie = tie_of(approval)
    if tie is None:
        return "no approval says what it is evidence for"
    if tie.subject != subject:
        return f"approved as evidence for {tie.subject}, not {subject}"
    if tie.text == text_hash(text):
        return ""
    return (f"the text of {subject} changed since it was approved" if tie.text
            else f"approved without the text of {subject}")


__all__ = ["APPROVERS_FILE", "ApprovalError", "Approver", "SERVER_PARAMS", "Tie", "approve",
           "approved_params", "approver_line", "listed_key", "parse_approvers", "problem",
           "signed_bytes", "text_hash", "tie_of", "tie_problem"]
