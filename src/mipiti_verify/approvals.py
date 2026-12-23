"""CI runs only the checks the customer's side approved.

An assertion tells CI what to read or run. Each carries an approval: an
Ed25519 signature, made on a developer's machine, over exactly what CI would
do. CI checks it against the keys the repository lists in
``.mipiti/approvers`` at the commit it runs on, and does nothing for an
assertion without one.

What is signed is the model, the type, the parameters (references encrypted,
as they are sent) and the description. The parameters the server fills in by
itself are left out (:data:`SERVER_PARAMS`): they select no file and run
nothing. The control the assertion is evidence for is left out too: moving it
asks CI nothing new. The repository is not named, since a reference opens
only with the key of the repository it was made for.

mipiti-mcp carries this file verbatim; it imports the standard library and
``cryptography`` only.
"""

from __future__ import annotations

import base64
import hashlib
import json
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
#: Parameters the server adds to an assertion it serves.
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


def signed_bytes(model_id: str, type_: str, params: dict[str, Any] | None,
                 description: str) -> bytes:
    """The bytes an approval covers."""
    held = {k: v for k, v in (params or {}).items() if k not in SERVER_PARAMS}
    return _DOMAIN + json.dumps(
        {"v": VERSION, "model_id": model_id, "type": type_, "params": held,
         "description": description or ""},
        sort_keys=True, separators=(",", ":"), ensure_ascii=False,
        allow_nan=False).encode("utf-8")


def approve(private: Ed25519PrivateKey, model_id: str, type_: str,
            params: dict[str, Any] | None, description: str) -> str:
    """The approval an assertion carries: ``v1.<key id>.<base64url>``."""
    public = private.public_key().public_bytes_raw()
    signature = private.sign(signed_bytes(model_id, type_, params, description))
    body = base64.urlsafe_b64encode(signature).decode("ascii").rstrip("=")
    return f"v1.{Approver('', public).key_id}.{body}"


def problem(approval: Any, approvers: list[Approver], model_id: str, type_: str,
            params: dict[str, Any] | None, description: str) -> str:
    """Why CI does not run this assertion, or ``""`` where a listed key
    approved exactly it."""
    if not approvers:
        return f"{APPROVERS_FILE} lists no approver"
    if not approval:
        return "not approved: run 'mipiti-verify approve'"
    parts = approval.split(".") if isinstance(approval, str) else []
    if len(parts) != 3 or parts[0] != "v1":
        return "its approval is not in a form this version reads"
    signer = next((a for a in approvers if a.key_id == parts[1]), None)
    if signer is None:
        return f"approved by a key {APPROVERS_FILE} does not list"
    try:
        signature = base64.b64decode(parts[2] + "=" * (-len(parts[2]) % 4), altchars=b"-_",
                                     validate=True)
        Ed25519PublicKey.from_public_bytes(signer.public).verify(
            signature, signed_bytes(model_id, type_, params, description))
    except (InvalidSignature, ValueError, TypeError):
        return "changed since it was approved"
    return ""


__all__ = ["APPROVERS_FILE", "ApprovalError", "Approver", "SERVER_PARAMS", "approve",
           "approver_line", "parse_approvers", "problem", "signed_bytes"]
