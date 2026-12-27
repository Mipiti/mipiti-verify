"""Where each unseen unit stands, readable by the customer's agents alone.

A seen report names each unit only by tokens. Beside them it carries one
ciphertext of the units' locations (each unit's file and line range, never
its code), encrypted to the agents the repository lists in
``.mipiti/seen-agents``: one line per developer machine, a name and an
ML-KEM-1024 public key. The list is read from the run's own commit, never
from the platform, so the platform cannot add a key of its own and read what
it is sent.

The encryption: a fresh 32-byte content key per report; AES-256-GCM over the
padded plaintext, its associated data the report's model, repository, ref,
commit, chunker version and token-key fingerprint, so a ciphertext cannot be
moved to another report; for each agent, an ML-KEM-1024 encapsulation to its
public key, the shared secret through HKDF-SHA256 giving the key that wraps
the content key. The plaintext is padded to a size the report's counts give
(:func:`padded_size`), so its length tells the platform nothing the tokens do
not.

An agent's private key is its machine's opening key
(:mod:`mipiti_verify.machine_keys`).
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import struct
from dataclasses import dataclass
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import mlkem
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .machine_keys import MachineKeyError, ensure_machine_key, load_opening_key

#: Where a repository lists the agents a report's locations are encrypted to.
AGENTS_FILE = ".mipiti/seen-agents"
ALGORITHM = "mlkem1024"
SCHEME = "mlkem1024-hkdf-sha256-aes256gcm-v1"
#: The padding: a slot per file's path, and per unit for its file and lines.
FILE_SLOT = 256
UNIT_SLOT = 16
#: The bounds the platform takes: the plaintext's size (the ciphertext adds
#: GCM's 16-byte tag) and the recipients.
MAX_PLAINTEXT = 512 * 1024
MAX_RECIPIENTS = 50


def path_slots(path: str) -> int:
    """How many 256-byte slots ``path`` takes in the files' table."""
    return -(-(2 + len(path.encode("utf-8", "surrogateescape"))) // FILE_SLOT)


_INFO = b"mipiti seen locations v1\x00"


class LocationsError(ValueError):
    """A roster line, a key or a report's locations that cannot be used."""


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _unb64(text: Any, what: str) -> bytes:
    try:
        return base64.b64decode(str(text), validate=True)
    except (ValueError, TypeError) as e:
        raise LocationsError(f"{what} is not base64") from e


# --- the roster ------------------------------------------------------------------


@dataclass(frozen=True)
class Agent:
    name: str
    public: bytes

    @property
    def key_id(self) -> str:
        """The key's fingerprint, as a report names its recipients."""
        return hashlib.sha256(self.public).hexdigest()[:32]


def parse_roster(text: bytes | str | None) -> list[Agent]:
    """The agents a roster lists: ``name mlkem1024:<base64 public key>`` per
    line, ``#`` starting a comment. A line that is not one is refused, so a
    typo never silently drops an agent."""
    if text is None:
        return []
    if isinstance(text, bytes):
        text = text.decode("utf-8", "replace")
    agents: list[Agent] = []
    seen: set[str] = set()
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) != 2 or not parts[1].startswith(ALGORITHM + ":"):
            raise LocationsError(f"{AGENTS_FILE} line {n}: expected 'name {ALGORITHM}:<key>'")
        public = _unb64(parts[1].split(":", 1)[1], f"{AGENTS_FILE} line {n}'s key")
        try:
            mlkem.MLKEM1024PublicKey.from_public_bytes(public)
        except ValueError as e:
            raise LocationsError(f"{AGENTS_FILE} line {n}: not an ML-KEM-1024 public key") from e
        agent = Agent(parts[0], public)
        if agent.key_id in seen:
            continue
        seen.add(agent.key_id)
        agents.append(agent)
    if len(agents) > MAX_RECIPIENTS:
        raise LocationsError(f"{AGENTS_FILE} lists {len(agents)} agents; at most "
                             f"{MAX_RECIPIENTS} are taken")
    return agents


def roster_line(name: str, public: bytes) -> str:
    return f"{name} {ALGORITHM}:{_b64(public)}"


# --- sealing and opening ---------------------------------------------------------


def as_reported(got: Any, *, model_id: str, repo: str,
                ref: str) -> tuple[dict[str, Any], str, set[str]]:
    """A standing report as the server sent it: its body, its signature and
    the units marked since. One of another shape is refused whole, since what
    it lists could not be told. So is one of another model, repository or
    ref than was asked for: its signature would be its own repository's, and
    say nothing of this one."""
    got = got if isinstance(got, dict) else {"report": got}
    body = got.get("report")
    body = {} if body is None else body
    unseen = body.get("unseen") or {} if isinstance(body, dict) else None
    version = body.get("chunker_version") or 0 if isinstance(body, dict) else None
    if not isinstance(unseen, dict) or type(version) is not int or not all(
            isinstance(units, list) and all(isinstance(u, dict) and str(
                u.get("unit_token", "")).isascii() for u in units) for units in unseen.values()):
        raise LocationsError("the server's answer is not a report this version reads")
    for what, asked in (("model_id", model_id), ("repo", repo), ("ref", ref)):
        if str(body.get(what) or "") != asked:
            raise LocationsError(f"the server's answer is a report of another {what} than asked")
    marked = got.get("marked")
    return body, str(got.get("sigstore_bundle") or ""), {
        m for m in (marked if isinstance(marked, list) else []) if isinstance(m, str)}


def unit_order(unseen: dict[str, list[dict[str, Any]]]) -> list[str]:
    """The report's unit tokens in the order its locations are sealed: its
    components by id, each one's units as listed."""
    return [str(u.get("unit_token", "")) for comp in sorted(unseen) for u in unseen[comp]]


def associated_data(*, model_id: str, repo: str, ref: str, commit: str,
                    chunker_version: int, key_fingerprint: str,
                    unit_tokens: list[str]) -> bytes:
    """What binds a report's locations to that report, and each location to
    its unit: the report's identity and the digest of its unit tokens in
    order."""
    order = hashlib.sha256("\n".join(unit_tokens).encode("ascii")).hexdigest()
    return json.dumps({"model_id": model_id, "repo": repo, "ref": ref, "commit": commit,
                       "chunker_version": chunker_version, "key_fingerprint": key_fingerprint,
                       "units": order},
                      separators=(",", ":"), sort_keys=True).encode("utf-8")


def padded_size(files: int, units: int, needed: int) -> int:
    """The plaintext's size: ``256 × files + 16 × units``, or, where long
    paths pass that, the next power of two above what is needed."""
    base = FILE_SLOT * files + UNIT_SLOT * units
    if needed <= base:
        return base
    size = 1
    while size < needed:
        size <<= 1
    return size


def _range(lines: str) -> tuple[int, int]:
    first, _, last = str(lines).partition("-")
    return int(first), int(last or first)


def _plaintext(entries: list[tuple[str, str]]) -> bytes:
    """The units' table (a file index, the first and last line, and four
    bytes kept zero: 16 bytes a unit) in the report's order, then the files'
    table (each path's length in two bytes and its bytes, in 256-byte
    slots), then zeros to :func:`padded_size`."""
    files: list[bytes] = []
    index: dict[str, int] = {}
    units = bytearray()
    for path, lines in entries:
        if path not in index:
            index[path] = len(files)
            files.append(path.encode("utf-8", "surrogateescape"))
        first, last = _range(lines)
        units += struct.pack(">IIII", index[path], first, last, 0)
    table = bytearray()
    for raw in files:
        if len(raw) > 0xFFFF:
            raise LocationsError("a path longer than 65535 bytes")
        slot = len(raw).to_bytes(2, "big") + raw
        table += slot + b"\0" * (-len(slot) % FILE_SLOT)
    data = bytes(units + table)
    return data + b"\0" * (padded_size(len(files), len(entries), len(data)) - len(data))


def _parse_plaintext(data: bytes, units: int) -> list[tuple[str, str]]:
    rows = [struct.unpack_from(">IIII", data, UNIT_SLOT * i) for i in range(units)]
    count = max((r[0] for r in rows), default=-1) + 1
    paths: list[str] = []
    at = UNIT_SLOT * units
    for _ in range(count):
        size = int.from_bytes(data[at:at + 2], "big")
        paths.append(data[at + 2:at + 2 + size].decode("utf-8", "surrogateescape"))
        at += 2 + size + (-(2 + size) % FILE_SLOT)
    return [(paths[f], str(a) if a == b else f"{a}-{b}") for f, a, b, _ in rows]


def _kek(shared: bytes, aad: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                info=_INFO + aad).derive(shared)


def seal(entries: list[tuple[str, str]], agents: list[Agent], aad: bytes) -> dict[str, Any]:
    """The locations of the report's units (``(path, lines)`` in
    :func:`unit_order`), sealed to ``agents``."""
    content_key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    ciphertext = AESGCM(content_key).encrypt(nonce, _plaintext(entries), aad)
    recipients = []
    for agent in agents:
        shared, encapsulation = mlkem.MLKEM1024PublicKey.from_public_bytes(
            agent.public).encapsulate()
        wrap_nonce = os.urandom(12)
        wrapped = AESGCM(_kek(shared, aad)).encrypt(wrap_nonce, content_key, aad)
        recipients.append({"key_id": agent.key_id, "encapsulation": _b64(encapsulation),
                           "nonce": _b64(wrap_nonce), "wrapped_key": _b64(wrapped)})
    return {"scheme": SCHEME, "nonce": _b64(nonce), "ciphertext": _b64(ciphertext),
            "recipients": recipients}


def open_sealed(locations: dict[str, Any], private: mlkem.MLKEM1024PrivateKey,
                aad: bytes, units: int) -> list[tuple[str, str]]:
    """Each of the report's ``units`` units' ``(path, lines)``, in
    :func:`unit_order`, from its locations, with this agent's private
    key."""
    if not isinstance(locations, dict) or locations.get("scheme") != SCHEME:
        raise LocationsError("the report's locations are not in a scheme this version reads")
    mine = hashlib.sha256(private.public_key().public_bytes_raw()).hexdigest()[:32]
    recipients = locations.get("recipients")
    entry = next((r for r in (recipients if isinstance(recipients, list) else [])
                  if isinstance(r, dict) and r.get("key_id") == mine), None)
    if entry is None:
        raise LocationsError("this machine's key is not among the report's recipients: add "
                             f"its line to {AGENTS_FILE} and let CI report again")
    try:
        shared = private.decapsulate(_unb64(entry.get("encapsulation"), "an encapsulation"))
        content_key = AESGCM(_kek(shared, aad)).decrypt(
            _unb64(entry.get("nonce"), "a nonce"), _unb64(entry.get("wrapped_key"), "a key"),
            aad)
        data = AESGCM(content_key).decrypt(_unb64(locations.get("nonce"), "a nonce"),
                                           _unb64(locations.get("ciphertext"), "the locations"),
                                           aad)
    except LocationsError:
        raise
    except Exception as e:
        raise LocationsError("the locations do not open for this report: they were sealed "
                             "for another report, or altered") from e
    try:
        return _parse_plaintext(data, units)
    except (struct.error, IndexError, ValueError) as e:
        raise LocationsError("the locations do not hold the report's units") from e


# --- the agent's private key ------------------------------------------------------


def load_agent_key(env: dict[str, str] | None = None) -> mlkem.MLKEM1024PrivateKey:
    """This machine's opening key."""
    try:
        return load_opening_key(env)
    except MachineKeyError as e:
        raise LocationsError(str(e)) from e


def agent_line(name: str, env: dict[str, str] | None = None) -> tuple[str, str]:
    """This machine's roster line, its key made where it has none: ``(the
    line, where a new key was kept, or "")``. The private key is never
    printed."""
    if not name or any(c.isspace() for c in name):
        raise LocationsError("the agent's name is one word, such as alice-laptop")
    try:
        where = ensure_machine_key(env)
    except MachineKeyError as e:
        raise LocationsError(str(e)) from e
    return roster_line(name, load_agent_key(env).public_key().public_bytes_raw()), where


# --- the report's signature ------------------------------------------------------

_OID_ISSUER = "1.3.6.1.4.1.57264.1.8"
_OID_SOURCE_REPO_URI = "1.3.6.1.4.1.57264.1.12"
_OID_SOURCE_REPO_DIGEST = "1.3.6.1.4.1.57264.1.13"
_OID_SOURCE_REPO_REF = "1.3.6.1.4.1.57264.1.14"
#: The one issuer that hosts repositories under another name than its own.
_GITHUB_ISSUER_HOST = "token.actions.githubusercontent.com"


def same_ref(signed: str, said: str) -> bool:
    """Whether a certificate's ref is the one a report names. GitLab names a
    branch or a tag to its jobs without the ``refs/`` it certifies."""
    return bool(said) and signed in (said, f"refs/heads/{said}", f"refs/tags/{said}")


def _extension(cert: Any, oid: str) -> str:
    from cryptography import x509  # noqa: PLC0415

    try:
        raw = cert.extensions.get_extension_for_oid(x509.ObjectIdentifier(oid)).value.value
    except Exception:
        return ""
    if isinstance(raw, bytes) and len(raw) > 2 and raw[0] == 0x0C:
        # A text of 128 bytes or more has its length in the bytes that follow.
        size = raw[1] & 0x7F if raw[1] & 0x80 else 0
        length = int.from_bytes(raw[2:2 + size], "big") if size else raw[1]
        return raw[2 + size:2 + size + length].decode("utf-8", "replace")
    return raw.decode("utf-8", "replace") if isinstance(raw, bytes) else str(raw)


def _repo_of(uri: str) -> str:
    text = uri.split("://", 1)[-1].strip("/")
    return text[:-4].lower() if text.endswith(".git") else text.lower()


def issuer_hosts(issuer: str, repo_uri: str) -> bool:
    """Whether the service that vouched for a CI identity is the one that
    hosts the repository it names. Any other service only repeats what its
    own user told it about a repository."""
    scheme, _, rest = issuer.partition("://")
    host = rest.split("/", 1)[0].lower()
    named = _repo_of(repo_uri).split("/", 1)[0]
    if scheme.lower() != "https" or not host or not named:
        return False
    return named == ("github.com" if host == _GITHUB_ISSUER_HOST else host)


def certified_repo(cert: Any) -> str:
    """The repository a certificate names, host and all."""
    return _repo_of(_extension(cert, _OID_SOURCE_REPO_URI))


def certificate_problem(cert: Any, *, commit: str, repo: str | None = None) -> str:
    """Why a certificate does not show that ``repo``'s own CI (host and all;
    any repository's, where ``None``) signed at ``commit``, or ``""``."""
    uri = _extension(cert, _OID_SOURCE_REPO_URI)
    signer = _repo_of(uri)
    wanted = signer if repo is None else _repo_of(repo)
    if not signer or signer != wanted:
        return f"signed by {signer or 'no repository'}, not by {wanted or 'a named repository'}"
    if not issuer_hosts(_extension(cert, _OID_ISSUER), uri):
        return "signed through a CI service that does not host the repository it names"
    at = _extension(cert, _OID_SOURCE_REPO_DIGEST).lower()
    if not at or at != commit.lower():
        return "signed at another commit" if at else "signed at no commit"
    return ""


def signature_problem(bundle_json: str, body: dict[str, Any], verifier: Any = None) -> str:
    """Why a report's signature is not CI's for it, or ``""``: the bundle
    verifies against the Sigstore trust root, under the seen report's own
    predicate type, over exactly this body, by a CI identity of the body's
    own repository at its own commit, on its own ref."""
    from sigstore.models import Bundle  # noqa: PLC0415
    from sigstore.verify import policy  # noqa: PLC0415

    from .sigstore_signer import SEEN_PREDICATE_TYPE, seen_content_hash  # noqa: PLC0415

    if not bundle_json:
        return "the report is unsigned"
    try:
        bundle = Bundle.from_json(bundle_json)
        if verifier is None:
            from sigstore.verify import Verifier  # noqa: PLC0415

            verifier = Verifier.production()
        payload_type, payload = verifier.verify_dsse(bundle, policy.UnsafeNoOp())
        statement = json.loads(payload)
    except Exception as e:
        return f"the signature does not verify: {e}"
    if not isinstance(statement, dict) or statement.get("predicateType") != SEEN_PREDICATE_TYPE:
        return "the signature is not over a seen report"
    digest = seen_content_hash(body).split(":", 1)[1]
    subjects = statement.get("subject")
    digests = [s["digest"].get("sha256") for s in (subjects if isinstance(subjects, list) else [])
               if isinstance(s, dict) and isinstance(s.get("digest"), dict)]
    if digest not in digests:
        return "the signature is over another body"
    cert = bundle.signing_certificate
    problem = certificate_problem(cert, repo=str(body.get("repo") or ""),
                                  commit=str(body.get("commit") or ""))
    if problem:
        return problem
    if not same_ref(_extension(cert, _OID_SOURCE_REPO_REF), str(body.get("ref", ""))):
        return "signed on another branch"
    return ""


__all__ = ["AGENTS_FILE", "Agent", "LocationsError", "agent_line", "as_reported",
           "associated_data", "certificate_problem", "certified_repo", "issuer_hosts",
           "load_agent_key", "open_sealed", "padded_size", "parse_roster", "roster_line",
           "same_ref", "seal", "signature_problem", "unit_order"]
