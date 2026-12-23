"""The explanations as the judge wrote them, readable by the people the
repository lists.

What a result says leaves CI filtered (:mod:`mipiti_verify.outbound`). The
original goes beside it encrypted, for the readers in ``.mipiti/readers`` at
the run's commit. The server stores it and holds no key to it.

One submission is one **seal**: a random run key; each result's original
under a key derived from it for that result alone; and the run key locked
once to each reader (ML-KEM-1024, HKDF-SHA256, AES-256-GCM). The seal's
context (the model, repository, commit, CI run and a random seal id) is bound
into every key and every ciphertext. A result row names its ciphertext's hash
and a commitment to the run key, so CI's signature over the row covers both,
and neither can be exchanged.

Adding a reader later locks the run key once more; no text is encrypted
again. Sharing chosen results locks their derived keys, which open nothing
else.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from dataclasses import dataclass
from typing import Any, Iterable

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import mlkem
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

READERS_FILE = ".mipiti/readers"
ALGORITHM = "mlkem1024"
#: The kind of a locked key. A later kind is kept and reported as one this
#: version cannot open.
LOCK_TYPE = "mlkem1024-v1"
MAX_READERS = 50
MAX_ORIGINAL = 256 * 1024
#: An original is padded to a multiple of this many bytes.
BLOCK = 256
CONTEXT_FIELDS = ("model_id", "repo", "commit", "run", "seal")


class OriginalsError(ValueError):
    """A readers file, a key or an original that cannot be used."""


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _unb64(text: Any, what: str) -> bytes:
    try:
        return base64.b64decode(str(text), validate=True)
    except (ValueError, TypeError) as e:
        raise OriginalsError(f"{what} is not base64") from e


# --- the readers -----------------------------------------------------------------


@dataclass(frozen=True)
class Reader:
    name: str
    public: bytes

    @property
    def key_id(self) -> str:
        return hashlib.sha256(self.public).hexdigest()[:32]


def reader_line(name: str, public: bytes) -> str:
    return f"{name} {ALGORITHM}:{_b64(public)}"


def parse_reader(line: str, where: str = "the key") -> Reader:
    parts = line.split()
    if len(parts) != 2 or not parts[1].startswith(ALGORITHM + ":"):
        raise OriginalsError(f"{where}: expected 'name {ALGORITHM}:<key>'")
    public = _unb64(parts[1].split(":", 1)[1], where)
    try:
        mlkem.MLKEM1024PublicKey.from_public_bytes(public)
    except ValueError as e:
        raise OriginalsError(f"{where}: not an ML-KEM-1024 public key") from e
    return Reader(parts[0], public)


def parse_readers(text: str | bytes | None) -> list[Reader]:
    """The readers a repository lists: ``name mlkem1024:<base64>`` a line,
    ``#`` starting a comment. A malformed line, or a name or key listed
    twice, refuses the whole file, so no reader is dropped unseen."""
    if text is None:
        return []
    if isinstance(text, bytes):
        text = text.decode("utf-8", "replace")
    found: list[Reader] = []
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        reader = parse_reader(line, f"{READERS_FILE} line {n}")
        if any(r.name == reader.name or r.public == reader.public for r in found):
            raise OriginalsError(f"{READERS_FILE} line {n}: the name or key is listed twice")
        found.append(reader)
    if len(found) > MAX_READERS:
        raise OriginalsError(f"{READERS_FILE} lists {len(found)} readers; at most "
                             f"{MAX_READERS} are taken")
    return found


# --- keys ------------------------------------------------------------------------


def context(*, model_id: str, repo: str, commit: str, run: str,
            seal: str | None = None) -> dict[str, str]:
    return {"model_id": model_id, "repo": repo, "commit": commit, "run": run,
            "seal": seal or os.urandom(16).hex()}


def _bytes(ctx: dict[str, Any], *more: str) -> bytes:
    """The context and what follows it, unambiguously."""
    if any(not isinstance(ctx.get(k), str) for k in CONTEXT_FIELDS):
        raise OriginalsError("a seal's context is incomplete")
    return json.dumps([*(ctx[k] for k in CONTEXT_FIELDS), *more], separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def _derive(key: bytes, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(key)


def commitment(run_key: bytes, ctx: dict[str, Any]) -> str:
    """What a result row names of the run key. AES-GCM alone does not commit
    to its key: without this, one ciphertext could open to two texts."""
    return _derive(run_key, b"mipiti/commit\0" + _bytes(ctx)).hex()


def result_key(run_key: bytes, ctx: dict[str, Any], assertion_id: str, tier: int) -> bytes:
    return _derive(run_key, b"mipiti/original\0" + _bytes(ctx, assertion_id, str(tier)))


def lock(secret: bytes, reader: Reader, ctx: dict[str, Any], scope: str = "run") -> dict[str, str]:
    """``secret`` (the run key, or the derived keys being shared) locked to
    ``reader``. ``scope`` is bound in, so a share cannot stand as a run key."""
    aad = b"mipiti/lock\0" + _bytes(ctx, scope, reader.key_id)
    shared, encapsulation = mlkem.MLKEM1024PublicKey.from_public_bytes(
        reader.public).encapsulate()
    nonce = os.urandom(12)
    wrapped = AESGCM(_derive(shared, aad)).encrypt(nonce, secret, aad)
    return {"type": LOCK_TYPE, "scope": scope, "reader": reader.name, "key_id": reader.key_id,
            "encapsulation": _b64(encapsulation), "nonce": _b64(nonce),
            "wrapped_key": _b64(wrapped)}


def _unlock(entry: dict[str, Any], private: mlkem.MLKEM1024PrivateKey, ctx: dict[str, Any],
            scope: str) -> bytes:
    if entry.get("type") != LOCK_TYPE:
        raise OriginalsError(f"a locked key of type {entry.get('type')!r} needs a newer "
                             "version of mipiti-verify")
    mine = hashlib.sha256(private.public_key().public_bytes_raw()).hexdigest()[:32]
    aad = b"mipiti/lock\0" + _bytes(ctx, scope, mine)
    try:
        shared = private.decapsulate(_unb64(entry.get("encapsulation"), "an encapsulation"))
        return AESGCM(_derive(shared, aad)).decrypt(
            _unb64(entry.get("nonce"), "a nonce"), _unb64(entry.get("wrapped_key"), "a key"),
            aad)
    except OriginalsError:
        raise
    except Exception as e:
        raise OriginalsError("a locked key does not open with this key: it was made for "
                             "another reader or another run, or altered") from e


def _mine(locks: Iterable[dict[str, Any]], private: mlkem.MLKEM1024PrivateKey,
          scope: str) -> list[dict[str, Any]]:
    mine = hashlib.sha256(private.public_key().public_bytes_raw()).hexdigest()[:32]
    return [e for e in locks if isinstance(e, dict) and e.get("key_id") == mine
            and e.get("scope", "run") == scope]


def open_run_key(locks: Iterable[dict[str, Any]], private: mlkem.MLKEM1024PrivateKey,
                 ctx: dict[str, Any], committed: str) -> bytes:
    """The run key, checked against the commitment a signed result names: a
    key the server put there is refused, never read with or passed on."""
    entries = _mine(locks, private, "run")
    if not entries:
        raise OriginalsError("this key is not among the run's readers: ask someone who can "
                             "open it to run 'mipiti-verify readers add'")
    run_key = _unlock(entries[0], private, ctx, "run")
    if len(run_key) != 32 or not hmac.compare_digest(commitment(run_key, ctx), str(committed)):
        raise OriginalsError("the run's key is not the one its signed results name")
    return run_key


# --- sealing ---------------------------------------------------------------------


def _pad(data: bytes) -> bytes:
    data += b"\x80"
    return data + b"\0" * (-len(data) % BLOCK)


class Seal:
    """The originals of one submission."""

    def __init__(self, ctx: dict[str, str], readers: list[Reader]) -> None:
        if not readers:
            raise OriginalsError(f"{READERS_FILE} lists no reader")
        self.context = ctx
        self._key = os.urandom(32)
        self._readers = readers
        self._sealed: list[dict[str, Any]] = []

    def add(self, assertion_id: str, tier: int, original: dict[str, Any]) -> dict[str, str]:
        """Encrypt one result's original; returns what its row carries."""
        data = _pad(json.dumps(original, separators=(",", ":"), ensure_ascii=False,
                               sort_keys=True).encode("utf-8", "surrogatepass"))
        if len(data) > MAX_ORIGINAL:
            raise OriginalsError(f"an original of {len(data)} bytes; at most {MAX_ORIGINAL} "
                                 "are taken")
        if any(s["assertion_id"] == assertion_id and s["tier"] == tier for s in self._sealed):
            raise OriginalsError("a result was sealed twice")
        nonce = os.urandom(12)
        body = nonce + AESGCM(result_key(self._key, self.context, assertion_id, tier)).encrypt(
            nonce, data, _bytes(self.context, assertion_id, str(tier)))
        self._sealed.append({"assertion_id": assertion_id, "tier": tier,
                             "ciphertext": _b64(body)})
        return {"seal": self.context["seal"], "commitment": commitment(self._key, self.context),
                "sha256": hashlib.sha256(body).hexdigest()}

    def body(self) -> dict[str, Any] | None:
        """What travels beside the results; ``None`` where nothing was
        sealed."""
        if not self._sealed:
            return None
        return {"context": self.context, "originals": self._sealed,
                "locks": [lock(self._key, r, self.context) for r in self._readers]}


# --- opening ---------------------------------------------------------------------


def _open(key: bytes, ctx: dict[str, Any], assertion_id: str, tier: int, ciphertext: Any,
          sha256: Any) -> dict[str, Any]:
    body = _unb64(ciphertext, "an original")
    if not hmac.compare_digest(hashlib.sha256(body).hexdigest(), str(sha256)):
        raise OriginalsError("altered: the original is not the one the signed result names")
    try:
        data = AESGCM(key).decrypt(body[:12], body[12:], _bytes(ctx, assertion_id, str(tier)))
        return json.loads(data.rpartition(b"\x80")[0].decode("utf-8", "surrogatepass"))
    except Exception as e:
        raise OriginalsError("altered: the original does not open for this result") from e


def open_original(run_key: bytes, ctx: dict[str, Any], row: dict[str, Any],
                  ciphertext: Any) -> dict[str, Any]:
    """One result's original. ``row`` is the signed result: its
    ``assertion_id``, ``tier`` and ``original``."""
    named = row.get("original") or {}
    if named.get("seal") != ctx.get("seal") or not hmac.compare_digest(
            commitment(run_key, ctx), str(named.get("commitment"))):
        raise OriginalsError("altered: the run is not the one the signed result names")
    aid, tier = str(row["assertion_id"]), int(row["tier"])
    return _open(result_key(run_key, ctx, aid, tier), ctx, aid, tier, ciphertext,
                 named.get("sha256"))


# --- sharing ---------------------------------------------------------------------


def share(run_key: bytes, ctx: dict[str, Any], results: list[tuple[str, int]],
          reader: Reader) -> dict[str, str]:
    """Chosen results' keys locked to ``reader``, who can open those results
    of the run and no other."""
    if not results:
        raise OriginalsError("no result to share")
    keys = [[aid, tier, _b64(result_key(run_key, ctx, aid, tier))]
            for aid, tier in sorted(set(results))]
    return lock(json.dumps(keys, separators=(",", ":")).encode("utf-8"), reader, ctx, "results")


def open_shared(locks: Iterable[dict[str, Any]], private: mlkem.MLKEM1024PrivateKey,
                ctx: dict[str, Any], row: dict[str, Any], ciphertext: Any) -> dict[str, Any]:
    entries = _mine(locks, private, "results")
    if not entries:
        raise OriginalsError("nothing of this run was shared with this key")
    aid, tier = str(row["assertion_id"]), int(row["tier"])
    # Each time results were shared is a locked key of its own.
    for entry in entries:
        for held_aid, held_tier, key in json.loads(_unlock(entry, private, ctx, "results")):
            if (held_aid, held_tier) == (aid, tier):
                return _open(_unb64(key, "a key"), ctx, aid, tier, ciphertext,
                             (row.get("original") or {}).get("sha256"))
    raise OriginalsError("this result was not shared with this key")


__all__ = ["LOCK_TYPE", "MAX_ORIGINAL", "MAX_READERS", "OriginalsError", "READERS_FILE",
           "Reader", "Seal", "commitment", "context", "lock", "open_original", "open_run_key",
           "open_shared", "parse_reader", "parse_readers", "reader_line", "result_key", "share"]
