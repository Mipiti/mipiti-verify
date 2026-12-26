"""The explanations as the judge wrote them, readable by the people the
repository lists.

What a result says leaves CI filtered (:mod:`mipiti_verify.outbound`). The
original goes beside it encrypted, for the readers in ``.mipiti/readers`` at
the run's commit. The server stores it and holds no key to it.

One submission is one **seal**, signed, encrypted, then signed again:

- CI signs a statement naming a salted hash of each original: the **inner
  signature**, which proves a text by itself;
- each original, with its salt, is encrypted under a key derived from a
  random run key for that result alone, the inner signature under one of its
  own, and the run key is locked once to each reader (ML-KEM-1024,
  HKDF-SHA256, AES-256-GCM);
- a result row names the hashes of its ciphertext and of the encrypted inner
  signature, and a commitment to the run key, so CI's signature over the
  rows, the **outer signature**, covers them and none can be exchanged.

The seal's context (the model, repository, commit, CI run and a random seal
id) is bound into every key, ciphertext and salted hash.

Adding a reader later locks the run key once more; no text is encrypted
again. Sharing chosen results locks their derived keys and the inner
signature's, which open no other result.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import mlkem
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

READERS_FILE = ".mipiti/readers"
ALGORITHM = "mlkem1024"
#: Ends the line of a reader who opens only what is shared with them.
RESULTS_ONLY = "results-only"
#: The kind of a locked key. A later kind is kept and reported as one this
#: version cannot open.
LOCK_TYPE = "mlkem1024-v1"
#: What the inner signature's statement is of.
PREDICATE_TYPE = "https://mipiti.io/attestations/v1/originals"
MAX_READERS = 50
MAX_ORIGINAL = 256 * 1024
MAX_SIGNATURE = 1024 * 1024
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
    #: Opens only the results someone shares with them, never a whole run.
    results_only: bool = False

    @property
    def key_id(self) -> str:
        return hashlib.sha256(self.public).hexdigest()[:32]


def reader_line(name: str, public: bytes) -> str:
    return f"{name} {ALGORITHM}:{_b64(public)}"


def _parse_reader(line: str, where: str) -> Reader:
    parts = line.split()
    if len(parts) not in (2, 3) or not parts[1].startswith(ALGORITHM + ":") \
            or parts[2:] not in ([], [RESULTS_ONLY]):
        raise OriginalsError(f"{where}: expected 'name {ALGORITHM}:<key>', and "
                             f"'{RESULTS_ONLY}' after it for a reader of shared results alone")
    public = _unb64(parts[1].split(":", 1)[1], where)
    try:
        mlkem.MLKEM1024PublicKey.from_public_bytes(public)
    except ValueError as e:
        raise OriginalsError(f"{where}: not an ML-KEM-1024 public key") from e
    return Reader(parts[0], public, bool(parts[2:]))


def parse_readers(text: str | bytes | None) -> list[Reader]:
    """The readers a repository lists: ``name mlkem1024:<base64>`` a line,
    ``results-only`` after it for one who opens only what is shared, ``#``
    starting a comment. A malformed line, or a name or key listed twice,
    refuses the whole file, so no reader is dropped unseen."""
    if text is None:
        return []
    if isinstance(text, bytes):
        text = text.decode("utf-8", "replace")
    found: list[Reader] = []
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        reader = _parse_reader(line, f"{READERS_FILE} line {n}")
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
    try:
        return json.dumps([*(ctx[k] for k in CONTEXT_FIELDS), *more], separators=(",", ":"),
                          ensure_ascii=False).encode("utf-8")
    except UnicodeEncodeError as e:
        raise OriginalsError("a seal's context cannot be read") from e


def _same(ours: str, named: Any) -> bool:
    """Whether what a row names is the hash computed here; a value of any
    other kind or alphabet is not."""
    return isinstance(named, str) and hmac.compare_digest(
        ours.encode("ascii"), named.encode("utf-8", "surrogatepass"))


def _derive(key: bytes, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(key)


def commitment(run_key: bytes, ctx: dict[str, Any]) -> str:
    """What a result row names of the run key. AES-GCM alone does not commit
    to its key: without this, one ciphertext could open to two texts."""
    return _derive(run_key, b"mipiti/commit\0" + _bytes(ctx)).hex()


def result_key(run_key: bytes, ctx: dict[str, Any], assertion_id: str, tier: int) -> bytes:
    return _derive(run_key, b"mipiti/original\0" + _bytes(ctx, assertion_id, str(tier)))


def signature_key(run_key: bytes, ctx: dict[str, Any]) -> bytes:
    """The key of the seal's encrypted inner signature."""
    return _derive(run_key, b"mipiti/signature\0" + _bytes(ctx))


def lock(secret: bytes, reader: Reader, ctx: dict[str, Any], scope: str = "run") -> dict[str, str]:
    """``secret`` (the run key, or the derived keys being shared) locked to
    ``reader``. ``scope`` is bound in, so a share cannot stand as a run key."""
    if scope == "run" and reader.results_only:
        raise OriginalsError(f"{reader.name} is listed for shared results only")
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
    return [e for e in (locks if isinstance(locks, list) else [])
            if isinstance(e, dict) and e.get("key_id") == mine
            and e.get("scope", "run") == scope]


def open_run_key(locks: Iterable[dict[str, Any]], private: mlkem.MLKEM1024PrivateKey,
                 ctx: dict[str, Any], committed: str) -> bytes:
    """The run key, checked against the commitment a signed result names: a
    key someone else put there is refused, never read with or passed on, and
    keeps no genuine one beside it from opening the run."""
    problem = OriginalsError("this key is not among the run's readers: ask someone who can "
                             "open it to run 'mipiti-verify readers add'")
    for entry in _mine(locks, private, "run"):
        try:
            run_key = _unlock(entry, private, ctx, "run")
        except OriginalsError as e:
            problem = e
            continue
        if len(run_key) == 32 and _same(commitment(run_key, ctx), committed):
            return run_key
        problem = OriginalsError("the run's key is not the one its signed results name")
    raise problem


# --- what CI signs of a text -----------------------------------------------------


@dataclass(frozen=True)
class Text:
    """One result's original as it was signed: the exact text, and the salt
    without which its hash says nothing."""

    salt: bytes
    text: str

    @property
    def original(self) -> dict[str, Any]:
        return json.loads(self.text)

    @property
    def sealed(self) -> bytes:
        """What is encrypted: the text with its salt."""
        return json.dumps({"salt": _b64(self.salt), "text": self.text},
                          separators=(",", ":")).encode("ascii")

    def hash(self, ctx: dict[str, Any], assertion_id: str, tier: int) -> str:
        return hmac.new(self.salt, b"mipiti/text\0" + _bytes(ctx, assertion_id, str(tier))
                        + b"\0" + self.text.encode("utf-8"), hashlib.sha256).hexdigest()


def statement_predicate(ctx: dict[str, Any], hashes_: list[list[Any]]) -> dict[str, Any]:
    """What the inner signature is over: the seal's context, and each
    result's salted hash."""
    return {**{k: ctx[k] for k in CONTEXT_FIELDS}, "originals": hashes_}


def predicate_hash(predicate: dict[str, Any]) -> str:
    """``sha256:<hex>`` of a predicate: the statement's subject."""
    raw = json.dumps(predicate, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def check_text(statement: dict[str, Any], ctx: dict[str, Any], assertion_id: str, tier: int,
               text: Text) -> None:
    """``text`` is the one a verified inner statement names for this result
    of this seal."""
    predicate = statement.get("predicate")
    if statement.get("predicateType") != PREDICATE_TYPE or not isinstance(predicate, dict):
        raise OriginalsError("altered: the inner signature is not over a run's originals")
    if any(predicate.get(k) != ctx.get(k) for k in CONTEXT_FIELDS):
        raise OriginalsError("altered: the inner signature is over another run's originals")
    named = predicate.get("originals")
    if [assertion_id, tier, text.hash(ctx, assertion_id, tier)] not in (
            named if isinstance(named, list) else []):
        raise OriginalsError("altered: the text is not the one CI signed for this result")


# --- sealing ---------------------------------------------------------------------


def _pad(data: bytes) -> bytes:
    data += b"\x80"
    return data + b"\0" * (-len(data) % BLOCK)


def _encrypt(key: bytes, data: bytes, aad: bytes) -> bytes:
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, _pad(data), aad)


class Seal:
    """The originals of one submission."""

    def __init__(self, ctx: dict[str, str], readers: list[Reader]) -> None:
        self._readers = [r for r in readers if not r.results_only]
        if not self._readers:
            raise OriginalsError(f"{READERS_FILE} lists no reader of whole runs")
        self.context = ctx
        self._key = os.urandom(32)
        self._held: dict[tuple[str, int], Text] = {}

    def add(self, assertion_id: str, tier: int, original: dict[str, Any]) -> None:
        """Take one result's original."""
        text = Text(os.urandom(32), json.dumps(original, separators=(",", ":"), sort_keys=True))
        # Measured as it is encrypted: the server refuses a whole submission
        # for one ciphertext over its limit.
        if len(text.sealed) > MAX_ORIGINAL - BLOCK:
            raise OriginalsError(f"an original of {len(text.sealed)} bytes; at most "
                                 f"{MAX_ORIGINAL - BLOCK} are taken")
        if (assertion_id, tier) in self._held:
            raise OriginalsError("a result was sealed twice")
        self._held[(assertion_id, tier)] = text

    def close(self, sign: Callable[[dict[str, Any]], str]) \
            -> tuple[dict[tuple[str, int], dict[str, str]], dict[str, Any] | None]:
        """Sign the originals taken, then encrypt them with that signature:
        what each result's row carries, and what travels beside the results
        (``None`` where nothing was taken). ``sign`` answers a bundle over the
        statement of the predicate it is given."""
        if not self._held:
            return {}, None
        ctx, key = self.context, self._key
        signature = sign(statement_predicate(ctx, [
            [aid, tier, text.hash(ctx, aid, tier)]
            for (aid, tier), text in sorted(self._held.items())])).encode("utf-8")
        if len(signature) > MAX_SIGNATURE:
            raise OriginalsError(f"a signature of {len(signature)} bytes; at most "
                                 f"{MAX_SIGNATURE} are taken")
        signed = _encrypt(signature_key(key, ctx), signature, _bytes(ctx, "signature"))
        named, sealed = {}, []
        for (aid, tier), text in self._held.items():
            body = _encrypt(result_key(key, ctx, aid, tier), text.sealed,
                            _bytes(ctx, aid, str(tier)))
            sealed.append({"assertion_id": aid, "tier": tier, "ciphertext": _b64(body)})
            named[(aid, tier)] = {
                "seal": ctx["seal"], "commitment": commitment(key, ctx),
                "sha256": hashlib.sha256(body).hexdigest(),
                "signature_sha256": hashlib.sha256(signed).hexdigest()}
        return named, {"context": ctx, "originals": sealed, "signature": _b64(signed),
                       "locks": [lock(key, r, ctx) for r in self._readers]}


# --- opening ---------------------------------------------------------------------


def _decrypt(key: bytes, aad: bytes, ciphertext: Any, sha256: Any, what: str) -> bytes:
    """A ciphertext, held to the hash a signed row names before it is
    decrypted."""
    body = _unb64(ciphertext, what)
    if not _same(hashlib.sha256(body).hexdigest(), sha256):
        raise OriginalsError(f"altered: {what} is not the one the signed result names")
    try:
        return AESGCM(key).decrypt(body[:12], body[12:], aad).rpartition(b"\x80")[0]
    except Exception as e:
        raise OriginalsError(f"altered: {what} does not open for this result") from e


def open_text(key: bytes, ctx: dict[str, Any], row: dict[str, Any], ciphertext: Any) -> Text:
    """One result's original under its own ``key``. ``row`` is the signed
    result. Its inner signature is the caller's to check
    (:func:`check_text`)."""
    aid, tier = str(row["assertion_id"]), int(row["tier"])
    data = _decrypt(key, _bytes(ctx, aid, str(tier)), ciphertext,
                    (row.get("original") or {}).get("sha256"), "the original")
    try:
        held = json.loads(data)
        text = Text(_unb64(held["salt"], "a salt"), held["text"])
        text.text.encode("utf-8")
        if len(text.salt) == 32 and isinstance(text.original, dict):
            return text
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        pass
    raise OriginalsError("altered: the original cannot be read")


def open_signature(key: bytes, ctx: dict[str, Any], row: dict[str, Any], ciphertext: Any) -> str:
    """The seal's inner signature, a bundle still to be verified."""
    return _decrypt(key, _bytes(ctx, "signature"), ciphertext,
                    (row.get("original") or {}).get("signature_sha256"),
                    "the inner signature").decode("utf-8", "replace")


# --- sharing ---------------------------------------------------------------------


def share(run_key: bytes, ctx: dict[str, Any], results: list[tuple[str, int]],
          reader: Reader) -> dict[str, str]:
    """Chosen results' keys locked to ``reader``, who can open those results
    of the run and no other, and the key of the signature that proves them."""
    if not results:
        raise OriginalsError("no result to share")
    keys = {"results": [[aid, tier, _b64(result_key(run_key, ctx, aid, tier))]
                        for aid, tier in sorted(set(results))],
            "signature": _b64(signature_key(run_key, ctx))}
    return lock(json.dumps(keys, separators=(",", ":")).encode("utf-8"), reader, ctx, "results")


def shared_keys(locks: Iterable[dict[str, Any]], private: mlkem.MLKEM1024PrivateKey,
                ctx: dict[str, Any]) -> list[tuple[dict[tuple[str, int], bytes], bytes]]:
    """What was shared with this reader, each time it was: the keys of the
    results, by result, and the inner signature's. Kept apart, because one
    someone else put there opens nothing the signed rows name and must not
    stand in for a genuine one."""
    problem = OriginalsError("nothing of this run was shared with this key")
    found = []
    for entry in _mine(locks, private, "results"):
        try:
            held = json.loads(_unlock(entry, private, ctx, "results"))
            found.append(({(str(aid), int(tier)): _unb64(key, "a key")
                           for aid, tier, key in held["results"]},
                          _unb64(held["signature"], "a key")))
        except OriginalsError as e:
            problem = e
        except (ValueError, KeyError, TypeError, RecursionError):
            problem = OriginalsError("altered: the shared keys cannot be read")
    if not found:
        raise problem
    return found


__all__ = ["LOCK_TYPE", "MAX_ORIGINAL", "MAX_READERS", "OriginalsError", "PREDICATE_TYPE",
           "READERS_FILE", "RESULTS_ONLY", "Reader", "Seal", "Text", "check_text", "commitment",
           "context", "lock", "open_run_key", "open_signature", "open_text", "parse_readers",
           "predicate_hash", "reader_line", "result_key", "share", "shared_keys",
           "signature_key"]
