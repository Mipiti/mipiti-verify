"""The repository's path key, committed only encrypted.

Every machine that names places in the code, and CI, needs the same key, so
that one path gives one reference (:mod:`mipiti_verify.code_refs`). The key is
a secret, and a repository holds no secret: ``.mipiti/path-key`` lists who
holds it, each with a copy that opens only with that holder's own private key.

    <name> mlkem1024:<public key> <key id>:<copy> <key id>:<copy> ...
    seal: hmac-sha256:<mac>

The first copy is of the key in use, which encrypts; the others are earlier
keys, kept so that references made before still open. A line with no copy is a
machine that asked and waits for a holder to give it one.

The seal is made with the key in use over everyone who has copies and over the
copies. So the file is what a holder's command wrote, whole: a line deleted by
hand, a public key replaced, a copy damaged or a merge of two changes leaves a
seal that does not match, and nothing is opened until a holder settles it.
Without it, a merge of two removals could leave in use a key one of the
removed still has, and a damaged copy would be told to its holder alone.

A copy: an ML-KEM-1024 encapsulation to the holder's public key, the shared
secret through HKDF-SHA256 giving the AES-256-GCM key the path key is
encrypted under. The key's id and the holder's are bound in, so a copy stands
for no other key and opens for nobody else.

Removing a holder makes a new key: what it held opens no reference made from
then on. It keeps opening what was made before.

mipiti-mcp carries this file verbatim; it imports the modules beside it that
mipiti-mcp carries too, the standard library and ``cryptography`` only.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, replace
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import mlkem
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .code_refs import KEY_BYTES, MAX_KEYS, PATH_KEY_FILE, PathKey, PathKeys, RefError
from .machine_keys import CI_ENV_KEY, MachineKeyError, NoMachineKey, load_unlocking_key

ALGORITHM = "mlkem1024"
MAX_HOLDERS = 50
#: How the seal's line starts: no holder's name has a colon.
_SEAL = "seal:"
_SEAL_ALGORITHM = "hmac-sha256"
_ENCAPSULATION, _NONCE, _TAG = 1568, 12, 16
_COPY_BYTES = _ENCAPSULATION + _NONCE + KEY_BYTES + _TAG
_INFO = b"mipiti path key copy v1\0"
_SEAL_INFO = b"mipiti path key holders v1\0"


@dataclass(frozen=True)
class Holder:
    """A machine, or CI, and its copies of the keys, the one in use first:
    ``(key id, the copy)``."""

    name: str
    public: bytes
    copies: tuple[tuple[str, bytes], ...] = ()

    @property
    def key_id(self) -> str:
        """The fingerprint of the holder's own key, to compare by eye."""
        return hashlib.sha256(self.public).hexdigest()[:32]

    @property
    def keys(self) -> tuple[str, ...]:
        return tuple(key_id for key_id, _ in self.copies)


@dataclass(frozen=True)
class KeyFile:
    """Who holds the keys, and the seal over them."""

    holders: tuple[Holder, ...] = ()
    seal: bytes = b""

    def named(self, name: str) -> Holder:
        found = next((h for h in self.holders if h.name == name), None)
        if found is None:
            raise RefError(f"{PATH_KEY_FILE} lists no {name}: that machine runs 'mipiti-verify "
                           "init' and its line is committed first")
        return found


def new_path_key() -> PathKey:
    return PathKey(os.urandom(KEY_BYTES))


# --- the file --------------------------------------------------------------------


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _unb64(text: str) -> bytes:
    """What ``text`` holds; empty where it is not base64."""
    try:
        return base64.b64decode(text, validate=True)
    except ValueError:
        return b""


def _line(holder: Holder) -> str:
    return " ".join([holder.name, f"{ALGORITHM}:{_b64(holder.public)}",
                     *(f"{key_id}:{_b64(copy)}" for key_id, copy in holder.copies)])


def _parse_line(line: str, where: str) -> Holder:
    name, *rest = line.split()
    algorithm, _, body = rest[0].partition(":") if rest else ("", "", "")
    public = _unb64(body)
    try:
        mlkem.MLKEM1024PublicKey.from_public_bytes(public)
    except ValueError:
        public = b""
    if algorithm != ALGORITHM or not public:
        raise RefError(f"{where}: expected 'name {ALGORITHM}:<public key>' and its copies of "
                       "the key")
    copies = []
    for part in rest[1:]:
        key_id, _, text = part.partition(":")
        copy = _unb64(text)
        if not re.fullmatch(r"[0-9a-f]{8}", key_id) or len(copy) != _COPY_BYTES:
            raise RefError(f"{where}: a copy of the key is malformed")
        copies.append((key_id, copy))
    holder = Holder(name, public, tuple(copies))
    if len(set(holder.keys)) != len(copies):
        raise RefError(f"{where}: a key is listed twice")
    if len(copies) > MAX_KEYS:
        raise RefError(f"{where}: {len(copies)} keys; at most {MAX_KEYS} are taken")
    return holder


def parse(text: str | bytes) -> KeyFile:
    """What a file lists, ``#`` starting a comment. A malformed line, or a
    name or key listed twice, refuses the whole file. The seal is checked
    where the keys are opened."""
    if isinstance(text, bytes):
        text = text.decode("utf-8", "replace")
    found: list[Holder] = []
    seals: list[bytes] = []
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith(_SEAL):
            algorithm, _, body = line[len(_SEAL):].strip().partition(":")
            seals.append(_unb64(body) if algorithm == _SEAL_ALGORITHM else b"")
            continue
        where = f"{PATH_KEY_FILE} line {n}"
        holder = _parse_line(line, where)
        if any(h.name == holder.name or h.public == holder.public for h in found):
            raise RefError(f"{where}: the name or key is listed twice")
        found.append(holder)
    if len(found) > MAX_HOLDERS:
        raise RefError(f"{PATH_KEY_FILE} lists {len(found)} holders; at most {MAX_HOLDERS} "
                       "are taken")
    # Two seals are two sides of a merge: neither stands for the whole.
    return KeyFile(tuple(found), seals[0] if len(seals) == 1 else b"")


def rewritten(text: str, held: KeyFile) -> str:
    """``text`` made to say what ``held`` does: comments stay, a holder gone
    loses its line, a new one is added at the end, before the seal."""
    left = {h.name: h for h in held.holders}
    out = []
    for raw in text.splitlines():
        line, sign, comment = raw.partition("#")
        if line.strip().startswith(_SEAL):
            continue
        if line.strip():
            holder = left.pop(line.split()[0], None)
            if holder is None:
                continue
            raw = _line(holder) + (f"  #{comment}" if sign else "")
        out.append(raw)
    out += map(_line, left.values())
    if held.seal:
        out.append(f"{_SEAL} {_SEAL_ALGORITHM}:{_b64(held.seal)}")
    return "".join(f"{line}\n" for line in out)


# --- a copy, and the seal --------------------------------------------------------


def _bound(key_id: str, public: bytes) -> bytes:
    return _INFO + key_id.encode("ascii") + b"\0" + hashlib.sha256(public).digest()


def _derived(shared: bytes, bound: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=bound).derive(shared)


def _copy(key: PathKey, public: bytes) -> tuple[str, bytes]:
    bound = _bound(key.key_id, public)
    shared, encapsulation = mlkem.MLKEM1024PublicKey.from_public_bytes(public).encapsulate()
    nonce = os.urandom(_NONCE)
    return key.key_id, encapsulation + nonce + AESGCM(_derived(shared, bound)).encrypt(
        nonce, key.raw, bound)


def _opened(key_id: str, copy: bytes, private: mlkem.MLKEM1024PrivateKey,
            public: bytes) -> PathKey:
    bound = _bound(key_id, public)
    rest = copy[_ENCAPSULATION:]
    try:
        shared = private.decapsulate(copy[:_ENCAPSULATION])
        key = PathKey(AESGCM(_derived(shared, bound)).decrypt(
            rest[:_NONCE], rest[_NONCE:], bound))
    except Exception as e:
        raise RefError(f"this machine's copy of the key {key_id} in {PATH_KEY_FILE} does not "
                       "open: it was altered, or made for another machine") from e
    if key.key_id != key_id:
        raise RefError(f"this machine's copy of the key {key_id} in {PATH_KEY_FILE} holds "
                       "another key")
    return key


def _seal_of(holders: Iterable[Holder], keys: PathKeys) -> bytes:
    """The seal over who has copies, and over each copy. A machine that waits
    has none, so it can ask without anyone's key."""
    lines = sorted(" ".join([h.name, hashlib.sha256(h.public).hexdigest(),
                             *(f"{i}:{hashlib.sha256(c).hexdigest()}" for i, c in h.copies)])
                   for h in holders if h.copies)
    return hmac.new(keys.keys[0].raw, _SEAL_INFO + "\n".join(lines).encode("utf-8"),
                    hashlib.sha256).digest()


def _mine(held: KeyFile, private: mlkem.MLKEM1024PrivateKey) -> tuple[Holder, PathKeys]:
    """This holder's line, and the keys its copies open to."""
    public = private.public_key().public_bytes_raw()
    me = next((h for h in held.holders if h.public == public), None)
    if me is None:
        raise RefError(f"{PATH_KEY_FILE} does not list this machine: run 'mipiti-verify init' "
                       "and commit the line it adds; for CI, 'mipiti-verify path-key new-ci-key'")
    if not me.copies:
        raise RefError(f"{me.name} waits for its copy of the key: someone who holds one runs "
                       f"'mipiti-verify path-key add {me.name}' and commits {PATH_KEY_FILE}")
    return me, PathKeys(tuple(_opened(i, c, private, public) for i, c in me.copies))


def is_whole(held: KeyFile, private: mlkem.MLKEM1024PrivateKey) -> bool:
    """Whether the file is what a holder's command wrote, whole."""
    return hmac.compare_digest(held.seal, _seal_of(held.holders, _mine(held, private)[1]))


def open_keys(held: KeyFile, private: mlkem.MLKEM1024PrivateKey) -> PathKeys:
    """The keys of a file, opened with one holder's private key."""
    keys = _mine(held, private)[1]
    if not is_whole(held, private):
        raise RefError(f"{PATH_KEY_FILE} is not as a command wrote it, as after a merge or an "
                       "edit by hand: take the file whole from one side and "
                       "make the other change again, or give those listed a new key with "
                       "'mipiti-verify path-key rotate'")
    return keys


def load_keys(project_root: Path,
              private: Callable[[], mlkem.MLKEM1024PrivateKey] = load_unlocking_key) -> PathKeys:
    """The checkout's keys, opened with CI's key where the job holds one,
    else with this machine's. Without them nothing is encrypted or run: there
    is no fallback to clear paths."""
    try:
        text = (Path(project_root) / PATH_KEY_FILE).read_bytes()
    except FileNotFoundError as e:
        raise RefError(f"this repository has no {PATH_KEY_FILE}: run 'mipiti-verify init' "
                       "and commit it") from e
    try:
        return open_keys(parse(text), private())
    except NoMachineKey as e:
        raise RefError(f"nothing here opens {PATH_KEY_FILE}: run 'mipiti-verify init' on this "
                       f"machine; in CI, give the job {CI_ENV_KEY} ('mipiti-verify path-key "
                       "new-ci-key' makes it)") from e
    except MachineKeyError as e:
        raise RefError(str(e)) from e


# --- changing who holds it -------------------------------------------------------


def _given(holder: Holder, keys: PathKeys) -> Holder:
    """``holder`` with a copy of each key, in order, every one made again:
    whoever runs the command cannot open the copies of others, so cannot tell
    a damaged one."""
    return replace(holder, copies=tuple(_copy(k, holder.public) for k in keys.keys))


def _sealed(holders: Iterable[Holder], keys: PathKeys) -> KeyFile:
    holders = tuple(holders)
    return KeyFile(holders, _seal_of(holders, keys))


def start(name: str, public: bytes) -> KeyFile:
    """A repository's first holder, with a key of its own making."""
    keys = PathKeys((new_path_key(),))
    return _sealed([_given(Holder(name, public), keys)], keys)


def waiting(held: KeyFile, name: str, public: bytes) -> KeyFile:
    """``held`` with a machine that asks for a copy: anyone may."""
    return replace(held, holders=(*held.holders, Holder(name, public)))


def give(held: KeyFile, private: mlkem.MLKEM1024PrivateKey, names: Iterable[str]) -> KeyFile:
    """``names``, each listed, given a copy of every key."""
    chosen = {held.named(n).name for n in names}
    keys = open_keys(held, private)
    return _sealed([_given(h, keys) if h.name in chosen else h for h in held.holders], keys)


def rotate(held: KeyFile, private: mlkem.MLKEM1024PrivateKey, without: str = "",
           confirmed: bool = False) -> KeyFile:
    """A new key in use, given to everyone who has copies but ``without``,
    whose line goes. The earlier keys still open. ``confirmed``: a person was
    shown who is listed and wants them given it, though the seal does not
    match."""
    if without:
        held.named(without)
    me, keys = _mine(held, private)
    if me.name == without:
        raise RefError(f"{without} is this machine: another holder removes it")
    if not confirmed:
        open_keys(held, private)
    ahead = [h.name for h in held.holders if set(h.keys) - set(me.keys)]
    if ahead:
        raise RefError(f"{', '.join(ahead)} has a key {me.name} does not, which would be lost: "
                       "run this on that machine; where each has one the other lacks, take "
                       f"{PATH_KEY_FILE} whole from one side first")
    now = PathKeys((new_path_key(), *keys.keys))
    if len(now.keys) > MAX_KEYS:
        raise RefError(f"{len(now.keys)} keys; at most {MAX_KEYS} are taken: drop one no "
                       "reference uses with 'mipiti-verify path-key retire'")
    return _sealed([_given(h, now) if h.copies else h
                    for h in held.holders if h.name != without], now)


def retire(held: KeyFile, private: mlkem.MLKEM1024PrivateKey, key_id: str) -> KeyFile:
    """An earlier key dropped: what it encrypted no longer opens."""
    keys = open_keys(held, private)
    if key_id == keys.keys[0].key_id:
        raise RefError(f"{key_id} is the key in use: 'mipiti-verify path-key rotate' first")
    left = PathKeys(tuple(k for k in keys.keys if k.key_id != key_id))
    if left == keys:
        raise RefError(f"{PATH_KEY_FILE} holds no key {key_id}")
    return _sealed([_given(h, left) if h.copies else h for h in held.holders], left)


__all__ = ["Holder", "KeyFile", "MAX_HOLDERS", "give", "is_whole", "load_keys", "new_path_key",
           "open_keys", "parse", "retire", "rewritten", "rotate", "start", "waiting"]
