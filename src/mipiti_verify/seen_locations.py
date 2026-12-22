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

An agent's private key lives on its own machine: in the operating system's
keychain (through ``keyring``, the ``agent`` extra), else in an owner-only
file under the user's configuration directory, outside any repository, else,
on a host built for one job, in ``MIPITI_SEEN_AGENT_KEY``.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import stat
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import mlkem
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

#: Where a repository lists the agents a report's locations are encrypted to.
AGENTS_FILE = ".mipiti/seen-agents"
ALGORITHM = "mlkem1024"
SCHEME = "mlkem1024-hkdf-sha256-aes256gcm-v1"
#: The padding: a slot per file's path, and per unit for its token and lines.
FILE_SLOT = 256
UNIT_SLOT = 96
#: The bounds the platform takes.
MAX_RECIPIENTS = 50
MAX_CIPHERTEXT = 1 << 20

ENV_KEY = "MIPITI_SEEN_AGENT_KEY"
KEYCHAIN_SERVICE = "mipiti-verify-seen"
KEYCHAIN_ACCOUNT = "agent-key"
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


def associated_data(*, model_id: str, repo: str, ref: str, commit: str,
                    chunker_version: int, key_fingerprint: str) -> bytes:
    """What binds a report's locations to that report."""
    return json.dumps({"model_id": model_id, "repo": repo, "ref": ref, "commit": commit,
                       "chunker_version": chunker_version, "key_fingerprint": key_fingerprint},
                      separators=(",", ":"), sort_keys=True).encode("utf-8")


def padded_size(files: int, units: int, needed: int) -> int:
    """The plaintext's size: a slot per file and per unit, or, where long
    paths pass that, the next power of two above what is needed."""
    base = FILE_SLOT * files + UNIT_SLOT * units + 4
    if needed <= base:
        return base
    size = 1
    while size < needed:
        size <<= 1
    return size


def _plaintext(entries: list[tuple[str, str, str]]) -> bytes:
    files: list[str] = []
    index: dict[str, int] = {}
    units: list[list[Any]] = []
    for unit_token, path, lines in entries:
        if path not in index:
            index[path] = len(files)
            files.append(path)
        units.append([unit_token, index[path], lines])
    raw = json.dumps({"files": files, "units": units}, separators=(",", ":"),
                     ensure_ascii=False).encode("utf-8")
    framed = len(raw).to_bytes(4, "big") + raw
    return framed + b"\0" * (padded_size(len(files), len(units), len(framed)) - len(framed))


def _kek(shared: bytes, aad: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                info=_INFO + aad).derive(shared)


def seal(entries: list[tuple[str, str, str]], agents: list[Agent], aad: bytes) -> dict[str, Any]:
    """The locations of ``entries`` (``(unit_token, path, lines)``), sealed
    to ``agents``."""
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
                aad: bytes) -> dict[str, tuple[str, str]]:
    """``{unit_token: (path, lines)}`` from a report's locations, with this
    agent's private key."""
    if not isinstance(locations, dict) or locations.get("scheme") != SCHEME:
        raise LocationsError("the report's locations are not in a scheme this version reads")
    mine = hashlib.sha256(private.public_key().public_bytes_raw()).hexdigest()[:32]
    entry = next((r for r in locations.get("recipients") or []
                  if isinstance(r, dict) and r.get("key_id") == mine), None)
    if entry is None:
        raise LocationsError("this machine's key is not among the report's recipients: add "
                             f"its line to {AGENTS_FILE} and let CI report again")
    try:
        shared = private.decapsulate(_unb64(entry.get("encapsulation"), "an encapsulation"))
        content_key = AESGCM(_kek(shared, aad)).decrypt(
            _unb64(entry.get("nonce"), "a nonce"), _unb64(entry.get("wrapped_key"), "a key"),
            aad)
        framed = AESGCM(content_key).decrypt(_unb64(locations.get("nonce"), "a nonce"),
                                             _unb64(locations.get("ciphertext"), "the locations"),
                                             aad)
    except LocationsError:
        raise
    except Exception as e:
        raise LocationsError("the locations do not open for this report: they were sealed "
                             "for another report, or altered") from e
    size = int.from_bytes(framed[:4], "big")
    body = json.loads(framed[4:4 + size].decode("utf-8"))
    files = body["files"]
    return {str(token): (files[i], str(lines)) for token, i, lines in body["units"]}


# --- the agent's private key ------------------------------------------------------


def key_file_path(env: dict[str, str] | None = None) -> Path:
    """Where a machine with no keychain keeps its key, outside any repository."""
    env = env if env is not None else dict(os.environ)
    if sys.platform == "win32" and env.get("APPDATA"):
        return Path(env["APPDATA"]) / "mipiti" / "seen-agent.key"
    base = env.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base) / "mipiti" / "seen-agent.key"


def _keyring():
    try:
        import keyring  # noqa: PLC0415
        from keyring.backends import fail  # noqa: PLC0415
    except ImportError:
        return None
    try:
        if isinstance(keyring.get_keyring(), fail.Keyring):
            return None
    except Exception:
        return None
    return keyring


def _inside_work_tree(path: Path) -> bool:
    """Whether ``path`` is, or would be once made, inside a git working tree:
    asked of its nearest directory that exists."""
    where = path.parent.absolute()
    while not where.is_dir() and where != where.parent:
        where = where.parent
    try:
        out = subprocess.run(["git", "-C", str(where), "rev-parse", "--is-inside-work-tree"],
                             capture_output=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return False
    return out.returncode == 0 and out.stdout.strip() == b"true"


def _from_seed(text: str, where: str) -> mlkem.MLKEM1024PrivateKey:
    try:
        return mlkem.MLKEM1024PrivateKey.from_seed_bytes(_unb64(text.strip(), where))
    except ValueError as e:
        raise LocationsError(f"{where} does not hold an agent key") from e


def load_agent_key(env: dict[str, str] | None = None) -> mlkem.MLKEM1024PrivateKey:
    """This machine's agent key: ``MIPITI_SEEN_AGENT_KEY`` where it is set,
    else the keychain, else the key file. A key file inside a git working
    tree, or one another user can read, is refused."""
    env = env if env is not None else dict(os.environ)
    if env.get(ENV_KEY):
        return _from_seed(env[ENV_KEY], ENV_KEY)
    kr = _keyring()
    if kr is not None:
        try:
            held = kr.get_password(KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT)
        except Exception:
            held = None
        if held:
            return _from_seed(held, "the keychain's agent key")
    path = key_file_path(env)
    if not path.is_file():
        raise LocationsError("this machine has no agent key: make one with "
                             "'mipiti-verify seen --new-agent-key NAME'")
    if _inside_work_tree(path):
        raise LocationsError(f"{path} is inside a git working tree: move it out, so it is "
                             "never committed")
    if os.name == "posix" and path.stat().st_mode & 0o077:
        raise LocationsError(f"{path} can be read by other users: chmod 600 it")
    return _from_seed(path.read_text(), str(path))


def new_agent_key(name: str, env: dict[str, str] | None = None) -> tuple[str, str]:
    """Make this machine's agent key and keep it: ``(the roster line, where
    it was kept)``. The private key is never printed. A machine already
    holding one is refused, so a key is never replaced unseen."""
    if not name or any(c.isspace() for c in name):
        raise LocationsError("the agent's name is one word, such as alice-laptop")
    env = env if env is not None else dict(os.environ)
    private = mlkem.MLKEM1024PrivateKey.generate()
    seed = _b64(private.private_bytes_raw())
    line = roster_line(name, private.public_key().public_bytes_raw())
    kr = _keyring()
    if kr is not None:
        try:
            if kr.get_password(KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT):
                raise LocationsError("this machine's keychain already holds an agent key")
            kr.set_password(KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT, seed)
            return line, "the keychain"
        except LocationsError:
            raise
        except Exception:
            pass
    path = key_file_path(env)
    if _inside_work_tree(path):
        raise LocationsError(f"{path} is inside a git working tree; set XDG_CONFIG_HOME "
                             "outside it")
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, stat.S_IRUSR | stat.S_IWUSR)
    except FileExistsError as e:
        raise LocationsError(f"{path} already holds an agent key") from e
    with os.fdopen(fd, "w") as fh:
        fh.write(seed + "\n")
    return line, str(path)


# --- the report's signature ------------------------------------------------------

_OID_SOURCE_REPO_URI = "1.3.6.1.4.1.57264.1.12"
_OID_SOURCE_REPO_DIGEST = "1.3.6.1.4.1.57264.1.13"


def _extension(cert: Any, oid: str) -> str:
    from cryptography import x509  # noqa: PLC0415

    try:
        raw = cert.extensions.get_extension_for_oid(x509.ObjectIdentifier(oid)).value.value
    except Exception:
        return ""
    if isinstance(raw, bytes) and len(raw) > 2 and raw[0] == 0x0C:
        return raw[2:2 + raw[1]].decode("utf-8", "replace")
    return raw.decode("utf-8", "replace") if isinstance(raw, bytes) else str(raw)


def _repo_of(uri: str) -> str:
    text = uri.split("://", 1)[-1].strip("/")
    return text[:-4].lower() if text.endswith(".git") else text.lower()


def signature_problem(bundle_json: str, body: dict[str, Any], verifier: Any = None) -> str:
    """Why a report's signature is not CI's for it, or ``""``: the bundle
    verifies against the Sigstore trust root, under the seen report's own
    predicate type, over exactly this body, by a CI identity of the body's
    own repository at its own commit."""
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
    if statement.get("predicateType") != SEEN_PREDICATE_TYPE:
        return "the signature is not over a seen report"
    digest = seen_content_hash(body).split(":", 1)[1]
    if digest not in [((s or {}).get("digest") or {}).get("sha256", "")
                      for s in statement.get("subject") or []]:
        return "the signature is over another body"
    cert = bundle.signing_certificate
    if _extension(cert, _OID_SOURCE_REPO_DIGEST).lower() != str(body.get("commit", "")).lower():
        return "signed at another commit"
    if _repo_of(_extension(cert, _OID_SOURCE_REPO_URI)) != str(body.get("repo", "")).lower():
        return "signed by another repository"
    return ""


__all__ = ["AGENTS_FILE", "Agent", "LocationsError", "associated_data", "key_file_path",
           "load_agent_key", "new_agent_key", "open_sealed", "padded_size", "parse_roster",
           "roster_line", "seal", "signature_problem"]
