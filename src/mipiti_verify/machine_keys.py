"""Where one machine keeps its own secret.

In the operating system's keychain (through ``keyring``), else in an
owner-only file under the user's configuration directory, outside any
repository. On a host built for one job, an environment variable holds it
instead. It is never printed and never replaced unseen.

A machine has one, from which its two keys are derived: the approval key
(Ed25519), which says what CI may run, and the opening key (ML-KEM-1024),
which opens the repository's path key and what CI encrypted for the people a
repository lists.

CI has a secret of its own (``MIPITI_CI_KEY``), which opens the path key and
nothing else. No approval key is derived from it, and it is written so that
no machine takes it for its own.

mipiti-mcp carries this file verbatim; it imports the standard library and
``cryptography`` only (``keyring`` where it is installed).
"""

from __future__ import annotations

import base64
import os
import stat
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import mlkem
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


class MachineKeyError(ValueError):
    """A machine key that is missing, held already, or kept unsafely."""


class NoMachineKey(MachineKeyError):
    """This machine holds none: the one case in which one is made."""


class _Unreadable:
    """A keychain that could not be loaded: it may hold a key."""

    def __init__(self, why: Exception) -> None:
        self.why = why

    def get_password(self, _service: str, _account: str) -> str:
        raise self.why


def _keyring():
    """The machine's keychain; None only where there is none: the library is
    not installed, or says that it found no keychain."""
    try:
        import keyring  # noqa: PLC0415
        from keyring.backends import fail  # noqa: PLC0415
        return None if isinstance(keyring.get_keyring(), fail.Keyring) else keyring
    except Exception as e:
        if isinstance(e, ModuleNotFoundError) and e.name == "keyring":
            return None
        return _Unreadable(e)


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


@dataclass(frozen=True)
class MachineKey:
    """One kind of key: the name it is spoken of by, where it is kept, and
    the command that makes one. What is kept is base64 text."""

    noun: str
    service: str
    account: str
    env_key: str
    filename: str
    make: str

    def file_path(self, env: dict[str, str] | None = None) -> Path:
        env = env if env is not None else dict(os.environ)
        if sys.platform == "win32" and env.get("APPDATA"):
            return Path(env["APPDATA"]) / "mipiti" / self.filename
        base = env.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
        return Path(base) / "mipiti" / self.filename

    def _decoded(self, text: str, where: str) -> bytes:
        try:
            return base64.b64decode(text.strip(), validate=True)
        except ValueError as e:
            raise MachineKeyError(f"{where} does not hold {self.noun}") from e

    def load(self, env: dict[str, str] | None = None) -> tuple[bytes, str]:
        """``(the key's bytes, where they were read)``: the environment
        variable where it is set, else the keychain, else the file. A file
        inside a git working tree, or one another user can read, is refused.
        So is a file beside a keychain that holds another key, and a machine
        with no file whose keychain does not answer: it may hold the key, and
        a second one made here would be another machine's to every
        repository."""
        env = env if env is not None else dict(os.environ)
        if env.get(self.env_key):
            return self._decoded(env[self.env_key], self.env_key), self.env_key
        kr, path = _keyring(), self.file_path(env)
        if kr is not None:
            try:
                held = kr.get_password(self.service, self.account)
            except Exception as e:
                if not path.is_file():
                    raise MachineKeyError(
                        f"the keychain does not answer ({type(e).__name__}), and it may hold "
                        "this machine's key: unlock it and try again. On a machine that has no "
                        "keychain to unlock, set "
                        "PYTHON_KEYRING_BACKEND=keyring.backends.fail.Keyring once, and the key "
                        "is kept in an owner-only file") from e
                held = None
            if held:
                key = self._decoded(held, "the keychain")
                if path.is_file() and self._in_file(path) != key:
                    raise MachineKeyError(
                        f"the keychain and {path} hold different keys: remove the one no "
                        "repository lists")
                return key, "the keychain"
        if not path.is_file():
            raise NoMachineKey(f"this machine has no {self.noun.split(' ', 1)[1]}: make one "
                               f"with '{self.make}'")
        return self._in_file(path), str(path)

    def _in_file(self, path: Path) -> bytes:
        if _inside_work_tree(path):
            raise MachineKeyError(f"{path} is inside a git working tree: move it out, so it is "
                            "never committed")
        if os.name == "posix" and path.stat().st_mode & 0o077:
            raise MachineKeyError(f"{path} can be read by other users: chmod 600 it")
        return self._decoded(path.read_text(), str(path))

    def keep(self, secret: bytes, env: dict[str, str] | None = None) -> str:
        """Keep ``secret`` and say where. A machine already holding a key of
        this kind, or whose keychain does not say, is refused."""
        env = env if env is not None else dict(os.environ)
        text = base64.b64encode(secret).decode("ascii")
        kr = _keyring()
        if kr is not None:
            try:
                held = kr.get_password(self.service, self.account)
            except Exception as e:
                raise MachineKeyError(
                    f"the keychain does not answer ({type(e).__name__}): it may already hold "
                    f"{self.noun}") from e
            if held:
                raise MachineKeyError(f"this machine's keychain already holds {self.noun}")
            try:
                kr.set_password(self.service, self.account, text)
                if kr.get_password(self.service, self.account) == text:
                    return "the keychain"
            except Exception:
                pass  # It answers, holds none and does not keep one: the file.
        path = self.file_path(env)
        if _inside_work_tree(path):
            raise MachineKeyError(f"{path} is inside a git working tree; set XDG_CONFIG_HOME "
                            "outside it")
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, stat.S_IRUSR | stat.S_IWUSR)
        except FileExistsError as e:
            raise MachineKeyError(f"{path} already holds {self.noun}") from e
        with os.fdopen(fd, "w") as fh:
            fh.write(text + "\n")
        return str(path)


MACHINE = MachineKey(noun="a machine key", service="mipiti-verify-seen", account="agent-key",
                     env_key="MIPITI_MACHINE_KEY", filename="seen-agent.key",
                     make="mipiti-verify init")
#: The secret CI opens the path key with, and how its text starts.
CI_ENV_KEY = "MIPITI_CI_KEY"
CI_PREFIX = "mipiti-ci-1:"
_SEED_BYTES = 64


def _secret(env: dict[str, str] | None) -> bytes:
    seed, where = MACHINE.load(env)
    if len(seed) != _SEED_BYTES:
        raise MachineKeyError(f"{where} does not hold a machine key")
    return seed


def load_opening_key(env: dict[str, str] | None = None) -> mlkem.MLKEM1024PrivateKey:
    """This machine's opening key, whose public half a repository lists."""
    return mlkem.MLKEM1024PrivateKey.from_seed_bytes(_secret(env))


def load_approval_key(env: dict[str, str] | None = None) -> Ed25519PrivateKey:
    """This machine's approval key. CI's secret is never read here."""
    return Ed25519PrivateKey.from_private_bytes(HKDF(
        algorithm=hashes.SHA256(), length=32, salt=None,
        info=b"mipiti approval key v1").derive(_secret(env)))


def ensure_machine_key(env: dict[str, str] | None = None) -> str:
    """Make this machine's secret where it has none, and say where it was
    kept; ``""`` where it has one."""
    try:
        _secret(env)
        return ""
    except NoMachineKey:
        return MACHINE.keep(os.urandom(_SEED_BYTES), env)


def new_ci_key() -> tuple[str, bytes]:
    """A secret for CI, as its secret store is given it, and the public key
    the repository lists for it."""
    seed = os.urandom(_SEED_BYTES)
    public = mlkem.MLKEM1024PrivateKey.from_seed_bytes(seed).public_key().public_bytes_raw()
    return CI_PREFIX + base64.b64encode(seed).decode("ascii"), public


def load_unlocking_key(env: dict[str, str] | None = None) -> mlkem.MLKEM1024PrivateKey:
    """The key the path key is opened with: CI's where the job holds it, else
    this machine's."""
    env = env if env is not None else dict(os.environ)
    text = env.get(CI_ENV_KEY, "").strip()
    if not text:
        return load_opening_key(env)
    try:
        seed = base64.b64decode(text.removeprefix(CI_PREFIX), validate=True)
    except ValueError:
        seed = b""
    if not text.startswith(CI_PREFIX) or len(seed) != _SEED_BYTES:
        raise MachineKeyError(f"{CI_ENV_KEY} does not hold a key made by 'mipiti-verify path-key "
                              "new-ci-key'")
    return mlkem.MLKEM1024PrivateKey.from_seed_bytes(seed)


__all__ = ["CI_ENV_KEY", "MACHINE", "MachineKey", "MachineKeyError", "NoMachineKey",
           "ensure_machine_key", "load_approval_key", "load_opening_key", "load_unlocking_key",
           "new_ci_key"]
