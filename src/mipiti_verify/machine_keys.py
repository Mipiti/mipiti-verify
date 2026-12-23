"""Where one machine keeps its own private keys.

In the operating system's keychain (through ``keyring``), else in an
owner-only file under the user's configuration directory, outside any
repository. On a host built for one job, an environment variable holds it
instead. A private key is never printed and never replaced unseen.

A machine has two: the approval key here (Ed25519), which says what CI may
run, and the agent key (:mod:`mipiti_verify.seen_locations`, ML-KEM-1024),
which opens what CI encrypted for the people a repository lists.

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

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


class MachineKeyError(ValueError):
    """A machine key that is missing, held already, or kept unsafely."""


class NoMachineKey(MachineKeyError):
    """This machine holds none: the one case in which one is made."""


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
        inside a git working tree, or one another user can read, is
        refused."""
        env = env if env is not None else dict(os.environ)
        if env.get(self.env_key):
            return self._decoded(env[self.env_key], self.env_key), self.env_key
        kr = _keyring()
        if kr is not None:
            try:
                held = kr.get_password(self.service, self.account)
            except Exception:
                held = None
            if held:
                return self._decoded(held, "the keychain"), "the keychain"
        path = self.file_path(env)
        if not path.is_file():
            raise NoMachineKey(f"this machine has no {self.noun.split(' ', 1)[1]}: make one "
                               f"with '{self.make}'")
        if _inside_work_tree(path):
            raise MachineKeyError(f"{path} is inside a git working tree: move it out, so it is "
                            "never committed")
        if os.name == "posix" and path.stat().st_mode & 0o077:
            raise MachineKeyError(f"{path} can be read by other users: chmod 600 it")
        return self._decoded(path.read_text(), str(path)), str(path)

    def keep(self, secret: bytes, env: dict[str, str] | None = None) -> str:
        """Keep ``secret`` and say where. A machine already holding a key of
        this kind is refused."""
        env = env if env is not None else dict(os.environ)
        text = base64.b64encode(secret).decode("ascii")
        kr = _keyring()
        if kr is not None:
            try:
                if kr.get_password(self.service, self.account):
                    raise MachineKeyError(f"this machine's keychain already holds {self.noun}")
                kr.set_password(self.service, self.account, text)
                return "the keychain"
            except MachineKeyError:
                raise
            except Exception:
                pass  # A keychain that cannot be written: the file instead.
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


APPROVAL = MachineKey(noun="an approval key", service="mipiti-verify-approval",
                      account="approval-key", env_key="MIPITI_APPROVAL_KEY",
                      filename="approval.key", make="mipiti-verify init")


def load_approval_key(env: dict[str, str] | None = None) -> Ed25519PrivateKey:
    raw, where = APPROVAL.load(env)
    if len(raw) != 32:
        raise MachineKeyError(f"{where} does not hold an approval key")
    return Ed25519PrivateKey.from_private_bytes(raw)


def new_approval_key(env: dict[str, str] | None = None) -> tuple[Ed25519PrivateKey, str]:
    """This machine's approval key, made and kept: ``(the key, where)``."""
    private = Ed25519PrivateKey.generate()
    return private, APPROVAL.keep(private.private_bytes_raw(), env)


__all__ = ["APPROVAL", "MachineKey", "MachineKeyError", "NoMachineKey", "load_approval_key",
           "new_approval_key"]
