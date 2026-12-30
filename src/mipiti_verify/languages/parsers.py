"""The tree-sitter grammars this release reads code with.

Every grammar is a compiled file named in ``parsers.json`` with its SHA-256,
one per platform, beside the archive it comes from and that archive's
SHA-256. Two operations, and only the first uses the network:

* :func:`install` fetches the platform's archive (or reads one given to it),
  checks it, and writes each grammar file whose content has its pinned hash.
  ``mipiti-verify parsers install`` runs it; the container image does so when
  it is built.
* :func:`load` returns a parser for one language from an installed file. It
  checks the file's hash each time before loading it, and never fetches: a
  file that is absent or differs is :class:`ParserUnavailable`, with a reason
  that says which and what to do.

``formal/ParserLoad.tla`` states the rule.
"""

from __future__ import annotations

import ctypes
import hashlib
import io
import json
import os
import platform as _platform
import sys
import tarfile
import tempfile
from functools import lru_cache
from pathlib import Path
from typing import Any, Optional

#: Names the directory the grammars are installed in and read from.
DIR_VARIABLE = "MIPITI_PARSERS_DIR"
INSTALL_COMMAND = "mipiti-verify parsers install"

_MANIFEST = Path(__file__).with_name("parsers.json")
#: The largest archive, and the largest single grammar, that is read (bytes).
_ARCHIVE_MAX = 64 * 1024 * 1024
_FILE_MAX = 64 * 1024 * 1024


class ParserUnavailable(Exception):
    """No parser for a language, and why."""


class ExtraMissing(ParserUnavailable):
    """No parser for any language: the optional extra is not installed."""


class InstallError(Exception):
    """The grammars could not be installed, and why."""


@lru_cache(maxsize=1)
def manifest() -> dict[str, Any]:
    return json.loads(_MANIFEST.read_text(encoding="utf-8"))


def platform_name() -> str:
    """This machine's name in the manifest, whether or not it is there."""
    system = {"darwin": "macos", "win32": "windows"}.get(sys.platform, sys.platform)
    machine = _platform.machine().lower()
    machine = {"amd64": "x86_64", "arm64": "aarch64"}.get(machine, machine)
    if system == "macos" and machine == "aarch64":
        machine = "arm64"
    return f"{system}-{machine}"


def _pinned() -> dict[str, Any]:
    name = platform_name()
    entry = manifest()["platforms"].get(name)
    if entry is None:
        raise ParserUnavailable(f"this release pins no parsers for {name}")
    return entry


def languages() -> tuple[str, ...]:
    """The languages with a pinned grammar on this platform."""
    try:
        return tuple(sorted(_pinned()["files"]))
    except ParserUnavailable:
        return ()


def directory() -> Path:
    """Where the grammars are installed and read from."""
    named = os.environ.get(DIR_VARIABLE, "").strip()
    if named:
        return Path(named)
    base = os.environ.get("XDG_CACHE_HOME", "").strip() or str(Path.home() / ".cache")
    return Path(base) / "mipiti" / "parsers" / f"{manifest()['version']}-{platform_name()}"


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _checked_path(language: str) -> Path:
    """The installed file of ``language``, its content just checked."""
    pinned = _pinned()["files"].get(language)
    if pinned is None:
        raise ParserUnavailable(f"this release pins no {language} parser")
    path = directory() / pinned["file"]
    try:
        if path.stat().st_size > _FILE_MAX:
            raise ParserUnavailable(f"{path} is not the {language} parser this release pins")
        content = path.read_bytes()
    except OSError:
        raise ParserUnavailable(
            f"the {language} parser is not installed in {path.parent}; run '{INSTALL_COMMAND}'"
        ) from None
    if _sha256(content) != pinned["sha256"]:
        raise ParserUnavailable(
            f"{path} is not the {language} parser this release pins (its hash differs); "
            f"run '{INSTALL_COMMAND}'")
    return path


def load(language: str):
    """A new ``tree_sitter.Parser`` for ``language``, from the installed file
    alone. Raises :class:`ParserUnavailable`."""
    try:
        import tree_sitter
    except ImportError:
        raise ExtraMissing(
            "the 'ast' extra is not installed (pip install 'mipiti-verify[ast]', then "
            f"'{INSTALL_COMMAND}')") from None
    path = _checked_path(language)
    try:
        entry = getattr(ctypes.CDLL(str(path.resolve())), _pinned()["files"][language]["symbol"])
        entry.restype, entry.argtypes = ctypes.c_void_p, []
        capsule = ctypes.pythonapi.PyCapsule_New
        capsule.restype = ctypes.py_object
        capsule.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_void_p]
        grammar = tree_sitter.Language(capsule(entry(), b"tree_sitter.Language", None))
        return tree_sitter.Parser(grammar)
    except (OSError, AttributeError, TypeError, ValueError) as e:
        raise ParserUnavailable(f"the {language} parser does not load here ({e})") from e


def check() -> dict[str, str]:
    """Each pinned language, and why it has no parser (empty: it has one)."""
    found: dict[str, str] = {}
    for language in languages():
        try:
            load(language)
            found[language] = ""
        except ParserUnavailable as e:
            found[language] = str(e)
    return found


def _fetch(url: str) -> bytes:
    import httpx

    from .._tls import tls_context

    data = bytearray()
    try:
        with httpx.stream("GET", url, follow_redirects=True, timeout=120,
                          verify=tls_context()) as answer:
            answer.raise_for_status()
            for chunk in answer.iter_bytes():
                data += chunk
                if len(data) > _ARCHIVE_MAX:
                    raise InstallError(f"{url} is larger than any archive this release pins")
    except httpx.HTTPError as e:
        raise InstallError(f"could not fetch {url}: {e}") from e
    return bytes(data)


def _place(target: Path, content: bytes) -> None:
    """Write ``content`` at ``target`` whole or not at all."""
    handle, temporary = tempfile.mkstemp(dir=target.parent, prefix=".parser-")
    try:
        with os.fdopen(handle, "wb") as out:
            out.write(content)
        os.chmod(temporary, 0o644)
        os.replace(temporary, target)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise


def install(into: Optional[Path] = None, archive: Optional[Path] = None) -> Path:
    """Install this platform's grammars and return their directory.

    ``archive`` is an archive already on this machine, for one with no network;
    it is held to the same hash. Only members named in the manifest are read,
    each by its base name, and only content with its pinned hash is written.
    """
    try:
        import zstandard
    except ImportError:
        raise InstallError("the 'ast' extra is not installed: pip install 'mipiti-verify[ast]'") from None
    try:
        pinned = _pinned()
    except ParserUnavailable as e:
        raise InstallError(str(e)) from None
    try:
        if archive is not None and archive.stat().st_size > _ARCHIVE_MAX:
            raise InstallError(f"{archive} is not the archive this release pins")
        data = archive.read_bytes() if archive is not None else _fetch(pinned["archive"])
    except OSError as e:
        raise InstallError(f"could not read {archive}: {e}") from e
    if _sha256(data) != pinned["sha256"]:
        raise InstallError(
            f"{archive or pinned['archive']} is not the archive this release pins: its SHA-256 is "
            f"{_sha256(data)}, not {pinned['sha256']}")
    wanted = {f["file"]: f["sha256"] for f in pinned["files"].values()}
    target = Path(into) if into is not None else directory()
    try:
        target.mkdir(parents=True, exist_ok=True)
        stream = zstandard.ZstdDecompressor().stream_reader(io.BytesIO(data))
        with tarfile.open(fileobj=stream, mode="r|") as members:
            for member in members:
                name = member.name.rsplit("/", 1)[-1]
                if name not in wanted or not member.isfile() or member.size > _FILE_MAX:
                    continue
                source = members.extractfile(member)
                content = source.read() if source is not None else b""
                if _sha256(content) != wanted[name]:
                    raise InstallError(f"{name} in the archive is not the parser this release pins")
                _place(target / name, content)
                del wanted[name]
    except (OSError, tarfile.TarError, zstandard.ZstdError) as e:
        raise InstallError(f"could not install the parsers in {target}: {e}") from e
    if wanted:
        raise InstallError(f"the archive lacks {', '.join(sorted(wanted))}")
    return target


__all__ = ["DIR_VARIABLE", "ExtraMissing", "INSTALL_COMMAND", "InstallError", "ParserUnavailable", "check",
           "directory", "install", "languages", "load", "manifest", "platform_name"]
