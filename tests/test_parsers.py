"""The installed parsers: only content the manifest names is written or
loaded, and only ``install`` uses the network (``formal/ParserLoad.tla``)."""

from __future__ import annotations

import hashlib
import io
import re
import socket
import sys
import tarfile

import httpx
import pytest
from click.testing import CliRunner

from mipiti_verify.cli import main
from mipiti_verify.languages import calls, definitions, parsers

zstandard = pytest.importorskip("zstandard")


def _archive(members: dict[str, bytes], link: str = "") -> bytes:
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as out:
        for name, content in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(content)
            out.addfile(info, io.BytesIO(content))
        if link:
            info = tarfile.TarInfo(link)
            info.type, info.linkname = tarfile.SYMTYPE, "/etc/hosts"
            out.addfile(info)
    return zstandard.ZstdCompressor().compress(raw.getvalue())


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@pytest.fixture
def pinned(tmp_path, monkeypatch):
    """A manifest of two made-up grammars, and the directory they go in."""
    target = tmp_path / "parsers"
    monkeypatch.setenv(parsers.DIR_VARIABLE, str(target))

    def pin(archive: bytes, files: dict[str, bytes]) -> None:
        monkeypatch.setattr(parsers, "manifest", lambda: {"version": "0", "platforms": {
            parsers.platform_name(): {
                "archive": "https://example.invalid/parsers.tar.zst", "sha256": _sha(archive),
                "files": {name: {"file": f"{name}.lib", "symbol": f"tree_sitter_{name}",
                                 "sha256": _sha(content)} for name, content in files.items()}}}})

    return target, pin


def _saved(tmp_path, data: bytes):
    path = tmp_path / "given.tar.zst"
    path.write_bytes(data)
    return path


def _no_network(monkeypatch) -> None:
    def refuse(*_args, **_kwargs):
        raise AssertionError("the network was used")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    monkeypatch.setattr(httpx, "stream", refuse)


# -- the manifest -----------------------------------------------------------

def test_every_platform_pins_every_language_the_scanner_reads():
    held = parsers.manifest()
    assert len(held["platforms"]) == 6
    for name, entry in held["platforms"].items():
        assert set(entry["files"]) == {*calls.tabled_languages(), *definitions.HDL_LANGUAGES}, name
        assert entry["archive"].startswith("https://") and held["version"] in entry["archive"]
        hashes = [entry["sha256"], *(f["sha256"] for f in entry["files"].values())]
        assert all(re.fullmatch(r"[0-9a-f]{64}", h) for h in hashes), name
        assert len(set(hashes)) == len(hashes), name


@pytest.mark.parametrize("system, machine, name", [
    ("linux", "x86_64", "linux-x86_64"), ("linux", "aarch64", "linux-aarch64"),
    ("darwin", "arm64", "macos-arm64"), ("darwin", "x86_64", "macos-x86_64"),
    ("win32", "AMD64", "windows-x86_64"), ("win32", "ARM64", "windows-aarch64"),
])
def test_each_supported_machine_is_in_the_manifest(monkeypatch, system, machine, name):
    monkeypatch.setattr(sys, "platform", system)
    monkeypatch.setattr(parsers._platform, "machine", lambda: machine)
    assert parsers.platform_name() == name
    assert name in parsers.manifest()["platforms"]


def test_a_machine_with_no_pinned_parsers_is_told_so(monkeypatch):
    monkeypatch.setattr(parsers._platform, "machine", lambda: "s390x")
    assert parsers.languages() == ()
    with pytest.raises(parsers.ParserUnavailable, match="pins no parsers for .*s390x"):
        parsers.load("go")
    with pytest.raises(parsers.InstallError, match="pins no parsers"):
        parsers.install()


# -- install ----------------------------------------------------------------

def test_install_writes_exactly_the_pinned_files(tmp_path, pinned):
    target, pin = pinned
    files = {"one": b"first", "two": b"second"}
    data = _archive({"./one.lib": b"first", "a/b/two.lib": b"second", "../other.lib": b"x"},
                    link="./three.lib")
    pin(data, files)
    assert parsers.install(archive=_saved(tmp_path, data)) == target
    assert {p.name: p.read_bytes() for p in target.iterdir()} == {
        "one.lib": b"first", "two.lib": b"second"}


def test_an_archive_with_another_hash_is_not_opened(tmp_path, pinned, monkeypatch):
    target, pin = pinned
    pin(_archive({"one.lib": b"first"}), {"one": b"first"})
    monkeypatch.setattr(zstandard, "ZstdDecompressor",
                        lambda *a, **k: pytest.fail("the archive was opened"))
    with pytest.raises(parsers.InstallError, match="is not the archive this release pins"):
        parsers.install(archive=_saved(tmp_path, _archive({"one.lib": b"changed"})))
    assert not target.exists()


def test_a_member_with_another_hash_is_not_written(tmp_path, pinned):
    target, pin = pinned
    data = _archive({"one.lib": b"changed"})
    pin(data, {"one": b"first"})
    with pytest.raises(parsers.InstallError, match="one.lib in the archive is not the parser"):
        parsers.install(archive=_saved(tmp_path, data))
    assert list(target.iterdir()) == []


def test_a_member_that_is_a_link_is_not_followed(tmp_path, pinned):
    target, pin = pinned
    data = _archive({}, link="one.lib")
    pin(data, {"one": b"first"})
    with pytest.raises(parsers.InstallError, match="lacks one.lib"):
        parsers.install(archive=_saved(tmp_path, data))
    assert list(target.iterdir()) == []


def test_install_fetches_the_pinned_address(pinned, respx_mock):
    target, pin = pinned
    data = _archive({"one.lib": b"first"})
    pin(data, {"one": b"first"})
    route = respx_mock.get("https://example.invalid/parsers.tar.zst").respond(200, content=data)
    assert parsers.install() == target
    assert route.call_count == 1
    assert (target / "one.lib").read_bytes() == b"first"


def test_a_failed_fetch_says_so(pinned, respx_mock):
    _target, pin = pinned
    pin(b"", {"one": b"first"})
    respx_mock.get("https://example.invalid/parsers.tar.zst").respond(404)
    result = CliRunner().invoke(main, ["parsers", "install"])
    assert result.exit_code == 1
    assert "could not fetch https://example.invalid/parsers.tar.zst" in result.output


# -- load -------------------------------------------------------------------

def test_an_absent_parser_names_the_command_and_fetches_nothing(pinned, monkeypatch):
    _target, pin = pinned
    pin(b"", {"one": b"first"})
    _no_network(monkeypatch)
    with pytest.raises(parsers.ParserUnavailable, match="run 'mipiti-verify parsers install'"):
        parsers.load("one")


def test_a_changed_parser_is_never_loaded(tmp_path, pinned, monkeypatch):
    target, pin = pinned
    data = _archive({"one.lib": b"first"})
    pin(data, {"one": b"first"})
    parsers.install(archive=_saved(tmp_path, data))
    _no_network(monkeypatch)
    monkeypatch.setattr(parsers.ctypes, "CDLL", lambda *_a: pytest.fail("a changed file was loaded"))
    (target / "one.lib").write_bytes(b"changed")
    with pytest.raises(parsers.ParserUnavailable, match="its hash differs"):
        parsers.load("one")
    assert "its hash differs" in parsers.check()["one"]


def test_the_extra_missing_is_told_apart(monkeypatch):
    monkeypatch.setitem(sys.modules, "tree_sitter", None)
    with pytest.raises(parsers.ExtraMissing, match="the 'ast' extra is not installed"):
        parsers.load("go")


def test_an_install_without_the_grammars_is_told_once(tmp_path, monkeypatch, capsys):
    pytest.importorskip("tree_sitter")
    monkeypatch.setenv(parsers.DIR_VARIABLE, str(tmp_path / "empty"))
    definitions._get_parser.cache_clear()
    try:
        assert not definitions.tree_sitter_available("go")
        assert not definitions.tree_sitter_available("go")
        assert not definitions.tree_sitter_available("cobol")
    finally:
        definitions._get_parser.cache_clear()
    said = capsys.readouterr().err
    assert said.count("mipiti-verify parsers install") == 1


@pytest.fixture
def installed():
    if any(parsers.check().values()) or not parsers.languages():
        pytest.skip("the parsers are not installed")


def test_every_installed_parser_loads_with_the_network_off(installed, monkeypatch):
    _no_network(monkeypatch)
    for language in parsers.languages():
        tree = parsers.load(language).parse(b"")
        assert tree.root_node is not None, language


def test_check_reports_each_language(installed):
    result = CliRunner().invoke(main, ["parsers", "check"])
    assert result.exit_code == 0, result.output
    assert result.output.count(": ok") == len(parsers.languages())


def test_check_fails_where_a_parser_is_absent(tmp_path, monkeypatch):
    monkeypatch.setenv(parsers.DIR_VARIABLE, str(tmp_path))
    result = CliRunner().invoke(main, ["parsers", "check"])
    assert result.exit_code == 1
    assert "go: " in result.output and "go: ok" not in result.output
