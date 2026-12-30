"""Write ``src/mipiti_verify/languages/parsers.json`` for one release of the
grammar archives.

    python scripts/pin_parsers.py <version>              # fetches each archive
    python scripts/pin_parsers.py <version> --from <dir>  # reads them from <dir>

The archives are the ones the ``tree-sitter-language-pack`` project attaches to
its GitHub releases. Nothing in them is loaded here: each grammar file is
hashed as data. Compare each archive's SHA-256 with the digest GitHub shows for
the release asset before committing the result.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import tarfile
import urllib.request
from pathlib import Path

import zstandard

BASE = "https://github.com/xberg-io/tree-sitter-language-pack/releases/download"
PLATFORMS = ("linux-aarch64", "linux-x86_64", "macos-arm64", "macos-x86_64",
             "windows-aarch64", "windows-x86_64")
#: Our name for each language, and its grammar's.
GRAMMARS = {name: name for name in (
    "c", "cpp", "go", "java", "javascript", "kotlin", "php", "ruby", "rust", "swift",
    "systemverilog", "tsx", "typescript", "verilog", "vhdl")} | {"csharp": "c_sharp"}
TARGET = Path(__file__).resolve().parent.parent / "src/mipiti_verify/languages/parsers.json"


def file_name(platform: str, grammar: str) -> str:
    if platform.startswith("windows"):
        return f"tree_sitter_{grammar}.dll"
    return f"libtree_sitter_{grammar}.{'dylib' if platform.startswith('macos') else 'so'}"


def pin(platform: str, url: str, data: bytes) -> dict:
    hashes: dict[str, str] = {}
    stream = zstandard.ZstdDecompressor().stream_reader(io.BytesIO(data))
    with tarfile.open(fileobj=stream, mode="r|") as members:
        for member in members:
            source = members.extractfile(member) if member.isfile() else None
            if source is not None:
                hashes[member.name.rsplit("/", 1)[-1]] = hashlib.sha256(source.read()).hexdigest()
    files = {}
    for language, grammar in sorted(GRAMMARS.items()):
        name = file_name(platform, grammar)
        files[language] = {"file": name, "symbol": f"tree_sitter_{grammar}", "sha256": hashes[name]}
    return {"archive": url, "sha256": hashlib.sha256(data).hexdigest(), "files": files}


def main() -> None:
    options = argparse.ArgumentParser(description=__doc__)
    options.add_argument("version")
    options.add_argument("--from", dest="source", type=Path)
    given = options.parse_args()
    platforms = {}
    for platform in PLATFORMS:
        name = f"parsers-{platform}.tar.zst"
        url = f"{BASE}/v{given.version}/{name}"
        if given.source:
            data = (given.source / name).read_bytes()
        else:
            with urllib.request.urlopen(url) as answer:  # noqa: S310 - a fixed https address
                data = answer.read()
        platforms[platform] = pin(platform, url, data)
        print(f"{platform}  {platforms[platform]['sha256']}")
    TARGET.write_text(json.dumps({"version": given.version, "platforms": platforms}, indent=1) + "\n",
                      encoding="utf-8")


if __name__ == "__main__":
    main()
