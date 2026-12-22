"""Code the model has seen: the chunker, the units and the customer's key.

A file is a sequence of lines; nothing here parses code, so every language,
configuration and infrastructure file is cut the same way.

**Chunks.** Each line is hashed; a chunk ends after a line where a hash of
the last :data:`WINDOW` lines' hashes has its low bits zero (:data:`MASK`),
and never before :data:`MIN_LINES` lines or after :data:`MAX_LINES`. The
boundaries depend on the content alone, so an edit moves only the
boundaries near it and the same content cuts the same way wherever it
stands. Only line endings are normalised (CRLF and CR to LF): leading
whitespace is meaning in some languages, and nothing here can tell which.

**Units.** A file's units are the adjacent pairs of its chunks,
``(START, c1), (c1, c2), ..., (cn, END)``, each with its occurrence index
(the k-th time the pair occurs in the file). Code reads as seen where every
unit is: an insertion makes new pairs at both its edges, a deletion joins
two chunks that were never adjacent, a reorder changes the pairs at every
moved chunk, a copy to another place is a new pair there (and another path
is another token altogether), and a duplication raises an occurrence index.

**Tokens.** A unit leaves the checkout only as ``HMAC(key, ...)`` under the
customer's key, which Mipiti never holds. The key is a secret's text, or a
MAC key in a key service (``awskms:``, ``gcpkms:``, ``vault-transit:``)
from which one MAC over a fixed label derives the run's key in memory.

The digests of chunks are never sent; nor is a path. Imports the standard
library alone but for the key services, imported where named.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
from dataclasses import dataclass
from typing import Any, Callable, Iterable, Iterator

#: The chunker's version: every token records it, and a change of any
#: constant below is a new version.
CHUNKER_VERSION = 1
MIN_LINES = 8
MAX_LINES = 256
WINDOW = 4
MASK = 0x1F

#: A file read whole as one unit past this size, or where it holds a NUL
#: byte in its first :data:`BINARY_PROBE` bytes.
BINARY_PROBE = 8000
LARGE_BYTES = 8 * 1024 * 1024

START = b"\x00START"
END = b"\x00END"

#: The label the run's key is derived over, and the one its fingerprint is.
KEY_LABEL = b"mipiti-code-seen-key-v1"
FINGERPRINT_LABEL = b"mipiti-code-seen-fingerprint-v1"


@dataclass(frozen=True)
class Chunk:
    """Lines ``start``..``end`` (1-based, inclusive) and their digest."""

    start: int
    end: int
    digest: bytes


def normalise(data: bytes) -> bytes:
    """Line endings as LF: the one normalisation (CRLF and lone CR)."""
    return data.replace(b"\r\n", b"\n").replace(b"\r", b"\n")


def is_binary(data: bytes) -> bool:
    return len(data) > LARGE_BYTES or b"\x00" in data[:BINARY_PROBE]


def split_lines(data: bytes) -> list[bytes]:
    """The lines of normalised text, without their endings; a final line
    ending adds no empty line."""
    text = normalise(data)
    if not text:
        return []
    lines = text.split(b"\n")
    if lines[-1] == b"":
        lines.pop()
    return lines


def _line_hash(line: bytes) -> bytes:
    return hashlib.blake2b(line, digest_size=8).digest()


def chunks(lines: Iterable[bytes]) -> list[Chunk]:
    """The content-defined chunks of ``lines`` (already split)."""
    out: list[Chunk] = []
    window: list[bytes] = []
    digest = hashlib.blake2b(digest_size=16)
    count = 0
    start = 1
    index = 0
    for index, line in enumerate(lines, 1):
        h = _line_hash(line)
        digest.update(len(line).to_bytes(4, "big"))
        digest.update(line)
        count += 1
        window.append(h)
        if len(window) > WINDOW:
            window.pop(0)
        boundary = int.from_bytes(
            hashlib.blake2b(b"".join(window), digest_size=4).digest(), "big") & MASK == 0
        if (count >= MIN_LINES and boundary) or count >= MAX_LINES:
            out.append(Chunk(start, index, digest.digest()))
            digest = hashlib.blake2b(digest_size=16)
            count = 0
            start = index + 1
    if count:
        out.append(Chunk(start, index, digest.digest()))
    return out


def blob_id(data: bytes) -> str:
    """Git's blob id of ``data`` as stored (``blob <len>\\0`` then the bytes)."""
    return hashlib.sha1(b"blob %d\x00" % len(data) + data).hexdigest()


@dataclass(frozen=True)
class Unit:
    """One unit of a file: the pair ``(prev, cur)`` at its ``k``-th
    occurrence, and the lines it shows (``cur``'s, or ``prev``'s last line at
    the end). ``prev`` and ``cur`` are chunk digests, :data:`START` or
    :data:`END`, or a marker of a whole-file unit."""

    prev: bytes
    cur: bytes
    k: int
    lines: str


def text_units(chunk_list: list[Chunk]) -> list[Unit]:
    """The units of a text file cut into ``chunk_list``."""
    seq = [START] + [c.digest for c in chunk_list] + [END]
    spans = [None] + chunk_list + [None]
    seen: dict[tuple[bytes, bytes], int] = {}
    out: list[Unit] = []
    for i in range(1, len(seq)):
        pair = (seq[i - 1], seq[i])
        seen[pair] = seen.get(pair, 0) + 1
        here = spans[i] or spans[i - 1]
        if here is None:
            lines = "0"
        elif spans[i] is None:
            lines = f"{here.end}"
        else:
            lines = f"{here.start}" if here.start == here.end else f"{here.start}-{here.end}"
        out.append(Unit(pair[0], pair[1], seen[pair], lines))
    return out


def file_units(data: bytes) -> list[Unit]:
    """A file's units: a text file's adjacent chunk pairs, or one unit of
    its blob id for a binary or large file."""
    if is_binary(data):
        return [Unit(b"\x00BINARY", blob_id(data).encode(), 1, "0")]
    return text_units(chunks(split_lines(data)))


def marker_unit(kind: str, value: str = "") -> Unit:
    """A unit of a whole path: ``deleted``, ``mode`` (its git mode),
    ``symlink`` (its target), ``submodule`` (its commit), ``refused``."""
    return Unit(b"\x00" + kind.encode(), value.encode(), 1, "0")


# --- the customer's key ------------------------------------------------------------


class SeenKey:
    """The run's key: derived once from the customer's secret or key service,
    held in memory, never sent. ``fingerprint`` names it to the platform (a
    MAC of a fixed label, from which the key cannot be recovered)."""

    def __init__(self, derived: bytes) -> None:
        if len(derived) < 32:
            raise ValueError("the derived seen key is shorter than 32 bytes")
        self._key = derived
        self.fingerprint = hmac.new(derived, FINGERPRINT_LABEL, hashlib.sha256).hexdigest()[:32]

    def token(self, *parts: bytes | str | int) -> str:
        mac = hmac.new(self._key, digestmod=hashlib.sha256)
        mac.update(b"v%d" % CHUNKER_VERSION)
        for part in parts:
            raw = part if isinstance(part, bytes) else str(part).encode("utf-8")
            mac.update(len(raw).to_bytes(4, "big"))
            mac.update(raw)
        return mac.hexdigest()

    def path_token(self, path: str) -> str:
        return self.token(b"path", path)

    def unit_token(self, path: str, unit: Unit) -> str:
        return self.token(b"unit", path, unit.prev, unit.cur, unit.k)


def _from_secret(text: str) -> bytes:
    secret = text.strip().encode("utf-8")
    if len(secret) < 32:
        raise ValueError("the seen key's secret must be at least 32 characters; generate "
                         "one with `mipiti-verify seen --new-key`")
    return hmac.new(secret, KEY_LABEL, hashlib.sha256).digest()


def _from_aws(arn: str, kms_client: Any = None) -> bytes:
    if kms_client is None:
        try:
            import boto3
        except ImportError as e:
            raise ValueError("a seen key in AWS KMS needs boto3: install mipiti-verify[aws]") from e
        from .pq_key_services import _region_from_arn
        region = _region_from_arn(arn)
        kms_client = boto3.client("kms", region_name=region) if region else boto3.client("kms")
    mac = kms_client.generate_mac(KeyId=arn, Message=KEY_LABEL,
                                  MacAlgorithm="HMAC_SHA_256")["Mac"]
    return hashlib.sha256(mac).digest()


def _from_gcp(version: str, http: Any = None, token: Callable[[], str] | None = None) -> bytes:
    if "/cryptoKeyVersions/" not in version:
        raise ValueError("a seen key in Google Cloud KMS names a key version: gcpkms:projects/"
                         "<p>/locations/<l>/keyRings/<r>/cryptoKeys/<k>/cryptoKeyVersions/<n>")
    from .pq_key_services import GCP_KMS_ENDPOINT, _gcp_access_token, _httpx_client
    http = http or _httpx_client()
    bearer = (token or _gcp_access_token)()
    resp = http.request("POST", f"{GCP_KMS_ENDPOINT}/{version}:macSign",
                        headers={"Authorization": f"Bearer {bearer}"},
                        json={"data": base64.b64encode(KEY_LABEL).decode()})
    if resp.status_code >= 400:
        raise ValueError(f"Cloud KMS macSign answered {resp.status_code}: {resp.text[:300]}")
    return hashlib.sha256(base64.b64decode(resp.json()["mac"])).digest()


def _from_vault(spec: str, http: Any = None) -> bytes:
    mount, _, key = spec.strip("/").rpartition("/")
    if not mount or not key:
        raise ValueError("a seen key in transit is vault-transit:<mount>/<key>")
    addr = os.environ.get("VAULT_ADDR", "").strip().rstrip("/")
    if not addr:
        raise ValueError("a seen key in transit needs VAULT_ADDR")
    from .pq_key_services import _httpx_client, _vault_token
    http = http or _httpx_client()
    headers: dict[str, str] = {}
    namespace = os.environ.get("VAULT_NAMESPACE", "").strip()
    if namespace:
        headers["X-Vault-Namespace"] = namespace
    headers["X-Vault-Token"] = _vault_token(http, addr, dict(headers))
    resp = http.request("POST", f"{addr}/v1/{mount}/hmac/{key}/sha2-256", headers=headers,
                        json={"input": base64.b64encode(KEY_LABEL).decode()})
    if resp.status_code >= 400:
        raise ValueError(f"transit hmac answered {resp.status_code}: {resp.text[:300]}")
    value = resp.json()["data"]["hmac"]
    prefix, _, encoded = value.rpartition(":")
    if not prefix.startswith("vault:v"):
        raise ValueError(f"transit hmac: unexpected form {value[:20]!r}")
    return hashlib.sha256(base64.b64decode(encoded)).digest()


def load_key(spec: str | None) -> SeenKey | None:
    """The run's key from ``spec`` (or ``MIPITI_SEEN_KEY``): a key service
    URI, or the secret's text. ``None`` where none is configured."""
    spec = (spec if spec is not None else os.environ.get("MIPITI_SEEN_KEY", "")).strip()
    if not spec:
        return None
    if spec.startswith("awskms:"):
        return SeenKey(_from_aws(spec[len("awskms:"):]))
    if spec.startswith("gcpkms:"):
        return SeenKey(_from_gcp(spec[len("gcpkms:"):]))
    if spec.startswith("vault-transit:"):
        return SeenKey(_from_vault(spec[len("vault-transit:"):]))
    return SeenKey(_from_secret(spec))


def new_secret() -> str:
    """A fresh secret for ``MIPITI_SEEN_KEY`` (to be held as a CI secret and
    in the team's secret manager, never committed)."""
    return base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip("=")


def tokens_of(key: SeenKey, path: str, units: Iterable[Unit]) -> Iterator[tuple[str, Unit]]:
    for unit in units:
        yield key.unit_token(path, unit), unit


__all__ = ["CHUNKER_VERSION", "Chunk", "END", "MAX_LINES", "MIN_LINES", "SeenKey", "START",
           "Unit", "blob_id", "chunks", "file_units", "is_binary", "load_key", "marker_unit",
           "new_secret", "normalise", "split_lines", "text_units", "tokens_of"]
