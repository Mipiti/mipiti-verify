"""Tests for the workspace-ECDSA signer: what it signs is the results hash
string of the rows submitted, under ECDSA P-256 with SHA-256, the one form
the platform, an auditor and a client signing by hand all read."""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa, utils

from mipiti_verify.workspace_key_signer import (
    WorkspaceKeySigner,
    canonical_results_text,
    results_hash,
)

ROWS = [
    {"assertion_id": "a2", "tier": 1, "result": "fail", "details": "café"},
    {"assertion_id": "a1", "tier": 1, "result": "pass", "details": "", "reached": True},
]


def _key_and_path(tmp_path: Path, curve=ec.SECP256R1):
    key = ec.generate_private_key(curve())
    pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    path = tmp_path / "ws.pem"
    path.write_bytes(pem)
    return key, path


def test_results_hash_is_sha256_of_the_canonical_rows() -> None:
    text = json.dumps(ROWS, separators=(",", ":"), sort_keys=True)
    assert canonical_results_text(ROWS) == text
    assert results_hash(ROWS) == "sha256:" + hashlib.sha256(text.encode()).hexdigest()
    # Non-ASCII is escaped, as the platform's canonical text escapes it.
    assert "\\u00e9" in canonical_results_text(ROWS)


def test_the_signature_is_ecdsa_sha256_over_the_hash_string(tmp_path: Path) -> None:
    key, path = _key_and_path(tmp_path)
    h = results_hash(ROWS)
    signature_b64, signed_hash = WorkspaceKeySigner(path).sign(h)
    assert signed_hash == h
    key.public_key().verify(base64.b64decode(signature_b64), h.encode("utf-8"),
                            ec.ECDSA(hashes.SHA256()))


def test_the_signature_is_not_over_the_digest_bytes(tmp_path: Path) -> None:
    """The earlier forms (a signature over the digest's bytes, hashed or
    prehashed) are what neither the platform nor an auditor reads."""
    key, path = _key_and_path(tmp_path)
    h = results_hash(ROWS)
    signature = base64.b64decode(WorkspaceKeySigner(path).sign(h)[0])
    digest = bytes.fromhex(h[len("sha256:"):])
    with pytest.raises(InvalidSignature):
        key.public_key().verify(signature, digest, ec.ECDSA(hashes.SHA256()))
    with pytest.raises(InvalidSignature):
        key.public_key().verify(signature, digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))


@pytest.mark.parametrize("bad", [
    "ab" * 32,                       # bare hex, the earlier wire form
    "sha256:deadbeef",               # wrong length
    "sha256:" + "AB" * 32,           # uppercase
    "sha512:" + "ab" * 32,
])
def test_anything_but_a_results_hash_is_refused(tmp_path: Path, bad: str) -> None:
    _key, path = _key_and_path(tmp_path)
    with pytest.raises(ValueError, match="results hash"):
        WorkspaceKeySigner(path).sign(bad)


def test_missing_file_raises_value_error(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="Cannot read workspace signing key"):
        WorkspaceKeySigner(tmp_path / "nope.pem")


def test_invalid_pem_raises_value_error(tmp_path: Path) -> None:
    bad = tmp_path / "bad.pem"
    bad.write_bytes(b"not a real PEM")
    with pytest.raises(ValueError, match="not a valid unencrypted PEM private key"):
        WorkspaceKeySigner(bad)


def test_rsa_key_rejected(tmp_path: Path) -> None:
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = rsa_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    path = tmp_path / "rsa.pem"
    path.write_bytes(pem)
    with pytest.raises(ValueError, match="not an EC private key"):
        WorkspaceKeySigner(path)


def test_wrong_curve_rejected(tmp_path: Path) -> None:
    _key, path = _key_and_path(tmp_path, ec.SECP384R1)
    with pytest.raises(ValueError, match="P-256"):
        WorkspaceKeySigner(path)
