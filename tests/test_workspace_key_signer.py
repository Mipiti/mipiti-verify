"""Tests for the workspace-ECDSA signer: what it signs is the run's whole
statement, the one every signing method signs, under ECDSA P-256 with
SHA-256."""

from __future__ import annotations

import base64
import gzip
import hashlib
import json
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from mipiti_verify.customer_dsse_signer import compute_pae, sign_verification_statement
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


RUN = {"model_id": "m1", "tier": 1, "content_hash": "sha256:" + "ab" * 32,
       "pipeline": {"provider": "jenkins", "commit_sha": "c" * 40},
       "assertions": [{"id": "a1"}, {"id": "a2"}], "results": ROWS}


def test_what_is_signed_is_the_statement_the_customer_key_signs(tmp_path: Path) -> None:
    """One statement whichever option names the key: its bytes, the message
    the signature covers, and the bundle's fields."""
    key, path = _key_and_path(tmp_path)
    ours = json.loads(WorkspaceKeySigner(path).sign_run(**RUN))
    theirs = json.loads(sign_verification_statement(**RUN, key_path=path))
    assert set(ours) == set(theirs)
    payload = base64.b64decode(ours["payload"])
    assert _statement(payload) == _statement(base64.b64decode(theirs["payload"]))
    key.public_key().verify(base64.b64decode(ours["signature"]), compute_pae(payload),
                            ec.ECDSA(hashes.SHA256()))


def _statement(payload: bytes) -> dict:
    """A statement with its packed rows opened: the packing is dated."""
    said = json.loads(payload)
    said["predicate"]["compressed_payload"] = json.loads(gzip.decompress(
        base64.b64decode(said["predicate"]["compressed_payload"])))
    return said


@pytest.mark.parametrize("change", [
    {"model_id": "m2"}, {"tier": 2}, {"content_hash": "sha256:" + "cd" * 32},
    {"pipeline": {"provider": "jenkins", "commit_sha": "d" * 40}},
    {"assertions": [{"id": "a1"}]}, {"results": ROWS[:1]}])
def test_the_signature_holds_for_that_run_alone(tmp_path: Path, change: dict) -> None:
    key, path = _key_and_path(tmp_path)
    signer = WorkspaceKeySigner(path)
    signature = base64.b64decode(json.loads(signer.sign_run(**RUN))["signature"])
    other = base64.b64decode(json.loads(signer.sign_run(**{**RUN, **change}))["payload"])
    with pytest.raises(InvalidSignature):
        key.public_key().verify(signature, compute_pae(other), ec.ECDSA(hashes.SHA256()))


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
