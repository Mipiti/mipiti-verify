"""Certificates as a certificate authority issues them to a CI job, and runs
signed as the runner signs them, for tests of what is read from either."""

from __future__ import annotations

import base64
import gzip
import json
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

GITHUB_ISSUER = "https://token.actions.githubusercontent.com"
REPO = "https://github.com/acme/app"
COMMIT = "a" * 40
SAN = f"{REPO}/.github/workflows/verify.yml@refs/heads/main"

_ISSUER, _REPO_URI = "1.3.6.1.4.1.57264.1.8", "1.3.6.1.4.1.57264.1.12"
_DIGEST, _REF = "1.3.6.1.4.1.57264.1.13", "1.3.6.1.4.1.57264.1.14"


def _utf8(text: str) -> bytes:
    raw = text.encode("utf-8")
    size = (bytes([len(raw)]) if len(raw) < 128
            else b"\x82" + len(raw).to_bytes(2, "big"))
    return b"\x0c" + size + raw


def ci_certificate(*, repo: str = REPO, commit: str = COMMIT, issuer: str = GITHUB_ISSUER,
                   ref: str = "refs/heads/main", san: str = SAN) -> x509.Certificate:
    """A job's certificate; an empty value is left out of it."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ci")])
    start = datetime(2026, 5, 1, tzinfo=timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(1)
            .not_valid_before(start).not_valid_after(start + timedelta(minutes=10)))
    if san:
        cert = cert.add_extension(
            x509.SubjectAlternativeName([x509.UniformResourceIdentifier(san)]), True)
    for oid, value in ((_ISSUER, issuer), (_REPO_URI, repo), (_DIGEST, commit), (_REF, ref)):
        if value:
            cert = cert.add_extension(
                x509.UnrecognizedExtension(x509.ObjectIdentifier(oid), _utf8(value)), False)
    return cert.sign(key, hashes.SHA256())


def predicate(results=(), *, model_id: str = "m1", commit: str = COMMIT, tier: int = 1,
              assertions=(), **pipeline) -> dict:
    """What a run's statement says, its rows packed as the runner packs them."""
    inner = json.dumps({"assertions": list(assertions), "results": list(results)}).encode()
    return {"model_id": model_id, "tier": tier, "encoding": "gzip+base64",
            "pipeline": {**pipeline, "commit_sha": commit},
            "compressed_payload": base64.b64encode(gzip.compress(inner)).decode()}


def key_pair() -> tuple[ec.EllipticCurvePrivateKey, str, str]:
    """A P-256 key, its public PEM and its fingerprint."""
    key = ec.generate_private_key(ec.SECP256R1())
    public = key.public_key()
    digest = hashes.Hash(hashes.SHA256())
    digest.update(public.public_bytes(serialization.Encoding.DER,
                                      serialization.PublicFormat.SubjectPublicKeyInfo))
    return key, public.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo).decode(), digest.finalize().hex()


def private_pem(key: ec.EllipticCurvePrivateKey) -> bytes:
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())
