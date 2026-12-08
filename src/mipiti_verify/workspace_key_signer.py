"""Workspace-ECDSA fallback signer for mipiti-verify.

When OIDC isn't available (Jenkins, Buildkite, self-managed GitLab without
ID tokens, air-gapped CI), customers can register an ECDSA P-256 public
key on their Mipiti workspace and keep the private half local. This module
signs each submission's results hash with that private key, so the
submission carries an attestation the platform verifies against the
registered public key, and an auditor verifies again from the audit
envelope, with no Sigstore or OIDC dependency.

What is signed, on the ``signature`` + ``signed_hash`` body fields of
``POST /api/models/{id}/verification/results``:

  - ``signed_hash``: the results hash, the string ``sha256:<hex>`` where
    ``<hex>`` is the SHA-256 of the canonical JSON of the result rows
    exactly as submitted (:func:`results_hash`);
  - ``signature``: base64 of the DER ECDSA P-256 signature, under SHA-256,
    of that string's UTF-8 bytes.

The platform checks the same message the same way, and the audit envelope
carries the string as ``results_hash``, so the platform, an auditor and a
client signing by hand (``openssl dgst -sha256 -sign``) all read one form.

The private key is loaded from a PEM file on disk, once per signer.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

_RESULTS_HASH = re.compile(r"sha256:[0-9a-f]{64}")


def canonical_results_text(results: list[dict[str, Any]]) -> str:
    """The canonical JSON of the result rows as submitted: keys sorted, no
    whitespace, non-ASCII escaped. The platform rebuilds the same text from
    the rows it receives (the fields each row carried, nothing else)."""
    return json.dumps(results, separators=(",", ":"), sort_keys=True)


def results_hash(results: list[dict[str, Any]]) -> str:
    """``sha256:<hex>`` of :func:`canonical_results_text`: the string a
    workspace key signs."""
    digest = hashlib.sha256(canonical_results_text(results).encode("utf-8")).hexdigest()
    return f"sha256:{digest}"


class WorkspaceKeySigner:
    """ECDSA P-256 signer that produces ``signature`` + ``signed_hash``
    pairs accepted by the Mipiti platform.

    Construction loads the PEM private key once. Loading errors raise
    ``ValueError`` with a message suitable for surfacing to the CLI.
    """

    def __init__(self, key_path: str | Path) -> None:
        path = Path(key_path)
        try:
            data = path.read_bytes()
        except OSError as e:
            raise ValueError(f"Cannot read workspace signing key at {path}: {e}") from e

        try:
            key = serialization.load_pem_private_key(data, password=None)
        except Exception as e:
            raise ValueError(
                f"Workspace signing key at {path} is not a valid unencrypted PEM private key: {e}"
            ) from e

        if not isinstance(key, ec.EllipticCurvePrivateKey):
            raise ValueError(
                f"Workspace signing key at {path} is not an EC private key "
                f"(got {type(key).__name__}). The Mipiti platform expects ECDSA P-256."
            )

        if not isinstance(key.curve, ec.SECP256R1):
            raise ValueError(
                f"Workspace signing key at {path} uses curve "
                f"{key.curve.name!r}; the Mipiti platform expects P-256 (secp256r1)."
            )

        self._key = key

    def sign(self, signed_hash: str) -> tuple[str, str]:
        """Sign a results hash (:func:`results_hash`, ``sha256:<hex>``).

        Returns ``(signature_b64, signed_hash)``: the base64 DER signature
        over the string's UTF-8 bytes, and the string itself, as the
        ``signature`` and ``signed_hash`` the submission carries. Anything
        not of that form is refused, so a malformed hash is never signed.
        """
        if not isinstance(signed_hash, str) or not _RESULTS_HASH.fullmatch(signed_hash):
            raise ValueError(
                f"refusing to sign {signed_hash!r}: a results hash is 'sha256:' "
                "followed by 64 lowercase hex digits."
            )
        signature_der = self._key.sign(signed_hash.encode("utf-8"), ec.ECDSA(hashes.SHA256()))
        return base64.b64encode(signature_der).decode("ascii"), signed_hash


class WorkspacePQSigner:
    """The workspace key's ML-DSA-87 (FIPS 204) companion.

    Where the workspace registered a post-quantum public key beside its
    ECDSA key, the platform accepts a run signed with the workspace key only
    when it also carries an ML-DSA-87 signature by that companion over the
    same message, so a break of ECDSA alone forges nothing the workspace
    signs. Loaded from an unencrypted PKCS#8 PEM (``openssl genpkey
    -algorithm ML-DSA-87``)."""

    ALGORITHM = "ML-DSA-87"

    def __init__(self, key_path: str | Path) -> None:
        from cryptography.hazmat.primitives.asymmetric import mldsa

        path = Path(key_path)
        try:
            data = path.read_bytes()
        except OSError as e:
            raise ValueError(f"Cannot read workspace post-quantum key at {path}: {e}") from e
        try:
            key = serialization.load_pem_private_key(data, password=None)
        except Exception as e:
            raise ValueError(
                f"Workspace post-quantum key at {path} is not a valid unencrypted "
                f"PEM private key: {e}") from e
        if not isinstance(key, mldsa.MLDSA87PrivateKey):
            raise ValueError(
                f"Workspace post-quantum key at {path} is not an ML-DSA-87 private key "
                f"(got {type(key).__name__}).")
        self._key = key
        #: Hex SHA-256 of the raw public key: the name the platform and an
        #: auditor know the companion by.
        self.fingerprint = hashlib.sha256(key.public_key().public_bytes_raw()).hexdigest()
        self.public_key_b64 = base64.b64encode(key.public_key().public_bytes_raw()).decode("ascii")

    def sign(self, message: bytes) -> str:
        """Base64 of the ML-DSA-87 signature of ``message``: the results-hash
        string's bytes for a workspace signature, the DSSE PAE for a customer
        bundle (each exactly what the ECDSA signature beside it covers)."""
        return base64.b64encode(self._key.sign(message)).decode("ascii")

    def fields(self, message: bytes) -> dict[str, str]:
        """The submission's post-quantum fields for ``message``."""
        return {"pq_algorithm": self.ALGORITHM, "pq_signature": self.sign(message),
                "pq_key_fingerprint": self.fingerprint}


#: The prefix naming an AWS KMS key where a companion key path is expected:
#: ``awskms:<key ARN>``.
KMS_PREFIX = "awskms:"


class KMSWorkspacePQSigner(WorkspacePQSigner):
    """The workspace's ML-DSA-87 companion held in AWS KMS, so the private
    key never leaves KMS and CI holds no key material.

    The public key is read once (``kms:GetPublicKey``) and the key checked
    (``kms:DescribeKey``: SIGN_VERIFY, ML_DSA_87, Enabled). Each signature is
    ``kms:Sign`` with ``MessageType="EXTERNAL_MU"`` over ``mu``, the 64-byte
    representative FIPS 204 computes from the public key and the whole
    message: a standard ML-DSA-87 signature over the message, with no cap on
    the message's size (``RAW`` is capped at 4,096 bytes, which a DSSE PAE
    can pass). Credentials come from boto3's default chain, so in GitHub
    Actions an OIDC-assumed role (``aws-actions/configure-aws-credentials``)
    is all a job needs. The IAM policy needs only ``kms:Sign``,
    ``kms:GetPublicKey`` and ``kms:DescribeKey`` on the key."""

    MAX_ATTEMPTS = 3
    BASE_DELAY_SECONDS = 0.5

    def __init__(self, key_arn: str, *, kms_client: Any = None) -> None:  # noqa: D107
        from cryptography.hazmat.primitives.asymmetric import mldsa

        if not key_arn:
            raise ValueError("an AWS KMS companion key needs a key ARN (awskms:<ARN>)")
        if kms_client is None:
            try:
                import boto3
            except ImportError as e:
                raise ValueError(
                    "signing with an AWS KMS key needs boto3: install "
                    "mipiti-verify[aws]") from e
            region = _region_from_arn(key_arn)
            kms_client = boto3.client("kms", region_name=region) if region else boto3.client("kms")
        self._key_arn = key_arn
        self._kms = kms_client
        try:
            public = serialization.load_der_public_key(
                self._kms.get_public_key(KeyId=key_arn)["PublicKey"])
        except Exception as e:
            raise ValueError(f"cannot read the public key of KMS key {key_arn!r}: {e}") from e
        if not isinstance(public, mldsa.MLDSA87PublicKey):
            raise ValueError(f"KMS key {key_arn!r} is not an ML-DSA-87 key "
                             f"(got {type(public).__name__}).")
        meta = self._kms.describe_key(KeyId=key_arn)["KeyMetadata"]
        for field, want in (("KeyUsage", "SIGN_VERIFY"), ("KeySpec", "ML_DSA_87"),
                            ("KeyState", "Enabled")):
            if meta.get(field) != want:
                raise ValueError(f"KMS key {key_arn!r} has {field}={meta.get(field)!r}, "
                                 f"expected {want}.")
        self._public = public
        raw = public.public_bytes_raw()
        self.fingerprint = hashlib.sha256(raw).hexdigest()
        self.public_key_b64 = base64.b64encode(raw).decode("ascii")

    def _mu(self, message: bytes) -> bytes:
        from cryptography.hazmat.primitives.asymmetric import mldsa

        hasher = mldsa.MLDSAMuHasher(self._public, None)
        hasher.update(message)
        return hasher.finalize()

    def sign(self, message: bytes) -> str:
        """Base64 of the ML-DSA-87 signature of ``message``, made in KMS over
        its ``mu``; retried a bounded number of times, then raised."""
        import time

        mu = self._mu(message)
        last: Exception | None = None
        for attempt in range(1, self.MAX_ATTEMPTS + 1):
            try:
                signature = self._kms.sign(KeyId=self._key_arn, Message=mu,
                                           MessageType="EXTERNAL_MU",
                                           SigningAlgorithm="ML_DSA_SHAKE_256")["Signature"]
                return base64.b64encode(signature).decode("ascii")
            except Exception as e:  # botocore ClientError, network
                last = e
                if attempt < self.MAX_ATTEMPTS:
                    time.sleep(self.BASE_DELAY_SECONDS * (2 ** (attempt - 1)))
        raise ValueError(f"kms:Sign failed for {self._key_arn!r} after "
                         f"{self.MAX_ATTEMPTS} attempts: {last}") from last


def _region_from_arn(arn: str) -> str:
    """The region of a KMS key ARN (``arn:aws:kms:<region>:...``), or ``""``
    for a bare key id or alias, which boto3's configured region then serves."""
    parts = arn.split(":")
    return parts[3] if len(parts) > 3 and parts[0] == "arn" else ""


def load_pq_signer(spec: str) -> WorkspacePQSigner:
    """The companion signer ``spec`` names: ``awskms:<key ARN>`` for a key
    held in AWS KMS, else the path of an ML-DSA-87 PEM private key."""
    if spec.startswith(KMS_PREFIX):
        return KMSWorkspacePQSigner(spec[len(KMS_PREFIX):])
    return WorkspacePQSigner(spec)
