"""Workspace-ECDSA fallback signer for mipiti-verify, and its ML-DSA-87
companion.

When OIDC isn't available (Jenkins, Buildkite, self-managed GitLab without
ID tokens, air-gapped CI), customers can register an ECDSA P-256 public
key on their Mipiti workspace and keep the private half local. This module
signs each submission with that key, so the submission carries an
attestation the platform verifies against the registered public key, and an
auditor verifies again from the audit envelope, with no Sigstore or OIDC
dependency.

What is signed is the statement every signing method signs
(:mod:`.customer_dsse_signer`): the model, the tier, the pipeline, the
assertions and the result rows. A signature over the rows alone would hold
for any model they were presented for.

The private key is loaded once per signer, from a PEM file or from the PEM
text itself (:mod:`.key_material`).
"""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from .key_material import read_private_key_pem


def canonical_results_text(results: list[dict[str, Any]]) -> str:
    """The canonical JSON of the result rows as submitted: keys sorted, no
    whitespace, non-ASCII escaped. The platform rebuilds the same text from
    the rows it receives (the fields each row carried, nothing else)."""
    return json.dumps(results, separators=(",", ":"), sort_keys=True)


def results_hash(results: list[dict[str, Any]]) -> str:
    """``sha256:<hex>`` of :func:`canonical_results_text`: the string the
    post-quantum companion signs beside a keyless run's bundle."""
    digest = hashlib.sha256(canonical_results_text(results).encode("utf-8")).hexdigest()
    return f"sha256:{digest}"


class WorkspaceKeySigner:
    """ECDSA P-256 signer of runs, by the workspace's registered key.

    Construction loads the PEM private key once. Loading errors raise
    ``ValueError`` with a message suitable for surfacing to the CLI.
    """

    def __init__(self, key_path: str | Path) -> None:
        data, where = read_private_key_pem(key_path, "Workspace signing key")

        try:
            key = serialization.load_pem_private_key(data, password=None)
        except Exception as e:
            raise ValueError(
                f"{where} is not a valid unencrypted PEM private key: {e}"
            ) from e

        if not isinstance(key, ec.EllipticCurvePrivateKey):
            raise ValueError(
                f"{where} is not an EC private key "
                f"(got {type(key).__name__}). The Mipiti platform expects ECDSA P-256."
            )

        if not isinstance(key.curve, ec.SECP256R1):
            raise ValueError(
                f"{where} uses curve "
                f"{key.curve.name!r}; the Mipiti platform expects P-256 (secp256r1)."
            )

        self._key = key

    def sign_originals(self, predicate: dict[str, Any], pq_signer: Any = None) -> str:
        """The inner signature of a run's originals, by this key."""
        from .customer_dsse_signer import sign_originals_statement

        return sign_originals_statement(predicate, self._key, pq_signer)

    def sign_run(self, pq_signer: Any = None, **run: Any) -> str:
        """A run's statement signed by this key, as a ``customer-dsse``
        bundle (:func:`.customer_dsse_signer.sign_run`)."""
        from .customer_dsse_signer import sign_run

        return sign_run(self._key, pq_signer, **run)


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

        data, where = read_private_key_pem(key_path, "Workspace post-quantum key")
        try:
            key = serialization.load_pem_private_key(data, password=None)
        except Exception as e:
            raise ValueError(
                f"{where} is not a valid unencrypted PEM private key: {e}") from e
        if not isinstance(key, mldsa.MLDSA87PrivateKey):
            raise ValueError(
                f"{where} is not an ML-DSA-87 private key "
                f"(got {type(key).__name__}).")
        self._key = key
        #: Hex SHA-256 of the raw public key: the name the platform and an
        #: auditor know the companion by.
        self.fingerprint = hashlib.sha256(key.public_key().public_bytes_raw()).hexdigest()
        self.public_key_b64 = base64.b64encode(key.public_key().public_bytes_raw()).decode("ascii")

    def sign(self, message: bytes) -> str:
        """Base64 of the ML-DSA-87 signature of ``message``: the DSSE PAE of
        a run the workspace's key signed (what the ECDSA signature beside it
        covers), the results-hash string's bytes for a keyless one."""
        return base64.b64encode(self._key.sign(message)).decode("ascii")

    def fields(self, message: bytes) -> dict[str, str]:
        """The submission's post-quantum fields for ``message``."""
        return {"pq_algorithm": self.ALGORITHM, "pq_signature": self.sign(message),
                "pq_key_fingerprint": self.fingerprint}


def load_pq_signer(spec: str) -> Any:
    """The companion signer ``spec`` names: a key held in a key service
    (``awskms:``, ``gcpkms:``, ``vault-transit:``; :mod:`.pq_key_services`),
    else an ML-DSA-87 PEM private key, its text or its file's path
    (:mod:`.key_material`)."""
    from .pq_key_services import remote_signer

    return remote_signer(spec) or WorkspacePQSigner(spec)
