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
