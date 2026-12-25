"""Sigstore keyless signing for mipiti-verify.

Converts a short-lived OIDC identity token into a long-lived, auditor-verifiable
Sigstore bundle carrying a DSSE (Dead Simple Signing Envelope) attestation:

1. Present the OIDC token to Fulcio -> short-lived X.509 signing certificate
2. Build an in-toto Statement with the full verification context as predicate
3. Sign the Statement (via DSSE) with an ephemeral keypair; discard the key
4. Submit the signed entry to Rekor (transparency log) -> inclusion proof
5. Package the certificate, signature, envelope, and inclusion proof as a
   Sigstore bundle

The bundle is self-contained: the envelope carries the assertion + verdict
payload directly, so an auditor can extract the attestation and verify both
its signature and its semantic content from the bundle alone — no need to
co-locate the verdict data in a separate artefact. The raw OIDC token never
leaves the CI runner.
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import json
from pathlib import Path
from typing import Any

from sigstore.dsse import StatementBuilder, Subject
from sigstore.models import ClientTrustConfig
from sigstore.oidc import IdentityToken
from sigstore.sign import SigningContext

# Predicate encoding tag. When set, the bulky `assertions` and
# `results` arrays are moved into `compressed_payload` (gzip + base64
# of canonical JSON `{assertions, results}`).
_COMPRESSION_GZIP_BASE64 = "gzip+base64"


# In-toto predicate type for a Mipiti verification run. Versioned; changes
# to the predicate schema MUST bump the version so verifiers can distinguish
# shapes safely.
PREDICATE_TYPE = "https://mipiti.io/attestations/v1/verification-run"


def _content_hash_to_bytes(content_hash: str) -> bytes:
    """Normalise a `sha256:<hex>` content hash into raw digest bytes."""
    prefix = "sha256:"
    if content_hash.startswith(prefix):
        hex_part = content_hash[len(prefix):]
    else:
        hex_part = content_hash
    return bytes.fromhex(hex_part)


def _load_trust_config(
    tuf_url: str | None,
    trust_config_path: str | None,
) -> ClientTrustConfig:
    """Resolve the Sigstore trust config from (in priority order):

    1. `trust_config_path`: a pre-downloaded ClientTrustConfig JSON file.
       Lets air-gapped CI ship a trust snapshot obtained out-of-band, with
       zero network dependency on Sigstore hosts at signing time.
    2. `tuf_url`: a TUF-served Sigstore instance (public or private).
       Still requires outbound to the configured host.
    3. Default (neither supplied): the public Sigstore production instance
       at `tuf-repo-cdn.sigstore.dev`.
    """
    if trust_config_path:
        data = Path(trust_config_path).read_text(encoding="utf-8")
        return ClientTrustConfig.from_json(data)
    if tuf_url:
        return ClientTrustConfig.from_tuf(tuf_url, offline=False)
    return ClientTrustConfig.production()


def sign_verification_statement(
    identity_token: str,
    *,
    model_id: str,
    tier: int,
    content_hash: str,
    pipeline: dict[str, Any],
    assertions: list[dict[str, Any]],
    results: list[dict[str, Any]],
    tuf_url: str | None = None,
    trust_config_path: str | None = None,
) -> str:
    """Sign a Mipiti verification run as an in-toto DSSE attestation.

    Produces a Sigstore bundle whose DSSE envelope carries the full
    attestation payload (assertions + verdicts + pipeline metadata),
    not just a commitment to the content hash. Auditors can extract
    and verify the payload directly from the bundle.

    Args:
        identity_token: Raw OIDC JWT from the CI runner (GitHub Actions
            `ACTIONS_ID_TOKEN_REQUEST_URL`, or GitLab `id_tokens` /
            `CI_JOB_JWT_V2`).
        model_id: ID of the Mipiti threat model under verification.
        tier: 1 (mechanical) or 2 (semantic / adversarial LLM).
        content_hash: `sha256:<hex>` digest of the canonical assertions +
            verdicts JSON. Becomes the Subject digest on the Statement.
        pipeline: CI pipeline metadata (provider, commit_sha, ref, run_id,
            run_url) — carried in the predicate for auditor context.
        assertions: Full assertion definitions that were verified (id,
            type, params, description, control/assumption ids).
        results: Per-assertion tier verdicts (assertion_id, tier, result,
            details, reasoning, reviewer).
        tuf_url: Optional custom TUF root URL (private Sigstore instance).
        trust_config_path: Optional path to a pre-downloaded Sigstore
            ClientTrustConfig JSON file; used in preference to `tuf_url`
            for fully air-gapped CI (no outbound to any TUF host).

    Returns:
        JSON-serialised Sigstore bundle (bundle_v0.3). The DSSE envelope
        inside the bundle carries an in-toto Statement whose predicate is
        the full verification payload, not just an opaque hash.

    Raises:
        ValueError if `identity_token` is empty, `tier` is not 1 or 2, or
            `content_hash` is not a parseable sha256 digest.

    Network:
        Contacts Fulcio (cert issuance) and Rekor (transparency log entry).
        The OIDC token is sent only to Fulcio, never to Mipiti's backend.
    """
    if not identity_token:
        raise ValueError("identity_token is required")
    if tier not in (1, 2):
        raise ValueError(f"tier must be 1 or 2, got {tier!r}")

    digest_bytes = _content_hash_to_bytes(content_hash)
    if len(digest_bytes) != hashlib.sha256().digest_size:
        raise ValueError(
            f"content_hash is not a sha256 digest: got {len(digest_bytes)} bytes"
        )

    hex_digest = digest_bytes.hex()

    # Move the bulky arrays into compressed_payload (gzip + base64 of
    # canonical JSON of {assertions, results}).
    inner = json.dumps(
        {"assertions": assertions, "results": results},
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    compressed_payload = base64.b64encode(gzip.compress(inner)).decode("ascii")

    statement = (
        StatementBuilder()
        .subjects(
            [
                Subject(
                    name=f"mipiti:verification:tier{tier}:{model_id}",
                    digest={"sha256": hex_digest},
                )
            ]
        )
        .predicate_type(PREDICATE_TYPE)
        .predicate(
            {
                "model_id": model_id,
                "tier": tier,
                "content_hash": content_hash,
                "pipeline": pipeline,
                "encoding": _COMPRESSION_GZIP_BASE64,
                "compressed_payload": compressed_payload,
            }
        )
        .build()
    )

    trust_config = _load_trust_config(tuf_url, trust_config_path)
    signing_context = SigningContext.from_trust_config(trust_config)
    identity = IdentityToken(identity_token)

    with signing_context.signer(identity) as signer:
        bundle = signer.sign_dsse(statement)

    return bundle.to_json()


# In-toto predicate type for a report of the code a model has not seen.
SEEN_PREDICATE_TYPE = "https://mipiti.io/attestations/v1/seen-report"


def seen_content_hash(body: dict[str, Any]) -> str:
    """``sha256:<hex>`` of a report's canonical JSON, its signature fields
    left out."""
    unsigned = {k: v for k, v in body.items() if k not in ("sigstore_bundle", "content_hash")}
    raw = json.dumps(unsigned, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def sign_seen_report(
    identity_token: str,
    *,
    model_id: str,
    body: dict[str, Any],
    tuf_url: str | None = None,
    trust_config_path: str | None = None,
) -> tuple[str, str]:
    """Sign a seen report as an in-toto DSSE attestation: ``(bundle JSON,
    content hash)``. The Fulcio certificate binds the signature to the
    repository and commit the CI identity names, which is what lets the
    platform take a clean report as a baseline. The report itself carries
    keyed tokens and counts only."""
    return _sign_report(identity_token, f"mipiti:seen:{model_id}", SEEN_PREDICATE_TYPE, body,
                        {"model_id": model_id, "commit": body.get("commit", ""),
                         "repo": body.get("repo", "")},
                        tuf_url=tuf_url, trust_config_path=trust_config_path)


# In-toto predicate type for a report of what stands at the cited code.
CITED_SPAN_PREDICATE_TYPE = "https://mipiti.io/attestations/v1/cited-span-report"


def sign_cited_span_report(
    identity_token: str,
    *,
    body: dict[str, Any],
    tuf_url: str | None = None,
    trust_config_path: str | None = None,
) -> tuple[str, str]:
    """Sign a report of the cited code as an in-toto DSSE attestation:
    ``(bundle JSON, content hash)``. The hash covers the model, the commit,
    the default branch and every status, and the Fulcio certificate says which
    repository, branch and commit the run was on: only such a run's word
    withdraws a decision or restores one. The report carries references and
    statuses, never a path or code."""
    return _sign_report(
        identity_token, f"mipiti:cited-spans:{body['model_id']}", CITED_SPAN_PREDICATE_TYPE,
        body, {k: body.get(k, "") for k in ("model_id", "commit", "default_branch")},
        tuf_url=tuf_url, trust_config_path=trust_config_path)


def sign_originals_statement(
    identity_token: str,
    *,
    predicate: dict[str, Any],
    tuf_url: str | None = None,
    trust_config_path: str | None = None,
) -> str:
    """The inner signature of a run's originals (:mod:`.originals`), by the
    CI identity that signs the run's results. The transparency log publishes
    a hash of the statement, which names each text by a salted hash alone."""
    from .originals import PREDICATE_TYPE as ORIGINALS, predicate_hash

    return _sign(identity_token, f"mipiti:originals:{predicate['model_id']}",
                 predicate_hash(predicate), ORIGINALS, predicate,
                 tuf_url=tuf_url, trust_config_path=trust_config_path)


def _sign_report(identity_token: str, subject: str, predicate_type: str, body: dict[str, Any],
                 named: dict[str, Any], *, tuf_url: str | None,
                 trust_config_path: str | None) -> tuple[str, str]:
    content_hash = seen_content_hash(body)
    return _sign(identity_token, subject, content_hash, predicate_type,
                 {**named, "content_hash": content_hash}, tuf_url=tuf_url,
                 trust_config_path=trust_config_path), content_hash


def _sign(identity_token: str, subject: str, content_hash: str, predicate_type: str,
          predicate: dict[str, Any], *, tuf_url: str | None,
          trust_config_path: str | None) -> str:
    if not identity_token:
        raise ValueError("identity_token is required")
    statement = (
        StatementBuilder()
        .subjects([Subject(name=subject, digest={"sha256": content_hash.split(":", 1)[1]})])
        .predicate_type(predicate_type)
        .predicate(predicate)
        .build()
    )
    trust_config = _load_trust_config(tuf_url, trust_config_path)
    signing_context = SigningContext.from_trust_config(trust_config)
    with signing_context.signer(IdentityToken(identity_token)) as signer:
        bundle = signer.sign_dsse(statement)
    return bundle.to_json()
