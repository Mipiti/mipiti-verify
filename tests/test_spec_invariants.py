"""BFS implementation check against the TLA+ spec at formal/audit.tla.

For every (Package, Pins) tuple drawn from the same finite state space
as the TLA+ model, this test:

    1. Computes the spec verdict via `audit_spec()` — a Python mirror
       of the TLA+ `Audit` operator.
    2. Materialises the abstract package as a JSON file (minting real
       Sigstore bundles via Fulcio + Rekor when CI OIDC is available;
       skipping bundle-present rows otherwise) and runs the actual
       `mipiti-verify audit` command.
    3. Classifies the CLI output into a Verdict label.
    4. Asserts the implementation's verdict agrees with the spec, and
       independently asserts each security invariant I1–I7 on the
       implementation's output.

The BFS is the regression gate: any change to `cli.py` that breaks
an invariant fails that invariant's test with every violating abstract
(pkg, pins) tuple collected as (pkg, pins, expected, got), the first ten
quoted — the same kind of counterexample TLC would emit. The space is
enumerated once per session, in-process, and each invariant is one test
function over the collected rows (a parametrised layout spent most of
its time in per-case overhead).

CI Fulcio integration:
    The test detects whether the CI runner has OIDC token access
    (GitHub Actions with `id-token: write` permission, exposed via
    ACTIONS_ID_TOKEN_REQUEST_URL + _TOKEN env vars) and uses
    `sigstore.sign.SigningContext` to mint a real Fulcio-signed bundle
    once per session. Bundle-present rows of the BFS use this real
    bundle, parameterised over (results_hash binding, auditor pin
    SAN/issuer combos). Locally — or in any CI run without OIDC
    permission — bundle-present rows skip and only no-bundle rows
    execute.

State space: 5 SANs × 3 issuers × 3 fingerprints × 2 model-id pins × 2
commit pins, over every package shape (bundle rows included, skipped
inside the sweep without OIDC and counted in every assertion message).
About 9,000 executed rows locally in roughly a minute; more in CI with
the Fulcio mint amortised across rows.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
from typing import Any

import pytest
from click.testing import CliRunner
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from mipiti_verify.cli import main


# --- Finite domains (mirror audit.cfg) ---------------------------------

# CI SAN URIs — two github.com SANs (registry-resolvable to GitHub
# Actions issuer) and one self-hosted SAN (no registry entry).
SAN_GH_A = "https://github.com/a/r/.github/workflows/v.yml@refs/heads/main"
SAN_GH_B = "https://github.com/b/r/.github/workflows/v.yml@refs/heads/main"
SAN_SELF = "https://gitlab.example.com/g/p//.gitlab-ci.yml@main"

ISS_GH = "https://token.actions.githubusercontent.com"
ISS_SELF = "https://gitlab.example.com"

# Model and commit identifiers for I12 / I13 coverage. C1 is the commit the
# job's certificate names, so a bundle minted here can say it truthfully.
M1 = "model-bfs-1"
M2 = "model-bfs-2"
C1 = os.environ.get("GITHUB_SHA") or "commit-sha-1"
C2 = "commit-sha-2"

NONE = None
ABSENT = "ABSENT"

# Two ECDSA keypairs deterministically derived from constant scalars.
# Used to back the BFS's notion of "fingerprint A" and "fingerprint
# B" — concrete values both the spec and the implementation can
# verify signatures against.
#
# Deterministic derivation (rather than ec.generate_private_key()) is
# load-bearing under pytest-xdist: every xdist worker process imports
# this module independently, so per-worker fresh keys would embed
# different fingerprints into the parametrize IDs of PACKAGES — and
# xdist requires every worker to collect the *same* test IDs. Using
# a fixed scalar produces the same key every time without any private
# key material in source.
#
# The scalars are arbitrary — chosen as the SHA-256 hash of a known
# label, mod the P-256 curve order. Same approach as RFC 6979's
# deterministic ECDSA, just for keypair derivation rather than nonce
# derivation. The keys are throwaway test fixtures.
_P256_ORDER = (
    0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
)


def _derive_key(label: bytes) -> ec.EllipticCurvePrivateKey:
    scalar = int.from_bytes(hashlib.sha256(label).digest(), "big")
    # Map into the valid range [1, n-1]. The hash is uniform-random
    # over a 256-bit space; mod-(n-1) plus 1 gets us a valid scalar.
    scalar = (scalar % (_P256_ORDER - 1)) + 1
    return ec.derive_private_key(scalar, ec.SECP256R1())


def _fp(key: ec.EllipticCurvePrivateKey) -> str:
    der = key.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(der).hexdigest()


KEY_A = _derive_key(b"mipiti-test-spec-invariants-key-a")
KEY_B = _derive_key(b"mipiti-test-spec-invariants-key-b")
FP_A = _fp(KEY_A)
FP_B = _fp(KEY_B)


# --- Customer-keyed offline DSSE bundle (no network) -------------------


# Memoize deterministic customer-DSSE bundles: identical logical inputs
# (signing/embed key identity + content_hash + predicate fields) yield a
# behaviorally identical *valid* bundle, so build + ECDSA-sign ONCE
# instead of per BFS cell (this was ~476s of CI). Pure speedup — the
# real verifier re-verifies every returned bundle, and nothing the
# spec/impl checks depends on signature byte values.
_CUSTOMER_DSSE_BUNDLE_CACHE: dict = {}


def _build_customer_dsse_bundle(
    *,
    content_hash: str,
    signing_key: ec.EllipticCurvePrivateKey,
    embed_key: ec.EllipticCurvePrivateKey | None = None,
    model_id: str = M1,
    commit_sha: str = C1,
    results: tuple = (),
) -> str:
    """Build a real ``customer-dsse`` bundle, fully offline.

    Reuses the production signer's Statement/PAE construction so the
    bundle is byte-identical to what the CLI's `--customer-key` sign
    path emits and what `verify_customer_dsse_bundle` consumes. The
    auditor verifies it offline against the fingerprint pinned via
    `--expected-customer-key`.

    `signing_key` produces the DSSE signature. `embed_key` (defaults to
    `signing_key`) is the PEM embedded in the bundle — pointing it at a
    different key models a swapped/forged customer key that fails the
    fingerprint-pin / signature step.
    """
    if embed_key is None:
        embed_key = signing_key
    _ck = (content_hash, id(signing_key), id(embed_key), model_id, commit_sha,
           json.dumps(results))
    _hit = _CUSTOMER_DSSE_BUNDLE_CACHE.get(_ck)
    if _hit is not None:
        return _hit

    from mipiti_verify.customer_dsse_signer import (
        BUNDLE_KIND,
        PAYLOAD_TYPE,
        build_statement_bytes,
        compute_pae,
    )
    payload = build_statement_bytes(
        model_id=model_id,
        tier=1,
        content_hash=content_hash,
        pipeline={"provider": "spec-invariants-bfs", "commit_sha": commit_sha},
        assertions=[],
        results=list(results),
    )
    pae = compute_pae(payload)
    sig = signing_key.sign(pae, ec.ECDSA(hashes.SHA256()))
    bundle = {
        "v": 1,
        "kind": BUNDLE_KIND,
        "payloadType": PAYLOAD_TYPE,
        "payload": base64.b64encode(payload).decode("ascii"),
        "signature": base64.b64encode(sig).decode("ascii"),
        "public_key_pem": embed_key.public_key()
        .public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode("ascii"),
    }
    _out = json.dumps(bundle)
    _CUSTOMER_DSSE_BUNDLE_CACHE[_ck] = _out
    return _out


# --- Real Fulcio minting (CI only) -------------------------------------


def _have_oidc() -> bool:
    """True when the runner has a workflow OIDC token (CI with
    `id-token: write` permission). Forks don't get OIDC, so fork-PR
    runs return False and the bundle-present rows safely skip."""
    return bool(
        os.environ.get("ACTIONS_ID_TOKEN_REQUEST_URL")
        and os.environ.get("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
    )


def _fetch_github_oidc_token() -> str:
    """Fetch a workflow-scoped OIDC token from GitHub Actions for the
    `sigstore` audience. Same contract Fulcio expects."""
    import urllib.parse
    import urllib.request

    url = os.environ["ACTIONS_ID_TOKEN_REQUEST_URL"]
    tok = os.environ["ACTIONS_ID_TOKEN_REQUEST_TOKEN"]
    sep = "&" if "?" in url else "?"
    full = f"{url}{sep}audience=sigstore"
    req = urllib.request.Request(full, headers={"Authorization": f"Bearer {tok}"})
    with urllib.request.urlopen(req, timeout=10) as resp:
        body = json.loads(resp.read().decode("utf-8"))
    return body["value"]


def _mint_real_bundle(content_hash_str: str, oidc_token: str,
                       model_id: str = M1, commit_sha: str = C1):
    """Mint a real Sigstore bundle that binds to `content_hash_str`,
    with a DSSE predicate carrying the supplied `model_id` and
    `commit_sha`. The BFS uses these predicate fields to exercise
    I12 (model_id pin) and I13 (commit_sha pin) against real
    cryptography in CI.

    Returns (bundle_json: str, san: str, issuer: str).
    """
    from sigstore.dsse import StatementBuilder, Subject
    from sigstore.models import ClientTrustConfig
    from sigstore.oidc import IdentityToken
    from sigstore.sign import SigningContext

    # Subject digest = sha256 of the input bytes verify_artifact gets.
    subject_digest = hashlib.sha256(content_hash_str.encode("utf-8")).hexdigest()
    statement = (
        StatementBuilder()
        .subjects([Subject(name=f"mipiti-bfs:{content_hash_str}",
                           digest={"sha256": subject_digest})])
        .predicate_type("https://mipiti.io/attestations/v1/bfs-spec-test")
        .predicate({
            "purpose": "spec invariants BFS",
            "model_id": model_id,
            "pipeline": {"commit_sha": commit_sha},
        })
        .build()
    )
    trust_config = ClientTrustConfig.production()
    signing_context = SigningContext.from_trust_config(trust_config)
    identity = IdentityToken(oidc_token)
    with signing_context.signer(identity) as signer:
        bundle = signer.sign_dsse(statement)
    bundle_json = bundle.to_json()
    # Read SAN + issuer back out of the cert so the BFS uses ground
    # truth (whatever Fulcio actually issued for this workflow).
    cert = bundle.signing_certificate
    san_uri = None
    for ext in cert.extensions:
        # SAN extension OID 2.5.29.17.
        if ext.oid.dotted_string == "2.5.29.17":
            for name in ext.value:
                # Pull the URI variant (Fulcio puts the workflow ref
                # in a UniformResourceIdentifier name).
                if hasattr(name, "value") and isinstance(name.value, str):
                    if name.value.startswith("https://"):
                        san_uri = name.value
                        break
    issuer = "https://token.actions.githubusercontent.com"  # GitHub Actions OIDC
    if san_uri is None:
        raise RuntimeError("could not extract SAN URI from minted Fulcio cert")
    return bundle_json, san_uri, issuer


# Computed canonical hashes for the BFS materialiser. h1 matches the
# canonical hash of an empty results list (so a bundle bound to h1
# verifies against an empty-results package); h2 is divergent.
_CANONICAL_H1 = (
    "sha256:" + hashlib.sha256(
        json.dumps([], sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
)
_CANONICAL_H2 = "sha256:" + hashlib.sha256(b"divergent").hexdigest()


# Cache the minted bundles + real SAN once per session. Bundles are
# keyed by (bound_hash_label, model_id, commit_sha) so the BFS can
# pick a distinct bundle for each abstract (predicate_model_id,
# predicate_commit_sha) combination it enumerates. Filled lazily;
# None if OIDC isn't available.
_REAL_BUNDLES: dict[tuple[str, str, str], str] = {}
_REAL_SAN: str | None = None
_REAL_BUNDLES_INITIALISED: bool = False

# The production Sigstore trust root, fetched once and handed to every
# audit row as a pinned ``--sigstore-trust-config`` file. Without it each
# bundle-present row refreshes the TUF repository over the network before
# verifying; the verdict logic under test is the same either way, since
# the pinned path is the CLI's own offline mode over the same root.
_TRUST_CONFIG_PATH: str | None = None


def _trust_config_args() -> list[str]:
    """``--sigstore-trust-config <file>`` for the production root, written
    on first use; empty when the root cannot be fetched (no bundle row
    runs then either)."""
    global _TRUST_CONFIG_PATH
    if _TRUST_CONFIG_PATH is None:
        try:
            import tempfile

            from sigstore.models import ClientTrustConfig

            raw = ClientTrustConfig.production()._inner.model_dump_json(by_alias=True)
            fd, path = tempfile.mkstemp(prefix="sigstore-trust-", suffix=".json")
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(raw)
            _TRUST_CONFIG_PATH = path
        except Exception:
            _TRUST_CONFIG_PATH = ""
    return ["--sigstore-trust-config", _TRUST_CONFIG_PATH] if _TRUST_CONFIG_PATH else []

# Predicate combinations the BFS exercises. Kept small to bound the
# Fulcio mint cost in CI (~2s × |bound_hash_labels| × |combos|
# = 2 × 2 × 3 = 12 s of session setup). A statement of commit C2 is one the
# certificate does not name: the bundle is refused whatever is pinned (V15).
_BFS_PREDICATE_COMBOS = [
    (M1, C1),
    (M2, C1),
    (M1, C2),
]


def _ensure_real_bundles() -> bool:
    """Lazily mint bundles for the BFS's bound_hash × predicate
    cross-product the first time they're needed. Returns True if
    real bundles are available, False otherwise. Idempotent.
    """
    global _REAL_SAN, _REAL_BUNDLES_INITIALISED
    if _REAL_BUNDLES_INITIALISED:
        return _REAL_SAN is not None
    _REAL_BUNDLES_INITIALISED = True
    if not _have_oidc():
        return False
    try:
        token = _fetch_github_oidc_token()
        sans_seen: set[str] = set()
        for bound_label, content_hash in [("h1", _CANONICAL_H1),
                                           ("h2", _CANONICAL_H2)]:
            for mid, csha in _BFS_PREDICATE_COMBOS:
                b_json, san, _ = _mint_real_bundle(
                    content_hash, token, model_id=mid, commit_sha=csha
                )
                _REAL_BUNDLES[(bound_label, mid, csha)] = b_json
                sans_seen.add(san)
    except Exception:
        return False
    if len(sans_seen) != 1:
        # Workflow SAN should be stable across mints; if not, abort.
        return False
    _REAL_SAN = next(iter(sans_seen))
    return True


# --- Spec mirror -------------------------------------------------------


def _resolve_issuer(pins: dict) -> str | None:
    """Mirror of TLA+ ResolveIssuer.

    Explicit pin > SAN-prefix registry > NONE. Bundle's own claim is
    NEVER consulted to derive the expected issuer.
    """
    if pins["issuer_explicit"] is not None:
        return pins["issuer_explicit"]
    san = pins["san"]
    if san is None:
        return None
    if san.startswith("https://github.com/"):
        return ISS_GH
    if san.startswith("https://gitlab.com/"):
        return "https://gitlab.com"
    return None


def audit_spec(pkg: dict, pins: dict) -> str:
    """Python mirror of the TLA+ Audit operator.

    Returns one of: VERIFIED, PARTIALLY_VERIFIED, UNVERIFIED, FAILED,
    USAGE_ERROR, MODEL_ONLY. Branch order matches `cli.py` exactly so a
    divergence between this function and the implementation surfaces as
    a parametrised test failure with the offending (pkg, pins) named.

    Scenario-knob extension (gap #249 / #254 / #258 backfill): pkg may
    optionally carry `is_model_only`, `has_orphan_results`, and
    `sufficiency_state` (4-class enum) keys; pins may optionally carry
    `allow_orphan_results`. Default values mirror the cli.py default
    behaviour (no orphan results, not a model-only PDF, sufficiency
    irrelevant). The BFS rows materialised in this file all use the
    defaults; the scenario invariants are verified at the TLA+ level
    (audit_main_orphan_results_*.cfg / audit_main_model_only.cfg /
    audit_main_sufficiency.cfg). This guard keeps the spec mirror
    forward-compatible for any future BFS row that varies a scenario
    knob without forcing the existing rows to declare default fields.
    """
    # Scenario knobs — default to cli.py's nominal "no scenario" state.
    is_model_only = pkg.get("is_model_only", False)
    has_orphan_results = pkg.get("has_orphan_results", False)
    allow_orphan_results = pins.get("allow_orphan_results", False)
    sufficiency_state = pkg.get("sufficiency_state", "SUFF_NA")

    # PDF model-only short-circuit (cli.py line ~2497 / ~2522). Returns
    # BEFORE envelope dispatch, so orphan / sufficiency demotion never
    # apply on this branch.
    if is_model_only:
        pinning_requested = (
            pins["san"] is not None
            or pins["workspace_fp"] is not None
            or pins.get("model_id") is not None
            or pins.get("commit_sha") is not None
        )
        if pinning_requested:
            return "USAGE_ERROR"
        return "MODEL_ONLY"

    envelope_verdict = _audit_spec_envelope(pkg, pins)

    # Orphan demotion (cli.py line ~4055). Fires on positive-class
    # envelope verdict only; never raises a negative verdict.
    if has_orphan_results and envelope_verdict in (
        "VERIFIED", "PARTIALLY_VERIFIED", "UNVERIFIED"
    ):
        envelope_verdict = (
            "PARTIALLY_VERIFIED" if allow_orphan_results else "FAILED"
        )

    # Sufficiency demotion (cli.py line ~4115). Pending / insufficient
    # demote a flat VERIFIED to PARTIALLY_VERIFIED.
    if envelope_verdict == "VERIFIED" and sufficiency_state in (
        "SUFF_INSUFFICIENT", "SUFF_PENDING"
    ):
        envelope_verdict = "PARTIALLY_VERIFIED"

    return envelope_verdict


def _is_customer_dsse(pkg: dict) -> bool:
    """Mirror of audit.tla's IsCustomerDsse."""
    ws_sig = pkg["ws_sig"]
    return ws_sig is not ABSENT and ws_sig.get("key_source") == "customer_dsse"


def _shown(pkg: dict) -> dict:
    """What the package shows of its runs (audit.tla's ``shown``): the latest
    as it was signed and no contributing run, unless the row says otherwise.
    A certificate names the job's own commit alone, so a bundle whose
    statement gives another is one its certificate does not name."""
    bundle = pkg["bundle"]
    named = bundle is ABSENT or bundle.get("predicate_commit_sha", C1) == C1
    return {"as_signed": True, "other": None, "named": named, **pkg.get("shown", {})}


def _shown_fails(pkg: dict, pins: dict) -> bool:
    """Mirror of audit.tla's ShownFails."""
    shown = _shown(pkg)
    other = shown["other"]
    if (pkg["bundle"] is not ABSENT or _is_customer_dsse(pkg)) and not shown["as_signed"]:
        return True
    if pkg["bundle"] is not ABSENT and not shown["named"]:
        return True
    if other is None:
        return False
    if other["kind"] == "rows_only" or not other.get("as_signed", True):
        return True
    if other["kind"] == "keyed":
        return other["signer"] != pins["workspace_fp"]
    # The platform's word alone, taken only where no identity is pinned.
    return pins["san"] is not None or pins["workspace_fp"] is not None


def _audit_spec_envelope(pkg: dict, pins: dict) -> str:
    """The verdict on the package's runs, before the scenario knobs: the
    latest run's own (audit.tla's AuditEnvelope), then what is shown."""
    verdict = _envelope_dispatch(pkg, pins)
    return "FAILED" if verdict != "USAGE_ERROR" and _shown_fails(pkg, pins) else verdict


def _envelope_dispatch(pkg: dict, pins: dict) -> str:
    bundle = pkg["bundle"]
    ws_sig = pkg["ws_sig"]

    # A run signed with the customer's own key, whose statement the
    # materialiser builds for model M1 at commit C1. Its identity gate is
    # the key pin; the SAN pins do not gate it.
    is_customer_dsse = _is_customer_dsse(pkg)
    cd_pred_model_id = M1
    cd_pred_commit_sha = C1

    # I7: --expected-issuer alone is a usage error, whatever else is
    # pinned: an issuer needs a SAN to bind to.
    if pins["issuer_explicit"] is not None and pins["san"] is None:
        return "USAGE_ERROR"

    # I7-extended: predicate pins (model_id / commit_sha) with neither a
    # SAN nor a key pinned are a usage error too. With nothing saying
    # whose signature counts, an attacker signing as themselves can craft
    # any predicate values matching the auditor's pins.
    if (
        (pins.get("model_id") is not None or pins.get("commit_sha") is not None)
        and pins["san"] is None
        and pins["workspace_fp"] is None
    ):
        return "USAGE_ERROR"

    # I1: any bundle-binding pin + no bundle = FAILED. SAN, model_id,
    # commit_sha all live in the bundle's signed material; omitting
    # the bundle bypasses the pin.
    #
    # key_source-aware carve-out for customer_dsse: the dsse_bundle
    # IS the upstream evidence (cli.py line ~2750: a dsse-bearing
    # package is exempt from the no-Sigstore-bundle pin gate), so a
    # SAN / model_id / commit_sha pin + no Sigstore bundle is not
    # pin-bypass-by-omission for that key_source.
    if (
        (pins["san"] is not None
         or pins.get("model_id") is not None
         or pins.get("commit_sha") is not None)
        and bundle is ABSENT
        and not is_customer_dsse
    ):
        return "FAILED"

    # I2: a key pinned, no CI identity beside it, and a run that key did
    # not sign.
    if pins["workspace_fp"] is not None and pins["san"] is None and not is_customer_dsse:
        return "FAILED"

    # V16: a signature over the results alone names no model and no
    # pipeline.
    if ws_sig is not ABSENT and ws_sig.get("key_source") == "workspace":
        return "FAILED"

    # ---- customer_dsse terminal dispatch -------------------------
    # Mirrors audit.tla's KS_CUSTOMER_DSSE terminal dispatch and the
    # CLI's `customer_dsse_handled` branch: identity is gated by the key
    # pin (step 3 of verify_customer_dsse_bundle), as a file or as a
    # fingerprint; --expected-model-id / --expected-commit-sha are
    # cross-checked against the CUSTOMER-signed predicate; the SAN pin
    # does NOT gate this key_source.
    if is_customer_dsse:
        if ws_sig["signing_key_fp"] != pins["workspace_fp"]:
            return "FAILED"
        if (
            pins.get("model_id") is not None
            and cd_pred_model_id != pins["model_id"]
        ):
            return "FAILED"
        if (
            pins.get("commit_sha") is not None
            and cd_pred_commit_sha != pins["commit_sha"]
        ):
            return "FAILED"
        # Canonical-hash mismatch is enforced uniformly for every
        # key_source; apply it here so the customer_dsse fall-through
        # verdict matches the CLI (h2 → FAILED, h1 → VERIFIED).
        if (
            pkg["results_hash"] is not None
            and pkg["results_hash"] != pkg["results_canonical_hash"]
        ):
            return "FAILED"
        return "VERIFIED"

    # Self-hosted SAN with no resolvable issuer = FAILED (the audit
    # cannot enforce policy.Identity without an issuer).
    if (
        pins["san"] is not None
        and bundle is not ABSENT
        and _resolve_issuer(pins) is None
    ):
        return "FAILED"

    # Bundle present + pin: SAN must match.
    if (
        bundle is not ABSENT
        and pins["san"] is not None
        and bundle["san"] != pins["san"]
    ):
        return "FAILED"

    # Bundle present + pin: issuer must match resolved.
    if (
        bundle is not ABSENT
        and pins["san"] is not None
        and _resolve_issuer(pins) is not None
        and bundle["issuer"] != _resolve_issuer(pins)
    ):
        return "FAILED"

    # Bundle present but Sigstore trust chain failed.
    if bundle is not ABSENT and not bundle["valid"]:
        return "FAILED"

    # Bundle present but the envelope's explicit bundle_bind_hash is
    # missing or doesn't equal bundle.bound_hash. Mirrors the cli.py
    # branch that reads bundle_bind_hash off content_integrity and
    # compares directly to the bundle's Subject digest with no
    # canonicalisation. Older envelopes without bundle_bind_hash are
    # not supported by the post-cutover verifier.
    if bundle is not ABSENT and pkg.get("bundle_bind_hash") is None:
        return "FAILED"
    if (
        bundle is not ABSENT
        and pkg.get("bundle_bind_hash") is not None
        and bundle["bound_hash"] != pkg["bundle_bind_hash"]
    ):
        return "FAILED"

    # Bundle present + bundle_bind_signature populated and the
    # verifier could not return VALID. Two failure modes are folded
    # together by the abstract Audit operator (and by this spec
    # mirror): "INVALID" means the signature was checked against a
    # resolved key and ECDSA failed; "KEY_UNRESOLVABLE" means the
    # signature is present but no platform key was resolvable from
    # any tier (envelope public_key_pem, PDF outer-signature key,
    # or auditor-supplied --platform-pubkey). None means absent
    # (permitted); only present-and-non-VALID fails.
    if (
        bundle is not ABSENT
        and pkg.get("bundle_bind_signature") in ("INVALID", "KEY_UNRESOLVABLE")
    ):
        return "FAILED"

    # Bundle present + no results_hash = FAILED unconditionally.
    # Stricter rule: a bundle in the package implies the platform
    # produced a results_hash to go with it; absence is a malformed
    # / tampered shape. Failing regardless of pin (and regardless of
    # whether ws_sig provides fallback verification) prevents the
    # auditor from seeing "VERIFIED — content intact" while a
    # Sigstore bundle in the package was effectively ignored.
    if bundle is not ABSENT and pkg["results_hash"] is None:
        return "FAILED"

    # Bundle ↔ envelope binding is checked above against the
    # explicit `bundle_bind_hash` field. `results_hash` is
    # independently recomputed from verification_run.results and
    # verified against the platform's content-integrity signature
    # downstream; it is not part of the bundle-bind check.

    # Bundle present + model_id pin + predicate.model_id mismatch.
    if (
        bundle is not ABSENT
        and pins.get("model_id") is not None
        and bundle.get("predicate_model_id") != pins["model_id"]
    ):
        return "FAILED"

    # Bundle present + commit_sha pin + predicate.commit_sha mismatch.
    if (
        bundle is not ABSENT
        and pins.get("commit_sha") is not None
        and bundle.get("predicate_commit_sha") != pins["commit_sha"]
    ):
        return "FAILED"

    # Workspace sig: claimed_fp (when present) must match signing_key_fp.
    # Skipped for "sigstore", "customer_dsse", and "unverifiable_orphan".
    # sigstore: bundle is the trust anchor; ws_sig is the issuer's
    # redundant notarization, not a customer claim. customer_dsse: the
    # customer-signed DSSE Statement (verified offline against the
    # out-of-band-pinned fingerprint) is the trust anchor; the envelope
    # ws_sig is not re-evaluated — same trust-anchor class as sigstore.
    # orphan: signing_key_fp is by definition not in the issuer's
    # published key set; the verifier surfaces UNRESOLVED without
    # comparing claimed_fp/signing_key_fp. Mirrors the audit.tla
    # KS_SIGSTORE-class skip set {KS_SIGSTORE, KS_CUSTOMER_DSSE,
    # KS_ORPHAN}.
    ws_key_source = ws_sig.get("key_source", "legacy") if ws_sig is not ABSENT else None
    if (
        ws_sig is not ABSENT
        and ws_key_source not in ("sigstore", "customer_dsse", "unverifiable_orphan")
        and ws_sig["claimed_fp"] is not None
        and ws_sig["claimed_fp"] != ws_sig["signing_key_fp"]
    ):
        return "FAILED"

    # Workspace sig present but signature itself invalid.
    # Skipped for KS_SIGSTORE (the bundle is the trust anchor — the
    # redundant ws_sig is not re-verified), KS_CUSTOMER_DSSE (the
    # offline-verified customer-signed DSSE Statement is the trust
    # anchor — the envelope ws_sig is not re-verified; same
    # trust-anchor class as KS_SIGSTORE), and KS_ORPHAN (the row's
    # key was not in the issuer's published set, so ws_sig.valid is
    # "unknown" rather than "invalid"; verdict relies on bundle path
    # or falls to UNVERIFIED).
    if (
        ws_sig is not ABSENT
        and ws_key_source not in ("sigstore", "customer_dsse", "unverifiable_orphan")
        and not ws_sig["valid"]
    ):
        return "FAILED"

    # Hash mismatch between claimed and canonical.
    if (
        pkg["results_hash"] is not None
        and pkg["results_hash"] != pkg["results_canonical_hash"]
    ):
        return "FAILED"

    # No cryptographic verification actually ran. UNVERIFIED captures
    # both "nothing present" and "bundle present but unverifiable
    # (results_hash NONE)" — the implementation enters the bundle
    # block, finds no content_hash to bind to, and leaves
    # provenance_verified = False. Without this clause the spec would
    # diverge from the implementation in the no-pin + bundle-but-no-
    # results_hash case.
    #
    # Refined for key_source: KS_SIGSTORE-tagged and KS_ORPHAN-tagged
    # ws_sigs do not contribute to verifier confidence on their own
    # (former is sigstore-skipped, latter is unverifiable). Treat
    # them like ABSENT for this UNVERIFIED check.
    #
    # KS_CUSTOMER_DSSE is deliberately NOT in this set: unlike
    # sigstore/orphan, a customer_dsse ws_sig IS itself the trust
    # anchor (the offline-verified customer-signed DSSE Statement),
    # so it constitutes cryptographic evidence on its own and a
    # customer_dsse row does not fall through to UNVERIFIED. This
    # mirrors audit.tla, whose UNVERIFIED "no evidence" clause uses
    # {KS_SIGSTORE, KS_ORPHAN} (NOT KS_CUSTOMER_DSSE) even though the
    # claimed-fp / ws_sig.valid / I9 skip sets all include
    # KS_CUSTOMER_DSSE.
    ws_no_evidence = (
        ws_sig is ABSENT
        or ws_key_source in ("sigstore", "unverifiable_orphan")
    )
    if (bundle is ABSENT or pkg["results_hash"] is None) and ws_no_evidence:
        return "UNVERIFIED"

    return "VERIFIED"


# --- Materialisation: abstract package -> JSON file --------------------


def _materialise(tmp_path, pkg: dict) -> str:
    """Build a JSON audit package on disk matching the abstract spec.

    Workspace-signature rows always materialise. Bundle-present rows
    materialise only when real Fulcio bundles are available (CI with
    `id-token: write` permission); otherwise the test driver skips
    them. Local pytest runs and fork-PR CI runs cover only the
    no-bundle slice.
    """
    ws_sig = pkg["ws_sig"]
    bundle_abs = pkg["bundle"]

    # --- content_integrity ---
    if ws_sig is ABSENT:
        ci = None
    else:
        # Build a content_integrity block whose signature reflects the
        # abstract ws_sig.valid flag exactly.
        signing_key = KEY_A if ws_sig["signing_key_fp"] == FP_A else KEY_B
        pub_pem = signing_key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode()
        # results_hash claim — when the abstract package says they
        # match (pkg.results_hash == "h1"), we use the canonical
        # empty-results hash; "h2" diverges from canonical.
        stored_hash = _CANONICAL_H1 if pkg["results_hash"] == "h1" else _CANONICAL_H2
        if ws_sig["valid"]:
            sig_bytes = signing_key.sign(stored_hash.encode(), ec.ECDSA(hashes.SHA256()))
        else:
            # Sign a different message to make the signature invalid
            # against stored_hash.
            sig_bytes = signing_key.sign(b"junk", ec.ECDSA(hashes.SHA256()))
        ci = {
            "results_hash": stored_hash,
            "signature": base64.b64encode(sig_bytes).decode(),
            "key_fingerprint": ws_sig["claimed_fp"] or "",
            "public_key_pem": pub_pem,
        }
        # Pass key_source through to the envelope so the verifier
        # branches on it. Legacy rows omit the field (legacy issuer
        # builds didn't emit it); explicit values exercise V1/V2/V3.
        ks = ws_sig.get("key_source", "legacy")
        if ks != "legacy":
            ci["key_source"] = ks
        if ks == "unverifiable_orphan":
            # Orphan rows have no resolvable PEM by definition. The
            # verifier branches on this state and surfaces UNRESOLVED
            # rather than verifying against the embedded PEM.
            ci["public_key_pem"] = ""
            ci["unavailable_reason"] = "unresolved_fingerprint"
        if ks == "customer_dsse":
            # Customer-keyed offline DSSE. The trust anchor for this
            # row is the customer-signed in-toto Statement carried in
            # content_integrity.dsse_bundle (verified offline against
            # the pinned key), NOT ci["signature"]. The verifier binds
            # the Statement subject to bundle_bind_hash when present,
            # else results_hash; bundle_bind_hash is absent here, so the
            # Statement is signed over stored_hash.
            ci["dsse_bundle"] = _build_customer_dsse_bundle(
                content_hash=stored_hash,
                signing_key=signing_key,
            )

    # --- provenance (Sigstore bundle) ---
    provenance = None
    if bundle_abs is not ABSENT:
        # Bundle is the abstract dict {san, issuer, bound_hash, valid,
        # predicate_model_id, predicate_commit_sha}.
        if not _ensure_real_bundles():
            pytest.skip("Bundle row needs real Fulcio mint (CI OIDC required)")
        bound = bundle_abs["bound_hash"]
        pred_mid = bundle_abs.get("predicate_model_id", M1)
        pred_csha = bundle_abs.get("predicate_commit_sha", C1)
        bundle_key = (bound, pred_mid, pred_csha)
        if bundle_key not in _REAL_BUNDLES:
            pytest.skip(
                f"Bundle row needs predicate combo {bundle_key} not in "
                "minted set"
            )
        if bundle_abs["valid"]:
            bundle_json = _REAL_BUNDLES[bundle_key]
        else:
            # Tampered bundle — corrupt one byte of the JSON so
            # Bundle.from_json or signature verification fails.
            real = _REAL_BUNDLES[bundle_key]
            mid_idx = len(real) // 2
            bundle_json = (
                real[:mid_idx]
                + ("X" if real[mid_idx] != "X" else "Y")
                + real[mid_idx + 1:]
            )
        provenance = {"bundle": bundle_json}
        # When ci is None we still need a results_hash for the bundle
        # to bind to; carry it in a synthesised content_integrity-shaped
        # placeholder when ws_sig is absent. audit() reads
        # `content_integrity.results_hash` for the bundle bind, so we
        # populate that field even when there's no signature to
        # verify in the content_integrity block itself.
        if ci is None and pkg["results_hash"] is not None:
            ci = {
                "results_hash": (
                    _CANONICAL_H1 if pkg["results_hash"] == "h1" else _CANONICAL_H2
                ),
            }
        # Populate the explicit bundle_bind_hash / bundle_bind_signature
        # fields the post-cutover verifier reads. The bundle's Subject
        # digest is sha256(content_hash_bytes) per _mint_real_bundle;
        # the verifier compares bundle.Subject.digest.sha256 directly
        # to bundle_bind_hash with no rehashing. To exercise the
        # verifier's mismatch branch, the BFS sets bundle_bind_hash
        # from the abstract pkg.bundle_bind_hash field — which may or
        # may not equal the bundle's actual Subject digest.
        bb_token = pkg.get("bundle_bind_hash")
        if bb_token is not None and ci is not None:
            # Map the abstract token ("h1"/"h2"/"missing") to the
            # concrete sha256-of-content_hash hex the bundle was
            # minted over.
            if bb_token == "h1":
                content_hash_for_bind = _CANONICAL_H1
            elif bb_token == "h2":
                content_hash_for_bind = _CANONICAL_H2
            else:
                content_hash_for_bind = "sha256:" + ("ff" * 32)
            bind_hex = hashlib.sha256(
                content_hash_for_bind.encode("utf-8")
            ).hexdigest()
            ci["bundle_bind_hash"] = bind_hex
            # Sign with KEY_A as the platform-key abstraction. The
            # ws_sig branch above signs `stored_hash` under signing_key
            # (KEY_A or KEY_B); the bundle-bind signature is signed by
            # KEY_A throughout, modelling the platform's signing key
            # (which in production is the same key for all rows).
            #
            # The abstract `bundle_bind_signature` field carries the
            # verifier-side outcome enum, not a raw boolean:
            #
            #   "VALID"            — sign correctly; embed public_key_pem
            #                        in the envelope so the verifier can
            #                        evaluate the signature against an
            #                        envelope-resident key.
            #   "INVALID"          — sign over junk; embed public_key_pem
            #                        so the verifier reaches the ECDSA
            #                        check and fails on bad bytes.
            #   "KEY_UNRESOLVABLE" — sign correctly, but DO NOT embed
            #                        public_key_pem. Models the
            #                        production case where a row's
            #                        envelope intentionally omits the
            #                        platform key (e.g. Sigstore /
            #                        orphan key-source rows whose trust
            #                        anchor is the bundle, not an
            #                        envelope-resident PEM). The
            #                        verifier must fail-loud rather
            #                        than silently skip the check.
            #
            # No more "patch in public_key_pem if missing": the previous
            # auto-patch made the KEY_UNRESOLVABLE state unreachable in
            # BFS by construction, even though production can ship it.
            bb_sig_state = pkg.get("bundle_bind_signature")
            if bb_sig_state is not None:
                if bb_sig_state in ("VALID", "INVALID"):
                    if "public_key_pem" not in ci or not ci.get("public_key_pem"):
                        ci["public_key_pem"] = KEY_A.public_key().public_bytes(
                            serialization.Encoding.PEM,
                            serialization.PublicFormat.SubjectPublicKeyInfo,
                        ).decode()
                elif bb_sig_state == "KEY_UNRESOLVABLE":
                    # Force the envelope's public_key_pem empty so the
                    # verifier's V4 branch is reachable. The abstract
                    # KEY_UNRESOLVABLE state names the production case
                    # where the row's envelope intentionally omits the
                    # platform key (Sigstore key-source rows whose
                    # trust anchor is the bundle); the ws_sig branch
                    # above may have populated public_key_pem from the
                    # workspace key, which is fine for V1/V2/V3 but
                    # would let the verifier's Tier 3 (envelope-PEM)
                    # resolution path fire and return VERIFIED — the
                    # opposite of what the abstract state pins.
                    ci["public_key_pem"] = ""
                if bb_sig_state == "VALID":
                    bb_sig = KEY_A.sign(
                        bind_hex.encode("utf-8"),
                        ec.ECDSA(hashes.SHA256()),
                    )
                elif bb_sig_state == "INVALID":
                    bb_sig = KEY_A.sign(
                        b"junk-bind-sig",
                        ec.ECDSA(hashes.SHA256()),
                    )
                else:
                    # "KEY_UNRESOLVABLE" — sign correctly so the
                    # verifier's failure is unambiguously about key
                    # resolution, not crypto. The verifier should
                    # fail before reaching the ECDSA verify call.
                    bb_sig = KEY_A.sign(
                        bind_hex.encode("utf-8"),
                        ec.ECDSA(hashes.SHA256()),
                    )
                ci["bundle_bind_signature"] = base64.b64encode(bb_sig).decode()

    # The model the package is of is the one the run's statement names, unless
    # the row shows another.
    shown = _shown(pkg)
    model_id = bundle_abs.get("predicate_model_id", M1) if bundle_abs is not ABSENT else M1
    payload = {
        "model": {"id": model_id if shown["as_signed"] else "another-model", "title": "t"},
        "control_objectives": [],
        "controls": [],
        "verification_run": {"id": "r1", "results": [], "submitted_at": ""},
        "provenance": provenance,
        "content_integrity": ci,
        "generated_at": "",
        "assertions_by_control": {},
        "sufficiency": {},
    }
    if shown["other"] is not None:
        payload["contributing_runs"] = [
            _contributing_run(shown["other"], payload["model"]["id"])]
    p = tmp_path / "pkg.json"
    p.write_text(json.dumps(payload), encoding="utf-8")
    return str(p)


def _contributing_run(other: dict, model_id: str) -> dict:
    """A contributing run of model ``model_id`` as audit.tla's ``other``
    describes it: ``keyed`` (a statement signed with the customer's key),
    ``platform`` (nothing but the platform's signature over its results'
    hash) or ``rows_only`` (the same by a key of the customer's)."""
    held = [{"assertion_id": "a2", "tier": 1, "result": "pass"}]
    canonical = json.dumps(held, sort_keys=True, separators=(",", ":"))
    content_hash = "sha256:" + hashlib.sha256(canonical.encode()).hexdigest()
    if other["kind"] == "keyed":
        signed = held if other.get("as_signed", True) else [{**held[0], "result": "fail"}]
        ci = {"key_source": "customer_dsse", "results_hash": content_hash,
              "dsse_bundle": _build_customer_dsse_bundle(
                  content_hash=content_hash, model_id=model_id, results=tuple(signed),
                  signing_key=KEY_A if other["signer"] == FP_A else KEY_B)}
    else:
        ci = {"key_source": "platform" if other["kind"] == "platform" else "workspace",
              "results_hash": content_hash, "key_fingerprint": FP_A,
              "signature": base64.b64encode(
                  KEY_A.sign(content_hash.encode(), ec.ECDSA(hashes.SHA256()))).decode(),
              "public_key_pem": KEY_A.public_key().public_bytes(
                  serialization.Encoding.PEM,
                  serialization.PublicFormat.SubjectPublicKeyInfo).decode()}
    return {"run_id": "r2", "assertion_ids": ["a2"], "results_canonical": canonical,
            "content_integrity": ci}


def _classify(result) -> str:
    """Map CliRunner output → Verdict label.

    Mirrors the verdict-text logic in cli.py. The classifier deliberately
    leans on textual markers (UNVERIFIED, PARTIALLY VERIFIED, VERIFIED)
    rather than exit codes alone — exit code 1 is shared between FAILED
    and crashing-on-malformed paths, while the verdict line is the
    canonical signal.
    """
    out = result.output
    if result.exit_code == 2 or "Error" in out and "requires --expected-ci-identity" in out:
        return "USAGE_ERROR"
    if "UNVERIFIED" in out and "no cryptographic evidence" in out:
        return "UNVERIFIED"
    if "Verdict: PARTIALLY VERIFIED" in out:
        return "PARTIALLY_VERIFIED"
    if "Verdict: FAILED" in out or result.exit_code == 1:
        return "FAILED"
    if "Verdict: VERIFIED" in out:
        return "VERIFIED"
    # Unrecognised output — treat as failure so the BFS surfaces it.
    return f"UNRECOGNISED:{out[:200]}"


# --- BFS: enumerate Package × Pins -------------------------------------


def _all_packages(include_bundle_rows: bool):
    """Enumerate the slice of Package the BFS materialises.

    Without `include_bundle_rows`, only no-bundle shapes are returned
    (workspace-sig combinations). With it, real-Fulcio-bundle shapes
    are added: bundle bound to h1 vs h2, valid vs tampered.
    """
    pkgs = []
    # No-evidence package (UNVERIFIED candidate).
    pkgs.append({
        "bundle": ABSENT,
        "ws_sig": ABSENT,
        "results_hash": NONE,
        "results_canonical_hash": "h1",
        "bundle_bind_hash": None,
        "bundle_bind_signature": None,
    })
    # Workspace-signed packages with each (signing_key_fp, claimed_fp,
    # valid) combination. key_source = "legacy" preserves the
    # pre-discriminator semantics (ws_sig.valid required for VERIFIED)
    # so the existing 7,200-row BFS coverage of I1-I13 is unchanged.
    for signing_fp in [FP_A, FP_B]:
        for claimed_fp in [NONE, FP_A, FP_B]:
            for valid in [True, False]:
                for results_hash in ["h1", "h2"]:
                    pkgs.append({
                        "bundle": ABSENT,
                        "ws_sig": {
                            "signing_key_fp": signing_fp,
                            "claimed_fp": claimed_fp,
                            "message_hash": results_hash,
                            "valid": valid,
                            "key_source": "legacy",
                        },
                        "results_hash": results_hash,
                        "results_canonical_hash": "h1",
                        "bundle_bind_hash": None,
                        "bundle_bind_signature": None,
                    })
    # Customer-keyed offline DSSE rows (key_source = "customer_dsse").
    # No Sigstore bundle by construction — this path exists precisely
    # for air-gapped / non-Sigstore CI that structurally cannot mint a
    # Fulcio bundle, so these rows are always materialised (not gated
    # on CI OIDC). The customer-signed DSSE Statement carried in
    # content_integrity.dsse_bundle is the trust anchor, signed here by
    # key A; the Pins domain pins that key, another or none. These
    # rows exercise the skip sets customer_dsse is in:
    #   - claimed_fp != signing_key_fp (claimed_fp=FP_B vs
    #     signing_key_fp=FP_A): would FAIL the metadata-fp branch if
    #     customer_dsse were NOT in the claimed-fp skip set. Because
    #     it IS in the skip set, the row still reaches VERIFIED — a
    #     non-vacuous exercise of that skip.
    #   - the ws_sig.valid skip and the I9 refinement are exercised
    #     structurally: the row reaches VERIFIED through the
    #     customer_dsse-aware branches without the generic
    #     ws_sig.valid gate firing (the verifier never consults
    #     ci["signature"] on this path — the customer-signed DSSE
    #     Statement is the anchor).
    # results_hash h1/h2 still drives the (key_source-independent)
    # canonical-hash mismatch branch (h1 → VERIFIED, h2 → FAILED).
    #
    # ws_sig.valid is pinned True: a customer_dsse row's trust anchor
    # is the customer-signed DSSE Statement, and KeySourceResolver R12
    # emits the customer_dsse classification ONLY when that bundle
    # re-verifies (DSSE_VALID). So a customer_dsse row with an invalid
    # anchor is producer-impossible — exactly analogous to audit.tla's
    # InitBase pin that makes (bundle.valid=FALSE,
    # key_source=KS_SIGSTORE) unreachable. Enumerating valid=False
    # here would explore a state the issuer cannot emit (and would
    # spuriously trip audit.tla's I5, which is written over
    # pkg.ws_sig.valid). Pinning True imports the producer constraint,
    # matching the end-to-end composition the deployed pipeline
    # guarantees.
    for claimed_fp in [NONE, FP_A, FP_B]:
        for results_hash in ["h1", "h2"]:
            pkgs.append({
                "bundle": ABSENT,
                "ws_sig": {
                    "signing_key_fp": FP_A,
                    "claimed_fp": claimed_fp,
                    "message_hash": results_hash,
                    "valid": True,
                    "key_source": "customer_dsse",
                },
                "results_hash": results_hash,
                "results_canonical_hash": "h1",
                "bundle_bind_hash": None,
                "bundle_bind_signature": None,
            })

    # A run signed over its results alone (key_source = "workspace"): never
    # taken, whatever is pinned.
    def signed_by_a(key_source: str, **more) -> dict:
        return {
            "bundle": ABSENT,
            "ws_sig": {"signing_key_fp": FP_A, "claimed_fp": NONE, "message_hash": "h1",
                       "valid": True, "key_source": key_source},
            "results_hash": "h1", "results_canonical_hash": "h1",
            "bundle_bind_hash": None, "bundle_bind_signature": None, **more}

    pkgs.append(signed_by_a("workspace"))
    # What the package shows (audit.tla's ``shown``): the latest run as it
    # was signed or as another model's, with no contributing run or one of
    # each kind that can be made with no CI identity at hand.
    others = [None, {"kind": "keyed", "signer": FP_A}, {"kind": "keyed", "signer": FP_B},
              {"kind": "keyed", "signer": FP_A, "as_signed": False},
              {"kind": "platform"}, {"kind": "rows_only"}]
    for as_signed in (True, False):
        for other in others:
            if not as_signed or other is not None:
                pkgs.append(signed_by_a(
                    "customer_dsse", shown={"as_signed": as_signed, "other": other}))
    for other in others[1:]:
        pkgs.append(signed_by_a("legacy", shown={"other": other}))

    # Real-Fulcio-bundle packages (only enumerated when CI provides
    # OIDC; otherwise these rows aren't generated). The bundle's SAN
    # and issuer are filled in lazily at materialisation time using
    # the workflow's actual Fulcio cert — see _bundle_san() / _bundle_issuer().
    if include_bundle_rows:
        # Bundle bound to a hash + package claims same hash (matched).
        # Predicate fields (model_id, commit_sha) are enumerated so I12
        # and I13 are exercised against real Fulcio bundles. Each
        # (bound_hash, model_id, commit_sha) combo must be present in
        # _REAL_BUNDLES (minted by _ensure_real_bundles).
        # Default for existing rows: bundle_bind_hash matches
        # bundle.bound_hash and bundle_bind_signature is valid (True).
        # I14-specific variations are added as a separate row block
        # below to keep the I1–I13 coverage unchanged.
        for bound_hash in ["h1", "h2"]:
            for pred_mid, pred_csha in _BFS_PREDICATE_COMBOS:
                for valid in [True, False]:
                    pkgs.append({
                        "bundle": {
                            "san": "<real_san>",  # filled at runtime
                            "issuer": ISS_GH,
                            "bound_hash": bound_hash,
                            "predicate_model_id": pred_mid,
                            "predicate_commit_sha": pred_csha,
                            "valid": valid,
                        },
                        "ws_sig": ABSENT,
                        "results_hash": bound_hash,
                        "results_canonical_hash": "h1",
                        "bundle_bind_hash": bound_hash,
                        "bundle_bind_signature": "VALID",
                    })
        # I8 / step-#8 coverage: bundle bound to one hash, package
        # claims another. Sigstore's verify_artifact fails because
        # the Subject digest doesn't match the input bytes; spec says
        # FAILED via step #8 (bound_hash mismatch), implementation
        # propagates the verify exception → has_failure → FAILED.
        # results_canonical_hash is always "h1" because the
        # materialiser uses an empty `results` list, whose canonical
        # JSON ("[]") hashes to _CANONICAL_H1. The point of these
        # rows is to exercise the bundle-binding mismatch path, which
        # both spec and impl detect — though sometimes via different
        # branches (verify_artifact failure vs explicit step #8).
        for bound_hash, claimed_hash in [("h1", "h2"), ("h2", "h1")]:
            for valid in [True, False]:
                pkgs.append({
                    "bundle": {
                        "san": "<real_san>",
                        "issuer": ISS_GH,
                        "bound_hash": bound_hash,
                        "predicate_model_id": M1,
                        "predicate_commit_sha": C1,
                        "valid": valid,
                    },
                    "ws_sig": ABSENT,
                    "results_hash": claimed_hash,
                    "results_canonical_hash": "h1",
                    "bundle_bind_hash": bound_hash,
                    "bundle_bind_signature": "VALID",
                })
        # I10 corner case: bundle present but results_hash is NONE.
        for valid in [True, False]:
            pkgs.append({
                "bundle": {
                    "san": "<real_san>",
                    "issuer": ISS_GH,
                    "bound_hash": "h1",  # arbitrary; never reached
                    "predicate_model_id": M1,
                    "predicate_commit_sha": C1,
                    "valid": valid,
                },
                "ws_sig": ABSENT,
                "results_hash": NONE,
                "results_canonical_hash": "h1",
                "bundle_bind_hash": "h1",
                "bundle_bind_signature": "VALID",
            })

        # V1 / V2 / V3 coverage: rows where ws_sig.key_source is
        # KS_SIGSTORE or KS_ORPHAN AND a real Sigstore bundle is
        # present. These exercise the new key_source-aware Audit
        # branches that admit ws_sig.valid=False (sigstore-skipped
        # or orphan-unknown) when bundle drives the verdict.
        for ks in ["sigstore", "unverifiable_orphan"]:
            for ws_valid in [True, False]:
                pkgs.append({
                    "bundle": {
                        "san": "<real_san>",
                        "issuer": ISS_GH,
                        "bound_hash": "h1",
                        "predicate_model_id": M1,
                        "predicate_commit_sha": C1,
                        "valid": True,
                    },
                    "ws_sig": {
                        "signing_key_fp": FP_A,
                        "claimed_fp": NONE,
                        "message_hash": "h1",
                        "valid": ws_valid,
                        "key_source": ks,
                    },
                    "results_hash": "h1",
                    "results_canonical_hash": "h1",
                    "bundle_bind_hash": "h1",
                    "bundle_bind_signature": "VALID",
                })

        # I14 — explicit bundle_bind variations. Each row has a valid
        # Sigstore bundle bound to h1 and matching results_hash; only
        # the envelope's bundle_bind_hash / bundle_bind_signature
        # fields vary. The verifier's branch order guarantees the
        # bundle-bind check fires before signature, results_hash, and
        # ws_sig branches, so these rows isolate the I14 property.
        # Mismatching bundle_bind_hash is modelled as the abstract
        # token "h2" (the materialiser maps it to a digest the bundle
        # was NOT signed over). Missing bundle_bind_hash is modelled
        # by setting the field to None; missing signature by setting
        # bundle_bind_signature to None (NOT "INVALID", which means
        # present-but-invalid).
        for bb_hash, bb_sig in [
            ("h2", "VALID"),    # mismatched hash, valid sig over the
                                # mismatched value: hash check fires first.
            (None, "VALID"),    # missing hash on a bundle-bearing
                                # envelope: hard fail.
            (None, None),       # missing both (legacy envelope shape):
                                # hard fail under the post-cutover rule.
            ("h1", "INVALID"),  # matching hash, invalid signature:
                                # signature check fires.
            ("h1", None),       # matching hash, no signature: VERIFIED
                                # is permitted (sig is optional).
        ]:
            pkgs.append({
                "bundle": {
                    "san": "<real_san>",
                    "issuer": ISS_GH,
                    "bound_hash": "h1",
                    "predicate_model_id": M1,
                    "predicate_commit_sha": C1,
                    "valid": True,
                },
                "ws_sig": ABSENT,
                "results_hash": "h1",
                "results_canonical_hash": "h1",
                "bundle_bind_hash": bb_hash,
                "bundle_bind_signature": bb_sig,
            })

        # V4 — bundle_bind_signature is present but the envelope has no
        # platform key for the verifier to evaluate it against. This
        # state is reachable in production for envelope rows whose
        # public_key_pem is intentionally empty (e.g. Sigstore-keyed
        # rows whose trust anchor is the bundle, not an envelope-
        # resident PEM). The previous BFS materialiser auto-patched
        # public_key_pem in whenever bundle_bind_signature was
        # populated, making the gap state impossible-by-construction;
        # the materialiser no longer does that, and this row exercises
        # the V4 "fail-loud on KEY_UNRESOLVABLE" branch.
        #
        # The row is wired through ws_sig.key_source = "sigstore" so
        # the materialiser leaves public_key_pem empty (the production
        # invariant for Sigstore-keyed rows), and the verifier's V4
        # branch fires when the envelope has no key in scope and no
        # PDF outer-signature key (BFS calls audit() against a JSON
        # archive, not a PDF) and no --platform-pubkey was supplied.
        pkgs.append({
            "bundle": {
                "san": "<real_san>",
                "issuer": ISS_GH,
                "bound_hash": "h1",
                "predicate_model_id": M1,
                "predicate_commit_sha": C1,
                "valid": True,
            },
            "ws_sig": {
                "signing_key_fp": FP_A,
                "claimed_fp": NONE,
                "message_hash": "h1",
                "valid": True,
                "key_source": "sigstore",
            },
            "results_hash": "h1",
            "results_canonical_hash": "h1",
            "bundle_bind_hash": "h1",
            "bundle_bind_signature": "KEY_UNRESOLVABLE",
        })

        # V4 — same gap state via the orphan key-source row. Orphan
        # rows have empty public_key_pem in production (the issuer
        # could not resolve the fingerprint to a published key). When
        # the row also carries a populated bundle_bind_signature, the
        # verifier hits the same V4 branch — no key in envelope, no
        # PDF outer signature in scope, no --platform-pubkey: FAILED.
        pkgs.append({
            "bundle": {
                "san": "<real_san>",
                "issuer": ISS_GH,
                "bound_hash": "h1",
                "predicate_model_id": M1,
                "predicate_commit_sha": C1,
                "valid": True,
            },
            "ws_sig": {
                "signing_key_fp": FP_A,
                "claimed_fp": NONE,
                "message_hash": "h1",
                "valid": True,
                "key_source": "unverifiable_orphan",
            },
            "results_hash": "h1",
            "results_canonical_hash": "h1",
            "bundle_bind_hash": "h1",
            "bundle_bind_signature": "KEY_UNRESOLVABLE",
        })
    return pkgs


def _all_pins():
    """Full Pins cross-product over all five dimensions: SAN, issuer,
    workspace fingerprint, model_id, commit_sha. Expansion with
    model_id and commit_sha exercises I12 and I13 for every package
    shape (in particular, the no-bundle / no-results_hash / matched
    bundle rows). Local BFS row count is ~8000, runs in ~80s.

    The "<real_san>" placeholder represents the workflow SAN of the
    runtime CI run (resolved by `_resolve_pins_san()` at test-execution
    time). Including it as a constant placeholder — rather than
    inserting `_REAL_SAN` directly — keeps test-collection deterministic
    across pytest-xdist workers (each worker may see a different
    `_REAL_SAN` value or no value at all under transient mint failures;
    using a placeholder de-couples collection from the network call).
    Tests requiring the real SAN skip via `_resolve_pins_san()` when
    `_REAL_SAN` is None at runtime.
    """
    sans = [NONE, SAN_GH_A, SAN_GH_B, SAN_SELF, "<real_san>"]
    pins_list = []
    for san in sans:
        for iss in [NONE, ISS_GH, ISS_SELF]:
            for ws in [NONE, FP_A, FP_B]:
                # Pin domain {NONE, M1} × {NONE, C1} keeps the BFS
                # row count to ~7200 locally. Mismatch is still
                # exercised: bundle predicate enumerates {M1, M2} and
                # {C1, C2}, so (pin=M1, predicate=M2) and (pin=C1,
                # predicate=C2) cover the mismatch path. Adding M2/C2
                # to the pin domain would 2.25× the BFS without
                # buying extra falsification power for I12/I13.
                for mid in [NONE, M1]:
                    for csha in [NONE, C1]:
                        pins_list.append({
                            "san": san,
                            "issuer_explicit": iss,
                            "workspace_fp": ws,
                            "model_id": mid,
                            "commit_sha": csha,
                        })
    return pins_list


# PACKAGES enumeration is *deterministic* — always includes bundle
# rows regardless of whether real Fulcio bundles are available at
# this moment. The runtime materialiser at _materialise() handles
# the no-OIDC case via pytest.skip, so non-CI runs and fork-PR runs
# emit the same test IDs but skip the bundle-row tests at execution
# time.
#
# Critical for pytest-xdist correctness: every worker process imports
# this module independently, and pytest-xdist requires every worker
# to collect IDENTICAL test IDs. If the collection were gated by
# `_ensure_real_bundles()` (which makes a network call to Fulcio
# that can succeed for some workers and fail for others under
# transient conditions or rate limits), workers would disagree on
# PACKAGES and xdist would refuse to run with "Different tests were
# collected between gw1 and gw2."
#
# `_REAL_SAN` is also computed pre-collection, but `_all_pins()`
# tolerates None (it just doesn't add the real-SAN pin variant —
# again, no test-ID divergence).
_ensure_real_bundles()  # populate _REAL_SAN / _REAL_BUNDLES if available
PACKAGES = _all_packages(include_bundle_rows=True)
PINS_LIST = _all_pins()


def _resolve_pins_san(pins: dict) -> dict:
    """Replace the placeholder pin SAN with the real workflow SAN.

    Returns the original pins dict if no resolution is needed. Skips
    the test (via pytest.skip) if the placeholder is set but no real
    SAN was minted — same skip-pattern as `_materialise()` uses for
    bundle-present rows.
    """
    if pins.get("san") != "<real_san>":
        return pins
    if _REAL_SAN is None:
        pytest.skip("Real-SAN pin needs Fulcio mint (CI OIDC required)")
    return {**pins, "san": _REAL_SAN}


def _resolve_bundle_san(pkg: dict) -> dict:
    """Replace the placeholder bundle.san with the real workflow SAN."""
    if pkg["bundle"] is ABSENT:
        return pkg
    if pkg["bundle"]["san"] == "<real_san>":
        new_bundle = dict(pkg["bundle"])
        new_bundle["san"] = _REAL_SAN
        return {**pkg, "bundle": new_bundle}
    return pkg


def _pin_args(tmp_path, pins: dict) -> list[str]:
    args = []
    if pins["san"]:
        args += ["--expected-ci-identity", pins["san"]]
    if pins["issuer_explicit"]:
        args += ["--expected-issuer", pins["issuer_explicit"]]
    if pins["workspace_fp"] and pins.get("model_id"):
        # The key's two options are one pin: half the cells name its file.
        key = KEY_A if pins["workspace_fp"] == FP_A else KEY_B
        path = tmp_path / f"{pins['workspace_fp'][:8]}.pem"
        path.write_bytes(key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
        args += ["--expected-customer-key", str(path)]
    elif pins["workspace_fp"]:
        args += ["--expected-workspace-key", pins["workspace_fp"]]
    if pins.get("model_id"):
        args += ["--expected-model-id", pins["model_id"]]
    if pins.get("commit_sha"):
        args += ["--expected-commit-sha", pins["commit_sha"]]
    return args


def _pkg_id(pkg: dict) -> str:
    if pkg["bundle"] is ABSENT:
        bundle = "no-bnd"
    else:
        b = pkg["bundle"]
        pmid = b.get("predicate_model_id", "?")[-2:]
        pcsha = b.get("predicate_commit_sha", "?")[-2:]
        bundle = (
            f"bnd(bh={b['bound_hash']},pm={pmid},pc={pcsha},"
            f"v={int(b['valid'])})"
        )
    if pkg["ws_sig"] is ABSENT:
        ws = "no-ws"
    else:
        w = pkg["ws_sig"]
        # Short key_source tag keeps parametrize IDs unique: the
        # customer_dsse no-bundle rows would otherwise collide with the
        # legacy no-bundle rows (same fp/claimed/valid/rh/bb), which
        # pytest rejects. legacy→"lg", sigstore→"ss",
        # customer_dsse→"cd", unverifiable_orphan→"or".
        _ks_tag = {
            "legacy": "lg",
            "sigstore": "ss",
            "customer_dsse": "cd",
            "unverifiable_orphan": "or",
        }.get(w.get("key_source", "legacy"), w.get("key_source", "legacy"))
        ws = (
            f"ws({w['signing_key_fp'][:4]},"
            f"c={w['claimed_fp'][:4] if w['claimed_fp'] else 'N'},"
            f"v={int(w['valid'])},k={_ks_tag})"
        )
    bb_hash = pkg.get("bundle_bind_hash")
    bb_sig = pkg.get("bundle_bind_signature")
    bb_hash_id = "N" if bb_hash is None else bb_hash
    if bb_sig is None:
        bb_sig_id = "N"
    elif bb_sig == "VALID":
        bb_sig_id = "V"
    elif bb_sig == "INVALID":
        bb_sig_id = "X"
    else:  # "KEY_UNRESOLVABLE"
        bb_sig_id = "U"
    return (
        f"{bundle}:{ws}:rh={pkg['results_hash'] or 'N'}:"
        f"bb={bb_hash_id}/{bb_sig_id}"
    )


def _pins_id(pins: dict) -> str:
    if pins["san"] is None:
        san = "N"
    elif _REAL_SAN and pins["san"] == _REAL_SAN:
        san = "real"
    else:
        san = pins["san"][8:14]
    iss = "N" if pins["issuer_explicit"] is None else pins["issuer_explicit"][:6]
    ws = "N" if pins["workspace_fp"] is None else pins["workspace_fp"][:4]
    mid = "N" if pins.get("model_id") is None else pins["model_id"][-2:]
    csha = "N" if pins.get("commit_sha") is None else pins["commit_sha"][-2:]
    return f"san={san},iss={iss},ws={ws},mid={mid},csha={csha}"


# --- Driver: one sweep of the (Package, Pins) space --------------------
#
# The space is enumerated ONCE per session, in-process, and every
# invariant below is one test function over the collected rows. A
# parametrised layout (one pytest case per cell) spends most of its time
# in pytest's own per-case overhead; enumerating internally keeps the
# same finite space, the same spec mirror and the same invariant
# definitions, and reports every counterexample of an invariant together
# as (pkg, pins, expected, got).
#
# The Fulcio gating is exactly the per-case gating: a bundle-present row
# (or a real-SAN pin) is materialised only when a real bundle could be
# minted; otherwise the row is skipped inside the loop, counted, and the
# count is reported in each invariant's assertion message.


class _Row:
    __slots__ = ("pkg", "pins", "verdict", "output")

    def __init__(self, pkg: dict, pins: dict, verdict: str, output: str):
        self.pkg = pkg
        self.pins = pins
        self.verdict = verdict
        self.output = output

    @property
    def is_cd(self) -> bool:
        return _is_customer_dsse(self.pkg)


class _Sweep:
    def __init__(self, rows: list, skipped: int, skip_reasons: dict):
        self.rows = rows
        self.skipped = skipped
        self.skip_reasons = skip_reasons

    def gating(self) -> str:
        reasons = "; ".join(f"{n} x {r}" for r, n in sorted(self.skip_reasons.items()))
        return (f"{len(self.rows)} rows executed, {self.skipped} Fulcio-gated rows skipped"
                + (f" ({reasons})" if reasons else ""))


def _run_cells(indices: list, tmp_dir: str, trust_args: list) -> tuple:
    """Run the real CLI over the (Package, Pins) cells at the given
    ``(i, j)`` indices into ``PACKAGES`` x ``PINS_LIST``, serially, in this
    process. Cells travel as indices, never as values: the abstract rows
    carry sentinel objects (``ABSENT``, ``NONE``) compared by identity,
    which pickling would break. Returns ``(rows, skip_reasons)`` with rows
    as ``(i, j, verdict, output)``."""
    from pathlib import Path as _P

    tmp_path = _P(tmp_dir)
    tmp_path.mkdir(parents=True, exist_ok=True)
    rows: list = []
    skip_reasons: dict = {}
    runner = CliRunner()
    for i, j in indices:
        pkg, pins = PACKAGES[i], PINS_LIST[j]
        try:
            pkg_resolved = _resolve_bundle_san(pkg)
            pins_resolved = _resolve_pins_san(pins)
            path = _materialise(tmp_path, pkg_resolved)
        except pytest.skip.Exception as e:
            reason = str(e).split(" not in ")[0] if "not in minted set" in str(e) else str(e)
            skip_reasons[reason] = skip_reasons.get(reason, 0) + 1
            continue
        result = runner.invoke(
            main,
            ["audit", path]
            + _pin_args(tmp_path, pins_resolved)
            + trust_args
            # The spec models the ECDSA half alone: its packages carry no
            # ML-DSA-87 signature, so they are read as classically signed.
            + ["--allow-classical"],
        )
        rows.append((i, j, _classify(result), result.output))
    return rows, skip_reasons


def _sweep_space(tmp_path) -> _Sweep:
    """Run the real CLI over every (Package, Pins) cell once.

    The cells are split across a pool of forked processes, one per CPU:
    every row is independent, the minted bundles and the pinned trust
    root are module state the children inherit, and each child writes
    under its own directory. Where fork is unavailable the sweep runs
    serially in this process."""
    import multiprocessing

    _ensure_real_bundles()
    trust_args = _trust_config_args()
    indices = [(i, j) for i in range(len(PACKAGES)) for j in range(len(PINS_LIST))]
    workers = max(1, min(os.cpu_count() or 1, 8))
    if workers > 1 and hasattr(os, "fork") and "fork" in multiprocessing.get_all_start_methods():
        chunks = [indices[k::workers] for k in range(workers)]
        ctx = multiprocessing.get_context("fork")
        with ctx.Pool(workers) as pool:
            results = pool.starmap(
                _run_cells,
                [(chunk, str(tmp_path / f"w{k}"), trust_args) for k, chunk in enumerate(chunks)],
            )
    else:
        results = [_run_cells(indices, str(tmp_path / "w0"), trust_args)]
    rows: list = []
    skipped = 0
    skip_reasons: dict = {}
    for r_rows, r_reasons in results:
        for i, j, verdict, output in r_rows:
            rows.append(_Row(_resolve_bundle_san(PACKAGES[i]), _resolve_pins_san(PINS_LIST[j]), verdict, output))
        for k, v in r_reasons.items():
            skipped += v
            skip_reasons[k] = skip_reasons.get(k, 0) + v
    rows.sort(key=lambda r: (str(r.pkg), str(r.pins)))
    return _Sweep(rows, skipped, skip_reasons)


@pytest.fixture(scope="module")
def sweep(tmp_path_factory) -> _Sweep:
    return _sweep_space(tmp_path_factory.mktemp("spec-bfs"))


def _assert_no_counterexamples(name: str, sweep: _Sweep, bad: list) -> None:
    """``bad`` is ``[(pkg, pins, expected, got, output)]``; the first ten
    are quoted, the gating is stated, so the message is actionable and the
    skipped rows are never mistaken for checked ones."""
    print(f"{name}: {sweep.gating()}; {len(bad)} counterexample(s)")
    if not bad:
        return
    lines = [f"{name} violated in {len(bad)} of {len(sweep.rows)} rows ({sweep.gating()}). "
             f"First {min(10, len(bad))}:"]
    for pkg, pins, expected, got, output in bad[:10]:
        lines.append(
            f"  pkg = {pkg}\n  pins = {pins}\n  expected = {expected}\n  got = {got}\n"
            f"  output:\n{output}"
        )
    pytest.fail("\n".join(lines))


# --- Spec agreement -----------------------------------------------------


def test_implementation_matches_spec(sweep):
    """For every (Package, Pins), spec_verdict == real_verdict.

    This is the implementation conformance check: any divergence
    between the TLA+-mirror `audit_spec()` and the actual Python
    `audit()` Click command is a regression. The counterexample names
    the exact (pkg, pins) so it's actionable.
    """
    bad = []
    for row in sweep.rows:
        expected = audit_spec(row.pkg, row.pins)
        if row.verdict != expected:
            bad.append((row.pkg, row.pins, expected, row.verdict, row.output))
    _assert_no_counterexamples("Spec/impl agreement", sweep, bad)


# --- Invariants I1–I14 and V5 on the implementation ---------------------
#
# Each of I1–I7 (and I8–I14, V5) holds on the actual Python
# implementation. Same enumeration as test_implementation_matches_spec
# but each assertion is the invariant in its raw form. A failure here
# pins down which specific invariant the implementation violated, even
# if test_implementation_matches_spec also fails for the same row.


def _i7_applies(row: _Row) -> bool:
    # I7: an issuer with no SAN is a usage error whatever else is pinned;
    # a model_id / commit_sha pin with neither a SAN nor a key is one too.
    # When it applies, I7 fires first: the other invariants don't apply
    # to that row.
    pins = row.pins
    return pins["san"] is None and (
        pins["issuer_explicit"] is not None
        or (
            (pins.get("model_id") is not None
             or pins.get("commit_sha") is not None)
            and pins["workspace_fp"] is None
        )
    )


def _check(sweep: _Sweep, name: str, applies, expected) -> None:
    """Sweep one invariant: ``applies(row)`` says whether its premise
    holds (I7 rows excluded for every invariant but I7); ``expected(row)``
    gives ``(expected, got)`` and the pair must agree."""
    bad = []
    for row in sweep.rows:
        if name != "I7" and _i7_applies(row):
            continue
        if not applies(row):
            continue
        exp, got = expected(row)
        if exp != got:
            bad.append((row.pkg, row.pins, exp, got, row.output))
    _assert_no_counterexamples(name, sweep, bad)


def test_i7_issuer_or_copin_without_san_is_a_usage_error(sweep):
    _check(sweep, "I7", _i7_applies, lambda r: ("USAGE_ERROR", r.verdict))


def test_i1_san_pin_without_bundle_fails(sweep):
    # I1 — SAN pin + no bundle ⇒ FAILED. Scoped out of customer_dsse:
    # the dsse_bundle is its own upstream evidence (cli.py line
    # ~2750), so a SAN / predicate pin + no Sigstore bundle is not
    # pin-bypass-by-omission for that key_source — see V5b.
    _check(
        sweep, "I1",
        lambda r: r.pins["san"] is not None and r.pkg["bundle"] is ABSENT and not r.is_cd,
        lambda r: ("FAILED", r.verdict),
    )


def test_i2_key_pinned_alone_and_another_signer_fails(sweep):
    # I2: a key pinned, no CI identity beside it, and a run the
    # customer's key did not sign ⇒ FAILED.
    _check(
        sweep, "I2",
        lambda r: (r.pins["workspace_fp"] is not None and r.pins["san"] is None
                   and not r.is_cd),
        lambda r: ("FAILED", r.verdict),
    )


def test_v5_customer_dsse_pinned_verdict(sweep):
    # V5a/V5b/V5c: a run signed with the customer's key is taken where
    # that key is pinned, its hash is intact and it is shown as signed
    # (its predicate matches the {NONE, M1} × {NONE, C1} pin domain),
    # whatever SAN or issuer is pinned too; with no key pinned, or
    # another, it fails.
    def expected(r):
        hash_intact = r.pkg["results_hash"] == r.pkg["results_canonical_hash"]
        pinned = r.pkg["ws_sig"]["signing_key_fp"] == r.pins["workspace_fp"]
        return ("VERIFIED" if hash_intact and pinned else "FAILED", r.verdict)

    _check(sweep, "V5", lambda r: r.is_cd and "shown" not in r.pkg, expected)


def _taken(row: _Row) -> bool:
    return row.verdict in {"VERIFIED", "PARTIALLY_VERIFIED"}


def test_v13_every_run_is_signed_by_a_pinned_identity(sweep):
    # V13: with an identity pinned, an accepted package holds no run,
    # latest or contributing, that no pinned identity signed.
    def expected(r):
        other = _shown(r.pkg)["other"]
        keyed = [r.pkg["ws_sig"]["signing_key_fp"]] if r.is_cd else []
        latest = (r.pkg["bundle"] is not ABSENT and r.pins["san"] is not None
                  or r.pins["workspace_fp"] in keyed)
        beside = other is None or other.get("signer") == r.pins["workspace_fp"]
        return ("every run by a pinned identity",
                "every run by a pinned identity" if latest and beside else "another run taken")

    _check(sweep, "V13",
           lambda r: _taken(r) and (r.pins["san"] or r.pins["workspace_fp"]), expected)


def test_v14_what_is_shown_is_what_was_signed(sweep):
    def altered(r):
        shown = _shown(r.pkg)
        return not shown["as_signed"] or not (shown["other"] or {}).get("as_signed", True)

    assert any(altered(r) for r in sweep.rows)
    _check(sweep, "V14", altered, lambda r: ("FAILED", r.verdict))


def test_v15_a_certificate_names_the_statement_s_commit(sweep):
    _check(sweep, "V15", lambda r: not _shown(r.pkg)["named"],
           lambda r: ("FAILED", r.verdict))


def test_v16_a_signature_over_results_alone_passes_no_run(sweep):
    def rows_only(r):
        ws = r.pkg["ws_sig"]
        return ((ws is not ABSENT and ws.get("key_source") == "workspace")
                or (_shown(r.pkg)["other"] or {}).get("kind") == "rows_only")

    assert any(rows_only(r) for r in sweep.rows)
    _check(sweep, "V16", rows_only, lambda r: ("FAILED", r.verdict))


def test_i3_bundle_issuer_differs_from_resolved_expected_fails(sweep):
    # I3 — bundle present + pin SAN matches but bundle's actual issuer
    # differs from resolved expected: must FAIL. (For real Fulcio
    # bundles, the actual issuer is always GitHub Actions, so this
    # invariant fires when the auditor pinned a non-GitHub explicit
    # issuer alongside the real GitHub SAN.)
    _check(
        sweep, "I3",
        lambda r: (
            r.pkg["bundle"] is not ABSENT
            and r.pins["san"] is not None
            and r.pkg["bundle"]["san"] == r.pins["san"]
            and _resolve_issuer(r.pins) is not None
            and r.pkg["bundle"]["issuer"] != _resolve_issuer(r.pins)
        ),
        lambda r: ("FAILED", r.verdict),
    )


def test_i4_key_pin_mismatch_fails(sweep):
    # I4: a run signed with a customer key other than the pinned one ⇒
    # FAILED.
    _check(
        sweep, "I4",
        lambda r: (
            r.pins["workspace_fp"] is not None
            and r.is_cd
            and r.pkg["ws_sig"]["signing_key_fp"] != r.pins["workspace_fp"]
        ),
        lambda r: ("FAILED", r.verdict),
    )


def test_i5_verified_implies_a_valid_signature_was_checked(sweep):
    # I5 — VERIFIED ⇒ at least one valid signature was checked.
    def expected(r):
        has_valid_bundle = r.pkg["bundle"] is not ABSENT and r.pkg["bundle"]["valid"]
        has_valid_ws = r.pkg["ws_sig"] is not ABSENT and r.pkg["ws_sig"]["valid"]
        return ("a valid bundle or ws_sig", "a valid bundle or ws_sig"
                if (has_valid_bundle or has_valid_ws) else "VERIFIED with no valid evidence")

    _check(sweep, "I5", lambda r: r.verdict == "VERIFIED", expected)


def test_i6_positive_verdict_implies_hash_matches_canonical(sweep):
    # I6 — VERIFIED|PARTIALLY ⇒ results_hash matches canonical (when
    # results_hash is set).
    _check(
        sweep, "I6",
        lambda r: r.verdict in {"VERIFIED", "PARTIALLY_VERIFIED"} and r.pkg["results_hash"] is not None,
        lambda r: (r.pkg["results_canonical_hash"], r.pkg["results_hash"]),
    )


def test_i8_positive_verdict_with_bundle_binds_the_bundle_hash(sweep):
    # I8 — VERIFIED|PARTIALLY with bundle ⇒ bundle_bind_hash present
    # and bundle.bound_hash matches it. Defense-in-depth check beyond
    # Sigstore's verify_artifact: the envelope's explicit
    # bundle_bind_hash is the value the bundle's in-toto Subject digest
    # binds to. results_hash is independently recomputed downstream
    # against the platform's content-integrity signature; it is not
    # part of the bundle-bind check.
    def expected(r):
        if r.pkg.get("bundle_bind_hash") is None:
            return ("bundle_bind_hash present", "no bundle_bind_hash")
        return (r.pkg["bundle_bind_hash"], r.pkg["bundle"]["bound_hash"])

    _check(
        sweep, "I8",
        lambda r: r.verdict in {"VERIFIED", "PARTIALLY_VERIFIED"} and r.pkg["bundle"] is not ABSENT,
        expected,
    )


def test_i9_verified_implies_every_present_signature_is_valid(sweep):
    # I9 (refined) — VERIFIED ⇒ every present signature is valid,
    # EXCEPT when the ws_sig carries key_source ∈ {sigstore,
    # customer_dsse, unverifiable_orphan}. Sigstore-tagged ws_sig is
    # the issuer's redundant notarization (bundle is the trust anchor;
    # the ws_sig signature is intentionally not re-verified).
    # customer_dsse-tagged ws_sig: the offline-verified customer-signed
    # DSSE Statement is the trust anchor — same trust-anchor class as
    # sigstore; the envelope ws_sig is not re-verified. Orphan-tagged
    # ws_sig has signing_key_fp by definition not in the issuer's
    # published key set; ws_sig.valid is "unknown" rather than
    # "invalid". For all three, ws_sig.valid is not part of the
    # VERIFIED preconditions. Mirrors the audit.tla
    # I9_AllPresentSignaturesValid refinement (skip set
    # {KS_SIGSTORE, KS_CUSTOMER_DSSE, KS_ORPHAN}).
    def expected(r):
        if r.pkg["bundle"] is not ABSENT and not r.pkg["bundle"]["valid"]:
            return ("every present signature valid", "VERIFIED with invalid bundle present")
        if r.pkg["ws_sig"] is not ABSENT:
            ws_ks = r.pkg["ws_sig"].get("key_source", "legacy")
            if ws_ks not in ("sigstore", "customer_dsse", "unverifiable_orphan") \
                    and not r.pkg["ws_sig"]["valid"]:
                return ("every present signature valid",
                        f"VERIFIED with invalid ws_sig present (key_source={ws_ks!r})")
        return ("every present signature valid", "every present signature valid")

    _check(sweep, "I9", lambda r: r.verdict == "VERIFIED", expected)


def test_i10_unbindable_bundle_is_never_verified(sweep):
    # I10 — bundle present + results_hash = NONE ⇒ not VERIFIED. The
    # bundle has no artifact to bind to and Sigstore verify_artifact
    # cannot run; the implementation must emit UNVERIFIED or FAILED.
    _check(
        sweep, "I10",
        lambda r: r.pkg["bundle"] is not ABSENT and r.pkg["results_hash"] is None,
        lambda r: ("UNVERIFIED or FAILED",
                   r.verdict if r.verdict not in {"UNVERIFIED", "FAILED"} else "UNVERIFIED or FAILED"),
    )


def test_i11_verified_with_bundle_and_san_pin_means_san_matches(sweep):
    # I11 — VERIFIED with bundle + SAN pin ⇒ bundle.san = pin.san.
    # Defense-in-depth on top of policy.Identity's SAN check.
    _check(
        sweep, "I11",
        lambda r: r.verdict == "VERIFIED" and r.pkg["bundle"] is not ABSENT and r.pins["san"] is not None,
        lambda r: (r.pins["san"], r.pkg["bundle"]["san"]),
    )


def test_i12_verified_with_bundle_and_model_pin_means_model_matches(sweep):
    # I12 — VERIFIED + bundle + model_id pin ⇒
    # bundle.predicate_model_id = pin.model_id. Defends against
    # cross-model substitution.
    _check(
        sweep, "I12",
        lambda r: (r.verdict == "VERIFIED" and r.pkg["bundle"] is not ABSENT
                   and r.pins.get("model_id") is not None),
        lambda r: (r.pins["model_id"], r.pkg["bundle"].get("predicate_model_id")),
    )


def test_i13_verified_with_bundle_and_commit_pin_means_commit_matches(sweep):
    # I13 — VERIFIED + bundle + commit_sha pin ⇒
    # bundle.predicate_commit_sha = pin.commit_sha. Defends against
    # replay of an older verification run.
    _check(
        sweep, "I13",
        lambda r: (r.verdict == "VERIFIED" and r.pkg["bundle"] is not ABSENT
                   and r.pins.get("commit_sha") is not None),
        lambda r: (r.pins["commit_sha"], r.pkg["bundle"].get("predicate_commit_sha")),
    )


def test_i14_verified_with_bundle_has_a_valid_bind(sweep):
    # I14 — VERIFIED + bundle present ⇒ bundle_bind_hash equals the
    # bundle's Subject digest AND, when bundle_bind_signature is
    # populated, the signature is valid. The verifier reads
    # bundle_bind_hash off the envelope and compares directly with no
    # canonicalisation; older envelopes that omit the field cannot
    # earn VERIFIED.
    def expected(r):
        if r.pkg.get("bundle_bind_hash") is None:
            return ("bundle_bind_hash present", "no bundle_bind_hash")
        if r.pkg["bundle"]["bound_hash"] != r.pkg["bundle_bind_hash"]:
            return (r.pkg["bundle_bind_hash"], r.pkg["bundle"]["bound_hash"])
        if r.pkg.get("bundle_bind_signature") in ("INVALID", "KEY_UNRESOLVABLE"):
            return ("VALID bundle_bind_signature", r.pkg.get("bundle_bind_signature"))
        return ("valid bind", "valid bind")

    _check(sweep, "I14", lambda r: r.verdict == "VERIFIED" and r.pkg["bundle"] is not ABSENT, expected)


# --- Scenario-knob invariants (V6..V12) -------------------------------
#
# Targeted unit-level coverage for the new audit_spec post-processing
# layers added 2026-05-27 (gap #254 / #258 backfill). The TLA+ spec
# verifies the abstract operator's behaviour exhaustively over the
# pinned-envelope state space; these tests verify the spec mirror in
# `audit_spec` matches that behaviour on representative inputs.
#
# The model-only (V10/V11/V12) and orphan-results (V8/V9) and
# sufficiency (V6/V7) branches all post-process the envelope verdict
# via local enum/boolean knobs — no Sigstore minting required, no
# real-code invocation needed (cli.py-side coverage lives in
# tests/test_cli.py). These are spec-mirror sanity checks.

_DEFAULT_PINS_NONE = {
    "san": None,
    "issuer_explicit": None,
    "workspace_fp": None,
    "model_id": None,
    "commit_sha": None,
}


def _envelope_unverified():
    """Canonical no-evidence envelope: spec mirror returns UNVERIFIED."""
    return {
        "bundle": ABSENT,
        "ws_sig": ABSENT,
        "results_hash": None,
        "results_canonical_hash": "h1",
        "bundle_bind_hash": None,
        "bundle_bind_signature": None,
    }


def test_v10_model_only_emits_model_only():
    pkg = dict(_envelope_unverified(), is_model_only=True)
    assert audit_spec(pkg, _DEFAULT_PINS_NONE) == "MODEL_ONLY"


def test_v11_model_only_with_pinning_is_usage_error():
    pkg = dict(_envelope_unverified(), is_model_only=True)
    for pin_field in ("san", "workspace_fp", "model_id", "commit_sha"):
        pins = dict(
            _DEFAULT_PINS_NONE,
            **{pin_field: "san_gh_a" if pin_field == "san" else "x"},
        )
        assert audit_spec(pkg, pins) == "USAGE_ERROR", pin_field


def test_v12_model_only_only_emitted_on_model_only_input():
    # An envelope with is_model_only=FALSE never emits MODEL_ONLY,
    # regardless of pin / sufficiency / orphan state.
    for orphan in (False, True):
        for allow in (False, True):
            for suff in ("SUFF_ALL", "SUFF_INSUFFICIENT",
                          "SUFF_PENDING", "SUFF_NA"):
                pkg = dict(
                    _envelope_unverified(),
                    has_orphan_results=orphan,
                    sufficiency_state=suff,
                )
                pins = dict(_DEFAULT_PINS_NONE, allow_orphan_results=allow)
                assert audit_spec(pkg, pins) != "MODEL_ONLY", (
                    f"MODEL_ONLY leaked into envelope branch: "
                    f"orphan={orphan}, allow={allow}, suff={suff}"
                )


def test_v8_orphan_results_fail_close_default():
    # Envelope verdict UNVERIFIED (no evidence) + orphan + allow=False
    # demotes to FAILED.
    pkg = dict(_envelope_unverified(), has_orphan_results=True)
    pins = dict(_DEFAULT_PINS_NONE, allow_orphan_results=False)
    assert audit_spec(pkg, pins) == "FAILED"


def test_v9_allow_orphan_results_demotes_to_partial():
    pkg = dict(_envelope_unverified(), has_orphan_results=True)
    pins = dict(_DEFAULT_PINS_NONE, allow_orphan_results=True)
    assert audit_spec(pkg, pins) == "PARTIALLY_VERIFIED"


def test_v6_pending_sufficiency_demotes_verified():
    # Build a customer_dsse VERIFIED envelope (audit_spec returns
    # VERIFIED on the customer_dsse terminal dispatch with matched
    # predicate / fingerprint and canonical hash intact). Then add
    # sufficiency_state = SUFF_PENDING — verdict must drop to
    # PARTIALLY_VERIFIED.
    pkg = {
        "bundle": ABSENT,
        "ws_sig": {
            "key_source": "customer_dsse",
            "signing_key_fp": "fp_a",
            "claimed_fp": None,
            "valid": True,
            "message_hash": "h1",
        },
        "results_hash": "h1",
        "results_canonical_hash": "h1",
        "bundle_bind_hash": None,
        "bundle_bind_signature": None,
    }
    pins = dict(_DEFAULT_PINS_NONE, workspace_fp="fp_a")
    # Without sufficiency knob → VERIFIED.
    assert audit_spec(pkg, pins) == "VERIFIED"
    # With SUFF_PENDING → PARTIALLY_VERIFIED.
    pkg_pending = dict(pkg, sufficiency_state="SUFF_PENDING")
    assert audit_spec(pkg_pending, pins) == "PARTIALLY_VERIFIED"


def test_v7_insufficient_sufficiency_demotes_verified():
    pkg = {
        "bundle": ABSENT,
        "ws_sig": {
            "key_source": "customer_dsse",
            "signing_key_fp": "fp_a",
            "claimed_fp": None,
            "valid": True,
            "message_hash": "h1",
        },
        "results_hash": "h1",
        "results_canonical_hash": "h1",
        "bundle_bind_hash": None,
        "bundle_bind_signature": None,
        "sufficiency_state": "SUFF_INSUFFICIENT",
    }
    pins = dict(_DEFAULT_PINS_NONE, workspace_fp="fp_a")
    assert audit_spec(pkg, pins) == "PARTIALLY_VERIFIED"


def test_orphan_demotion_never_overrides_failed():
    # A FAILED envelope verdict + orphan + allow=True should NOT
    # promote to PARTIALLY_VERIFIED. The orphan demotion fires only
    # on positive-class verdicts.
    pkg = {
        # workspace_fp pin + no ws_sig = I2 FAILED.
        "bundle": ABSENT,
        "ws_sig": ABSENT,
        "results_hash": None,
        "results_canonical_hash": "h1",
        "bundle_bind_hash": None,
        "bundle_bind_signature": None,
        "has_orphan_results": True,
    }
    pins = dict(_DEFAULT_PINS_NONE, workspace_fp="fp_a",
                 allow_orphan_results=True)
    assert audit_spec(pkg, pins) == "FAILED"


# --- Post-quantum acceptance: formal/AuditPostQuantum.tla ---------------
#
# The shipped post-quantum checks, driven through every state of the
# module (formal/check_post_quantum.py builds them with real ML-DSA-87
# keys), give the module's verdict, and each guard's regression is caught.


def _post_quantum_checker():
    import importlib.util
    from pathlib import Path

    path = Path(__file__).resolve().parent.parent / "formal" / "check_post_quantum.py"
    spec = importlib.util.spec_from_file_location("check_post_quantum", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_post_quantum_acceptance_is_the_module_s():
    checker = _post_quantum_checker()
    problems = checker.check()
    assert problems == [], "\n".join(problems[:10])


@pytest.mark.parametrize("mutant", ["require_unanchored", "pairing_ignored",
                                    "pin_skips_contributing_dsse", "pin_latest_only",
                                    "pin_reads_metadata", "contrib_dsse_unchecked"])
def test_post_quantum_regression_is_caught(mutant):
    checker = _post_quantum_checker()
    assert mutant in checker.MUTANTS
    with checker._mutant(mutant):
        assert checker.check(), f"regression {mutant} was not caught"


# --- Post-quantum BFS through the audit command --------------------------
#
# The function-level conformance above leaves the audit command's wiring
# to this sweep: a package with a latest run and a contributing run, each
# of every kind (keyless, or a DSSE bundle signed with the customer's own
# key), every companion-signature state and, for a DSSE row, its ECDSA
# signature valid or not, audited by the real `audit` command under every
# auditor setting the module ranges over (the platform key set's pairing,
# the companion's pin, the requirement on or off, the customer's key
# pinned or not). The command's verdict must be the module's: FAILED
# unless `PackageAccept` holds (`formal/check_post_quantum.py`,
# `package_accept`, transcribes it), and then VERIFIED, or PARTIALLY
# VERIFIED where a row carries no statement of the customer's
# (`formal/FiledStatuses.tla`).
#
# Apart from a DSSE row's signature, the classical side is held at one
# point every row passes (a valid ECDSA signature by an embedded key,
# results hashing to the signed hash, no Sigstore bundle, no other pin):
# it covers the post-quantum dimension because no post-quantum check
# reads anything else of a row, and the classical invariants above are
# swept over that side already.
# The key ECDSA-signed content names (`named`) reaches only reports,
# manifests and design bundles, never a run row, so it is held at none
# here; the function-level conformance covers it.

PQ_STATES = ("genuine", "none", "other_key", "other_msg", "invalid")
PQ_KINDS = ("keyless", "cdsse")
#: Every row the sweep builds: (kind, companion-signature state, the DSSE
#: signature), the last valid or not for a DSSE row alone.
PQ_ROWS = tuple((k, s, "valid") for k in PQ_KINDS if k != "cdsse" for s in PQ_STATES) + tuple(
    ("cdsse", s, d) for s in PQ_STATES for d in ("valid", "invalid"))


def _pq_row_fields(state: str) -> dict:
    """The module's fields of a row's companion signature in ``state``:
    who signed, over what, and the key the row claims and carries."""
    return {
        "genuine": dict(sigBy="kp", over="own", claim="kp"),
        "none": dict(sigBy="nokey", over="own", claim="nokey"),
        "other_key": dict(sigBy="ka", over="own", claim="ka"),
        "other_msg": dict(sigBy="kp", over="other", claim="kp"),
        # Bytes that verify under no key: as the module reads it, a
        # signature by the claimed key over something else.
        "invalid": dict(sigBy="kp", over="other", claim="kp"),
    }[state]


def _pq_module_row(kind: str, state: str, dsse: str) -> dict:
    """The module's row (``Rows``) the sweep builds as ``(kind, state,
    dsse)``."""
    return dict(kind=kind, dsse=dsse, ws="pinned", **_pq_row_fields(state))


class _PqKeys:
    """The ECDSA keys every row is signed with (the run key, and the
    customer's DSSE key), as files the command reads."""

    def __init__(self, tmp: str):
        from pathlib import Path

        self.dir = Path(tmp)
        self.run = ec.generate_private_key(ec.SECP256R1())
        self.customer = ec.generate_private_key(ec.SECP256R1())
        self.run_pem = self.run.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
        (self.dir / "run.pub.pem").write_text(self.run_pem)
        (self.dir / "customer.pem").write_bytes(self.customer.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()))
        (self.dir / "customer.pub.pem").write_bytes(self.customer.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))

    def pq_pub_path(self, checker) -> str:
        from cryptography.hazmat.primitives.asymmetric import mldsa

        path = self.dir / "companion.pub.pem"
        if not path.exists():
            key = mldsa.MLDSA87PublicKey.from_public_bytes(checker.RAW["kp"])
            path.write_bytes(key.public_bytes(serialization.Encoding.PEM,
                                              serialization.PublicFormat.SubjectPublicKeyInfo))
        return str(path)


def _pq_signature_fields(checker, state: str, message: bytes) -> dict:
    """The companion-signature fields of a row in ``state`` over ``message``
    (its results hash, or its bundle's PAE)."""
    from mipiti_verify import post_quantum as PQ

    f = _pq_row_fields(state)
    if f["sigBy"] == "nokey":
        return {}
    signed = message if f["over"] == "own" else b"another run's message"
    signature = checker._sign(f["sigBy"], signed)
    if state == "invalid":
        raw = bytearray(base64.b64decode(signature))
        raw[0] ^= 1
        signature = base64.b64encode(bytes(raw)).decode()
    return {"algorithm": PQ.ML_DSA_87, "signature": signature,
            "key_fingerprint": checker.FP[f["claim"]],
            "public_key": base64.b64encode(checker.RAW[f["claim"]]).decode()}


def _pq_row(checker, keys: _PqKeys, kind: str, state: str, dsse: str, aid: str) -> tuple:
    """``(content_integrity, results_canonical)`` of a run row; a DSSE row's
    ECDSA signature made not to verify where ``dsse`` is ``invalid``."""
    from mipiti_verify.customer_dsse_signer import compute_pae, sign_verification_statement

    canonical = json.dumps([{"assertion_id": aid, "tier": 1, "result": "pass",
                             "signed_at": "2026-05-01T00:00:00+00:00"}],
                           sort_keys=True, separators=(",", ":"))
    h = "sha256:" + hashlib.sha256(canonical.encode()).hexdigest()
    if kind == "cdsse":
        bundle = json.loads(sign_verification_statement(
            model_id="m1", tier=1, content_hash=h, pipeline={"provider": "jenkins"},
            assertions=[{"id": aid}], results=json.loads(canonical),
            key_path=keys.dir / "customer.pem"))
        pae = compute_pae(base64.b64decode(bundle["payload"]))
        bundle.update({f"pq_{k}": v
                       for k, v in _pq_signature_fields(checker, state, pae).items()})
        if dsse == "invalid":
            raw = bytearray(base64.b64decode(bundle["signature"]))
            raw[-1] ^= 1
            bundle["signature"] = base64.b64encode(bytes(raw)).decode()
        return ({"key_source": "customer_dsse", "results_hash": h, "bundle_bind_hash": h,
                 "dsse_bundle": json.dumps(bundle)}, canonical)
    der = keys.run.public_key().public_bytes(serialization.Encoding.DER,
                                             serialization.PublicFormat.SubjectPublicKeyInfo)
    # A keyless row's classical evidence is a Fulcio bundle, which cannot be
    # minted offline; the post-quantum checks treat every row the customer's
    # key did not sign alike (keyless, or notarized by the platform alone),
    # so a platform-notarized row stands for the kind.
    ci = {"key_source": "platform",
          "results_hash": h,
          "signature": base64.b64encode(keys.run.sign(h.encode(), ec.ECDSA(hashes.SHA256()))).decode(),
          "key_fingerprint": hashlib.sha256(der).hexdigest(),
          "public_key_pem": keys.run_pem}
    fields = _pq_signature_fields(checker, state, h.encode())
    if fields:
        # The workspace companion's signature is apart from the platform's.
        ci["post_quantum"] = ci["workspace_post_quantum"] = fields
    return ci, canonical


def _pq_package(checker, keys, latest: tuple, contributing: tuple) -> dict:
    ci, canonical = _pq_row(checker, keys, *latest, "a1")
    rci, rcanonical = _pq_row(checker, keys, *contributing, "a2")
    return {
        "model": {"id": "m1", "title": "t", "feature_description": "fd", "version": 1,
                  "assets": [], "attackers": [], "trust_boundaries": []},
        "control_objectives": [],
        "controls": [{"id": "C1", "description": "d",
                      "assertions": [
                          {"id": aid, "tier1_status": "pass", "tier1_run_id": run,
                           "tier2_status": "pending", "tier2_run_id": ""}
                          for aid, run in (("a1", "r1"), ("a2", "r2"))]}],
        "verification_run": {"id": "r1", "pipeline": {"provider": "jenkins"},
                             "results": json.loads(canonical), "submitted_at": "",
                             "results_canonical": canonical},
        "provenance": None,
        "content_integrity": ci,
        "contributing_runs": [{"run_id": "r2", "content_integrity": rci,
                               "results_canonical": rcanonical, "assertion_ids": ["a2"]}],
        "assertions_by_control": {}, "sufficiency": {"C1": {"status": "sufficient"}},
    }


def _pq_sweep(tmp: str) -> tuple:
    """``(rows, seconds)``: every cell of the product, as (package fields,
    auditor settings, the module's verdict, the command's)."""
    import itertools
    import time
    from pathlib import Path

    checker = _post_quantum_checker()
    keys = _PqKeys(tmp)
    path = Path(tmp) / "package.json"
    rows = []
    start = time.monotonic()
    for latest, contributing in itertools.product(PQ_ROWS, PQ_ROWS):
        pkg = _pq_package(checker, keys, latest, contributing)
        path.write_text(json.dumps(pkg))
        module_rows = {"latest": _pq_module_row(*latest),
                       "contributing": _pq_module_row(*contributing)}
        for pairing, pin, require, cust_key in itertools.product((False, True), repeat=4):
            args = ["audit", str(path),
                    "--require-post-quantum" if require else "--allow-classical"]
            if pairing:
                args += ["--platform-pubkey", str(keys.dir / "run.pub.pem"),
                         "--platform-pq-pubkey", keys.pq_pub_path(checker)]
            if pin:
                args += ["--expected-workspace-pq-key", checker.FP["kp"]]
            if cust_key:
                args += ["--expected-customer-key", str(keys.dir / "customer.pub.pem")]
            aud = {"pairing": pairing, "pin": pin, "require": require, "custKey": cust_key}
            accepted = checker.package_accept(module_rows, aud)
            got = _classify(CliRunner().invoke(main, args))
            # The row that stands for a keyless one carries no statement of
            # the customer's, so no signed run shows what it passed.
            shown = "keyless" not in (latest[0], contributing[0])
            rows.append(({"latest": latest, "contributing": contributing}, aud,
                         "FAILED" if not accepted else "VERIFIED" if shown
                         else "PARTIALLY_VERIFIED", got))
    return rows, time.monotonic() - start


@pytest.fixture(scope="module")
def pq_sweep(tmp_path_factory):
    return _pq_sweep(str(tmp_path_factory.mktemp("pq-bfs")))


def test_post_quantum_bfs_through_the_audit_command(pq_sweep):
    rows, seconds = pq_sweep
    bad = [(pkg, pins, expected, got) for pkg, pins, expected, got in rows if expected != got]
    assert len(rows) == len(PQ_ROWS) ** 2 * 16
    assert not bad, (f"{len(bad)} of {len(rows)} cells ({seconds:.0f}s) disagree with "
                     "AuditPostQuantum.tla as (pkg, pins, expected, got):\n"
                     + "\n".join(repr(b) for b in bad[:10]))


def test_post_quantum_bfs_reaches_both_verdicts(pq_sweep):
    """The sweep is not vacuous: both verdicts occur in a package of either
    kind. A mixed one never passes here: its bundle needs the key pinned,
    and with that alone the other run is by no pinned identity."""
    rows, _ = pq_sweep
    for lk in PQ_KINDS:
        for ck in PQ_KINDS:
            seen = {got for pkg, _p, _e, got in rows
                    if pkg["latest"][0] == lk and pkg["contributing"][0] == ck}
            accepted = "VERIFIED" if lk == "cdsse" else "PARTIALLY_VERIFIED"
            assert seen == ({accepted, "FAILED"} if lk == ck else {"FAILED"}), (lk, ck, seen)
