# `mipiti-verify audit` — formal spec

This directory contains a TLA+ specification of the security
invariants of the `audit` command (compromised-platform threat
model) and a Python BFS test that checks the actual implementation
against the same invariants. It complements the `VerificationPipeline`
spec in this directory which covers the verification pipeline's
fail-closed properties.

The bundle-binding contract (I14) is observable purely from the
envelope: the `content_integrity` block carries `bundle_bind_hash`
(and optionally `bundle_bind_signature`); the verifier compares
the value against the bundle's in-toto Subject digest directly,
with no canonicalisation. This verifier version requires
post-cutover envelopes — older envelopes that omit
`bundle_bind_hash` are rejected when a Sigstore bundle is
present.

## Files

- `audit.tla` — TLA+ module. Models the verifier as a pure function
  `Audit(Package, Pins) → Verdict` with cryptographic primitives
  abstracted as oracles. Invariants `I1`–`I14` encode the security
  properties of the **legacy** `results_hash`-scoped inline signature
  path.
- `audit_main_<key source>.cfg` / `audit_bind_<key source>.cfg`: TLC
  configs for the compositional split of the legacy path (see
  `COMPOSITION.md`).
- `audit_main_shown.cfg`: TLC config for what the package shows of its
  runs (`shown`): a contributing run beside the latest, each signed one of
  the ways a run can be, shown as it was signed or not, under a
  certificate that names its repository's own host and commit or not.
  Checks `ConfigShownInvariants` (V13..V17); CI also drops each guard in
  turn and requires its property to be violated.
- `audit_main_orphan_results_blocked.cfg` /
  `audit_main_orphan_results_allowed.cfg` /
  `audit_main_model_only.cfg` /
  `audit_main_sufficiency.cfg` — TLC configs for the four
  scenario-knob slices. Each varies a single new state variable
  (`has_orphan_results`, `is_model_only`, `sufficiency_state`) and
  checks the `ConfigScenarioInvariants` set (V6..V12). Each runs
  in <10s on the configured constants. The orphan-results scenario
  is split across two cfgs by the `AllowOrphanResults` CONSTANT
  (FALSE = fail-closed default → FAILED; TRUE = override active →
  PARTIALLY_VERIFIED), since pinning a BOOLEAN scenario value via
  the .cfg's CONSTANTS block is cheaper than letting TLC explore
  both values in one run.
- `audit_manifest.tla` — TLA+ module for the **manifest signature
  path** (Option β; `docs/audit-pack-signing.md` in the parent
  repo). Models the verifier as a pure function
  `AuditManifest(Pack) → Verdict` over packs carrying the new
  `content_integrity.manifest` block. Invariants `B1`–`B7` encode
  authenticity, per-section integrity, tamper detection, backward
  compatibility, and selective-disclosure soundness.
- `audit_manifest_platform.cfg` / `audit_manifest_workspace.cfg` —
  TLC configs for the per-key_source slices of the manifest path
  (KS_PLATFORM / KS_WORKSPACE — the two classes where the manifest
  signature is the trust anchor; Sigstore and customer_dsse cover
  the whole body via DSSE and don't need the manifest).
- `AuditPostQuantum.tla` — TLA+ module for the **post-quantum half** of
  acceptance: what accepting an ML-DSA-87 signature guarantees apart
  from ECDSA, against an attacker who can forge any ECDSA signature,
  writes every claim in the package and holds an ML-DSA-87 key of their
  own. Two specifications:
  - one artifact (`Spec_artifact`), as `post_quantum.check` judges it: the
    companion the trusted key set pairs with its ECDSA key and whether
    the set holds that key, the key ECDSA-signed content names, who made
    the signature and over what, the key the artifact claims and the key
    it carries, the algorithm it names, and `--require-post-quantum`
    (default) or `--allow-classical`. Properties: with the requirement
    on, an accepted artifact carries the genuine companion's signature
    over its own message (`RequireMeansCompanion`: a key only the
    artifact names or carries is refused, since a forger writes that
    name); under the trusted pairing a stripped, swapped or invalid
    companion signature is refused whatever the requirement
    (`PairingRefusesStrip`); a key ECDSA-signed content names holds
    (`NamedKeyHolds`); a classical artifact is accepted only where the
    auditor allowed it and nothing pairs or names a companion
    (`ClassicalOnlyWhenAllowed`).
  - a package (`Spec_package`): a latest run and a contributing run, each
    keyless or a DSSE bundle signed with the customer's own key, as the
    audit command accepts it (`PackageAccept`), under every auditor
    setting: the platform key set's pairing, the companion's pin
    (`--expected-workspace-pq-key`), the requirement, the customer's key
    (`--expected-customer-key` or `--expected-workspace-key`). Each row's
    own check (a DSSE row's bundle against the pinned customer key, then
    the row's post-quantum check, paired by the platform's key set or,
    for a DSSE row, by the pin) composes with the pin on every row.
    Properties: with the customer's key pinned every row of an accepted
    package is signed with it (`PinnedKeyOnEveryRow`);
    under the pin every row of an accepted package carries the pinned
    companion's signature over its own results hash or bundle PAE
    (`PinEveryRow`); with the requirement on every row carries the
    genuine companion's (`PackageRequireMeansCompanion`); a DSSE row,
    latest or contributing, is accepted only with its ECDSA signature
    verified against the pinned customer key (`DsseRowVerified`); a
    package of genuine DSSE runs is accepted under both pins whatever the
    requirement, with no platform key set (`GenuinePinnedAccepted`, the
    completeness that catches the pin not pairing a DSSE row, an
    over-refusal no safety property sees); the verdict reads nothing the package says of its workspace
    (`PinReadsNoMetadata`).
- `AuditPostQuantumProofs.tla` — the TLAPS proof of every property above
  for the shipped verifier (107 obligations).
- `audit_pq_artifact.cfg` / `audit_pq_package.cfg` — TLC configs (4,320
  and 186,624 states, seconds each). CI runs each, then each mutant
  against the property its guard keeps (`pairing_ignored`,
  `require_ignored`, `require_unanchored`; `pin_latest_only`,
  `pin_reads_metadata`, `pin_not_paired`, `contrib_dsse_unchecked`,
  `key_pin_not_everywhere`),
  each of which must be violated, and each witness, which must be
  reached.
- `check_post_quantum.py` — conformance: with real ML-DSA-87 keys it
  builds every artifact and row of the module and drives the shipped
  `post_quantum.check`, `cli._workspace_pq_pin_failure`,
  `cli._verify_contributing_runs` and `cli._contributing_dsse_failure`;
  every verdict must be the module's, and six code regressions, one per
  guard, must each be caught. Its `package_accept` transcribes
  `PackageAccept` for the BFS. Run by `tests/test_spec_invariants.py`.
- `../tests/test_spec_invariants.py` — Python BFS. Enumerates the
  same finite cross-product `Package × Pins` once per session, runs
  the actual Python `audit()` Click command on each materialised
  package, and asserts each invariant, as one test function over the
  collected rows, on the real verdict; a violation fails that
  invariant's test with every counterexample as `(pkg, pins,
  expected, got)`, the first ten quoted. In CI (with `id-token:
  write` permission) bundle-present rows mint real Sigstore bundles
  via Fulcio; locally and in fork-PR runs, those rows skip inside
  the sweep and the assertion message states how many.

## Running TLC

Requires the TLA+ Toolbox or the `tla2tools.jar` distribution
(`https://github.com/tlaplus/tlaplus/releases`). With `tla2tools.jar`
on the classpath:

```bash
# Legacy results_hash path (one per key_source class):
java -cp tla2tools.jar tlc2.TLC -config audit_main_platform.cfg audit.tla
# Manifest signature path (one per key_source class):
java -cp tla2tools.jar tlc2.TLC -config audit_manifest_platform.cfg audit_manifest.tla
java -cp tla2tools.jar tlc2.TLC -config audit_manifest_workspace.cfg audit_manifest.tla
# Post-quantum acceptance (one artifact; a package):
java -cp tla2tools.jar tlc2.TLC -config audit_pq_artifact.cfg AuditPostQuantum.tla
java -cp tla2tools.jar tlc2.TLC -config audit_pq_package.cfg AuditPostQuantum.tla
# Its proof:
tlapm AuditPostQuantumProofs.tla
```

State spaces are small to medium (manifest sub-configs ~221K
distinct states each, ~1-2 s of TLC time; legacy sub-configs
1-9 min). A successful run reports `Model checking completed.
No error has been found.` and one or more states with each
invariant satisfied.

If an invariant fails, TLC emits a counterexample trace — a
specific `(pkg, pins)` value violating the invariant. That value
should be added as a regression test in
`test_spec_invariants.py` and then fixed in `cli.py`.

## Running the Python BFS

```bash
cd verify
py -m pytest tests/test_spec_invariants.py -v
```

The BFS does *not* require TLC. It is a self-contained pytest
file. The TLA+ spec exists as documentation of the
invariants and as a separate, mechanically-checkable artefact.

The BFS has a post-quantum dimension (`test_post_quantum_bfs_*`): a
package with a latest run and a contributing run, each of either kind
(a DSSE bundle signed with the customer's own key, and a row that key
did not sign, which stands for keyless rows: their classical Fulcio
bundle cannot be minted offline, and the post-quantum checks treat them
alike), each in every companion-signature state (genuine over its own
message, none, by another key, over another message, invalid) and, for a
DSSE row, with its ECDSA signature valid or not, with real ML-DSA-87
keys, audited by the real command under every auditor setting the
module ranges over: the platform key set's pairing (`--platform-pubkey`
with `--platform-pq-pubkey`) or none, the companion's pin
(`--expected-workspace-pq-key`) or none, `--require-post-quantum` or
`--allow-classical` (set on each command, overriding the suite's
default), and the customer's key (`--expected-customer-key`) or
none. That is 15 × 15 rows × 16 settings = 3,600 audits. Its verdict
must be VERIFIED where the module's `PackageAccept` holds
(`check_post_quantum.package_accept` transcribes it), FAILED otherwise;
a disagreement is reported as `(pkg, pins, expected, got)`. Apart from
a DSSE row's signature, the classical side is held where every row
passes it: no post-quantum check reads anything else of a row, and the
classical invariants are swept above. The key ECDSA-signed content
names reaches no run row and is covered by `check_post_quantum.py`.

## Threat model and assumptions

**Primary threat**: a compromised Mipiti platform (i.e., the platform's
report-signing key is in attacker hands) attempts to ship a fabricated
audit package. The auditor uses pin flags (`--expected-ci-identity` /
`--expected-model-id` / `--expected-commit-sha` /
`--expected-customer-key` or `--expected-workspace-key`) to bind the
audit to upstream evidence the platform cannot forge.

**In scope** (covered by invariants `I1`–`I14` and `V1`–`V17`):
- Pin-bypass by omitting upstream evidence, in the latest run or in a
  contributing one.
- Forged Sigstore bundle from an attacker-controlled CI identity, or from
  a CI service that does not host the repository its certificate names.
- A run signed with an attacker-held key in the customer key's place.
- A model, pipeline or result shown otherwise than the run signed it.
- A status filed with an assertion that the runs in the package do not show
  or deny (`FiledStatuses.tla`, not this module).
- Cross-model substitution (real audit for a different model).
- Replay (real audit from an older verification run / different commit).
- Issuer self-attestation (bundle declaring its own issuer to bypass the pin).
- Tampered results (canonical hash mismatch) regardless of signature presence.
- Bundle bound to a different artifact than the package's claimed `results_hash`.

**Out of scope (assumed)**:

- *Auditor environment is trustworthy*. If the machine running
  `mipiti-verify audit` is compromised, the attacker can rewrite the
  pin values themselves; no client-side check defends against that.
- *Sigstore's trust root is honest*. The TUF root, Fulcio CA, and Rekor
  signing keys are taken on faith. For air-gapped or paranoid
  verification, pin a frozen trust config with `--sigstore-trust-config`
  so audit time has no outbound dependency.
- *Customer's CI / workspace key is confidential*. The pin's structural
  defense rests on "only the customer can produce evidence binding to
  the customer's identity." If the attacker holds the customer's GitHub
  Actions OIDC or the workspace ECDSA private key, they can produce
  evidence that legitimately matches every pin. **Customers MUST**:
  - Generate the workspace ECDSA private key on a trusted machine and
    keep it in a secrets manager (cloud KMS, GitHub Actions repository
    secrets, Vault, etc.) — never on a developer laptop or shared drive.
  - Restrict CI workflows that can mint Sigstore bundles to protected
    branches and the necessary `permissions: id-token: write` scope.
- *The `mipiti-verify` binary itself is not downgraded*. Pin
  `mipiti-verify` to a specific version digest in CI:
  - GitHub Action users: pin by commit SHA, e.g.
    `uses: mipiti/mipiti-verify-action@<40-char-sha>`, not `@v0.34` or
    `@main`.
  - pip users: install from a hash-locked requirements file with
    `pip install --require-hashes -r requirements.lock`. PyPI
    publishing uses Trusted Publishing + Sigstore attestations, so
    the version pin chains back to the same Sigstore trust root the
    audit verifier itself uses.

**Pin layering — what each pin defends against**:

| Pin | Standalone use | Needs beside it |
|---|---|---|
| `--expected-ci-identity` (+ `--expected-issuer`) | ✓ | — |
| `--expected-customer-key` / `--expected-workspace-key` (one key, as a file or a fingerprint) | ✓ | nothing |
| `--expected-issuer` | usage error | `--expected-ci-identity` (policy.Identity needs both SAN and issuer) |
| `--expected-model-id` | usage error | `--expected-ci-identity` or the key pin (a predicate means something only where its signer is pinned) |
| `--expected-commit-sha` | usage error | the same |

An identity pin holds for every run the package shows, latest and
contributing: a keyless run meets it by the CI identity, a run signed with
the customer's key by the key pin, and a run only the platform vouches for
by neither, so it fails. A package holding both kinds of run needs both
pins.

The reason model_id and commit_sha cannot stand alone: whoever signs a
statement writes its predicate. An attacker who can mint *any* Fulcio
bundle (under their own CI's OIDC), or sign with any key, can craft
predicate values matching any auditor pin. The SAN or key pin is what
constrains *whose* statement it is. Since the flag's advertised purpose
is compromised-platform defense, the audit fails closed (exit 2) when
a predicate pin is set with neither: same precedent as
`--expected-issuer` alone, which has zero effect (`policy.UnsafeNoOp`
is chosen instead). Auditors with the narrower "I just want a
cross-model sanity check" use case can perform that check by
inspecting the audit's printed `predicate.model_id` line manually,
or by reading the bundle's predicate out-of-band.

**Operational hardening**:

- *Input size cap*. The audit refuses to load files larger than 64 MB
  to prevent a malicious gigabyte-sized package from OOMing the
  auditor's CI runner. Real audit packages are a few MB at most.
- *HTML report + identity pin = usage error*. HTML reports don't
  carry the upstream evidence (Sigstore bundles, customer-signed
  statements) that identity pins bind to. Passing a pin flag with an
  HTML report fails closed (exit 2) rather than silently exiting 0
  with the pin dropped — same fail-closed reasoning as
  `--expected-issuer` alone.
- *Custom Sigstore trust root, no silent fallback*. When the auditor
  passes `--sigstore-tuf-url` or `--sigstore-trust-config` and the
  installed sigstore-python version doesn't expose the trust-config
  API, the audit fails loudly with a clear error rather than
  silently using the public Sigstore (which would replace the
  auditor's chosen security guarantee).
- *Strict malformed-bundle rule*. A package containing a Sigstore
  bundle but no `content_integrity.results_hash` for it to bind to
  fails the audit unconditionally, regardless of pins or of a
  signature beside it. Without this, the audit could otherwise
  report the content verified via that signature while a
  Sigstore bundle visible in the package was effectively ignored,
  which would mislead the auditor about what was actually verified.

**Naturally mitigated**:
- *Malicious customer presenting a forged audit to a third party*. The
  third party runs `mipiti-verify audit` themselves with pins they
  derived from the customer's public infrastructure (GitHub repo
  workflow file, customer's published workspace public key). The audit
  binds the package to those pins regardless of what the customer
  claims, so a forged package fails the third party's verification.
- *Replay across commits*. The audit binds to a commit SHA via the
  bundle's signed predicate. With `--expected-commit-sha`, the auditor
  rejects any package whose embedded commit SHA differs from the
  release they're certifying. Without the flag, the auditor would need
  to manually inspect the bundle predicate — error-prone but not
  insecure if performed.

## What the abstraction covers and does not cover

**Covered**:
- Pin-bypass-by-omission for SAN, model_id, commit_sha, and workspace
  key (`I1`, `I2`).
- Issuer never self-attested by the bundle (`I3`).
- The pinned key is the one that actually signed (`I4`), and a run signed
  with a customer key passes only where that key is pinned (`V5a`–`V5c`).
- With an identity pinned, every run the package shows is signed by a
  pinned one (`V13`).
- What the package shows of a signed run, its model, pipeline and results,
  is what the run signed (`V14`).
- A certificate comes from the service that hosts the repository it names,
  and names the run's commit (`V15`).
- A signature over the results alone, which names neither the model nor
  the pipeline, passes no run (`V16`).
- Genuine runs, each under a pin, are VERIFIED (`V17`), so none of these is
  met by refusing everything.
- VERIFIED verdict requires actual cryptographic verification (`I5`).
- Content hash binds to actual results, regardless of signature
  presence (`I6`). The BFS surfaced an early version of `cli.py`
  that gated this check on `content_integrity.signature` being
  present — a forged package could ship a real Sigstore bundle
  bound to one hash and tampered `verification_run.results` and
  the audit would not catch the discrepancy. The canonical-hash
  check is now hoisted to run whenever `results_hash` is claimed.
- Usage error for pinning issuer alone (`I7`).
- Bundle bound_hash matches the envelope's `bundle_bind_hash` on
  positive verdict (`I8`) — defense-in-depth on top of Sigstore's
  verify_artifact.
- All present signatures must be valid, not just one (`I9`).
  Strengthens `I5`: a package with a valid bundle and an invalid
  signature beside it is not VERIFIED.
- Unbindable bundle (no results_hash) cannot yield VERIFIED (`I10`).
  A bundle present without the results_hash it was minted to bind
  to is structurally malformed; the audit emits UNVERIFIED rather
  than letting the bundle quietly drop from verification.
- Bundle SAN matches the auditor pin on VERIFIED (`I11`) —
  symmetric counterpart of `I3` for SAN.
- Bundle predicate `model_id` matches the auditor pin (`I12`) —
  defends against cross-model substitution. The model_id is read
  from the bundle's signed in-toto predicate, never from the
  package's outer (unsigned) metadata.
- Bundle predicate `pipeline.commit_sha` matches the auditor pin
  (`I13`) — defends against replay of an older verification run
  for a different commit. Same source: signed predicate, not outer
  metadata.
- Bundle bind via explicit envelope hash (`I14`). The envelope
  carries a `bundle_bind_hash` field that the verifier compares
  *directly* to the bundle's in-toto Subject digest — no
  canonicalisation, no rehashing on either side. When the envelope
  also carries `bundle_bind_signature`, the verifier checks it
  against the platform public key embedded alongside it. A
  Sigstore bundle present in the envelope without `bundle_bind_hash`
  is rejected: an envelope-side binding is required to verify that
  the bundle is bound to the package the auditor was handed. Defends against:
    - issuer-side regressions where the binding value is computed
      one way at signing and another way at verifying;
    - silent acceptance of a bundle whose Subject digest doesn't
      match anything the envelope explicitly commits to;
    - tampered `bundle_bind_hash` (caught by the platform
      signature when populated).
- Pending / insufficient sufficiency demotes a flat VERIFIED to
  PARTIALLY_VERIFIED (`V6` / `V7`). Pending = the backend's
  LLM-collective sufficiency check is still queued; insufficient =
  the controls do not adequately mitigate the threats. Neither is a
  failure — but the proof is incomplete, so claiming VERIFIED
  would overstate. Closes the verdict-side gap from the
  comprehensive envelope-consumer rewrite.
- Orphan results fail-close by default (`V8`); the auditor's
  `--allow-orphan-results` flag demotes to PARTIALLY_VERIFIED
  rather than overriding to VERIFIED (`V9`). An orphan result is
  a verdict whose assertion_id appears in neither the controls
  nor the assumptions block — the cryptographic chain may be
  intact, but the package's INTERNAL CONSISTENCY is broken. Same
  fail-closed precedent as bundle signature INVALID / unbindable
  bundle.
- PDF model-only export emits MODEL_ONLY (`V10` / `V12`) and
  rejects identity-pinning flags with USAGE_ERROR (`V11`). The
  PDF carries no envelope (or `envelope.scope == "model_only"`)
  so identity pins have no upstream evidence to bind to. Without
  the explicit verdict, "Report integrity verified" reads as
  "the model has been verified" — auditor deception. MODEL_ONLY
  surfaces the gap honestly.

**Abstracted away (oracles)**:
- The Sigstore trust chain (Fulcio CA + Rekor inclusion proof + SCT)
  is modelled as a single boolean `bundle.valid`. The TLA+ spec
  cannot prove ECDSA is sound; it can only check that the *call
  structure* uses the primitive correctly.
- ECDSA signature verification is `ws_sig.valid`.
- Canonical fingerprint computation is the identity on the abstract
  `signing_key_fp` field.

**Out of scope**:
- Sigstore TUF root freshness, Rekor witness scheme.
- Attacker compromising Fulcio's signing key.
- Implementation bugs unrelated to the invariants (regex parsing,
  exception ordering). These are caught by the per-feature pytest
  suite, not the BFS spec test.

## When to update the spec

If the threat model changes — for example, a new pin flag is added,
or the verdict logic acquires a new exit path — update `audit.tla`
first to express the new invariant, then run TLC, then update
`cli.py` to satisfy it, then verify the BFS passes. The spec leads;
the implementation follows.
