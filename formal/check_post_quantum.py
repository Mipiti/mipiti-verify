"""The shipped post-quantum acceptance is AuditPostQuantum.tla's.

``AuditPostQuantum.tla`` states what the auditor's acceptance of an
ML-DSA-87 signature guarantees, apart from ECDSA; ``AuditPostQuantumProofs.tla``
proves it for the shipped verifier, and TLC checks it with its mutants. This
checker ties the module to the code: with real ML-DSA-87 keys (the genuine
companion and another, an attacker's), it builds every state of the module
and drives the shipped functions:

- **artifact**: ``post_quantum.check`` with ``REQUIRE`` on and off, for every
  artifact of ``ArtifactSpace`` (a key set consulted or not, the companion it
  pairs and the key it holds, the key ECDSA-signed content names, who made
  the signature and over what, the key the artifact claims and the key it
  carries, the algorithm it names). Its verdict must be the module's
  ``Accept``, and the module's properties must hold of it.
- **pin**: ``cli._workspace_pq_pin_failure`` for the latest row and
  ``cli._verify_contributing_runs`` for a contributing one, for every row of
  ``Rows`` (keyless, workspace-signed, a customer DSSE bundle; who signed it
  and over what; the key it claims and carries; the workspace its unsigned
  fields name). Each verdict must be the module's ``PinOK``.
- **contributing DSSE**: ``cli._contributing_dsse_failure`` on a contributing
  customer DSSE row whose ECDSA signature verifies or not, with the
  customer's key pinned or not. It passes only where the module's ``RowOwn``
  does.

``package_accept`` transcribes the module's ``PackageAccept``: the spec BFS
(``tests/test_spec_invariants.py``) takes the audit command's expected
verdict from it.

Six code regressions, one per guard, must each be caught: the requirement
accepting a key only the artifact names, the trusted pairing ignored, the pin
skipping a contributing customer DSSE row, the pin not reaching contributing
rows, the pin reading the package's workspace field, and a contributing DSSE
row's ECDSA signature left unchecked.

Run from the repository root: ``python formal/check_post_quantum.py``.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import itertools
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from cryptography.hazmat.primitives.asymmetric import mldsa  # noqa: E402

from mipiti_verify import cli  # noqa: E402
from mipiti_verify import post_quantum as PQ  # noqa: E402
from mipiti_verify.customer_dsse_signer import compute_pae  # noqa: E402

KP, KA, NOKEY, BAD = "kp", "ka", "nokey", "bad"
KEYS = (KP, KA)
OPT = (KP, KA, NOKEY)

_PRIVATE = {KP: mldsa.MLDSA87PrivateKey.generate(), KA: mldsa.MLDSA87PrivateKey.generate()}
RAW = {k: v.public_key().public_bytes_raw() for k, v in _PRIVATE.items()}
FP = {k: PQ.fingerprint(v) for k, v in RAW.items()}


def _sign(key: str, message: bytes) -> str:
    return base64.b64encode(_PRIVATE[key].sign(message)).decode()


# --- the module, transcribed (Mutant = "none") --------------------------------------

def artifact_space():
    fields = dict(require=(False, True), trusted=(False, True), companion=(KP, NOKEY),
                  holds=(False, True), named=(KP, KA, NOKEY, BAD), sigBy=OPT,
                  sigOver=("msg", "other"), kid=OPT, embedded=OPT, algOk=(False, True))
    for values in itertools.product(*fields.values()):
        a = dict(zip(fields, values))
        if not a["trusted"] and (a["companion"] != NOKEY or a["holds"]):
            continue
        yield a


def _companion(a):
    return a["companion"] if a["trusted"] else NOKEY


def _required(a):
    return a["named"] if a["named"] in KEYS else _companion(a)


def _kid(a):
    return a["kid"] if a["kid"] != NOKEY else _required(a)


def _from_set(a):
    return a["trusted"] and a["holds"] and _kid(a) == KP


def _key_used(a):
    return KP if _from_set(a) else a["embedded"]


def status(a) -> str:
    req = _required(a)
    if a["named"] == BAD:
        return "failed"
    if a["named"] in KEYS and _companion(a) != NOKEY and a["named"] != _companion(a):
        return "failed"
    if a["sigBy"] == NOKEY:
        return "failed" if req != NOKEY else "classical"
    if not a["algOk"]:
        return "failed"
    if a["kid"] != NOKEY and req != NOKEY and a["kid"] != req:
        return "failed"
    if not _from_set(a) and a["embedded"] != NOKEY and _kid(a) != NOKEY and a["embedded"] != _kid(a):
        return "failed"
    if _key_used(a) == NOKEY:
        return "unchecked" if req == NOKEY else "failed"
    return "dual" if a["sigBy"] == _key_used(a) and a["sigOver"] == "msg" else "failed"


def anchored(a) -> bool:
    return _from_set(a) or (_companion(a) != NOKEY and _kid(a) == _companion(a))


def accept(a) -> bool:
    if a["require"]:
        return status(a) == "dual" and anchored(a)
    return status(a) != "failed"


def properties(a, accepted: bool) -> list:
    """The module's four artifact properties of a verdict, each a reason it
    fails (empty where every one holds)."""
    genuine = a["sigBy"] == KP and a["sigOver"] == "msg"
    out = []
    if accepted and a["require"] and not genuine:
        out.append("RequireMeansCompanion")
    if accepted and a["trusted"] and a["companion"] == KP and not genuine:
        out.append("PairingRefusesStrip")
    if accepted and a["named"] in KEYS and not (a["sigBy"] == a["named"] and a["sigOver"] == "msg"):
        out.append("NamedKeyHolds")
    if accepted and a["sigBy"] == NOKEY and (
            a["require"] or (a["trusted"] and a["companion"] == KP) or a["named"] != NOKEY):
        out.append("ClassicalOnlyWhenAllowed")
    return out


def pin_ok(r) -> bool:
    return r["sigBy"] == KP and r["over"] == "own" and r["claim"] == KP


def row_space():
    fields = dict(kind=("keyless", "workspace", "cdsse"), sigBy=OPT, over=("own", "other"),
                  claim=OPT, ws=("pinned", "other"))
    for values in itertools.product(*fields.values()):
        yield dict(zip(fields, values))


def row_artifact(r, aud) -> dict:
    """The module's ``RowArtifact``: what a row's own post-quantum check
    reads, paired by the platform's key set or, for a workspace-signed row,
    by the pin; a DSSE row's by the pin."""
    if r["kind"] == "cdsse":
        trusted = aud["pin"]
    else:
        trusted = aud["pairing"] or (aud["pin"] and r["kind"] == "workspace")
    return dict(require=aud["require"], trusted=trusted,
                companion=KP if trusted else NOKEY,
                holds=r["kind"] != "cdsse" and aud["pairing"], named=NOKEY,
                sigBy=r["sigBy"], sigOver="msg" if r["over"] == "own" else "other",
                kid=r["claim"], embedded=r["claim"], algOk=True)


def row_own(r, aud) -> bool:
    """The module's ``RowOwn``: a DSSE row only with its bundle verified
    against the pinned customer key; then the row's post-quantum check."""
    if r["kind"] == "cdsse" and not (aud["custKey"] and r["dsse"] == "valid"):
        return False
    return accept(row_artifact(r, aud))


def package_accept(rows: dict, aud) -> bool:
    """The module's ``PackageAccept`` of rows ``{"latest": r, "contributing":
    r}`` under auditor settings ``aud``: every row's own check, and the pin
    on every row."""
    return all(row_own(r, aud) and (not aud["pin"] or pin_ok(r)) for r in rows.values())


# --- the shipped code, driven ---------------------------------------------------------

MSG, OTHER = b"the artifact's own message", b"another artifact's message"
ECDSA_KID = "ecdsa-kid"


@contextlib.contextmanager
def _require(on: bool):
    was = PQ.REQUIRE["on"]
    PQ.REQUIRE["on"] = on
    try:
        yield
    finally:
        PQ.REQUIRE["on"] = was


def shipped_accept(a) -> bool:
    trusted = None
    if a["trusted"]:
        trusted = PQ.TrustedKeys(
            source="the trusted key set",
            companions={ECDSA_KID: FP[KP]} if a["companion"] == KP else {},
            keys={FP[KP]: RAW[KP]} if a["holds"] else {})
    named = None
    if a["named"] in KEYS:
        named = {"algorithm": PQ.ML_DSA_87, "key_fingerprint": FP[a["named"]]}
    elif a["named"] == BAD:
        named = {"algorithm": "an algorithm this verifier does not know"}
    signature = ""
    if a["sigBy"] != NOKEY:
        signature = _sign(a["sigBy"], MSG if a["sigOver"] == "msg" else OTHER)
    with _require(a["require"]):
        result = PQ.check(
            MSG, ecdsa_kid=ECDSA_KID, signature_b64=signature,
            kid=FP[a["kid"]] if a["kid"] != NOKEY else "",
            algorithm=PQ.ML_DSA_87 if a["algOk"] else "ML-DSA-65",
            named=named, trusted=trusted,
            embedded_key_b64=(base64.b64encode(RAW[a["embedded"]]).decode()
                              if a["embedded"] != NOKEY else ""))
    return result.status != PQ.FAILED


def _row_messages(kind: str):
    """``(content_integrity base, own message, another's message, extra
    entry fields)`` of a row of ``kind``."""
    if kind == "cdsse":
        own_payload, other_payload = b'{"statement": "own"}', b'{"statement": "other"}'
        base = {"key_source": "customer_dsse", "results_hash": "sha256:" + "0" * 64}
        return base, compute_pae(own_payload), compute_pae(other_payload), own_payload
    canonical = json.dumps([{"assertion_id": "a1", "result": "pass"}], separators=(",", ":"))
    own = "sha256:" + hashlib.sha256(canonical.encode()).hexdigest()
    other = "sha256:" + hashlib.sha256(b"another run").hexdigest()
    source = "sigstore" if kind == "keyless" else "workspace"
    return ({"key_source": source, "results_hash": own}, own.encode(), other.encode(), canonical)


def build_row(r) -> tuple:
    """``(content_integrity, results_canonical)`` of row ``r``."""
    ci, own, other, extra = _row_messages(r["kind"])
    ci = dict(ci)
    fields = {}
    if r["sigBy"] != NOKEY:
        fields["signature"] = _sign(r["sigBy"], own if r["over"] == "own" else other)
        fields["algorithm"] = PQ.ML_DSA_87
    if r["claim"] != NOKEY:
        fields["key_fingerprint"] = FP[r["claim"]]
        fields["public_key"] = base64.b64encode(RAW[r["claim"]]).decode()
    if r["kind"] == "cdsse":
        bundle = {"kind": "customer-dsse", "payloadType": "application/vnd.in-toto+json",
                  "payload": base64.b64encode(extra).decode(), "signature": "",
                  "public_key_pem": ""}
        bundle.update({f"pq_{k}": v for k, v in fields.items()})
        ci["dsse_bundle"] = json.dumps(bundle)
        canonical = None
    else:
        ci["post_quantum" if r["kind"] == "workspace" else "workspace_post_quantum"] = fields
        canonical = extra
    # The package's unsigned workspace field: the pin must not read it.
    ci["workspace_id"] = "the pinned workspace" if r["ws"] == "pinned" else "another workspace"
    return ci, canonical


def shipped_latest_ok(r) -> bool:
    ci, _canonical = build_row(r)
    return cli._workspace_pq_pin_failure(ci, ci.get("results_hash", ""), FP[KP]) == ""


def shipped_contributing_ok(r) -> bool:
    ci, canonical = build_row(r)
    entry = {"run_id": "run-contributing", "content_integrity": ci, "assertion_ids": ["a1"]}
    if canonical is not None:
        entry["results_canonical"] = canonical
    with cli.console.capture() as captured:
        cli._verify_contributing_runs(
            [entry], {"a1"}, None, key_url="", expected_ci_identity=None,
            expected_issuer=None, sigstore_tuf_url=None, sigstore_trust_config_path=None,
            workspace_pq_pin=FP[KP])
    # The pin's own verdict on the run, as the run's notes report it.
    return "workspace post-quantum pin" not in " ".join(captured.get().split())


# --- the checks ---------------------------------------------------------------------

def check() -> list:
    problems = []
    for a in artifact_space():
        got = shipped_accept(a)
        if got != accept(a):
            problems.append(f"artifact {a}: shipped accept={got}, the module {accept(a)}")
        for p in properties(a, got):
            problems.append(f"artifact {a}: {p} broken by the shipped verdict")
    for r in row_space():
        want = pin_ok(r)
        if shipped_latest_ok(r) != want:
            problems.append(f"latest row {r}: shipped pin passed={not want}, the module {want}")
        if shipped_contributing_ok(r) != want:
            problems.append(f"contributing row {r}: shipped pin passed={not want}, "
                            f"the module {want}")
    for dsse, cust_key in itertools.product(("valid", "invalid"), (True, False)):
        want = cust_key and dsse == "valid"
        got = shipped_contributing_dsse_ok(dsse, cust_key)
        if got != want:
            problems.append(f"contributing DSSE row dsse={dsse} custKey={cust_key}: shipped "
                            f"passed={got}, the module {want}")
    return problems


_CUSTOMER: list = []


def _customer_key_files() -> tuple:
    """``(private key path, public key path)`` of the customer's DSSE key,
    made once."""
    if not _CUSTOMER:
        import tempfile

        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec

        key = ec.generate_private_key(ec.SECP256R1())
        top = Path(tempfile.mkdtemp(prefix="pq-customer-"))
        (top / "customer.pem").write_bytes(key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()))
        (top / "customer.pub.pem").write_bytes(key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
        _CUSTOMER.extend([top / "customer.pem", top / "customer.pub.pem"])
    return _CUSTOMER[0], _CUSTOMER[1]


def shipped_contributing_dsse_ok(dsse: str, cust_key: bool) -> bool:
    """``cli._contributing_dsse_failure`` on a contributing DSSE row whose
    ECDSA signature is ``dsse`` (valid, or one that does not verify), with
    the customer's key pinned or not, as the module's ``RowOwn`` reads it
    (its post-quantum half absent, the requirement off)."""
    from mipiti_verify.customer_dsse_signer import sign_verification_statement

    private, public = _customer_key_files()
    h = "sha256:" + hashlib.sha256(b"a contributing run").hexdigest()
    bundle = json.loads(sign_verification_statement(
        model_id="m1", tier=1, content_hash=h, pipeline={"provider": "jenkins"},
        assertions=[{"id": "a1"}], results=[{"assertion_id": "a1", "result": "pass"}],
        key_path=private))
    if dsse == "invalid":
        raw = bytearray(base64.b64decode(bundle["signature"]))
        raw[-1] ^= 1
        bundle["signature"] = base64.b64encode(bytes(raw)).decode()
    raw_bundle = json.dumps(bundle)
    rci = {"key_source": "customer_dsse", "results_hash": h, "bundle_bind_hash": h,
           "dsse_bundle": raw_bundle}
    with _require(False):
        return cli._contributing_dsse_failure(
            rci, raw_bundle, h, str(public) if cust_key else "", "") == ""


# --- regressions ----------------------------------------------------------------------

@contextlib.contextmanager
def _mutant(name: str):
    if name == "require_unanchored":
        real = PQ.check

        def unanchored(message, *, require=None, **kwargs):
            result = PQ._check(message, **kwargs)
            required = PQ.REQUIRE["on"] if require is None else require
            if required and result.status in (PQ.CLASSICAL, PQ.UNCHECKED):
                return PQ.Check(PQ.FAILED, "classical")
            return result
        PQ.check = unanchored
        try:
            yield
        finally:
            PQ.check = real
    elif name == "pairing_ignored":
        real = PQ.TrustedKeys.companion_of
        PQ.TrustedKeys.companion_of = lambda self, kid: ""
        try:
            yield
        finally:
            PQ.TrustedKeys.companion_of = real
    elif name in ("pin_skips_contributing_dsse", "pin_reads_metadata"):
        real = cli._workspace_pq_pin_failure

        def skipping(ci, results_hash, pin):
            if name == "pin_skips_contributing_dsse" and ci.get("key_source") == "customer_dsse" \
                    and ci.get("_contributing"):
                return ""
            if name == "pin_reads_metadata" and ci.get("workspace_id") != "the pinned workspace":
                return ""
            return real(ci, results_hash, pin)
        cli._workspace_pq_pin_failure = skipping
        real_contrib = cli._verify_contributing_runs

        def marking(runs, *args, **kwargs):
            for entry in runs:
                entry["content_integrity"]["_contributing"] = True
            return real_contrib(runs, *args, **kwargs)
        cli._verify_contributing_runs = marking
        try:
            yield
        finally:
            cli._workspace_pq_pin_failure = real
            cli._verify_contributing_runs = real_contrib
    elif name == "contrib_dsse_unchecked":
        real = cli._contributing_dsse_failure
        cli._contributing_dsse_failure = lambda *args, **kwargs: ""
        try:
            yield
        finally:
            cli._contributing_dsse_failure = real
    else:  # pin_latest_only: the pin never reaches a contributing row
        real = cli._verify_contributing_runs

        def unpinned(runs, *args, **kwargs):
            kwargs["workspace_pq_pin"] = ""
            return real(runs, *args, **kwargs)
        cli._verify_contributing_runs = unpinned
        try:
            yield
        finally:
            cli._verify_contributing_runs = real


MUTANTS = ("require_unanchored", "pairing_ignored", "pin_skips_contributing_dsse",
           "pin_latest_only", "pin_reads_metadata", "contrib_dsse_unchecked")


def main() -> int:
    problems = check()
    caught = 0
    for name in MUTANTS:
        with _mutant(name):
            found = check()
        if found:
            caught += 1
        else:
            problems.append(f"regression {name} was not caught")
    n_art = sum(1 for _ in artifact_space())
    n_rows = sum(1 for _ in row_space())
    print(f"post-quantum acceptance: {n_art} artifacts, {n_rows} rows (latest and "
          f"contributing), {caught}/{len(MUTANTS)} regressions caught, {len(problems)} problems")
    for p in problems[:40]:
        print("  " + p)
    if not problems:
        print("THE SHIPPED POST-QUANTUM ACCEPTANCE IS THE MODULE'S")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
