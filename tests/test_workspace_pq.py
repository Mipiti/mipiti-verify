"""The workspace key's ML-DSA-87 companion: a run signed with the workspace
key carries, beside its ECDSA signature, an ML-DSA-87 signature over the same
bytes (the DSSE PAE), and an auditor who pins the companion refuses a bundle
whose post-quantum signature is missing, by another key, or invalid."""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, mldsa

from mipiti_verify import post_quantum as PQ
from mipiti_verify.customer_dsse_signer import compute_pae, sign_verification_statement
from mipiti_verify.customer_dsse_verifier import (
    CustomerDsseVerificationError,
    key_fingerprint,
    verify_customer_dsse_bundle,
)
from mipiti_verify.runner import Runner
from mipiti_verify.workspace_key_signer import WorkspacePQSigner, results_hash

CONTENT_HASH = "sha256:" + "ab" * 32
BEGAN = "2026-05-01T00:00:00.000000+00:00"
ROWS = [{"assertion_id": "a1", "tier": 1, "result": "pass", "details": "ok"}]


def _pem(key) -> bytes:
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())


def _ec(tmp_path: Path, name: str = "ws.pem"):
    key = ec.generate_private_key(ec.SECP256R1())
    path = tmp_path / name
    path.write_bytes(_pem(key))
    return key, path


def _pq(tmp_path: Path, name: str = "pq.pem"):
    key = mldsa.MLDSA87PrivateKey.generate()
    path = tmp_path / name
    path.write_bytes(_pem(key))
    return key, path


def _runner(**kwargs) -> Runner:
    client = MagicMock()
    client.key_scope = "verifier"
    return Runner(client=client, oidc_token=None, **kwargs)


# --- the signer ---------------------------------------------------------------

def test_the_companion_is_named_by_the_hash_of_its_raw_public_key(tmp_path):
    key, path = _pq(tmp_path)
    signer = WorkspacePQSigner(path)
    raw = key.public_key().public_bytes_raw()
    assert signer.fingerprint == hashlib.sha256(raw).hexdigest() == PQ.fingerprint(raw)
    assert base64.b64decode(signer.public_key_b64) == raw


def test_an_ecdsa_key_is_not_a_companion(tmp_path):
    _key, path = _ec(tmp_path)
    with pytest.raises(ValueError, match="not an ML-DSA-87 private key"):
        WorkspacePQSigner(path)


def test_a_companion_with_no_attestation_to_accompany_is_refused(tmp_path):
    """No workspace key, no customer key, no OIDC token: the run could carry
    the post-quantum signature alone, which names no CI identity."""
    _key, pq_path = _pq(tmp_path)
    with pytest.raises(ValueError, match="accompanies an attestation"):
        _runner(workspace_pq_signing_key_path=str(pq_path))


def test_a_companion_beside_a_keyless_identity_is_taken(tmp_path):
    _key, pq_path = _pq(tmp_path)
    client = MagicMock()
    client.key_scope = "verifier"
    runner = Runner(client=client, oidc_token="eyJ.token",
                    workspace_pq_signing_key_path=str(pq_path))
    assert runner.pq_signer is not None


def test_the_variable_names_the_companion(tmp_path, monkeypatch):
    _ek, ec_path = _ec(tmp_path)
    _pk, pq_path = _pq(tmp_path)
    monkeypatch.setenv("MIPITI_WORKSPACE_PQ_SIGNING_KEY", str(pq_path))
    assert _runner(workspace_signing_key_path=str(ec_path)).pq_signer is not None


# --- what a run submits ------------------------------------------------------

def test_a_workspace_submission_carries_both_signatures_over_one_message(tmp_path):
    ec_key, ec_path = _ec(tmp_path)
    pq_key, pq_path = _pq(tmp_path)
    runner = _runner(workspace_signing_key_path=str(ec_path),
                     workspace_pq_signing_key_path=str(pq_path))
    runner.client.submit_results.return_value = {"run_id": "r1"}
    runner._submit_tier("m1", 1, [{"id": "a1", "type": "function_exists"}], ROWS,
                        {"provider": "jenkins"}, BEGAN)
    sent = runner.client.submit_results.call_args.kwargs
    # The bundle holds both; nothing is sent beside it.
    assert not {"signature", "signed_hash", "pq_signature"} & set(sent)
    bundle = json.loads(sent["dsse_bundle"])
    message = compute_pae(base64.b64decode(bundle["payload"]))
    ec_key.public_key().verify(base64.b64decode(bundle["signature"]), message,
                               ec.ECDSA(hashes.SHA256()))
    assert bundle["pq_algorithm"] == "ML-DSA-87"
    assert bundle["pq_key_fingerprint"] == PQ.fingerprint(pq_key.public_key().public_bytes_raw())
    pq_key.public_key().verify(base64.b64decode(bundle["pq_signature"]), message)


def test_without_a_companion_the_submission_carries_none(tmp_path):
    _ek, ec_path = _ec(tmp_path)
    runner = _runner(workspace_signing_key_path=str(ec_path))
    runner.client.submit_results.return_value = {"run_id": "r1"}
    runner._submit_tier("m1", 1, [{"id": "a1", "type": "function_exists"}], ROWS,
                        {"provider": "jenkins"}, BEGAN)
    sent = runner.client.submit_results.call_args.kwargs
    assert "pq_signature" not in sent and "pq_signature" not in json.loads(sent["dsse_bundle"])


def test_a_keyless_run_carries_the_companion_s_signature_over_its_results_hash(tmp_path):
    """A Sigstore-attested submission carries the companion's ML-DSA-87
    signature over the results hash of the rows it submits, sent as
    ``signed_hash``."""
    from unittest.mock import patch

    pq_key, pq_path = _pq(tmp_path)
    client = MagicMock()
    client.key_scope = "verifier"
    client.submit_results.return_value = {"run_id": "r1"}
    runner = Runner(client=client, oidc_token="eyJ.token",
                    workspace_pq_signing_key_path=str(pq_path))
    with patch("mipiti_verify.runner.sign_verification_statement",
               return_value='{"mediaType":"sigstore-bundle"}'):
        runner._submit_tier("m1", 1, [{"id": "a1", "type": "function_exists"}], ROWS,
                            {"provider": "github_actions"}, BEGAN)
    sent = client.submit_results.call_args.kwargs
    assert sent["bundle"] == '{"mediaType":"sigstore-bundle"}' and not sent["dsse_bundle"]
    assert sent["signed_hash"] == results_hash(ROWS)
    assert sent["pq_key_fingerprint"] == PQ.fingerprint(pq_key.public_key().public_bytes_raw())
    pq_key.public_key().verify(base64.b64decode(sent["pq_signature"]),
                               sent["signed_hash"].encode("utf-8"))


def test_a_keyless_run_without_a_companion_names_no_results_hash(tmp_path):
    from unittest.mock import patch

    client = MagicMock()
    client.key_scope = "verifier"
    client.submit_results.return_value = {"run_id": "r1"}
    runner = Runner(client=client, oidc_token="eyJ.token")
    with patch("mipiti_verify.runner.sign_verification_statement",
               return_value='{"mediaType":"sigstore-bundle"}'):
        runner._submit_tier("m1", 1, [{"id": "a1", "type": "function_exists"}], ROWS,
                            {"provider": "github_actions"}, BEGAN)
    sent = client.submit_results.call_args.kwargs
    assert not {"signed_hash", "pq_signature"} & set(sent)


def test_the_client_sends_the_post_quantum_fields():
    from mipiti_verify.client import MipitiClient
    client = MipitiClient(api_key="mv_x", base_url="https://example.test")
    client._client = MagicMock()
    client._client.post.return_value = MagicMock(status_code=200, is_error=False,
                                                 json=lambda: {"run_id": "r"})
    client.submit_results("m1", pipeline={}, results=ROWS, bundle="b", signed_hash="h",
                          content_hash="c", pq_algorithm="ML-DSA-87", pq_signature="p",
                          pq_key_fingerprint="f")
    body = client._client.post.call_args.kwargs["json"]
    assert (body["pq_algorithm"], body["pq_signature"], body["pq_key_fingerprint"]) == (
        "ML-DSA-87", "p", "f")


# --- a customer DSSE bundle --------------------------------------------------

def _bundle(ec_path: Path, pq_path: Path | None) -> str:
    return sign_verification_statement(
        model_id="m1", tier=1, content_hash=CONTENT_HASH, pipeline={"provider": "jenkins"},
        assertions=[{"id": "a1"}], results=ROWS, key_path=ec_path,
        pq_signer=WorkspacePQSigner(pq_path) if pq_path else None)


def _fp(ec_key) -> str:
    return key_fingerprint(ec_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode())


def test_a_bundle_signed_with_both_verifies_with_the_companion_pinned(tmp_path):
    ec_key, ec_path = _ec(tmp_path)
    pq_key, pq_path = _pq(tmp_path)
    bundle = _bundle(ec_path, pq_path)
    pin = PQ.fingerprint(pq_key.public_key().public_bytes_raw())
    result = verify_customer_dsse_bundle(bundle, content_hash=CONTENT_HASH,
                                         expected_fingerprint=_fp(ec_key),
                                         expected_pq_fingerprint=pin)
    assert result.post_quantum.status == PQ.DUAL and result.post_quantum.pinned
    # The ML-DSA signature is over the very PAE the ECDSA signature covers.
    parsed = json.loads(bundle)
    pae = compute_pae(base64.b64decode(parsed["payload"]))
    pq_key.public_key().verify(base64.b64decode(parsed["pq_signature"]), pae)


def test_a_stripped_bundle_is_refused_with_the_companion_pinned(tmp_path):
    ec_key, ec_path = _ec(tmp_path)
    pq_key, pq_path = _pq(tmp_path)
    parsed = json.loads(_bundle(ec_path, pq_path))
    for field in ("pq_algorithm", "pq_signature", "pq_key_fingerprint", "pq_public_key"):
        parsed.pop(field)
    with pytest.raises(CustomerDsseVerificationError, match="step 5: .*stripped"):
        verify_customer_dsse_bundle(
            json.dumps(parsed), content_hash=CONTENT_HASH, expected_fingerprint=_fp(ec_key),
            expected_pq_fingerprint=PQ.fingerprint(pq_key.public_key().public_bytes_raw()))


def test_a_bundle_by_another_companion_is_refused(tmp_path):
    ec_key, ec_path = _ec(tmp_path)
    pinned, _ = _pq(tmp_path, "pinned.pem")
    _other, other_path = _pq(tmp_path, "other.pem")
    with pytest.raises(CustomerDsseVerificationError, match="step 5: .*not the"):
        verify_customer_dsse_bundle(
            _bundle(ec_path, other_path), content_hash=CONTENT_HASH,
            expected_fingerprint=_fp(ec_key),
            expected_pq_fingerprint=PQ.fingerprint(pinned.public_key().public_bytes_raw()))


def test_a_bundle_whose_post_quantum_signature_does_not_verify_is_refused(tmp_path):
    """Refused even with nothing pinned: a signature the bundle carries is
    checked against the bundle's own copy of the key."""
    ec_key, ec_path = _ec(tmp_path)
    _pq_key, pq_path = _pq(tmp_path)
    parsed = json.loads(_bundle(ec_path, pq_path))
    sig = bytearray(base64.b64decode(parsed["pq_signature"]))
    sig[0] ^= 1
    parsed["pq_signature"] = base64.b64encode(bytes(sig)).decode()
    with pytest.raises(CustomerDsseVerificationError, match="does not verify"):
        verify_customer_dsse_bundle(json.dumps(parsed), content_hash=CONTENT_HASH,
                                    expected_fingerprint=_fp(ec_key))


def test_a_classical_bundle_reads_classical_without_a_pin(tmp_path):
    ec_key, ec_path = _ec(tmp_path)
    result = verify_customer_dsse_bundle(_bundle(ec_path, None), content_hash=CONTENT_HASH,
                                         expected_fingerprint=_fp(ec_key))
    assert result.post_quantum.status == PQ.CLASSICAL


def test_a_classical_bundle_is_refused_where_post_quantum_is_required(tmp_path, monkeypatch):
    ec_key, ec_path = _ec(tmp_path)
    monkeypatch.setitem(PQ.REQUIRE, "on", True)
    with pytest.raises(CustomerDsseVerificationError, match="step 5"):
        verify_customer_dsse_bundle(_bundle(ec_path, None), content_hash=CONTENT_HASH,
                                    expected_fingerprint=_fp(ec_key))


def test_a_bundle_s_own_key_is_refused_where_post_quantum_is_required(tmp_path, monkeypatch):
    """A dual-signed bundle whose ML-DSA-87 key only the bundle names is what
    an ECDSA forger writes with a key of their own: required, the companion
    is pinned, or the bundle is refused."""
    ec_key, ec_path = _ec(tmp_path)
    pq_key, pq_path = _pq(tmp_path)
    bundle = _bundle(ec_path, pq_path)
    monkeypatch.setitem(PQ.REQUIRE, "on", True)
    with pytest.raises(CustomerDsseVerificationError, match="step 5: .*only the artifact names"):
        verify_customer_dsse_bundle(bundle, content_hash=CONTENT_HASH,
                                    expected_fingerprint=_fp(ec_key))
    result = verify_customer_dsse_bundle(
        bundle, content_hash=CONTENT_HASH, expected_fingerprint=_fp(ec_key),
        expected_pq_fingerprint=PQ.fingerprint(pq_key.public_key().public_bytes_raw()))
    assert result.post_quantum.status == PQ.DUAL and result.post_quantum.anchored


def test_a_key_the_trusted_set_holds_is_anchored_and_one_named_only_by_content_is_not(
        monkeypatch):
    key = mldsa.MLDSA87PrivateKey.generate()
    raw = key.public_key().public_bytes_raw()
    message = b"an artifact"
    sig = base64.b64encode(key.sign(message)).decode()
    named = {"algorithm": PQ.ML_DSA_87, "key_fingerprint": PQ.fingerprint(raw)}
    monkeypatch.setitem(PQ.REQUIRE, "on", True)
    own = PQ.check(message, ecdsa_kid="ec", signature_b64=sig, named=named,
                   embedded_key_b64=base64.b64encode(raw).decode())
    assert own.failed and "only the artifact names" in own.detail
    held = PQ.check(message, ecdsa_kid="ec", signature_b64=sig, named=named,
                    trusted=PQ.TrustedKeys.pinned(raw, "ec", "the key set"))
    assert held.status == PQ.DUAL and held.anchored


def test_the_pin_holds_a_customer_dsse_row_over_its_bundle(tmp_path):
    """A customer DSSE row, latest or contributing, passes the workspace pin
    only with the pinned companion's signature over its bundle's PAE."""
    from mipiti_verify.cli import _workspace_pq_pin_failure

    _ec_key, ec_path = _ec(tmp_path)
    pq_key, pq_path = _pq(tmp_path)
    pin = PQ.fingerprint(pq_key.public_key().public_bytes_raw())
    signed = {"key_source": "customer_dsse", "dsse_bundle": _bundle(ec_path, pq_path)}
    assert _workspace_pq_pin_failure(signed, "", pin) == ""
    stripped = {"key_source": "customer_dsse", "dsse_bundle": _bundle(ec_path, None)}
    assert "stripped" in _workspace_pq_pin_failure(stripped, "", pin)
    assert "no bundle" in _workspace_pq_pin_failure({"key_source": "customer_dsse"}, "", pin)
    _other, other_path = _pq(tmp_path, "other.pem")
    by_other = {"key_source": "customer_dsse", "dsse_bundle": _bundle(ec_path, other_path)}
    assert _workspace_pq_pin_failure(by_other, "", pin) != ""


# --- the audit pin on a workspace's row --------------------------------------

def _workspace_package(tmp_path: Path, *, with_pq: bool, key_source: str = "customer_dsse",
                       signer=None):
    """An audit package whose run was signed as ``key_source`` says, with
    the workspace companion's signature where it is held: in the bundle of a
    run the workspace's key signed, in ``workspace_post_quantum`` for any
    other (keyless, or notarized by the platform alone). ``signer`` signs
    that record instead of the companion (another key)."""
    ec_key, ec_path = _ec(tmp_path)
    pq_key, pq_path = _pq(tmp_path)
    canonical = json.dumps(ROWS, sort_keys=True, separators=(",", ":"))
    h = "sha256:" + hashlib.sha256(canonical.encode()).hexdigest()
    ci = {
        "key_source": key_source, "results_hash": h, "bundle_bind_hash": CONTENT_HASH,
        "key_fingerprint": _fp(ec_key), "public_key_pem": "",
        "dsse_bundle": _bundle(ec_path, pq_path if with_pq else None),
    } if key_source == "customer_dsse" else {
        "key_source": key_source,
        "results_hash": h,
        "signature": base64.b64encode(ec_key.sign(h.encode(), ec.ECDSA(hashes.SHA256()))).decode(),
        "key_fingerprint": _fp(ec_key),
        "public_key_pem": ec_key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode(),
    }
    raw = pq_key.public_key().public_bytes_raw()
    if with_pq and key_source != "customer_dsse":
        by = signer or pq_key
        by_raw = by.public_key().public_bytes_raw()
        ci["workspace_post_quantum"] = {
            "algorithm": "ML-DSA-87", "key_fingerprint": PQ.fingerprint(by_raw),
            "signature": base64.b64encode(by.sign(h.encode())).decode(),
            "public_key": base64.b64encode(by_raw).decode()}
    pkg = {
        "model": {"id": "m1", "title": "t", "feature_description": "fd", "version": 1,
                  "assets": [], "attackers": [], "trust_boundaries": []},
        "control_objectives": [], "controls": [],
        "verification_run": {"id": "r1", "pipeline": {"provider": "jenkins"}, "results": ROWS,
                             "submitted_at": "", "results_canonical": canonical},
        "provenance": None,
        "content_integrity": ci,
    }
    path = tmp_path / "pkg.json"
    path.write_text(json.dumps(pkg))
    return path, ci["key_fingerprint"], PQ.fingerprint(raw)


def _audit(path, *extra):
    from click.testing import CliRunner
    from mipiti_verify.cli import main
    return CliRunner().invoke(main, ["audit", str(path), "--full", *extra])


def _pq_line(output: str) -> str:
    """The content-integrity section's post-quantum verdict, ``""`` where it
    printed none (the package itself has no assertions, so the audit's
    overall verdict is not what these tests read)."""
    text = " ".join(output.split())
    return ("FAILED" if "Post-quantum: FAILED" in text or "Workspace PQ pin: FAILED" in text
            else "")


def test_a_dual_signed_workspace_row_passes_with_both_keys_pinned(tmp_path):
    path, ws_fp, pq_fp = _workspace_package(tmp_path, with_pq=True)
    result = _audit(path, "--expected-workspace-key", ws_fp, "--expected-workspace-pq-key", pq_fp)
    out = " ".join(result.output.split())
    assert "DSSE signature: VALID" in out and "As signed: YES" in out, result.output
    assert _pq_line(result.output) == "", result.output


def test_a_stripped_workspace_row_is_refused_with_the_companion_pinned(tmp_path):
    path, ws_fp, pq_fp = _workspace_package(tmp_path, with_pq=False)
    assert _pq_line(_audit(path, "--expected-workspace-key", ws_fp).output) == ""
    result = _audit(path, "--expected-workspace-key", ws_fp, "--expected-workspace-pq-key", pq_fp)
    assert _pq_line(result.output) == "FAILED", result.output
    assert "stripped" in " ".join(result.output.split())
    assert result.exit_code != 0


def test_the_companion_pin_matches_a_workspace_row_and_vouches_for_no_other_key(tmp_path):
    """The companion's pin holds on its own, and the run still needs its
    ECDSA key pinned: a bundle's own key is never trusted."""
    path, ws_fp, pq_fp = _workspace_package(tmp_path, with_pq=True)
    result = _audit(path, "--expected-workspace-pq-key", pq_fp)
    assert "Workspace PQ pin: MATCHED" in " ".join(result.output.split()), result.output
    assert result.exit_code == 1
    both = _audit(path, "--expected-workspace-pq-key", pq_fp, "--expected-workspace-key", ws_fp)
    assert _pq_line(both.output) == ""


@pytest.mark.parametrize("key_source", ["sigstore", "platform"])
def test_a_keyless_or_notarized_row_carries_the_companion_s_signature(tmp_path, key_source):
    path, _ws, pq_fp = _workspace_package(tmp_path, with_pq=True, key_source=key_source)
    result = _audit(path, "--expected-workspace-pq-key", pq_fp)
    assert "Workspace PQ pin: MATCHED" in " ".join(result.output.split()), result.output


@pytest.mark.parametrize("key_source", ["sigstore", "platform"])
def test_a_keyless_or_notarized_row_without_it_fails_the_pin(tmp_path, key_source):
    """Every run of a workspace with a companion carries its signature, so
    a row without one is not the pinned workspace's, whatever the package
    says."""
    path, _ws, pq_fp = _workspace_package(tmp_path, with_pq=False, key_source=key_source)
    assert _pq_line(_audit(path).output) == ""
    result = _audit(path, "--expected-workspace-pq-key", pq_fp)
    assert _pq_line(result.output) == "FAILED", result.output
    assert result.exit_code != 0


def test_a_keyless_row_signed_by_another_companion_fails_the_pin(tmp_path):
    other = mldsa.MLDSA87PrivateKey.generate()
    path, _ws, pq_fp = _workspace_package(tmp_path, with_pq=True, key_source="sigstore",
                                          signer=other)
    result = _audit(path, "--expected-workspace-pq-key", pq_fp)
    assert _pq_line(result.output) == "FAILED", result.output


def test_the_pin_reads_no_workspace_from_the_package(tmp_path):
    """A row claiming another workspace in the package's own fields is held
    to the pin all the same: those fields are unsigned."""
    path, _ws, pq_fp = _workspace_package(tmp_path, with_pq=False, key_source="sigstore")
    pkg = json.loads(path.read_text())
    pkg["content_integrity"]["workspace_id"] = "someone-else"
    pkg["model"]["workspace_id"] = "someone-else"
    path.write_text(json.dumps(pkg))
    assert _pq_line(_audit(path, "--expected-workspace-pq-key", pq_fp).output) == "FAILED"
