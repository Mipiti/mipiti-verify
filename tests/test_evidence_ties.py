"""What an audit says evidence was approved for, against where the package
files it (``mipiti_verify.evidence_ties``)."""

from __future__ import annotations

import base64
import gzip
import json

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from mipiti_verify.approvals import Tie, approve, text_hash
from mipiti_verify.evidence_ties import check, rows

KEY = Ed25519PrivateKey.from_private_bytes(b"\x05" * 32)
TEXT = "Sessions expire after an hour."
PARAMS = {"file": "mp1.x", "name": "expire"}


def _assertion(aid="a1", **more):
    return {"id": aid, "type": "function_exists", "params": PARAMS,
            "description": "Expiry is checked.", **more}


def _signed(aid="a1", subject="CTRL-01", text=TEXT, result="pass", model="m1", **more):
    a = _assertion(aid, **more)
    a["approval"] = approve(KEY, model, a["type"], a["params"], a["description"],
                            Tie(subject, text_hash(text)))
    return {"model_id": model, "assertions": [a],
            "results": [{"assertion_id": aid, "tier": 1, "result": result,
                         "signed_at": "2026-05-01T00:00:00+00:00"}]}


def _pkg(section="controls", subject="CTRL-01", text=TEXT, **more):
    return {"model": {"id": "m1"}, section: [
        {"id": subject, "description": text, "assertions": [_assertion(**more)]}]}


def _packed(raw, *, at=None, byte=0):
    """``raw`` as a statement carries its rows, one byte replaced where
    ``at`` says so."""
    data = bytearray(gzip.compress(raw))
    if at is not None:
        data[at] = byte
    return base64.b64encode(bytes(data)).decode()


def _said(pkg, *predicates):
    report = check(pkg, predicates)
    return ([f.assertion_id for f in report.confirmed], [f.problem for f in report.differing],
            [f.assertion_id for f in report.unseen])


@pytest.mark.parametrize("section", ["controls", "assumptions", "functional_tests"])
def test_evidence_filed_as_it_was_approved_is_confirmed(section):
    assert _said(_pkg(section), _signed()) == (["a1"], [], [])
    # A text the server filled in is a difference where no target names one.
    held = _pkg(section, params={**PARAMS, "target_content": "x"})
    assert _said(held, _signed()) == ([], [], ["a1"])
    target = {"target": "feature_description", "pattern": "x"}
    held = _pkg(section, params={**target, "target_content": "x"})
    assert _said(held, _signed(params=target)) == (["a1"], [], [])


def test_evidence_moved_or_whose_control_was_reworded_is_said():
    assert _said(_pkg(subject="CTRL-09"), _signed()) == (
        [], ["approved as evidence for CTRL-01, not CTRL-09"], [])
    assert "changed since" in _said(_pkg(text="Admins use MFA."), _signed())[1][0]


def test_approved_again_for_where_it_is_filed_now_is_confirmed():
    moved = _pkg(subject="CTRL-09")
    assert _said(moved, _signed(), _signed(subject="CTRL-09")) == (["a1"], [], [])


@pytest.mark.parametrize("signed", [
    _signed(result="skipped"),  # the run did not accept it
    _signed(description="Another claim."),  # another check under this id
])
def test_only_a_check_the_run_took_as_it_is_filed_counts(signed):
    other = _signed(aid="a2")
    assert _said(_pkg(), signed, other) == ([], [], ["a1"])


@pytest.mark.parametrize("predicates", [
    [], [None, "x", {}], [_signed(model="m2")], [_signed(result="skipped")],
    [{"model_id": "m1", "assertions": [_assertion()],
      "results": [{"assertion_id": "a1", "result": "pass"}]}],
    [{"model_id": "m1", "compressed_payload": "not base64"}],
    # A gzip header before what is no deflate stream, and one cut short.
    [{"model_id": "m1", "compressed_payload": _packed(b"{}", at=10, byte=0xff)}],
    [{"model_id": "m1", "compressed_payload": _packed(b"{}")[:16]}],
    [{"model_id": "m1", "compressed_payload": _packed(b"[" * 200_000)}],
    [{"model_id": "m1", "assertions": [{**_assertion(), "id": ["a1"], "approval": "x"}],
      "results": [{"assertion_id": {"a": 1}, "result": ["pass"]}]}],
    [{"model_id": "m1", "assertions": 7, "results": {"a": 1}}]])
def test_nothing_is_said_where_no_run_of_this_model_signs_an_approval(predicates):
    assert check(_pkg(), predicates) is None
    assert check(None, predicates) is None


def test_a_compressed_statement_is_read():
    held = _signed()
    packed = {"model_id": "m1", "compressed_payload": base64.b64encode(
        gzip.compress(json.dumps(held).encode())).decode()}
    assert rows(packed) == (held["assertions"], held["results"])
    assert _said(_pkg(), packed) == (["a1"], [], [])


@pytest.mark.parametrize("full", [False, True])
@pytest.mark.parametrize("subject,moved", [("CTRL-01", False), ("CTRL-09", True)])
def test_the_audit_says_which_evidence_is_filed_elsewhere_and_does_not_fail(
        tmp_path, full, subject, moved):
    """A package whose run the customer's own key signed, read by the
    command as an auditor runs it."""
    import hashlib

    from click.testing import CliRunner
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    from mipiti_verify.cli import main
    from mipiti_verify.customer_dsse_signer import sign_verification_statement

    key = ec.generate_private_key(ec.SECP256R1())
    private, public = tmp_path / "key.pem", tmp_path / "pub.pem"
    private.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    public.write_bytes(key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    signed = _signed()
    stored = "sha256:" + hashlib.sha256(json.dumps(
        signed["results"], sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    pkg = {
        **_pkg(subject=subject, tier1_status="pass", tier1_run_id="r1",
               tier2_status="pending"), "control_objectives": [], "assertions_by_control": {},
        "sufficiency": {}, "generated_at": "", "provenance": None,
        "verification_run": {
            "id": "r1", "pipeline": {"provider": "jenkins", "commit_sha": "abc123"},
            "results": signed["results"], "submitted_at": ""},
        "content_integrity": {
            "key_source": "customer_dsse", "results_hash": stored, "bundle_bind_hash": stored,
            "public_key_pem": "", "dsse_bundle": sign_verification_statement(
                model_id="m1", tier=1, content_hash=stored,
                pipeline={"provider": "jenkins", "commit_sha": "abc123"},
                assertions=signed["assertions"], results=signed["results"],
                key_path=str(private))}}
    pkg["model"].update(title="t", feature_description="fd", version=1, assets=[],
                        attackers=[], trust_boundaries=[])
    path = tmp_path / "pkg.json"
    path.write_text(json.dumps(pkg), encoding="utf-8")
    result = CliRunner().invoke(main, ["audit", str(path), "--expected-customer-key",
                                       str(public), *(["--full"] if full else [])])
    out = " ".join(result.output.split())
    assert result.exit_code == 0, result.output
    assert "Evidence as approved" in out
    assert ("0/1" if moved else "1/1") + " assertion(s) are filed under" in out
    assert ("approved as evidence for CTRL-01, not CTRL-09" in out) is moved


def test_a_run_somebody_else_signed_confirms_nothing(tmp_path):
    """Every statement the audit hands over is one it verified: a package
    whose run another key signed says nothing of what was approved."""
    import hashlib

    from click.testing import CliRunner
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    from mipiti_verify.cli import main
    from mipiti_verify.customer_dsse_signer import sign_verification_statement

    theirs, ours = (ec.generate_private_key(ec.SECP256R1()) for _ in range(2))
    private, public = tmp_path / "key.pem", tmp_path / "pub.pem"
    private.write_bytes(theirs.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    public.write_bytes(ours.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    stored, signed = "sha256:" + hashlib.sha256(b"[]").hexdigest(), _signed()
    pkg = {**_pkg(), "control_objectives": [], "assertions_by_control": {}, "sufficiency": {},
           "generated_at": "", "provenance": None,
           "verification_run": {"id": "r1", "pipeline": {}, "results": [], "submitted_at": ""},
           "content_integrity": {
               "key_source": "customer_dsse", "results_hash": stored, "bundle_bind_hash": stored,
               "public_key_pem": "", "dsse_bundle": sign_verification_statement(
                   model_id="m1", tier=1, content_hash=stored, pipeline={},
                   assertions=signed["assertions"], results=signed["results"],
                   key_path=str(private))}}
    pkg["model"].update(title="t", feature_description="fd", version=1, assets=[],
                        attackers=[], trust_boundaries=[])
    path = tmp_path / "pkg.json"
    path.write_text(json.dumps(pkg), encoding="utf-8")
    result = CliRunner().invoke(main, ["audit", str(path), "--expected-customer-key",
                                       str(public)])
    assert result.exit_code != 0
    assert "assertion(s) are filed under" not in " ".join(result.output.split())


def test_what_was_deleted_is_not_listed():
    held = _pkg()
    held["controls"].append({**held["controls"][0], "id": "CTRL-09", "deleted": True})
    held["controls"][0]["assertions"].append(_assertion("a7", deleted=True))
    assert _said(held, _signed()) == (["a1"], [], [])
