"""An audit package shows what the customer's side signed, or the audit fails.

The package is the server's: its results, its pipeline, its model and every
hash and signature of its own beside them are what it chose to write. Here it
rewrites each of them consistently, as a server that lies would, and leaves
the customer's signed statement as it is.
"""

from __future__ import annotations

import base64
import hashlib
import json
from unittest.mock import MagicMock, patch

import pytest
from click.testing import CliRunner

from mipiti_verify import cli
from mipiti_verify.customer_dsse_signer import sign_run

from ._ci_signing import COMMIT, GITHUB_ISSUER, SAN, ci_certificate, key_pair

KEY, PEM, FINGERPRINT = key_pair()
BIND = "sha256:" + "5e" * 32
ROWS = [
    {"assertion_id": "a1", "tier": 1, "result": "fail", "details": "no check of the token"},
    {"assertion_id": "a2", "tier": 1, "result": "pass", "details": "found",
     "signed_at": "2026-05-01T00:00:00+00:00", "commit": COMMIT},
    {"assertion_id": "a3", "tier": 1, "result": "skipped", "not_run": "not_approved"},
]
PIPELINE = {"provider": "github", "run_id": "7", "commit_sha": COMMIT, "branch": "main"}


def _rows_hash(rows) -> str:
    return "sha256:" + hashlib.sha256(json.dumps(
        rows, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _check(aid: str) -> dict:
    """The check an assertion id stands for, as it is signed and as filed."""
    return {"id": aid, "type": "function_exists", "description": f"{aid} is there",
            "params": {"file": "app.py", "name": aid}}


def _statement(rows=ROWS, model_id="m1", pipeline=PIPELINE, tier=1) -> str:
    return sign_run(KEY, model_id=model_id, tier=tier, content_hash=BIND, pipeline=pipeline,
                    assertions=[_check(a) for a in dict.fromkeys(
                        r["assertion_id"] for r in rows)], results=rows)


def _filed(rows, run_id="r1") -> list:
    """The assertions as a package files them: each tier's result in ``rows``
    and the run it is of."""
    out: dict = {}
    for r in rows:
        a = out.setdefault(r["assertion_id"], {
            **_check(r["assertion_id"]), "deleted": False, "superseded": False,
            "tier1_status": "pending", "tier1_run_id": "",
            "tier2_status": "pending", "tier2_run_id": ""})
        if r.get("not_run"):
            a.update(not_run=r["not_run"], not_run_run_id=run_id)
        else:
            a.update({f"tier{r['tier']}_status": r["result"], f"tier{r['tier']}_run_id": run_id})
    return list(out.values())


def _entry(keyless: bool, bundle: str, rows) -> dict:
    """The run's own signature as a package carries it, and the hash of the
    rows the package shows."""
    ci = {"results_hash": _rows_hash(rows), "bundle_bind_hash": BIND, "public_key_pem": "",
          "key_source": "sigstore" if keyless else "customer_dsse"}
    if keyless:
        return {"provenance": {"bundle": bundle}, "content_integrity": ci}
    return {"provenance": None, "content_integrity": {**ci, "dsse_bundle": bundle}}


def _package(keyless: bool, *, shown=ROWS, bundle: str = "", model_id="m1", pipeline=PIPELINE,
             contributing: dict | None = None, filed: list | None = None) -> dict:
    bundle = bundle or _statement()
    return {
        "model": {"id": model_id, "title": "t"},
        "controls": [{"id": "C1", "description": "d",
                      "assertions": _filed(ROWS if filed is None else filed)}],
        "assertions_by_control": {}, "sufficiency": {"C1": {"status": "sufficient"}},
        "verification_run": {"id": "r1", "pipeline": pipeline, "submitted_at": "",
                             "results": [{**r, "control_id": "C1"} for r in shown]},
        "contributing_runs": [{
            "run_id": "r1", "submitted_at": "", "pipeline": pipeline,
            "assertion_ids": [r["assertion_id"] for r in ROWS],
            "results_canonical": json.dumps(shown, sort_keys=True, separators=(",", ":")),
            **_entry(keyless, bundle, shown), **(contributing or {})}],
        **_entry(keyless, bundle, [{**r, "control_id": "C1"} for r in shown]),
    }


def _audit(tmp_path, package, *pins, cert=None, keyless_pin=False):
    """The command as an auditor runs it. Of Sigstore, only its own check
    (chain, log, signature) is a stand-in: it finds the statement genuine
    and refuses an identity other than the job's."""
    path = tmp_path / "pkg.json"
    path.write_text(json.dumps(package))

    def verified(bundle, policy):
        return "application/vnd.in-toto+json", base64.b64decode(json.loads(bundle.text)["payload"])

    verifier = MagicMock()
    verifier.verify_dsse.side_effect = verified
    with patch("sigstore.models.Bundle.from_json", side_effect=lambda text: MagicMock(
            text=text, signing_certificate=cert or ci_certificate())), \
            patch("sigstore.verify.Verifier.production", return_value=verifier):
        got = CliRunner().invoke(cli.main, [
            "audit", str(path), "--allow-classical", *pins,
            *(["--expected-ci-identity", SAN] if keyless_pin else [])])
    assert got.exception is None or isinstance(got.exception, SystemExit), got.exception
    return got.exit_code, " ".join(got.output.split())


def _pinned(tmp_path, keyless, package, *options, **kw):
    if keyless:
        return _audit(tmp_path, package, *options, keyless_pin=True, **kw)
    return _audit(tmp_path, package, "--expected-workspace-key", FINGERPRINT, *options, **kw)


def _tampered(out: str) -> bool:
    return "is not what was signed" in out


@pytest.mark.parametrize("keyless", [False, True])
def test_a_package_that_shows_what_was_signed_is_not_told_as_altered(tmp_path, keyless):
    passing = [{**r, "result": "pass", "signed_at": ROWS[1]["signed_at"]} for r in ROWS[:2]]
    _, out = _pinned(tmp_path, keyless, _package(keyless))
    assert "As signed: YES" in out and not _tampered(out)
    assert "TAMPER" not in out and "NOT SATISFIED" not in out
    # The same run, every check of it passed: nothing else holds the audit back.
    code, out = _pinned(tmp_path, keyless, _package(
        keyless, shown=passing, bundle=_statement(passing), filed=passing,
        contributing={"assertion_ids": ["a1", "a2"]}))
    assert code == 0 and "Verdict: VERIFIED" in out, out
    assert "2/2 assertion(s) are filed as passing and shown" in out, out
    # The run is verified by its own statement, whatever the platform adds.
    assert "Run-level provenance: VERIFIED (1/1 run(s)" in out, out


CHANGES = {
    "a failure shown as a pass": lambda r: [{**r[0], "result": "pass"}, *r[1:]],
    "a check that did not run shown as run": lambda r: [
        *r[:2], {k: v for k, v in r[2].items() if k != "not_run"}],
    "a row left out": lambda r: r[1:],
    "a row added": lambda r: [*r, {"assertion_id": "a4", "tier": 1, "result": "pass"}],
    "a row twice": lambda r: [r[0], r[1], r[1]],
    "two rows changed places": lambda r: [r[1], r[0], r[2]],
    "another check's row": lambda r: [{**r[0], "assertion_id": "a9"}, *r[1:]],
    "another tier": lambda r: [{**r[0], "tier": 2}, *r[1:]],
    "another explanation": lambda r: [{**r[0], "details": "the token is checked"}, *r[1:]],
    "an explanation that was not given": lambda r: [*r[:2], {**r[2], "reasoning": "it passes"}],
    "another time": lambda r: [r[0], {**r[1], "signed_at": "2026-05-09T00:00:00+00:00"}, r[2]],
    "another commit": lambda r: [r[0], {**r[1], "commit": "b" * 40}, r[2]],
    "a field nobody signed": lambda r: [{**r[0], "facts": {"in_tests": False, "n": 1}}, *r[1:]],
    "more readings than were made": lambda r: [{**r[0], "tier2_consistency_n": 9}, *r[1:]],
    "evidence nobody hashed": lambda r: [{**r[0], "tier2_evidence_hash": "hk1:" + "f" * 64},
                                         *r[1:]],
}


@pytest.mark.parametrize("keyless", [False, True])
@pytest.mark.parametrize("change", CHANGES.values(), ids=CHANGES)
@pytest.mark.parametrize("pinned", [False, True])
def test_a_result_shown_other_than_signed_fails(tmp_path, keyless, change, pinned):
    """The server's own hashes are recomputed over what it shows, so only
    the signed statement tells. Pinned or not, it is read."""
    package = _package(keyless, shown=change(ROWS))
    if not pinned and not keyless:
        return  # a key's signature is never read without its pin: refused anyway
    code, out = _pinned(tmp_path, keyless, package) if pinned else _audit(tmp_path, package)
    assert code == 1 and "As signed: NO" in out and "TAMPER-MISMATCH" in out, out


@pytest.mark.parametrize("keyless", [False, True])
def test_only_the_latest_run_or_only_a_contributing_one_changed_fails(tmp_path, keyless):
    lie = CHANGES["a failure shown as a pass"](ROWS)
    honest, lying = _package(keyless), _package(keyless, shown=lie)
    for latest, contributing in ((honest, lying), (lying, honest)):
        code, out = _pinned(tmp_path, keyless, {
            **latest, "contributing_runs": contributing["contributing_runs"]})
        assert code == 1 and _tampered(out), out


@pytest.mark.parametrize("keyless", [False, True])
def test_a_run_of_another_model_or_pipeline_fails(tmp_path, keyless):
    for kw in ({"model_id": "m2"}, {"pipeline": {**PIPELINE, "commit_sha": "b" * 40}},
               {"pipeline": {**PIPELINE, "branch": "release"}}):
        code, out = _pinned(tmp_path, keyless, _package(keyless, **kw))
        assert code == 1 and "As signed: NO" in out and "TAMPER-MISMATCH" in out, out


@pytest.mark.parametrize("keyless", [False, True])
def test_an_explanation_the_package_leaves_out_is_no_lie(tmp_path, keyless):
    """What is dropped is dropped in the open; the result stands signed."""
    bare = [{k: v for k, v in r.items() if k != "details"} for r in ROWS]
    _, out = _pinned(tmp_path, keyless, _package(keyless, shown=bare))
    assert "As signed: YES" in out and "TAMPER" not in out, out


@pytest.mark.parametrize("keyless", [False, True])
def test_a_run_said_to_determine_what_it_did_not_check_fails(tmp_path, keyless):
    code, out = _pinned(tmp_path, keyless, _package(
        keyless, contributing={"assertion_ids": ["a1", "a2", "a3", "a4"]}))
    assert code == 1 and "holds no result for: a4" in out, out


def test_a_copy_of_a_result_beside_its_assertion_is_held_to_the_run(tmp_path):
    for said, bad in ((ROWS[0]["result"], False), ("pass", True)):
        package = _package(False)
        package["controls"][0]["assertions"][0]["results"] = [
            {"tier": 1, "result": said, "details": ROWS[0]["details"]}]
        code, out = _pinned(tmp_path, False, package)
        assert ("filed beside a1 is not its run's" in out) is bad and code == 1, out


def _platform_signed(package: dict) -> dict:
    """The same runs, vouched for by the server alone."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    key, pem, fp = key_pair()

    def ci(rows_hash):
        return {"provenance": None, "content_integrity": {
            "key_source": "platform", "results_hash": rows_hash, "key_fingerprint": fp,
            "public_key_pem": pem, "signature": base64.b64encode(key.sign(
                rows_hash.encode(), ec.ECDSA(hashes.SHA256()))).decode()}}
    run = package["contributing_runs"][0]
    return {**package, **ci(package["content_integrity"]["results_hash"]),
            "contributing_runs": [{**run, **ci(run["content_integrity"]["results_hash"])}]}


@pytest.mark.parametrize("keyless", [False, True])
def test_with_a_pin_every_run_shown_is_signed_by_a_pinned_identity(tmp_path, keyless):
    """The latest run may be genuine while an earlier one, which says how a
    check stands, is the server's own word; or the other way round."""
    honest = _package(keyless)
    server = _platform_signed(honest)
    for latest, runs in ((honest, server), (server, honest), (server, server)):
        code, out = _pinned(tmp_path, keyless, {
            **latest, "contributing_runs": runs["contributing_runs"]})
        assert code == 1 and (
            "NOT SATISFIED" in out or "no identity the auditor pinned" in out), out
    # Signed the other way, by nobody the auditor pinned.
    code, out = _pinned(tmp_path, not keyless, honest)
    assert code == 1, out


@pytest.mark.parametrize("full", [False, True])
def test_a_run_whose_key_nobody_pinned_fails_and_is_not_called_altered(tmp_path, full):
    package = _package(False)
    code, out = _audit(tmp_path, package, *(["--full"] if full else []))
    assert code == 1 and "KEY NOT PINNED" in out, out
    assert "--expected-workspace-key" in out and "TAMPER" not in out, out
    # An alteration that shows without the key is still told as one.
    package["contributing_runs"][0]["results_canonical"] += " "
    code, out = _audit(tmp_path, package, *(["--full"] if full else []))
    assert code == 1 and "TAMPER-MISMATCH" in out and "KEY NOT PINNED" not in out, out


@pytest.mark.parametrize("cert, why", [
    ({"issuer": "https://oidc.circleci.com/org/1"}, "does not host the repository"),
    ({"issuer": ""}, "does not host the repository"),
    ({"commit": ""}, "at no commit"),
    ({"commit": "b" * 40}, "at another commit"),
    ({"repo": ""}, "signed by no repository")])
def test_a_certificate_that_shows_no_repositorys_ci_fails(tmp_path, cert, why):
    for pin in (False, True):
        code, out = _audit(tmp_path, _package(True), keyless_pin=pin, cert=ci_certificate(**cert))
        assert code == 1 and why in out and "Bundle signature: VERIFIED" not in out, out


def test_the_audit_names_the_repository_that_signed(tmp_path):
    assert GITHUB_ISSUER.endswith("githubusercontent.com")
    _, out = _audit(tmp_path, _package(True))
    assert "Signed by CI of: github.com/acme/app" in out
