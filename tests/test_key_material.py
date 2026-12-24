"""A private key is given as its PEM file's path or as the PEM text itself.

Every private-key option, environment variable and action input takes both,
so a key held as a CI secret is passed as the secret holds it. The text is
told apart by its ``-----BEGIN`` armour, used in memory, and never quoted in
an error.
"""

from __future__ import annotations

import base64
from pathlib import Path
from unittest.mock import MagicMock, patch

import click
import pytest
from click.testing import CliRunner
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from mipiti_verify.attestation import sign_statement
from mipiti_verify.cli import main
from mipiti_verify.customer_dsse_signer import compute_pae, sign_verification_statement
from mipiti_verify.key_material import is_inline_pem, read_private_key_pem
from mipiti_verify.workspace_key_signer import (
    WorkspaceKeySigner,
    WorkspacePQSigner,
    load_pq_signer,
)

ROOT = Path(__file__).resolve().parent.parent
#: A body no real key has, so a test can look for it in an error.
MARKER = "INLINEKEYBODYMARKER"
BAD_PEM = f"-----BEGIN PRIVATE KEY-----\n{MARKER}\n-----END PRIVATE KEY-----\n"


def _ec_pem(passphrase: str | None = None) -> tuple[ec.EllipticCurvePrivateKey, str]:
    key = ec.generate_private_key(ec.SECP256R1())
    enc = (serialization.BestAvailableEncryption(passphrase.encode()) if passphrase
           else serialization.NoEncryption())
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, enc)
    return key, pem.decode("ascii")


def _mldsa_pem():
    from cryptography.hazmat.primitives.asymmetric import mldsa

    key = mldsa.MLDSA87PrivateKey.generate()
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    return key, pem.decode("ascii")


@pytest.mark.parametrize("spec, inline", [
    ("-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----", True),
    ("\n  -----BEGIN EC PRIVATE KEY-----\nabc", True),
    ("/run/secrets/key.pem", False),
    ("key.pem", False),
    ("awskms:arn:aws:kms:us-east-1:1:key/k", False),
    ("", False),
])
def test_pem_text_is_told_apart_by_its_armour(spec: str, inline: bool) -> None:
    assert is_inline_pem(spec) is inline


def test_a_path_is_read_and_named(tmp_path: Path) -> None:
    path = tmp_path / "k.pem"
    path.write_bytes(b"data")
    assert read_private_key_pem(str(path), "Workspace signing key") == (
        b"data", f"Workspace signing key at {path}")
    with pytest.raises(ValueError, match="Cannot read workspace signing key at"):
        read_private_key_pem(str(tmp_path / "absent.pem"), "Workspace signing key")


def test_pem_text_is_used_as_given_and_named_inline() -> None:
    data, where = read_private_key_pem("  " + BAD_PEM + "\n\n", "Customer signing key")
    assert data == BAD_PEM.encode()
    assert where == "Customer signing key given inline"


def test_the_workspace_key_signs_from_its_text() -> None:
    import json

    key, pem = _ec_pem()
    bundle = json.loads(WorkspaceKeySigner(pem).sign_run(
        model_id="m1", tier=1, content_hash="sha256:" + "0" * 64, pipeline={},
        assertions=[], results=[{"assertion_id": "a1", "result": "pass"}]))
    key.public_key().verify(base64.b64decode(bundle["signature"]),
                            compute_pae(base64.b64decode(bundle["payload"])),
                            ec.ECDSA(hashes.SHA256()))


def test_the_companion_signs_from_its_text() -> None:
    key, pem = _mldsa_pem()
    for signer in (WorkspacePQSigner(pem), load_pq_signer(pem)):
        assert isinstance(signer, WorkspacePQSigner)
        key.public_key().verify(base64.b64decode(signer.sign(b"m")), b"m")


def test_the_customer_key_signs_from_its_text_with_a_passphrase() -> None:
    key, pem = _ec_pem(passphrase="pw")
    import json

    bundle = json.loads(sign_verification_statement(
        model_id="m1", tier=1, content_hash="sha256:" + "0" * 64,
        pipeline={"provider": "jenkins"}, assertions=[{"id": "a1"}],
        results=[{"assertion_id": "a1", "result": "pass"}],
        key_path=pem, passphrase="pw"))
    key.public_key().verify(base64.b64decode(bundle["signature"]),
                            compute_pae(base64.b64decode(bundle["payload"])),
                            ec.ECDSA(hashes.SHA256()))


def test_the_attestation_key_signs_from_its_text() -> None:
    import json

    key, pem = _ec_pem()
    statement = {"subject": [{"name": "s", "digest": {"sha256": "0" * 64}}], "predicate": {}}
    raw, provenance = sign_statement(statement, key_path=pem)
    bundle = json.loads(raw)
    assert provenance == "customer_key"
    key.public_key().verify(base64.b64decode(bundle["signature"]),
                            compute_pae(base64.b64decode(bundle["payload"])),
                            ec.ECDSA(hashes.SHA256()))


@pytest.mark.parametrize("load", [
    WorkspaceKeySigner,
    WorkspacePQSigner,
    lambda pem: sign_verification_statement(
        model_id="m1", tier=1, content_hash="sha256:" + "0" * 64, pipeline={},
        assertions=[], results=[], key_path=pem),
])
def test_an_error_never_quotes_the_text(load) -> None:
    with pytest.raises(ValueError) as caught:
        load(BAD_PEM)
    assert "given inline" in str(caught.value)
    assert MARKER not in str(caught.value)


def _key_params():
    """Every private-key option of every command."""
    names = {"workspace_signing_key_path", "customer_key_path",
             "workspace_pq_signing_key_path", "key_path"}

    def walk(command):
        for param in command.params:
            if param.name in names:
                yield command.name, param
        for sub in getattr(command, "commands", {}).values():
            yield from walk(sub)

    return list(walk(main))


def test_every_key_option_takes_pem_text() -> None:
    params = _key_params()
    assert {p.name for _, p in params} == {"workspace_signing_key_path", "customer_key_path",
                                          "workspace_pq_signing_key_path", "key_path"}
    _, pem = _ec_pem()
    for command, param in params:
        ctx = click.Context(main)
        assert param.type.convert(pem, param, ctx) == pem, (command, param.name)


@patch("mipiti_verify.cli.MipitiClient")
@patch("mipiti_verify.cli.Runner")
def test_run_takes_the_workspace_key_from_its_environment_variable(MockRunner, _client) -> None:
    runner = MagicMock()
    runner.run.return_value = {"tier1_pass": 1, "tier1_fail": 0, "tier1_skip": 0,
                               "tier2_pass": 0, "tier2_fail": 0, "tier2_skip": 0,
                               "tier1_run_id": "r", "tier2_run_id": "", "dry_run": False,
                               "details": []}
    MockRunner.return_value = runner
    _, pem = _ec_pem()
    result = CliRunner().invoke(main, ["run", "m1", "--api-key", "k"],
                                env={"MIPITI_WORKSPACE_SIGNING_KEY": pem})
    assert result.exit_code == 0, result.output
    assert MockRunner.call_args.kwargs["workspace_signing_key_path"] == pem


def test_a_missing_key_file_is_still_refused_before_the_run(tmp_path: Path) -> None:
    result = CliRunner().invoke(main, ["run", "m1", "--api-key", "k", "--workspace-signing-key",
                                       str(tmp_path / "absent.pem")])
    assert result.exit_code == 2
    assert "does not exist" in result.output


def test_the_action_passes_key_inputs_in_the_environment_never_as_arguments() -> None:
    script = (ROOT / "entrypoint.sh").read_text()
    for option in ("--workspace-signing-key", "--workspace-pq-signing-key",
                   "--customer-key", "--signing-key", "--key"):
        assert f'"{option}"' not in script, option
    for variable, source in (("MIPITI_WORKSPACE_SIGNING_KEY", "INPUT_WORKSPACE_SIGNING_KEY"),
                             ("MIPITI_WORKSPACE_PQ_SIGNING_KEY", "INPUT_WORKSPACE_PQ_SIGNING_KEY"),
                             ("MIPITI_ATTESTATION_KEY", "INPUT_ATTESTATION_SIGNING_KEY"),
                             ("MIPITI_SEEN_KEY", "INPUT_SEEN_KEY")):
        assert f'export {variable}="${source}"' in script, variable
