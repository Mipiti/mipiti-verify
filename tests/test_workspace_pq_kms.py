"""The workspace's ML-DSA-87 companion held in AWS KMS: ``awskms:<key ARN>``
in place of a PEM path signs through ``kms:Sign`` over the message's ``mu``,
and the signature verifies as a standard ML-DSA-87 signature over the message
with the key's public half. A stand-in KMS client holds the private key, so
no network is used."""

from __future__ import annotations

import base64
import builtins
import hashlib
from unittest.mock import MagicMock

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mldsa

from mipiti_verify import workspace_key_signer as W
from mipiti_verify.runner import Runner

ARN = "arn:aws:kms:eu-west-1:111122223333:key/00000000-0000-0000-0000-000000000000"


class _KMS:
    """A KMS stand-in: an ML_DSA_87 key whose Sign takes EXTERNAL_MU, as AWS
    KMS documents it."""

    def __init__(self, *, spec="ML_DSA_87", usage="SIGN_VERIFY", state="Enabled",
                 fail_signs=0):
        self.key = mldsa.MLDSA87PrivateKey.generate()
        self.meta = {"KeySpec": spec, "KeyUsage": usage, "KeyState": state}
        self.fail_signs = fail_signs
        self.calls = []

    def get_public_key(self, KeyId):
        return {"PublicKey": self.key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)}

    def describe_key(self, KeyId):
        return {"KeyMetadata": dict(self.meta)}

    def sign(self, KeyId, Message, MessageType, SigningAlgorithm):
        self.calls.append((KeyId, MessageType, SigningAlgorithm, len(Message)))
        if self.fail_signs:
            self.fail_signs -= 1
            raise RuntimeError("throttled")
        assert MessageType == "EXTERNAL_MU" and SigningAlgorithm == "ML_DSA_SHAKE_256"
        assert len(Message) == 64
        return {"Signature": self.key.sign_mu(Message)}


@pytest.fixture(autouse=True)
def _no_wait(monkeypatch):
    monkeypatch.setattr(W.KMSWorkspacePQSigner, "BASE_DELAY_SECONDS", 0)


def test_a_kms_signature_verifies_over_the_message_with_the_key_s_public_half():
    kms = _KMS()
    signer = W.KMSWorkspacePQSigner(ARN, kms_client=kms)
    # Longer than KMS's RAW cap, as a DSSE PAE can be.
    message = b"sha256:" + b"ab" * 4000
    signature = base64.b64decode(signer.sign(message))
    kms.key.public_key().verify(signature, message)
    assert kms.calls[0][:3] == (ARN, "EXTERNAL_MU", "ML_DSA_SHAKE_256")


def test_it_is_named_as_a_local_signer_of_the_same_key_would_be():
    kms = _KMS()
    signer = W.KMSWorkspacePQSigner(ARN, kms_client=kms)
    raw = kms.key.public_key().public_bytes_raw()
    assert signer.fingerprint == hashlib.sha256(raw).hexdigest()
    assert signer.public_key_b64 == base64.b64encode(raw).decode()
    fields = signer.fields(b"sha256:" + b"cd" * 32)
    assert fields["pq_algorithm"] == "ML-DSA-87"
    assert fields["pq_key_fingerprint"] == signer.fingerprint
    kms.key.public_key().verify(base64.b64decode(fields["pq_signature"]),
                                b"sha256:" + b"cd" * 32)


@pytest.mark.parametrize("field,value", [("KeySpec", "ECC_NIST_P256"),
                                         ("KeyUsage", "ENCRYPT_DECRYPT"),
                                         ("KeyState", "Disabled")])
def test_a_key_that_is_not_an_enabled_ml_dsa_87_signing_key_is_refused(field, value):
    kms = _KMS(**{{"KeySpec": "spec", "KeyUsage": "usage", "KeyState": "state"}[field]: value})
    with pytest.raises(ValueError, match=field):
        W.KMSWorkspacePQSigner(ARN, kms_client=kms)


def test_a_key_whose_public_half_is_not_ml_dsa_87_is_refused():
    from cryptography.hazmat.primitives.asymmetric import ec

    kms = _KMS()
    kms.get_public_key = lambda KeyId: {"PublicKey": ec.generate_private_key(
        ec.SECP256R1()).public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)}
    with pytest.raises(ValueError, match="not an ML-DSA-87 key"):
        W.KMSWorkspacePQSigner(ARN, kms_client=kms)


def test_a_failed_sign_is_retried_and_then_raised():
    kms = _KMS(fail_signs=1)
    signer = W.KMSWorkspacePQSigner(ARN, kms_client=kms)
    message = b"sha256:" + b"ef" * 32
    kms.key.public_key().verify(base64.b64decode(signer.sign(message)), message)
    kms.fail_signs = 99
    with pytest.raises(ValueError, match="after 3 attempts"):
        signer.sign(message)


def test_the_uri_names_a_kms_key_and_anything_else_a_pem_path(tmp_path, monkeypatch):
    seen = []
    monkeypatch.setattr(W, "KMSWorkspacePQSigner", lambda arn: seen.append(arn) or "kms")
    assert W.load_pq_signer("awskms:" + ARN) == "kms"
    assert seen == [ARN]
    with pytest.raises(ValueError, match="Cannot read"):
        W.load_pq_signer(str(tmp_path / "absent.pem"))


def test_the_region_is_read_from_the_arn():
    assert W._region_from_arn(ARN) == "eu-west-1"
    assert W._region_from_arn("alias/ci-companion") == ""


def test_a_missing_boto3_says_which_extra_to_install(monkeypatch):
    real_import = builtins.__import__

    def _no_boto3(name, *args, **kwargs):
        if name == "boto3":
            raise ImportError("No module named 'boto3'")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", _no_boto3)
    with pytest.raises(ValueError, match=r"mipiti-verify\[aws\]"):
        W.KMSWorkspacePQSigner(ARN)


def test_the_runner_signs_with_the_kms_key_the_option_names(monkeypatch):
    kms = _KMS()
    real = W.KMSWorkspacePQSigner
    monkeypatch.setattr(W, "KMSWorkspacePQSigner",
                        lambda arn: real(arn, kms_client=kms))
    client = MagicMock()
    client.key_scope = "verifier"
    runner = Runner(client=client, oidc_token="token",
                    workspace_pq_signing_key_path="awskms:" + ARN)
    assert isinstance(runner.pq_signer, real)
    signed = "sha256:" + "12" * 32
    fields = runner._pq_fields("sig", signed)
    kms.key.public_key().verify(base64.b64decode(fields["pq_signature"]), signed.encode())
