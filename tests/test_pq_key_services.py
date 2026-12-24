"""The workspace's ML-DSA-87 companion held in a key service: AWS KMS,
Google Cloud KMS, or a Vault / OpenBao transit key. Each backend is driven
through a stand-in of its service that holds a real ML-DSA-87 key and signs
as the service documents it (no network), so every signature is checked with
the key's real public half over the very message a local signer would sign."""

from __future__ import annotations

import base64
import builtins
import hashlib
from unittest.mock import MagicMock

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, mldsa

from mipiti_verify import pq_key_services as S
from mipiti_verify.runner import Runner
from mipiti_verify.workspace_key_signer import load_pq_signer

ARN = "arn:aws:kms:eu-west-1:111122223333:key/00000000-0000-0000-0000-000000000000"
GCP = "projects/p/locations/global/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1"
LONG = b"sha256:" + b"ab" * 40000   # past every RAW / data cap
SHORT = b"sha256:" + b"cd" * 32


@pytest.fixture(autouse=True)
def _no_wait(monkeypatch):
    monkeypatch.setattr(S.RemotePQSigner, "BASE_DELAY_SECONDS", 0)


def _spki(public) -> bytes:
    return public.public_bytes(serialization.Encoding.DER,
                               serialization.PublicFormat.SubjectPublicKeyInfo)


def _checks(signer, key, message):
    """The backend's signature verifies over ``message`` with the key's real
    public half, and the backend names the key as a local signer would."""
    key.public_key().verify(base64.b64decode(signer.sign(message)), message)
    raw = key.public_key().public_bytes_raw()
    assert signer.fingerprint == hashlib.sha256(raw).hexdigest()
    assert signer.public_key_b64 == base64.b64encode(raw).decode()
    fields = signer.fields(message)
    assert fields["pq_algorithm"] == "ML-DSA-87"
    assert fields["pq_key_fingerprint"] == signer.fingerprint


# --- AWS KMS ----------------------------------------------------------------------

class _KMS:
    """AWS KMS: an ML_DSA_87 key whose Sign takes EXTERNAL_MU (64 bytes)."""

    def __init__(self, *, spec="ML_DSA_87", usage="SIGN_VERIFY", state="Enabled",
                 fail_signs=0, key=None):
        self.key = key or mldsa.MLDSA87PrivateKey.generate()
        self.meta = {"KeySpec": spec, "KeyUsage": usage, "KeyState": state}
        self.fail_signs = fail_signs

    def get_public_key(self, KeyId):
        return {"PublicKey": _spki(self.key.public_key())}

    def describe_key(self, KeyId):
        return {"KeyMetadata": dict(self.meta)}

    def sign(self, KeyId, Message, MessageType, SigningAlgorithm):
        if self.fail_signs:
            self.fail_signs -= 1
            raise RuntimeError("throttled")
        if MessageType != "EXTERNAL_MU" or SigningAlgorithm != "ML_DSA_SHAKE_256" \
                or len(Message) != 64:
            raise RuntimeError("ValidationException")
        return {"Signature": self.key.sign_mu(Message)}


def test_aws_kms_signs_any_length_over_mu():
    kms = _KMS()
    _checks(S.AWSKMSSigner(ARN, kms_client=kms), kms.key, LONG)


@pytest.mark.parametrize("field,value", [("spec", "ECC_NIST_P256"),
                                         ("usage", "ENCRYPT_DECRYPT"),
                                         ("state", "Disabled")])
def test_aws_kms_refuses_a_key_that_is_not_an_enabled_ml_dsa_87_signing_key(field, value):
    with pytest.raises(ValueError, match="expected"):
        S.AWSKMSSigner(ARN, kms_client=_KMS(**{field: value}))


def test_aws_kms_refuses_a_public_key_of_another_parameter_set():
    kms = _KMS()
    kms.get_public_key = lambda KeyId: {"PublicKey": _spki(
        mldsa.MLDSA65PrivateKey.generate().public_key())}
    with pytest.raises(ValueError, match="not an ML-DSA-87 key"):
        S.AWSKMSSigner(ARN, kms_client=kms)


def test_a_failed_sign_is_retried_and_then_raised():
    kms = _KMS(fail_signs=1)
    signer = S.AWSKMSSigner(ARN, kms_client=kms)
    kms.key.public_key().verify(base64.b64decode(signer.sign(SHORT)), SHORT)
    kms.fail_signs = 99
    with pytest.raises(ValueError, match="after 3 attempts"):
        signer.sign(SHORT)


def test_a_signature_by_another_key_is_refused_before_it_is_used():
    kms = _KMS()
    signer = S.AWSKMSSigner(ARN, kms_client=kms)
    kms.key = mldsa.MLDSA87PrivateKey.generate()   # the service now signs with another key
    with pytest.raises(ValueError, match="does not verify"):
        signer.sign(SHORT)


def test_the_region_is_read_from_the_arn():
    assert S._region_from_arn(ARN) == "eu-west-1"
    assert S._region_from_arn("alias/ci-companion") == ""


def test_a_missing_boto3_says_which_extra_to_install(monkeypatch):
    real_import = builtins.__import__

    def _no_boto3(name, *args, **kwargs):
        if name == "boto3":
            raise ImportError("No module named 'boto3'")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", _no_boto3)
    with pytest.raises(ValueError, match=r"mipiti-verify\[aws\]"):
        S.AWSKMSSigner(ARN)


# --- Google Cloud KMS ----------------------------------------------------------------

class _Resp:
    def __init__(self, status, body):
        self.status_code, self._body = status, body
        self.text = str(body)

    def json(self):
        return self._body


class _CloudKMS:
    """Cloud KMS REST: getPublicKey in NIST_PQC format, asymmetricSign with
    ``data`` (pure, 64 KiB cap) or ``digest.externalMu``."""

    def __init__(self, algorithm="PQ_SIGN_ML_DSA_87_EXTERNAL_MU", key=None):
        self.key = key or mldsa.MLDSA87PrivateKey.generate()
        self.algorithm = algorithm
        self.calls = []

    def request(self, method, url, headers=None, params=None, json=None):
        self.calls.append((method, url, params, json))
        assert headers["Authorization"] == "Bearer tok"
        if method == "GET" and url.endswith(f"{GCP}/publicKey"):
            assert params == {"publicKeyFormat": "NIST_PQC"}
            raw = self.key.public_key().public_bytes_raw()
            return _Resp(200, {"algorithm": self.algorithm, "publicKeyFormat": "NIST_PQC",
                               "publicKey": {"data": base64.b64encode(raw).decode()}})
        if method == "POST" and url.endswith(f"{GCP}:asymmetricSign"):
            if self.algorithm.endswith("_EXTERNAL_MU"):
                if set(json) != {"digest"}:
                    return _Resp(400, {"error": "digest required"})
                mu = base64.b64decode(json["digest"]["externalMu"])
                return _Resp(200, {"signature": base64.b64encode(self.key.sign_mu(mu)).decode()})
            if set(json) != {"data"}:
                return _Resp(400, {"error": "data required"})
            data = base64.b64decode(json["data"])
            if len(data) > 64 * 1024:
                return _Resp(400, {"error": "data too large"})
            return _Resp(200, {"signature": base64.b64encode(self.key.sign(data)).decode()})
        return _Resp(404, {"error": url})


def _gcp(service):
    return S.GCPKMSSigner(GCP, http=service, token=lambda: "tok")


def test_gcp_external_mu_signs_any_length():
    service = _CloudKMS()
    _checks(_gcp(service), service.key, LONG)


def test_gcp_pure_signs_the_message_and_refuses_one_past_its_limit():
    service = _CloudKMS(algorithm="PQ_SIGN_ML_DSA_87")
    _checks(_gcp(service), service.key, SHORT)
    with pytest.raises(ValueError, match="EXTERNAL_MU key version"):
        _gcp(service).sign(LONG)


@pytest.mark.parametrize("algorithm", ["PQ_SIGN_ML_DSA_65", "EC_SIGN_P256_SHA256",
                                       "PQ_SIGN_ML_DSA_65_EXTERNAL_MU"])
def test_gcp_refuses_a_key_version_that_is_not_ml_dsa_87(algorithm):
    with pytest.raises(ValueError, match="expected one of"):
        _gcp(_CloudKMS(algorithm=algorithm))


def test_gcp_names_a_key_version():
    with pytest.raises(ValueError, match="cryptoKeyVersions"):
        S.GCPKMSSigner("projects/p/locations/global/keyRings/r/cryptoKeys/k",
                       http=_CloudKMS(), token=lambda: "tok")


def test_gcp_takes_an_access_token_from_the_environment(monkeypatch):
    monkeypatch.setenv("GOOGLE_OAUTH_ACCESS_TOKEN", "tok")
    service = _CloudKMS()
    signer = S.GCPKMSSigner(GCP, http=service)
    service.key.public_key().verify(base64.b64decode(signer.sign(SHORT)), SHORT)


def test_gcp_without_a_token_or_google_auth_says_what_to_install(monkeypatch):
    monkeypatch.delenv("GOOGLE_OAUTH_ACCESS_TOKEN", raising=False)
    real_import = builtins.__import__

    def _no_google_auth(name, *args, **kwargs):
        if name.startswith("google.auth") or name == "google":
            raise ImportError(f"No module named {name!r}")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", _no_google_auth)
    with pytest.raises(ValueError, match=r"mipiti-verify\[gcp\]"):
        S._gcp_access_token()


# --- Vault / OpenBao transit ------------------------------------------------------

class _Transit:
    """A transit engine at http://vault:8200: read key, sign (pure ML-DSA
    over the input), JWT login."""

    def __init__(self, kind="ml-dsa", parameter_set="87", key=None, public_form="b64"):
        self.key = key or mldsa.MLDSA87PrivateKey.generate()
        self.kind, self.parameter_set, self.public_form = kind, parameter_set, public_form
        self.calls = []

    def request(self, method, url, headers=None, json=None, **_):
        self.calls.append((method, url, dict(headers or {}), json))
        if url == "http://vault:8200/v1/auth/jwt/login":
            assert json == {"role": "ci", "jwt": "the-jwt"}
            return _Resp(200, {"auth": {"client_token": "s.login"}})
        if headers.get("X-Vault-Token") not in ("s.token", "s.login"):
            return _Resp(403, {"errors": ["permission denied"]})
        if method == "GET" and url == "http://vault:8200/v1/transit/keys/companion":
            public = self.key.public_key()
            value = (public.public_bytes(serialization.Encoding.PEM,
                                         serialization.PublicFormat.SubjectPublicKeyInfo).decode()
                     if self.public_form == "pem"
                     else base64.b64encode(public.public_bytes_raw()).decode())
            data = {"type": self.kind, "latest_version": 2,
                    "keys": {"1": {"public_key": "old"}, "2": {"public_key": value}}}
            if self.parameter_set:
                data["parameter_set"] = self.parameter_set
            return _Resp(200, {"data": data})
        if method == "POST" and url == "http://vault:8200/v1/transit/sign/companion":
            assert json["key_version"] == 2
            signature = self.key.sign(base64.b64decode(json["input"]))
            return _Resp(200, {"data": {
                "signature": "vault:v2:" + base64.b64encode(signature).decode()}})
        return _Resp(404, {"errors": [url]})


@pytest.fixture
def vault_env(monkeypatch):
    monkeypatch.setenv("VAULT_ADDR", "http://vault:8200/")
    monkeypatch.setenv("VAULT_TOKEN", "s.token")
    for name in ("VAULT_NAMESPACE", "VAULT_ROLE", "VAULT_JWT", "VAULT_AUTH_PATH",
                 "VAULT_JWT_AUDIENCE"):
        monkeypatch.delenv(name, raising=False)


@pytest.mark.parametrize("kind,parameter_set,public_form", [
    ("ml-dsa", "87", "b64"), ("ml-dsa", "87", "pem"), ("mldsa-87", "", "b64")])
def test_transit_signs_with_a_vault_or_openbao_ml_dsa_87_key(vault_env, kind, parameter_set,
                                                             public_form):
    service = _Transit(kind=kind, parameter_set=parameter_set, public_form=public_form)
    _checks(S.VaultTransitSigner("transit/companion", http=service), service.key, LONG)


@pytest.mark.parametrize("kind,parameter_set", [("ml-dsa", "65"), ("mldsa-65", ""),
                                                ("ecdsa-p256", "")])
def test_transit_refuses_a_key_that_is_not_ml_dsa_87(vault_env, kind, parameter_set):
    with pytest.raises(ValueError, match="expected ml-dsa with parameter set 87"):
        S.VaultTransitSigner("transit/companion",
                             http=_Transit(kind=kind, parameter_set=parameter_set))


def test_transit_logs_in_with_a_jwt_and_sends_the_namespace(vault_env, monkeypatch):
    monkeypatch.delenv("VAULT_TOKEN")
    monkeypatch.setenv("VAULT_ROLE", "ci")
    monkeypatch.setenv("VAULT_JWT", "the-jwt")
    monkeypatch.setenv("VAULT_NAMESPACE", "team-a")
    service = _Transit()
    signer = S.VaultTransitSigner("transit/companion", http=service)
    service.key.public_key().verify(base64.b64decode(signer.sign(SHORT)), SHORT)
    assert service.calls[0][1].endswith("/v1/auth/jwt/login")
    assert all(call[2].get("X-Vault-Namespace") == "team-a" for call in service.calls)


def test_transit_without_a_token_or_role_says_what_it_needs(vault_env, monkeypatch):
    monkeypatch.delenv("VAULT_TOKEN")
    with pytest.raises(ValueError, match="VAULT_TOKEN, or VAULT_ROLE"):
        S.VaultTransitSigner("transit/companion", http=_Transit())


def test_transit_needs_vault_addr_and_a_mount(vault_env, monkeypatch):
    with pytest.raises(ValueError, match="<mount>/<key>"):
        S.VaultTransitSigner("companion", http=_Transit())
    monkeypatch.delenv("VAULT_ADDR")
    with pytest.raises(ValueError, match="VAULT_ADDR"):
        S.VaultTransitSigner("transit/companion", http=_Transit())


# --- the scheme registry and the runner ---------------------------------------------

def test_each_scheme_names_its_backend_and_anything_else_a_pem_path(tmp_path, monkeypatch):
    seen = []
    for name in ("AWSKMSSigner", "GCPKMSSigner", "VaultTransitSigner"):
        monkeypatch.setattr(S, name, lambda rest, _n=name: seen.append((_n, rest)) or _n)
    assert load_pq_signer("awskms:" + ARN) == "AWSKMSSigner"
    assert load_pq_signer("gcpkms:" + GCP) == "GCPKMSSigner"
    assert load_pq_signer("vault-transit:transit/companion") == "VaultTransitSigner"
    assert seen == [("AWSKMSSigner", ARN), ("GCPKMSSigner", GCP),
                    ("VaultTransitSigner", "transit/companion")]
    with pytest.raises(ValueError, match="Cannot read"):
        load_pq_signer(str(tmp_path / "absent.pem"))


def test_the_runner_signs_with_the_key_service_the_option_names(monkeypatch):
    kms = _KMS()
    real = S.AWSKMSSigner
    monkeypatch.setattr(S, "AWSKMSSigner", lambda arn: real(arn, kms_client=kms))
    client = MagicMock()
    client.key_scope = "verifier"
    runner = Runner(client=client, oidc_token="token",
                    workspace_pq_signing_key_path="awskms:" + ARN)
    assert isinstance(runner.pq_signer, real)
    fields = runner._pq_fields("bundle", [{"assertion_id": "a1", "result": "pass"}])
    kms.key.public_key().verify(base64.b64decode(fields["pq_signature"]),
                                fields["signed_hash"].encode())


def test_an_ecdsa_key_is_never_taken_for_the_companion():
    with pytest.raises(ValueError, match="not an ML-DSA-87 key"):
        S._ml_dsa_87_public(_spki(ec.generate_private_key(ec.SECP256R1()).public_key()), "k")
