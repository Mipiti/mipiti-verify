"""The workspace's ML-DSA-87 companion held in a key service, so CI holds no
post-quantum key material.

``--workspace-pq-signing-key`` takes the path of a PEM private key, or a URI
naming a key in a service that signs with ML-DSA-87 without releasing the
key:

- ``awskms:<key ARN>``: AWS KMS, an ``ML_DSA_87`` key (``kms:Sign`` with
  ``MessageType=EXTERNAL_MU``). Needs ``mipiti-verify[aws]``.
- ``gcpkms:projects/<p>/locations/<l>/keyRings/<r>/cryptoKeys/<k>/cryptoKeyVersions/<n>``:
  Google Cloud KMS, a ``PQ_SIGN_ML_DSA_87`` or
  ``PQ_SIGN_ML_DSA_87_EXTERNAL_MU`` key version. Needs ``mipiti-verify[gcp]``
  for Application Default Credentials, or an access token in
  ``GOOGLE_OAUTH_ACCESS_TOKEN``.
- ``vault-transit:<mount>/<key>``: a HashiCorp Vault Enterprise transit key
  of type ``ml-dsa`` with parameter set ``87``, or an OpenBao transit key of
  type ``mldsa-87``, at ``VAULT_ADDR``.

Each backend gives what a local companion gives (``fingerprint``,
``public_key_b64``, ``sign``, ``fields``) and checks the key is ML-DSA-87
before signing anything. Every signature a service returns is verified here
against the key's public half over the very message before it is used, so a
service that signed something else (a prehash, a context, another key) fails
the run rather than submitting a signature nothing would accept.
"""

from __future__ import annotations

import base64
import hashlib
import os
import time
from typing import Any, Callable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization

#: Raw ML-DSA-87 public key length (FIPS 204).
ML_DSA_87_PUBLIC_KEY_BYTES = 2592


def _ml_dsa_87_public(raw_or_encoded: bytes, where: str):
    """The ML-DSA-87 public key in ``raw_or_encoded``: PEM, DER
    SubjectPublicKeyInfo, or the raw 2,592-byte key. Anything else, or a key
    of another algorithm or parameter set, is refused."""
    from cryptography.hazmat.primitives.asymmetric import mldsa

    data = raw_or_encoded
    try:
        if data.lstrip().startswith(b"-----BEGIN"):
            key = serialization.load_pem_public_key(data)
        elif len(data) == ML_DSA_87_PUBLIC_KEY_BYTES:
            key = mldsa.MLDSA87PublicKey.from_public_bytes(data)
        else:
            key = serialization.load_der_public_key(data)
    except Exception as e:
        raise ValueError(f"{where}: the public key is not an ML-DSA-87 key ({e}).") from e
    if not isinstance(key, mldsa.MLDSA87PublicKey):
        raise ValueError(f"{where}: the key is not an ML-DSA-87 key "
                         f"(got {type(key).__name__}).")
    return key


class RemotePQSigner:
    """A companion whose private half stays in a key service. A backend sets
    the public key (:meth:`_set_public`) and signs (:meth:`_service_sign`);
    this class names the key, computes ``mu`` for services that sign it,
    retries, and verifies every signature before it is used."""

    ALGORITHM = "ML-DSA-87"
    MAX_ATTEMPTS = 3
    BASE_DELAY_SECONDS = 0.5
    #: Names the key in errors.
    where = "key service"

    def _set_public(self, public) -> None:
        self._public = public
        raw = public.public_bytes_raw()
        #: Hex SHA-256 of the raw public key, the name the platform and an
        #: auditor know the companion by.
        self.fingerprint = hashlib.sha256(raw).hexdigest()
        self.public_key_b64 = base64.b64encode(raw).decode("ascii")

    def _mu(self, message: bytes) -> bytes:
        """FIPS 204's 64-byte message representative of ``message`` under
        this key, with an empty context: what an external-mu signer signs."""
        from cryptography.hazmat.primitives.asymmetric import mldsa

        hasher = mldsa.MLDSAMuHasher(self._public, None)
        hasher.update(message)
        return hasher.finalize()

    def _service_sign(self, message: bytes) -> bytes:  # pragma: no cover - abstract
        raise NotImplementedError

    def sign(self, message: bytes) -> str:
        """Base64 of the service's ML-DSA-87 signature of ``message``,
        verified here over ``message``; retried a bounded number of times."""
        last: Exception | None = None
        for attempt in range(1, self.MAX_ATTEMPTS + 1):
            try:
                signature = self._service_sign(message)
                break
            except ValueError:
                raise
            except Exception as e:  # transport, throttling, the service's error
                last = e
                if attempt < self.MAX_ATTEMPTS:
                    time.sleep(self.BASE_DELAY_SECONDS * (2 ** (attempt - 1)))
        else:
            raise ValueError(f"{self.where}: signing failed after {self.MAX_ATTEMPTS} "
                             f"attempts: {last}") from last
        try:
            self._public.verify(signature, message)
        except InvalidSignature as e:
            raise ValueError(f"{self.where}: the signature the service returned does not "
                             "verify over the message with the key's public half") from e
        return base64.b64encode(signature).decode("ascii")

    def fields(self, message: bytes) -> dict[str, str]:
        """The submission's post-quantum fields for ``message``."""
        return {"pq_algorithm": self.ALGORITHM, "pq_signature": self.sign(message),
                "pq_key_fingerprint": self.fingerprint}


# --- AWS KMS --------------------------------------------------------------------

class AWSKMSSigner(RemotePQSigner):
    """An AWS KMS key with key spec ``ML_DSA_87`` and usage ``SIGN_VERIFY``.
    ``kms:Sign`` signs ``mu`` (``MessageType=EXTERNAL_MU``), so any message
    length is signed (``RAW`` is capped at 4,096 bytes). Credentials come from
    boto3's default chain; the IAM policy needs only ``kms:Sign``,
    ``kms:GetPublicKey`` and ``kms:DescribeKey`` on the key."""

    def __init__(self, key_arn: str, *, kms_client: Any = None) -> None:
        if not key_arn:
            raise ValueError("an AWS KMS companion key needs a key ARN (awskms:<ARN>)")
        self.where = f"AWS KMS key {key_arn!r}"
        if kms_client is None:
            try:
                import boto3
            except ImportError as e:
                raise ValueError("signing with an AWS KMS key needs boto3: install "
                                 "mipiti-verify[aws]") from e
            region = _region_from_arn(key_arn)
            kms_client = boto3.client("kms", region_name=region) if region else boto3.client("kms")
        self._key_arn = key_arn
        self._kms = kms_client
        try:
            der = self._kms.get_public_key(KeyId=key_arn)["PublicKey"]
        except Exception as e:
            raise ValueError(f"{self.where}: cannot read its public key: {e}") from e
        public = _ml_dsa_87_public(der, self.where)
        meta = self._kms.describe_key(KeyId=key_arn)["KeyMetadata"]
        for field, want in (("KeyUsage", "SIGN_VERIFY"), ("KeySpec", "ML_DSA_87"),
                            ("KeyState", "Enabled")):
            if meta.get(field) != want:
                raise ValueError(f"{self.where} has {field}={meta.get(field)!r}, "
                                 f"expected {want}.")
        self._set_public(public)

    def _service_sign(self, message: bytes) -> bytes:
        return self._kms.sign(KeyId=self._key_arn, Message=self._mu(message),
                              MessageType="EXTERNAL_MU",
                              SigningAlgorithm="ML_DSA_SHAKE_256")["Signature"]


def _region_from_arn(arn: str) -> str:
    """The region of a KMS key ARN (``arn:aws:kms:<region>:...``), or ``""``
    for a bare key id or alias, which boto3's configured region then serves."""
    parts = arn.split(":")
    return parts[3] if len(parts) > 3 and parts[0] == "arn" else ""


# --- Google Cloud KMS --------------------------------------------------------------

GCP_KMS_ENDPOINT = "https://cloudkms.googleapis.com/v1"
#: Cloud KMS's cap on ``data`` in one AsymmetricSign request (64 KiB).
GCP_DATA_LIMIT = 64 * 1024


def _gcp_access_token() -> str:
    """An access token for Cloud KMS: ``GOOGLE_OAUTH_ACCESS_TOKEN`` where set,
    else Application Default Credentials (google-auth), which in GitHub
    Actions is the credentials file ``google-github-actions/auth`` writes for
    Workload Identity Federation."""
    token = os.environ.get("GOOGLE_OAUTH_ACCESS_TOKEN", "").strip()
    if token:
        return token
    try:
        import google.auth
        from google.auth.transport.requests import Request
    except ImportError as e:
        raise ValueError("signing with a Google Cloud KMS key needs an access token in "
                         "GOOGLE_OAUTH_ACCESS_TOKEN, or google-auth for Application "
                         "Default Credentials: install mipiti-verify[gcp]") from e
    credentials, _ = google.auth.default(
        scopes=["https://www.googleapis.com/auth/cloudkms"])
    credentials.refresh(Request())
    return credentials.token


class GCPKMSSigner(RemotePQSigner):
    """A Cloud KMS key version of algorithm ``PQ_SIGN_ML_DSA_87`` (pure: the
    message is sent, up to 64 KiB) or ``PQ_SIGN_ML_DSA_87_EXTERNAL_MU`` (its
    ``mu`` is sent, any length). The public key is read in ``NIST_PQC``
    format. The service account needs ``cloudkms.cryptoKeyVersions.useToSign``
    and ``cloudkms.cryptoKeyVersions.viewPublicKey`` on the key."""

    ALGORITHMS = ("PQ_SIGN_ML_DSA_87", "PQ_SIGN_ML_DSA_87_EXTERNAL_MU")

    def __init__(self, version_name: str, *, http: Any = None,
                 token: Callable[[], str] | None = None) -> None:
        if "/cryptoKeyVersions/" not in version_name:
            raise ValueError("a Google Cloud KMS companion key names a key version: "
                             "gcpkms:projects/<p>/locations/<l>/keyRings/<r>/"
                             "cryptoKeys/<k>/cryptoKeyVersions/<n>")
        self.where = f"Cloud KMS key version {version_name!r}"
        self._name = version_name
        self._http = http or _httpx_client()
        self._token = token or _gcp_access_token
        got = self._call("GET", f"{GCP_KMS_ENDPOINT}/{version_name}/publicKey",
                         params={"publicKeyFormat": "NIST_PQC"})
        algorithm = got.get("algorithm", "")
        if algorithm not in self.ALGORITHMS:
            raise ValueError(f"{self.where} has algorithm {algorithm!r}, expected one of "
                             f"{', '.join(self.ALGORITHMS)}.")
        self._external_mu = algorithm.endswith("_EXTERNAL_MU")
        raw = base64.b64decode((got.get("publicKey") or {}).get("data", ""))
        self._set_public(_ml_dsa_87_public(raw, self.where))

    def _call(self, method: str, url: str, **kwargs) -> dict:
        resp = self._http.request(method, url, headers={
            "Authorization": f"Bearer {self._token()}"}, **kwargs)
        if resp.status_code >= 400:
            raise RuntimeError(f"{self.where}: {method} answered {resp.status_code}: "
                               f"{resp.text[:300]}")
        return resp.json()

    def _service_sign(self, message: bytes) -> bytes:
        if self._external_mu:
            body = {"digest": {"externalMu": base64.b64encode(self._mu(message)).decode()}}
        else:
            if len(message) > GCP_DATA_LIMIT:
                raise ValueError(f"{self.where}: a {len(message)}-byte message is over "
                                 "Cloud KMS's 64 KiB limit for a pure ML-DSA key; use a "
                                 "PQ_SIGN_ML_DSA_87_EXTERNAL_MU key version")
            body = {"data": base64.b64encode(message).decode()}
        got = self._call("POST", f"{GCP_KMS_ENDPOINT}/{self._name}:asymmetricSign", json=body)
        return base64.b64decode(got["signature"])


# --- HashiCorp Vault / OpenBao transit ---------------------------------------------

def _vault_token(http: Any, addr: str, headers: dict) -> str:
    """A Vault token: ``VAULT_TOKEN`` where set (``hashicorp/vault-action``
    exports one), else a JWT login at ``auth/<VAULT_AUTH_PATH or jwt>/login``
    with ``VAULT_ROLE`` and a JWT from ``VAULT_JWT``, or from the CI's OIDC
    token for audience ``VAULT_JWT_AUDIENCE``."""
    token = os.environ.get("VAULT_TOKEN", "").strip()
    if token:
        return token
    role = os.environ.get("VAULT_ROLE", "").strip()
    if not role:
        raise ValueError("a transit companion key needs VAULT_TOKEN, or VAULT_ROLE for a "
                         "JWT login")
    jwt = os.environ.get("VAULT_JWT", "").strip()
    if not jwt:
        audience = os.environ.get("VAULT_JWT_AUDIENCE", "").strip()
        if not audience:
            raise ValueError("a JWT login to Vault needs VAULT_JWT, or VAULT_JWT_AUDIENCE "
                             "to mint the CI's OIDC token for it")
        from .runner import _auto_detect_oidc
        jwt = _auto_detect_oidc(audience)
        if not jwt:
            raise ValueError("no OIDC token is available for the Vault JWT login "
                             "(in GitHub Actions, grant id-token: write)")
    path = os.environ.get("VAULT_AUTH_PATH", "").strip().strip("/") or "jwt"
    resp = http.request("POST", f"{addr}/v1/auth/{path}/login", headers=headers,
                        json={"role": role, "jwt": jwt})
    if resp.status_code >= 400:
        raise ValueError(f"Vault JWT login at auth/{path} answered {resp.status_code}: "
                         f"{resp.text[:300]}")
    return resp.json()["auth"]["client_token"]


class VaultTransitSigner(RemotePQSigner):
    """A transit key at ``VAULT_ADDR``: on HashiCorp Vault Enterprise, type
    ``ml-dsa`` with parameter set ``87``; on OpenBao, type ``mldsa-87``. The
    latest version's public key is read from the key, and ``transit/sign``
    signs the message itself (pure ML-DSA-87). ``VAULT_NAMESPACE`` is sent
    where set. The token's policy needs ``read`` on ``<mount>/keys/<key>`` and
    ``update`` on ``<mount>/sign/<key>``."""

    def __init__(self, spec: str, *, http: Any = None) -> None:
        mount, _, key = spec.strip("/").rpartition("/")
        if not mount or not key:
            raise ValueError("a transit companion key is vault-transit:<mount>/<key>")
        addr = os.environ.get("VAULT_ADDR", "").strip().rstrip("/")
        if not addr:
            raise ValueError("a transit companion key needs VAULT_ADDR")
        self.where = f"transit key {mount}/{key} at {addr}"
        self._http = http or _httpx_client()
        self._addr, self._mount, self._key = addr, mount, key
        self._headers = {}
        namespace = os.environ.get("VAULT_NAMESPACE", "").strip()
        if namespace:
            self._headers["X-Vault-Namespace"] = namespace
        self._headers["X-Vault-Token"] = _vault_token(self._http, addr, dict(self._headers))
        data = self._call("GET", f"keys/{key}")["data"]
        kind, parameter_set = data.get("type"), str(data.get("parameter_set", ""))
        if not ((kind == "ml-dsa" and parameter_set == "87") or kind == "mldsa-87"):
            raise ValueError(f"{self.where} is of type {kind!r}"
                             f"{f' parameter set {parameter_set!r}' if parameter_set else ''}"
                             ", expected ml-dsa with parameter set 87 (Vault) or mldsa-87 "
                             "(OpenBao).")
        self._version = int(data.get("latest_version") or 0)
        entry = (data.get("keys") or {}).get(str(self._version))
        public = entry.get("public_key", "") if isinstance(entry, dict) else ""
        if not public:
            raise ValueError(f"{self.where}: the key's latest version shows no public key")
        encoded = public.encode()
        if not encoded.lstrip().startswith(b"-----BEGIN"):
            encoded = base64.b64decode(public)
        self._set_public(_ml_dsa_87_public(encoded, self.where))

    def _call(self, method: str, path: str, **kwargs) -> dict:
        resp = self._http.request(method, f"{self._addr}/v1/{self._mount}/{path}",
                                  headers=self._headers, **kwargs)
        if resp.status_code >= 400:
            raise RuntimeError(f"{self.where}: {method} {path} answered "
                               f"{resp.status_code}: {resp.text[:300]}")
        return resp.json()

    def _service_sign(self, message: bytes) -> bytes:
        got = self._call("POST", f"sign/{self._key}", json={
            "input": base64.b64encode(message).decode(), "key_version": self._version})
        signature = got["data"]["signature"]
        prefix, _, encoded = signature.rpartition(":")
        if not prefix.startswith("vault:v"):
            raise ValueError(f"{self.where}: unexpected signature form {signature[:20]!r}")
        return base64.b64decode(encoded)


def _httpx_client():
    import httpx

    from ._tls import tls_context
    return httpx.Client(verify=tls_context(), timeout=30.0)


# --- the scheme registry --------------------------------------------------------------

#: URI scheme -> the backend it names.
BACKENDS: dict[str, Callable[[str], RemotePQSigner]] = {
    "awskms:": lambda rest: AWSKMSSigner(rest),
    "gcpkms:": lambda rest: GCPKMSSigner(rest),
    "vault-transit:": lambda rest: VaultTransitSigner(rest),
}


def remote_signer(spec: str) -> RemotePQSigner | None:
    """The key-service signer ``spec`` names, or ``None`` where it names
    none (a PEM path)."""
    for scheme, make in BACKENDS.items():
        if spec.startswith(scheme):
            return make(spec[len(scheme):])
    return None
