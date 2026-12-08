"""The ECDSA curves a Mipiti instance may sign with, each with the digest it is
signed under: the JOSE pairs, ``ES256`` (P-256 with SHA-256), ``ES384``
(P-384 with SHA-384) and ``ES512`` (P-521 with SHA-512).

A key is read from its JWK or anchor manifest by its ``crv``, and a
signature by it is checked under its curve's digest: the curve decides the
digest, so a key of one curve is never checked under another's.
"""

from __future__ import annotations

import base64

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

#: ``crv`` -> (curve, digest, JOSE ``alg``).
CURVES = {
    "P-256": (ec.SECP256R1, hashes.SHA256, "ES256"),
    "P-384": (ec.SECP384R1, hashes.SHA384, "ES384"),
    "P-521": (ec.SECP521R1, hashes.SHA512, "ES512"),
}

_BY_CURVE_NAME = {curve.name: crv for crv, (curve, _h, _a) in CURVES.items()}


def crv_of(public_key) -> str:
    """The JWK ``crv`` of an ECDSA public key; ValueError for any other key."""
    if not isinstance(public_key, ec.EllipticCurvePublicKey):
        raise ValueError(f"not an ECDSA key ({type(public_key).__name__})")
    crv = _BY_CURVE_NAME.get(public_key.curve.name)
    if crv is None:
        raise ValueError(f"unsupported ECDSA curve {public_key.curve.name!r}; "
                         f"expected one of {', '.join(CURVES)}")
    return crv


def ec_public_key(jwk: dict):
    """The ECDSA public key a JWK or anchor manifest describes (``kty`` EC,
    ``crv`` one of :data:`CURVES`, ``x``/``y`` base64url). ValueError where
    it describes anything else; ``alg``, where given, must be its curve's."""
    if jwk.get("kty") != "EC":
        raise ValueError(f"unexpected key type {jwk.get('kty')!r}; expected EC")
    crv = jwk.get("crv")
    if crv not in CURVES:
        raise ValueError(f"unexpected curve {crv!r}; expected one of {', '.join(CURVES)}")
    curve, _digest, alg = CURVES[crv]
    if jwk.get("alg") not in (None, "", alg):
        raise ValueError(f"key of curve {crv} names alg {jwk.get('alg')!r}; expected {alg}")
    try:
        x = int.from_bytes(base64.urlsafe_b64decode(jwk["x"] + "=="), "big")
        y = int.from_bytes(base64.urlsafe_b64decode(jwk["y"] + "=="), "big")
    except Exception as e:  # noqa: BLE001 — any malformed coordinate
        raise ValueError(f"x/y not valid base64url: {e}") from e
    return ec.EllipticCurvePublicNumbers(x, y, curve()).public_key()


def ecdsa_for(public_key) -> ec.ECDSA:
    """The signature algorithm a signature by ``public_key`` is checked under:
    ECDSA with its curve's digest."""
    return ec.ECDSA(CURVES[crv_of(public_key)][1]())


def bundle_algorithm(public_key) -> str:
    """The ``algorithm`` a design bundle's signature by ``public_key`` names:
    ``ECDSA-P256-SHA256``, ``ECDSA-P384-SHA384`` or ``ECDSA-P521-SHA512``."""
    crv = crv_of(public_key)
    bits = CURVES[crv][1].digest_size * 8
    return f"ECDSA-{crv.replace('-', '')}-SHA{bits}"
