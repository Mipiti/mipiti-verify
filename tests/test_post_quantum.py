"""The post-quantum check: an ML-DSA-87 signature beside the platform's ECDSA
one is required wherever the trusted key set pairs the ECDSA key with a
companion or the signed content names one; a stripped, swapped or invalid
signature fails; an artifact nothing requires more of reads as classically
signed."""

from __future__ import annotations

import base64

import pytest
from cryptography.hazmat.primitives.asymmetric import mldsa

from mipiti_verify import post_quantum as PQ


def _key():
    private = mldsa.MLDSA87PrivateKey.generate()
    raw = private.public_key().public_bytes_raw()
    return private, raw, PQ.fingerprint(raw)


def _sig(private, message: bytes) -> str:
    return base64.b64encode(private.sign(message)).decode()


MSG = b"the signed bytes"


@pytest.fixture
def pair():
    private, raw, kid = _key()
    trusted = PQ.TrustedKeys(source="the JWKS", companions={"ec1": kid}, keys={kid: raw})
    return private, raw, kid, trusted


def test_both_signatures_by_the_published_companion_pass(pair):
    private, _raw, kid, trusted = pair
    got = PQ.check(MSG, ecdsa_kid="ec1", signature_b64=_sig(private, MSG), kid=kid,
                   algorithm=PQ.ML_DSA_87, trusted=trusted)
    assert got.status == PQ.DUAL and got.pinned and got.key_source == "the JWKS"


def test_a_stripped_signature_fails_where_the_key_has_a_companion(pair):
    *_, trusted = pair
    got = PQ.check(MSG, ecdsa_kid="ec1", trusted=trusted)
    assert got.failed and "stripped" in got.detail


def test_a_stripped_signature_fails_where_the_signed_content_names_a_key(pair):
    _private, _raw, kid, _trusted = pair
    got = PQ.check(MSG, ecdsa_kid="ec1",
                   named={"algorithm": PQ.ML_DSA_87, "key_fingerprint": kid})
    assert got.failed


def test_an_ecdsa_key_with_no_companion_and_nothing_named_is_classical(pair):
    *_, trusted = pair
    assert PQ.check(MSG, ecdsa_kid="older", trusted=trusted).status == PQ.CLASSICAL
    unknown = PQ.check(MSG, ecdsa_kid="older")
    assert unknown.status == PQ.CLASSICAL and "not established" in unknown.detail


def test_a_signature_by_another_key_fails(pair):
    _private, _raw, _kid, trusted = pair
    other, other_raw, other_kid = _key()
    got = PQ.check(MSG, ecdsa_kid="ec1", signature_b64=_sig(other, MSG), kid=other_kid,
                   embedded_key_b64=base64.b64encode(other_raw).decode(), trusted=trusted)
    assert got.failed and "not the required" in got.detail


def test_a_signature_over_other_bytes_fails(pair):
    private, _raw, kid, trusted = pair
    got = PQ.check(MSG, ecdsa_kid="ec1", signature_b64=_sig(private, b"other"), kid=kid,
                   trusted=trusted)
    assert got.failed and "does not verify" in got.detail


def test_named_and_published_companions_must_agree(pair):
    private, _raw, kid, trusted = pair
    got = PQ.check(MSG, ecdsa_kid="ec1", signature_b64=_sig(private, MSG), kid=kid,
                   named={"algorithm": PQ.ML_DSA_87, "key_fingerprint": "f" * 64},
                   trusted=trusted)
    assert got.failed


def test_an_embedded_key_named_by_signed_content_is_pinned_by_it():
    private, raw, kid = _key()
    got = PQ.check(MSG, ecdsa_kid="ec1", signature_b64=_sig(private, MSG), kid=kid,
                   named={"algorithm": PQ.ML_DSA_87, "key_fingerprint": kid},
                   embedded_key_b64=base64.b64encode(raw).decode())
    assert got.status == PQ.DUAL and got.pinned
    assert got.key_source == "the artifact's own copy"


def test_an_embedded_key_nothing_names_is_checked_and_reported_unpinned():
    private, raw, kid = _key()
    got = PQ.check(MSG, ecdsa_kid="ec1", signature_b64=_sig(private, MSG), kid=kid,
                   embedded_key_b64=base64.b64encode(raw).decode())
    assert got.status == PQ.DUAL and not got.pinned


def test_an_embedded_key_that_is_not_the_named_fingerprint_fails():
    private, _raw, kid = _key()
    _other, other_raw, _ = _key()
    got = PQ.check(MSG, ecdsa_kid="ec1", signature_b64=_sig(private, MSG), kid=kid,
                   embedded_key_b64=base64.b64encode(other_raw).decode())
    assert got.failed


def test_a_signature_nothing_requires_by_a_key_not_held_is_left_unchecked():
    private, _raw, kid = _key()
    got = PQ.check(MSG, ecdsa_kid="older", signature_b64=_sig(private, MSG), kid=kid)
    assert got.status == PQ.UNCHECKED and not got.failed


def test_a_required_signature_by_a_key_not_held_fails(pair):
    private, _raw, kid, _trusted = pair
    got = PQ.check(MSG, ecdsa_kid="ec1", signature_b64=_sig(private, MSG), kid=kid,
                   named={"algorithm": PQ.ML_DSA_87, "key_fingerprint": kid})
    assert got.failed


def test_require_post_quantum_refuses_a_classically_signed_artifact(monkeypatch):
    monkeypatch.setitem(PQ.REQUIRE, "on", True)
    assert PQ.check(MSG, ecdsa_kid="older").failed
    private, _raw, kid = _key()
    assert PQ.check(MSG, ecdsa_kid="older", signature_b64=_sig(private, MSG),
                    kid=kid).failed  # unchecked is refused too
    monkeypatch.setitem(PQ.REQUIRE, "on", False)
    assert PQ.check(MSG, ecdsa_kid="older").status == PQ.CLASSICAL


def test_an_unknown_algorithm_fails(pair):
    private, _raw, kid, trusted = pair
    got = PQ.check(MSG, ecdsa_kid="ec1", signature_b64=_sig(private, MSG), kid=kid,
                   algorithm="SLH-DSA", trusted=trusted)
    assert got.failed


def test_a_jwks_key_whose_kid_is_not_its_fingerprint_is_not_trusted():
    _private, raw, kid = _key()
    pub = base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
    jwks = {"keys": [
        {"kty": "EC", "kid": "ec1", "x_mipiti_pq_companion": kid},
        {"kty": "AKP", "alg": PQ.ML_DSA_87, "kid": kid, "pub": pub},
        {"kty": "AKP", "alg": PQ.ML_DSA_87, "kid": "f" * 64, "pub": pub},
    ]}
    trusted = PQ.TrustedKeys.from_jwks(jwks, "the JWKS")
    assert trusted.companion_of("ec1") == kid
    assert set(trusted.keys) == {kid}


def test_anchor_manifests_give_the_companion_and_its_key():
    _private, raw, kid = _key()
    trusted = PQ.TrustedKeys.from_anchor_manifests([
        {"kid": "ec1", "kty": "EC", "pq_companion": kid},
        {"kid": kid, "kty": "AKP", "alg": PQ.ML_DSA_87,
         "pub": base64.urlsafe_b64encode(raw).rstrip(b"=").decode()},
    ], "the anchors")
    assert trusted.companion_of("ec1") == kid and trusted.keys[kid] == raw
