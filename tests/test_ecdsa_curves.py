"""The ECDSA curves a Mipiti instance may sign with (``ecdsa_curves``): each
key is read from its JWK by its curve and checked under that curve's digest
(ES256, ES384, ES512), and a signed report by any of them audits."""

import base64
import hashlib
from unittest.mock import patch

import pytest
from click.testing import CliRunner
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from mipiti_verify import ecdsa_curves as ecc
from mipiti_verify.cli import main

CASES = [("P-256", ec.SECP256R1, hashes.SHA256, "ES256"),
         ("P-384", ec.SECP384R1, hashes.SHA384, "ES384"),
         ("P-521", ec.SECP521R1, hashes.SHA512, "ES512")]


def _jwk(key, crv, alg=None):
    nums = key.public_key().public_numbers()
    size = (key.curve.key_size + 7) // 8

    def b64(n):
        return base64.urlsafe_b64encode(n.to_bytes(size, "big")).rstrip(b"=").decode()
    out = {"kty": "EC", "crv": crv, "x": b64(nums.x), "y": b64(nums.y)}
    if alg:
        out["alg"] = alg
    return out


@pytest.mark.parametrize("crv,curve,digest,alg", CASES)
def test_each_curve_reads_from_its_jwk_and_verifies_under_its_digest(crv, curve, digest, alg):
    key = ec.generate_private_key(curve())
    pub = ecc.ec_public_key(_jwk(key, crv, alg))
    assert pub.public_numbers() == key.public_key().public_numbers()
    assert ecc.crv_of(pub) == crv
    message = b"what the platform signed"
    pub.verify(key.sign(message, ec.ECDSA(digest())), message, ecc.ecdsa_for(pub))
    # A signature under another digest does not verify as this curve's.
    other = hashes.SHA256 if digest is not hashes.SHA256 else hashes.SHA512
    with pytest.raises(Exception):
        pub.verify(key.sign(message, ec.ECDSA(other())), message, ecc.ecdsa_for(pub))
    bits = digest.digest_size * 8
    assert ecc.bundle_algorithm(pub) == f"ECDSA-{crv.replace('-', '')}-SHA{bits}"


def test_a_jwk_naming_another_curve_or_alg_or_kind_is_refused():
    key = ec.generate_private_key(ec.SECP521R1())
    with pytest.raises(ValueError, match="expected ES512"):
        ecc.ec_public_key(_jwk(key, "P-521", "ES256"))
    with pytest.raises(ValueError, match="unexpected curve"):
        ecc.ec_public_key({**_jwk(key, "P-521"), "crv": "secp256k1"})
    with pytest.raises(ValueError, match="expected EC"):
        ecc.ec_public_key({**_jwk(key, "P-521"), "kty": "OKP"})
    # Coordinates of one curve named as another are no point of it.
    with pytest.raises(ValueError):
        ecc.ec_public_key({**_jwk(key, "P-521"), "crv": "P-384"})
    with pytest.raises(ValueError, match="unsupported ECDSA curve"):
        ecc.crv_of(ec.generate_private_key(ec.SECP256K1()).public_key())


@pytest.mark.parametrize("crv,curve,digest,alg", CASES)
def test_a_report_signed_by_each_curve_audits(tmp_path, crv, curve, digest, alg):
    """A signed HTML report, signed as the platform signs it (the content's
    SHA-256 digest, signed under the key's own digest), verifies by a key of
    every curve; one signed under the wrong digest for its curve does not."""
    key = ec.generate_private_key(curve())
    der = key.public_key().public_bytes(serialization.Encoding.DER,
                                        serialization.PublicFormat.SubjectPublicKeyInfo)
    fp = hashlib.sha256(der).hexdigest()
    body = "<!DOCTYPE html><html><body>Report.</body></html>\n"
    content = hashlib.sha256(body.encode()).digest()

    def report(under):
        sig = base64.b64encode(key.sign(content, ec.ECDSA(under()))).decode()
        path = tmp_path / f"report-{under.name}.html"
        path.write_text(body + f"\n<!-- mipiti-report-signature:{fp}:{sig} -->\n")
        return str(path)

    resolve = patch("mipiti_verify.cli._resolve_pubkey_from_jwks",
                    return_value=(key.public_key(), fp, None))
    with resolve:
        ok = CliRunner().invoke(main, ["audit", report(digest)])
    assert ok.exit_code == 0, ok.output
    assert "VALID" in ok.output
    if digest is not hashes.SHA256:
        with resolve:
            bad = CliRunner().invoke(main, ["audit", report(hashes.SHA256)])
        assert bad.exit_code != 0 and "INVALID" in bad.output
