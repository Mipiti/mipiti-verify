"""The command line requires a post-quantum signature by default: a report
signed with ECDSA alone is refused unless --allow-classical (or
MIPITI_REQUIRE_POST_QUANTUM=0) accepts it, and a report carrying both
signatures passes with no flag at all."""

from __future__ import annotations

import base64
from unittest.mock import MagicMock, patch

from click.testing import CliRunner
from cryptography.hazmat.primitives.asymmetric import mldsa

from mipiti_verify import post_quantum as PQ
from mipiti_verify.cli import REQUIRE_PQ_ENVVAR, _PDF_PQ_END, _PDF_PQ_START, main

from tests import test_cli


def _mint(body: bytes):
    """A PDF signed with ECDSA over ``body``, and its key's JWK, as the PDF
    tests mint them (the module, not the class, is imported so its tests are
    not collected here again)."""
    return test_cli.TestAuditPdfReport()._mint_signed_pdf(body)

BODY = b"%PDF-1.7\nfake body\n%%EOF\n"
KEY_URL = "https://example.test/jwks"


def _jwks(*keys):
    response = MagicMock()
    response.raise_for_status = MagicMock()
    response.json = MagicMock(return_value={"keys": list(keys)})
    return patch("httpx.get", return_value=response)


def _classical(tmp_path):
    pdf, jwk = _mint(BODY)
    path = tmp_path / "classical.pdf"
    path.write_bytes(pdf)
    return path, jwk


def _audit(path, jwks, *extra):
    with jwks:
        return CliRunner().invoke(main, ["audit", str(path), "--key-url", KEY_URL, *extra])


def test_a_classically_signed_report_is_refused_by_default(tmp_path, requires_post_quantum_by_default):
    path, jwk = _classical(tmp_path)
    result = _audit(path, _jwks(jwk))
    assert result.exit_code == 1, result.output
    assert "--allow-classical" in " ".join(result.output.split())


def test_allow_classical_accepts_it(tmp_path, requires_post_quantum_by_default):
    path, jwk = _classical(tmp_path)
    result = _audit(path, _jwks(jwk), "--allow-classical")
    assert result.exit_code == 0, result.output


def test_the_variable_set_to_0_accepts_it(tmp_path, requires_post_quantum_by_default, monkeypatch):
    monkeypatch.setenv(REQUIRE_PQ_ENVVAR, "0")
    path, jwk = _classical(tmp_path)
    result = _audit(path, _jwks(jwk))
    assert result.exit_code == 0, result.output


def test_a_program_calling_the_checks_starts_with_the_requirement_on():
    """The library's own default, read in a fresh interpreter (this suite turns
    it off for its classically signed fixtures)."""
    import subprocess
    import sys
    out = subprocess.run(
        [sys.executable, "-c",
         "from mipiti_verify import post_quantum as P; print(P.REQUIRE['on'])"],
        capture_output=True, text=True, check=True)
    assert out.stdout.strip() == "True"


def test_a_report_carrying_both_signatures_passes_by_default(tmp_path, requires_post_quantum_by_default):
    private = mldsa.MLDSA87PrivateKey.generate()
    raw = private.public_key().public_bytes_raw()
    pq_kid = PQ.fingerprint(raw)
    pq_sig = base64.b64encode(private.sign(BODY)).decode()
    block = _PDF_PQ_START + f"{PQ.ML_DSA_87}:{pq_kid}:{pq_sig}".encode() + _PDF_PQ_END
    pdf, jwk = _mint(BODY + block)
    jwk = {**jwk, "x_mipiti_pq_companion": pq_kid}
    akp = {"kty": "AKP", "alg": PQ.ML_DSA_87, "kid": pq_kid,
           "pub": base64.urlsafe_b64encode(raw).rstrip(b"=").decode()}
    path = tmp_path / "dual.pdf"
    path.write_bytes(pdf)
    result = _audit(path, _jwks(jwk, akp))
    assert result.exit_code == 0, result.output
