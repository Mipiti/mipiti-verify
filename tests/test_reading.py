"""The viewer of encrypted originals: what it shows was signed by the CI of
the reader's own repository, and everything else is told as altered."""

from __future__ import annotations

import base64
import copy
import json
import threading
import types
import urllib.error
import urllib.request

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, mlkem

from mipiti_verify import reading
from mipiti_verify.customer_dsse_signer import build_statement_bytes, sign_originals_statement
from mipiti_verify.customer_dsse_verifier import key_fingerprint
from mipiti_verify.originals import (
    PREDICATE_TYPE,
    OriginalsError,
    Reader,
    Seal,
    context,
    lock,
    share,
)
from mipiti_verify.runner import compute_content_hash
from mipiti_verify.workspace_key_signer import (
    WorkspaceKeySigner,
    canonical_results_text,
    results_hash,
)

ALICE, BOB = (mlkem.MLKEM1024PrivateKey.generate() for _ in range(2))
REPO, COMMIT = "https://github.com/Acme/app.git", "c" * 40


def _reader(name, key):
    return Reader(name, key.public_key().public_bytes_raw())


class Sigstore:
    """A Sigstore verifier over a statement signed by ``repo`` at ``commit``;
    the bundle's text is the statement itself."""

    def __init__(self, repo="https://github.com/acme/app", commit=COMMIT,
                 issuer="https://token.actions.githubusercontent.com"):
        self.facts = {"1.3.6.1.4.1.57264.1.8": issuer, "1.3.6.1.4.1.57264.1.12": repo,
                      "1.3.6.1.4.1.57264.1.13": commit}

    def verify_dsse(self, bundle, policy):
        if bundle.text == "forged":
            raise ValueError("no such signature")
        return "application/vnd.in-toto+json", bundle.text.encode()


@pytest.fixture
def sigstore(monkeypatch):
    from sigstore.models import Bundle

    from mipiti_verify import seen_locations

    monkeypatch.setattr(Bundle, "from_json",
                        lambda text: types.SimpleNamespace(text=text, signing_certificate=None))

    def verifier(**facts):
        v = Sigstore(**facts)
        monkeypatch.setattr(seen_locations, "_extension", lambda cert, oid: v.facts[oid])
        return v

    return verifier


def _statement(predicate):
    return json.dumps({"predicateType": PREDICATE_TYPE, "predicate": predicate})


def _run(model_id="m1", commit=COMMIT, texts=("because <b>", "second"), inner=_statement):
    ctx = context(model_id="m1", repo="acme/app", commit=COMMIT, run="7")
    seal = Seal(ctx, [_reader("alice", ALICE)])
    for i, t in enumerate(texts):
        seal.add(f"a{i}", 2, {"reasoning": t, "params": {"file": "x.py"}})
    named, body = seal.close(inner)
    rows = [{"assertion_id": aid, "tier": tier, "result": "pass", "original": o}
            for (aid, tier), o in named.items()]
    statement = build_statement_bytes(
        model_id=model_id, tier=2, content_hash=compute_content_hash([], rows),
        pipeline={"commit_sha": commit}, assertions=[], results=rows)
    return {**body, "run": {"sigstore_bundle": statement.decode()}}, rows


def _open(sealed, verifier, key=ALICE, **more):
    return reading.open_sealed_run(sealed, key, **{"repo": REPO, "verifier": verifier, **more})


def test_a_reader_opens_what_the_repositorys_ci_signed(sigstore):
    sealed, _ = _run()
    got = _open(sealed, sigstore())
    assert [(r.assertion_id, r.original["reasoning"], r.problem) for r in got] == [
        ("a0", "because <b>", ""), ("a1", "second", "")]


def _refused(sealed, verifier, why, **more):
    got = _open(sealed, verifier, **more)
    assert got and all(r.original is None and why in r.problem for r in got), got


@pytest.mark.parametrize("repo", ["https://gitlab.com/acme/app", "https://github.com/eve/app",
                                  "https://github.com.evil.test/acme/app", ""])
def test_a_run_signed_by_another_repository_is_refused(sigstore, repo):
    # The first is a repository of the same name on another host, which
    # whoever runs the server could open an account for.
    _refused(_run()[0], sigstore(repo=repo), "signed by")


@pytest.mark.parametrize("issuer", ["https://oidc.circleci.com/org/1", "https://gitlab.com", "",
                                    "http://token.actions.githubusercontent.com"])
def test_a_repository_named_by_a_service_that_does_not_host_it_is_refused(sigstore, issuer):
    # Anyone may tell such a service that their job is of this repository.
    _refused(_run()[0], sigstore(issuer=issuer), "does not host")


def test_a_certificate_of_no_commit_is_refused(sigstore):
    _refused(_run()[0], sigstore(commit=""), "no commit")
    _refused(_run(commit="")[0], sigstore(commit=""), "commit")


def test_a_seal_that_names_another_repository_is_refused(sigstore):
    _refused(_run()[0], sigstore(), "not of github.com/me/mine", repo="github.com/me/mine")


def test_a_signature_over_something_else_is_refused(sigstore):
    _refused(_run()[0], sigstore(commit="d" * 40), "another commit")
    _refused(_run(commit="d" * 40)[0], sigstore(), "another commit")
    _refused(_run(model_id="m2")[0], sigstore(), "another model")
    sealed, _ = _run()
    sealed["run"]["sigstore_bundle"] = "forged"
    _refused(sealed, sigstore(), "does not verify")
    sealed["run"] = {"results_canonical": "[]"}
    _refused(sealed, sigstore(), "unsigned")


def test_an_original_the_signed_rows_do_not_name_is_told(sigstore):
    sealed, _ = _run()
    swapped = copy.deepcopy(sealed)
    first, second = swapped["originals"]
    first["ciphertext"], second["ciphertext"] = second["ciphertext"], first["ciphertext"]
    _refused(swapped, sigstore(), "altered")
    dropped = copy.deepcopy(sealed)
    dropped["originals"].pop()
    assert [r.problem for r in _open(dropped, sigstore())] == [
        "", "the server did not serve this original"]
    added = copy.deepcopy(sealed)
    added["originals"].append({**sealed["originals"][0], "assertion_id": "a9"})
    got = _open(added, sigstore())
    assert got[-1].assertion_id == "a9" and "no signed result names" in got[-1].problem
    # Another run's originals under this run's signature.
    other, _ = _run()
    _refused({**other, "run": sealed["run"]}, sigstore(), "altered")


def test_a_text_the_inner_signature_does_not_cover_is_not_shown(sigstore):
    # The rows are signed and name these ciphertexts: the inner signature is
    # held on its own.
    def of(change):
        def sign(predicate):
            change(predicate)
            return _statement(predicate)
        return sign

    def swap(p):
        (a, t, first), (b, _, second) = p["originals"]
        p["originals"] = [[a, t, second], [b, t, first]]

    _refused(_run(inner=of(swap))[0], sigstore(), "not the one CI signed")
    _refused(_run(inner=of(lambda p: p.update(run="8")))[0], sigstore(), "another run's")
    _refused(_run(inner=lambda p: "forged")[0], sigstore(), "inner signature cannot be read")
    _refused(_run(inner=lambda p: _statement(p).replace("originals", "x", 1))[0], sigstore(),
             "not over a run's originals")
    missing, _ = _run()
    del missing["signature"]
    _refused(missing, sigstore(), "altered")


def test_the_inner_signature_is_by_the_readers_own_ci_too(sigstore, monkeypatch):
    # Both signatures verify; the inner one's certificate names another
    # repository.
    from mipiti_verify import seen_locations

    sealed, _ = _run()
    verifier, asked = sigstore(), []

    def extension(cert, oid):
        asked.append(oid)
        named = oid.endswith(".12") and asked.count(oid) == 2
        return "https://github.com/eve/app" if named else verifier.facts[oid]

    monkeypatch.setattr(seen_locations, "_extension", extension)
    _refused(sealed, verifier, "signed by github.com/eve/app")


def test_someone_not_listed_opens_only_what_was_shared(sigstore):
    sealed, rows = _run()
    _refused(sealed, sigstore(), "not among the run's readers", key=BOB)
    run_key = reading.run_key_of(sealed, rows, ALICE)
    sealed["locks"].append(share(run_key, sealed["context"], [("a1", 2)], _reader("bob", BOB)))
    first, second = _open(sealed, sigstore(), BOB)
    assert first.original is None and "not shared" in first.problem
    assert second.original["reasoning"] == "second"
    # A key of nothing, or one that says it opens the same result, put beside
    # it keeps no result shut.
    ctx, bob = sealed["context"], _reader("bob", BOB)
    genuine = sealed["locks"].pop()
    planted = [share(b"\x01" * 32, ctx, [("a1", 2)], bob),
               lock(b"[]", bob, ctx, "results"),
               {**genuine, "wrapped_key": "AAAA"}]
    for bad in planted:
        for shared in ([bad, genuine], [genuine, bad]):
            _, second = _open({**sealed, "locks": [*sealed["locks"], *shared]}, sigstore(), BOB)
            assert second.original["reasoning"] == "second", second.problem
        _refused({**sealed, "locks": [*sealed["locks"], bad]}, sigstore(), "", key=BOB)


def test_a_run_signed_with_a_workspace_key_needs_the_readers_own_copy_of_it(tmp_path):
    key = ec.generate_private_key(ec.SECP256R1())
    (tmp_path / "k.pem").write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    pem = key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    signer = WorkspaceKeySigner(tmp_path / "k.pem")

    def signed(rows, **said):
        run = {"model_id": "m1", "tier": 2, "pipeline": {"commit_sha": COMMIT},
               "content_hash": compute_content_hash([], rows),
               "assertions": [], "results": rows, **said}
        return {"dsse_bundle": signer.sign_run(**run), "content_hash": run["content_hash"]}

    sealed, rows = _run(inner=signer.sign_originals)
    sealed["run"] = signed(rows)
    pinned = key_fingerprint(pem)
    assert _open(sealed, None, pinned=pinned)[0].original["reasoning"] == "because <b>"
    _refused(sealed, None, "--trusted-key")
    _refused(sealed, None, "", pinned="0" * 64)
    # The key's own statement of another model or commit.
    _refused({**sealed, "run": signed(rows, model_id="m2")}, None, "another model", pinned=pinned)
    _refused({**sealed, "run": signed(rows, pipeline={"commit_sha": "d" * 40})}, None,
             "another commit", pinned=pinned)
    # A signature over the rows alone, which would hold for any model.
    bare = key.sign(results_hash(rows).encode(), ec.ECDSA(hashes.SHA256()))
    _refused({**sealed, "run": {
        "signature": base64.b64encode(bare).decode(), "public_key_pem": pem,
        "results_canonical": canonical_results_text(rows)}}, None, "unsigned", pinned=pinned)
    # The rows signed by the pinned key, the originals by another.
    other = ec.generate_private_key(ec.SECP256R1())
    sealed, rows = _run(inner=lambda p: sign_originals_statement(p, other))
    sealed["run"] = signed(rows)
    _refused(sealed, None, "inner signature", pinned=pinned)


def test_the_page_holds_no_markup_of_the_text_it_shows(sigstore):
    sealed, _ = _run()
    body = reading.page("m<1>", _open(sealed, sigstore()))
    assert "because &lt;b&gt;" in body and "<b>" not in body and "m<1>" not in body
    assert "<script" not in body and "http" not in body
    assert "No original" in reading.page("m", [])


def test_the_page_is_served_once_and_only_to_its_own_address():
    told: list[str] = []
    ready = threading.Event()

    def announce(url):
        told.append(url)
        ready.set()

    thread = threading.Thread(target=reading.serve, args=("the text", announce), daemon=True)
    thread.start()
    assert ready.wait(10)
    url = told[0]

    def ask(address, **headers):
        try:
            with urllib.request.urlopen(urllib.request.Request(address, headers=headers),
                                        timeout=10) as r:
                return r.status, r.read().decode(), r.headers
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode(), e.headers

    assert url.startswith("http://127.0.0.1:")
    assert ask(url.split("?")[0])[0] == 404 and ask(url[:-1] + "%C3%A9")[0] == 404
    assert ask(url, Host="evil.test")[0] == 404
    status, body, headers = ask(url)
    assert (status, body, headers["Cache-Control"]) == (200, "the text", "no-store")
    assert "default-src 'none'" in headers["Content-Security-Policy"]
    thread.join(10)
    assert not thread.is_alive()


def test_a_signed_run_too_large_to_read_is_refused(monkeypatch):
    sealed, _ = _run()
    statement = json.loads(sealed["run"]["sigstore_bundle"])
    monkeypatch.setattr(reading, "MAX_ROWS_BYTES", 10)
    with pytest.raises(OriginalsError, match="too large"):
        reading._rows(statement, sealed["context"])
    statement["predicate"]["compressed_payload"] = base64.b64encode(b"x").decode()
    with pytest.raises(OriginalsError, match="cannot be read"):
        reading._rows(statement, sealed["context"])
