"""Whatever is read from outside is answered or refused in the reader's own
words, and nothing false is ever accepted.

Each test takes one valid input and damages it one place at a time: every part
of it, whole and nested, is dropped, doubled, cut short or replaced with a
value of each other kind. A reader may then answer, or raise its own error.
Any other exception would stop a command over one garbled piece and hide the
rest; a false answer would be worse.
"""

from __future__ import annotations

import base64
import copy
import gzip
import json
import random
import types
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from mipiti_verify import approvals, code_refs, evidence_ties, originals, path_key, protect
from mipiti_verify import reading, seen_locations
from mipiti_verify.customer_dsse_signer import sign_originals_statement
from mipiti_verify.customer_dsse_verifier import (
    CustomerDsseVerificationError,
    key_fingerprint,
    verify_customer_dsse_bundle,
)

from .test_reading import ALICE, _open, _run, sigstore  # noqa: F401  (a fixture)

DEEP: list = []
for _ in range(300):
    DEEP = [DEEP]
#: One of each kind of value JSON can hold, and the odd ones: half a surrogate
#: pair, a number past any integer type, a deep nest.
OTHERS = [None, True, 0, -1, 1.5, "", "x", "\ud800", "é", [], [None], [[]], {}, {"a": None},
          10 ** 400, DEEP]


def _places(value, at=()):
    yield at
    if isinstance(value, dict):
        for k in value:
            yield from _places(value[k], (*at, k))
    elif isinstance(value, list):
        for i, held in enumerate(value):
            yield from _places(held, (*at, i))


def _with(value, at, new=None, drop=False):
    if not at:
        return new
    value = copy.deepcopy(value)
    held = value
    for k in at[:-1]:
        held = held[k]
    if drop:
        del held[at[-1]]
    else:
        held[at[-1]] = new
    return value


def damaged(value):
    """``(what was done, the damaged value)`` of every single damage."""
    for at in _places(value):
        held = value
        for k in at:
            held = held[k]
        if at:
            yield f"{at} dropped", _with(value, at, drop=True)
        if isinstance(held, list) and held:
            yield f"{at} doubled", _with(value, at, held + held)
        if isinstance(held, str) and len(held) > 3:
            yield f"{at} cut", _with(value, at, held[:-1])
        for other in OTHERS:
            yield f"{at} = {repr(other)[:20]}", _with(value, at, other)


def answered(cases, read, *refusals) -> int:
    """Read every case; how many were answered rather than refused."""
    count = 0
    for what, value in cases:
        try:
            read(value)
            count += 1
        except refusals:
            pass
        except AssertionError:
            raise
        except Exception as e:
            raise AssertionError(f"{what}: {type(e).__name__}: {e}") from e
    return count


# --- a run and its originals -----------------------------------------------------


def _shown(got) -> None:
    reading.page("m", got)
    for r in got:
        assert r.original is None or r.original["reasoning"] in ("because <b>", "second")
        assert (r.original is None) == bool(r.problem)


def _over(sealed, statement):
    return {**sealed, "run": {"sigstore_bundle": json.dumps(statement)}}


def test_a_served_run(sigstore):  # noqa: F811
    verifier = sigstore()
    answered(damaged(_run()[0]), lambda s: _shown(_open(s, verifier)))


def test_one_garbled_original_hides_no_other(sigstore):  # noqa: F811
    sealed, _ = _run()
    sealed["originals"][0] = "garbled"
    first, second = _open(sealed, sigstore())
    assert "did not serve" in first.problem and second.original["reasoning"] == "second"


def test_a_run_that_cannot_be_read_is_told(sigstore):  # noqa: F811
    assert [r.problem != "" for r in _open("garbled", sigstore())] == [True]


def test_a_signed_statement(sigstore):  # noqa: F811
    verifier, (sealed, _) = sigstore(), _run()
    statement = json.loads(sealed["run"]["sigstore_bundle"])
    answered(damaged(statement), lambda s: _shown(_open(_over(sealed, s), verifier)))


def test_the_signed_rows(sigstore):  # noqa: F811
    verifier, (sealed, _) = sigstore(), _run()
    statement = json.loads(sealed["run"]["sigstore_bundle"])
    rows = json.loads(gzip.decompress(base64.b64decode(
        statement["predicate"]["compressed_payload"])))

    def read(changed):
        packed = base64.b64encode(gzip.compress(json.dumps(changed).encode())).decode()
        _shown(_open(_over(sealed, _with(
            statement, ("predicate", "compressed_payload"), packed)), verifier))
    answered(damaged(rows), read)


def test_the_statement_inside(sigstore):  # noqa: F811
    verifier, held = sigstore(), []

    def signed(change):
        def inner(predicate):
            held.append({"predicateType": originals.PREDICATE_TYPE, "predicate": predicate})
            return json.dumps(change(held[-1]))
        return _run(inner=inner)[0]
    signed(lambda s: s)
    for at in list(_places(held[0])):
        for other in OTHERS:
            _shown(_open(signed(lambda s, at=at, o=other: _with(s, at, o)), verifier))


def test_a_bundle_signed_with_a_key_of_ones_own():
    key, held = ec.generate_private_key(ec.SECP256R1()), []

    def inner(predicate):
        held.append((predicate, sign_originals_statement(predicate, key)))
        return held[-1][1]
    _run(inner=inner)
    predicate, text = held[0]
    pinned = key_fingerprint(json.loads(text)["public_key_pem"])
    answered(damaged(json.loads(text)), lambda s: verify_customer_dsse_bundle(
        json.dumps(s), content_hash=originals.predicate_hash(predicate),
        expected_fingerprint=pinned, predicate_type=originals.PREDICATE_TYPE,
        require_post_quantum=False), CustomerDsseVerificationError)


# --- approvals -------------------------------------------------------------------

KEY = Ed25519PrivateKey.from_private_bytes(b"\x07" * 32)
APPROVERS = [approvals.Approver("a", KEY.public_key().public_bytes_raw())]
TIE = approvals.Tie("CTRL-01", approvals.text_hash("text"))


def test_an_approval_covers_only_what_was_approved():
    asked = {"type": "file_exists", "params": {"file": "x", "n": [1, {"a": "b"}]},
             "description": "d"}
    approval = approvals.approve(KEY, "m", asked["type"], asked["params"], "d", TIE)

    def problem(a, approval=approval):
        params = a.get("params")
        return approvals.problem(approval, APPROVERS, "m", a.get("type"),
                                 params if isinstance(params, dict) else None,
                                 a.get("description"))

    def read(a):
        if isinstance(a, dict):
            assert problem(a), a
    assert problem(asked) == ""
    answered(((w, a) for w, a in damaged(asked) if a != asked), read)
    for i in range(len(approval)):
        for c in "A.é_-\n=":
            for other in (approval[:i] + c + approval[i + 1:], approval[:i] + c + approval[i:]):
                assert other == approval or problem(asked, other)
    answered((("", o) for o in OTHERS), lambda o: problem(asked, o))
    answered((("", o) for o in OTHERS if isinstance(o, str)),
             lambda o: approvals.tie_problem(approval, "CTRL-01", o))


@pytest.mark.parametrize("params,subject", [({"n": float("nan")}, "C"), ({"n": "\ud800"}, "C"),
                                            ({"n": {1}}, "C"), ({}, "\ud800")])
def test_what_no_approval_can_cover_is_refused(params, subject):
    with pytest.raises(approvals.ApprovalError, match="no approval can cover"):
        approvals.approve(KEY, "m", "t", params, "d", approvals.Tie(subject))


def test_what_an_audit_reads():
    a = {"id": "a1", "type": "file_exists", "params": {"file": "x"}, "description": "d"}
    a["approval"] = approvals.approve(KEY, "m", a["type"], a["params"], "d", TIE)
    signed = {"model_id": "m", "assertions": [a],
              "results": [{"assertion_id": "a1", "result": "pass"}]}
    package = {"model": {"id": "m"}, "controls": [
        {"id": "CTRL-01", "description": "text", "assertions": [dict(a)]}]}
    assert evidence_ties.check(package, [signed]).confirmed

    def confirmed(package, signed):
        report = evidence_ties.check(package, [signed])
        for f in report.confirmed if report else ():
            assert (f.assertion_id, f.subject) == ("a1", "CTRL-01")
    answered(damaged(package), lambda p: confirmed(p, signed))
    answered(damaged(signed), lambda s: confirmed(package, s))


# --- the key file ----------------------------------------------------------------


def test_a_key_file():
    held = path_key.start("m1", ALICE.public_key().public_bytes_raw())
    text = path_key.rewritten("", held)
    pick = random.Random(5)

    def cases():
        for _ in range(3000):
            i, c = pick.randrange(len(text)), pick.choice(" :#=\n\u2028é\x00A.\r")
            for changed in (text[:i] + c + text[i + 1:], text[:i] + c + text[i:],
                            text[:i] + text[i + 1:], text[:i]):
                yield f"{i} {c!r}", changed
        yield "twice", text + text
        yield "bytes", b"\xff" + text.encode()

    def read(changed):
        parsed = path_key.parse(changed)
        assert path_key.open_keys(parsed, ALICE).keys[0].key_id == held.holders[0].keys[0]
        if isinstance(changed, str):
            assert path_key.parse(path_key.rewritten(changed, parsed)) == parsed
    answered(cases(), read, code_refs.RefError)


# --- references ------------------------------------------------------------------

KEYS = code_refs.PathKeys((code_refs.PathKey(bytes(64)),))
THEIRS = code_refs.PathKeys((code_refs.PathKey(b"\1" * 64),))
CITE = {"path": "a/b.py", "lines": "1-2", "digest": "a" * 64}
TOKENS = {"path": KEYS.seal_path("a/b.py"), "cite": KEYS.seal_cite(CITE),
          "hash": KEYS.seal_hash("ab"), "line": KEYS.seal_lines("3")}


def test_only_the_token_that_was_made_opens_and_only_as_its_own_kind():
    def cases():
        for token in TOKENS.values():
            for i in range(len(token)):
                yield str(i), token[:i]
                for c in "A_-.=é\n0":
                    yield f"{i} {c!r}", token[:i] + c + token[i + 1:]

    def read(token):
        for kind in code_refs.KINDS:
            assert KEYS.opens(token, kind) == (TOKENS.get(kind) == token)
        for opened in (KEYS.open_path, KEYS.open_cite, KEYS.open_place, KEYS.renew_place):
            try:
                opened(token)
            except code_refs.RefError:
                pass
    answered(cases(), read)


@pytest.mark.parametrize("held", [
    *(json.dumps(v) for v in (None, 1, [], [1, 2, 3], ["a", "b"], ["a", 1, None],
                              [None, "1", "a"], [["x"], "1", "a"], {"a": 1, "b": 2, "c": 3})),
    "", "[" * 100_000])
def test_a_citation_that_holds_something_else(held):
    with pytest.raises(code_refs.RefError):
        KEYS.open_cite(KEYS._seal("cite", held))


@pytest.mark.parametrize("type_", ["test_exists", "test_attested", "import_present", "file_hash"])
def test_an_assertions_parameters(type_):
    path = TOKENS["path"]
    params = {"file": path, "scope": [path], "mechanism": f"{path}::f",
              "expected_hash": TOKENS["hash"], "pattern": "x::y", "test": "t",
              "allowlist": [{"file": path, "site": TOKENS["line"]}]}
    for read in (KEYS.open_params, KEYS.seal_params):
        answered(damaged(params), lambda p, read=read: read(type_, p), code_refs.RefError)


def _repository():
    return protect.Repository(root=Path("/nonexistent"), keys=lambda: KEYS,
                              approval_key=lambda: KEY,
                              files=lambda: frozenset({"a/b.py"}), name="o/r")


def test_a_request_and_what_the_server_answers():
    asked = {"model_id": "m", protect.EVIDENCE_FOR: {"id": "C1", "text": "t"},
             "assertions": [{"type": "file_exists", "description": "d", "params": {
                 "file": "a/b.py", "allowlist": [{"file": "a", "site": "3"}]}}],
             "evidence": {"paths": ["a/b.py"], "cites": [CITE],
                          "said": {"kind": "quote", "text": "q"}},
             "checked_locations": [{"file": "a/b.py", "start_line": 1, "end_line": 2}],
             "path": "a/b.py"}

    def read(value):
        assert "a/b.py" not in json.dumps(protect.seal_request(value, _repository()))
    assert answered(damaged(asked), read, code_refs.RefError)
    answered(damaged(protect.seal_request(asked, _repository())),
             lambda v: protect.open_references(v, lambda: KEYS))


HELD = [
    {"ref": "r1", "etag": "e", "label": "l", "kind": "assertion", "type": "file_exists",
     "params": {"file": "a/b.py", "scope": ["x"]}, "description": "d", "subject": "C1",
     "subject_text": "t", "approval": "x", "unplaced": True},
    {"ref": "r2", "etag": "e", "kind": "cite", **CITE},
    {"ref": "r3", "etag": "e", "kind": "cite", "cite": THEIRS.seal_cite(CITE), "unplaced": True},
    {"ref": "r4", "etag": "e", "kind": "cite", **CITE, "lines": [1, 2]},
    {"ref": "r5", "etag": "e", "kind": "place", "value": TOKENS["path"]},
    {"ref": "r6", "etag": "e", "kind": "path", "value": "a/b.py"}]


def _items(held):
    return protect.read_items(held, KEYS, "m", KEY, lambda s: True,
                              lambda: frozenset({"a/b.py"}))


def test_what_a_model_holds():
    def read(held):
        items = _items(held)
        assert len(items) == len(held)
        protect.digest(items)
        assert all(i.shown for i in items if i.now)
        assert "a/b.py" not in json.dumps(protect.changes(items))
    answered(((w, h) for w, h in damaged(HELD) if isinstance(h, list)), read)


def test_one_garbled_reference_hides_no_other_and_no_new_kind_is_encrypted():
    garbled, unknown, good = _items(["garbled", {"kind": "later", "value": "a/b.py"}, HELD[5]])
    assert garbled.problem and not garbled.now
    assert "does not know" in unknown.problem and not unknown.now
    assert good.now and not good.problem


# --- a report of the code a model has not seen -----------------------------------

UNSEEN = {"C1": [{"unit_token": "u1", "kind": "f", "path_token": "p"}],
          "C2": [{"unit_token": "u2"}]}
WHERE = [("a.py", "1-2"), ("b.py", "3")]


def _sealed(aad):
    return seen_locations.seal(WHERE, [seen_locations.Agent(
        "a", ALICE.public_key().public_bytes_raw())], aad)


def test_a_reports_locations():
    def read(value, units=2):
        assert seen_locations.open_sealed(value, ALICE, b"x", units) == WHERE
    whole = _sealed(b"x")
    assert answered(damaged(whole), read, seen_locations.LocationsError)
    for units in (0, 1, 3, 500):
        try:
            seen_locations.open_sealed(whole, ALICE, b"x", units)
        except seen_locations.LocationsError:
            pass


def test_a_reports_signature(monkeypatch):
    from sigstore.models import Bundle

    from mipiti_verify.sigstore_signer import SEEN_PREDICATE_TYPE, seen_content_hash

    body = {"commit": "c", "repo": "github.com/a/b", "ref": "refs/heads/x"}
    statement = {"predicateType": SEEN_PREDICATE_TYPE, "subject": [
        {"digest": {"sha256": seen_content_hash(body).split(":")[1]}}]}
    monkeypatch.setattr(Bundle, "from_json", lambda text: types.SimpleNamespace(
        text=text, signing_certificate=None))
    monkeypatch.setattr(seen_locations, "_extension", lambda cert, oid: {
        ".8": "https://token.actions.githubusercontent.com",
        "12": "https://github.com/a/b", "13": "c", "14": "refs/heads/x"}[oid[-2:]])
    verifier = types.SimpleNamespace(verify_dsse=lambda bundle, policy: ("", bundle.text.encode()))

    def problem(s, body=body):
        return seen_locations.signature_problem(json.dumps(s), body, verifier)
    assert problem(statement) == ""
    answered(damaged(statement), problem)

    def read(changed):
        assert changed == body or not isinstance(changed, dict) or problem(statement, changed)
    answered(damaged(body), read)


@pytest.mark.parametrize("output", ["json", "text"])
def test_a_standing_report(monkeypatch, tmp_path, capsys, output):
    from mipiti_verify import cli, seen_check

    named = {"model_id": "m", "repo": "r", "ref": "refs/heads/x", "commit": "c",
             "chunker_version": 1, "key_fingerprint": "k"}
    body = {**named, "unseen": UNSEEN, "locations": _sealed(
        seen_locations.associated_data(**named, unit_tokens=["u1", "u2"]))}
    served = {}
    monkeypatch.setattr(seen_check, "repo_identity", lambda root: "r")
    monkeypatch.setattr(seen_locations, "load_agent_key", lambda: ALICE)
    monkeypatch.setattr(cli, "MipitiClient", lambda **k: types.SimpleNamespace(
        get_seen_report=lambda *a: served["it"], close=lambda: None))

    def read(got):
        served["it"] = got
        return cli._seen_open(tmp_path, "m", "refs/heads/x", True, output, "k", "u")
    whole = {"report": body, "sigstore_bundle": "", "marked": []}
    assert read(whole) == 0
    assert "a.py" in capsys.readouterr().out
    answered(damaged(whole), read)
    # A report of anything else than was asked for is refused, whoever signed it.
    for what, other in (("repo", "theirs"), ("ref", "refs/heads/y"), ("model_id", "m2")):
        capsys.readouterr()
        assert read({**whole, "report": {**body, what: other}}) == 1
        said = capsys.readouterr()
        assert f"another {what}" in said.err and "a.py" not in said.out
