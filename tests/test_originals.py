"""Encrypted originals (``mipiti_verify.originals``): signed, encrypted, then
named by a signed row; a listed reader opens them, nobody else does, and
nothing exchanged for them is taken."""

from __future__ import annotations

import base64
import copy
import json

import pytest
from cryptography.hazmat.primitives.asymmetric import mlkem

from mipiti_verify.originals import (
    PREDICATE_TYPE,
    OriginalsError,
    Reader,
    Seal,
    Text,
    check_text,
    commitment,
    context,
    lock,
    open_run_key,
    open_signature,
    open_text,
    parse_readers,
    reader_line,
    result_key,
    share,
    shared_keys,
    signature_key,
)

ALICE, BOB, EVE = (mlkem.MLKEM1024PrivateKey.generate() for _ in range(3))


def _reader(name, key, results_only=False):
    return Reader(name, key.public_key().public_bytes_raw(), results_only)


def _ctx(**changed):
    return context(**{"model_id": "m1", "repo": "acme/app", "commit": "c" * 40, "run": "7",
                      **changed})


def _statement(predicate):
    """A signature, for these tests: the statement it would be over."""
    return json.dumps({"predicateType": PREDICATE_TYPE, "predicate": predicate})


def _sealed(ctx=None, readers=None, texts=("first", "second"), sign=_statement):
    seal = Seal(ctx or _ctx(), readers or [_reader("alice", ALICE)])
    for i, t in enumerate(texts):
        seal.add(f"a{i}", 2, {"reasoning": t})
    named, body = seal.close(sign)
    return [{"assertion_id": aid, "tier": tier, "original": o}
            for (aid, tier), o in named.items()], body


def _open(rows, body, key, i=0):
    """One original as a reader opens it: the hash, the commitment, then the
    signature found inside."""
    ctx, row = body["context"], rows[i]
    run_key = open_run_key(body["locks"], key, ctx, row["original"]["commitment"])
    text = open_text(result_key(run_key, ctx, row["assertion_id"], 2), ctx, row,
                     body["originals"][i]["ciphertext"])
    inner = json.loads(open_signature(signature_key(run_key, ctx), ctx, row, body["signature"]))
    check_text(inner, ctx, row["assertion_id"], 2, text)
    return text.original


def test_a_listed_reader_opens_every_original_and_nobody_else_does():
    rows, body = _sealed(readers=[_reader("alice", ALICE), _reader("bob", BOB)])
    assert _open(rows, body, ALICE) == {"reasoning": "first"}
    assert _open(rows, body, BOB, 1) == {"reasoning": "second"}
    with pytest.raises(OriginalsError, match="not among the run's readers"):
        _open(rows, body, EVE)


def test_the_text_and_its_signature_are_both_encrypted():
    made = []
    _, body = _sealed(sign=lambda p: made.append(_statement(p)) or made[0])
    sent = json.dumps(body)
    held = b"".join([base64.b64decode(body["signature"]),
                     *(base64.b64decode(o["ciphertext"]) for o in body["originals"])])
    (_, _, digest), *_ = json.loads(made[0])["predicate"]["originals"]
    for secret in ("first", digest, PREDICATE_TYPE):
        assert secret not in sent and secret.encode() not in held


def test_what_is_signed_of_a_text_tells_nothing_of_it():
    # A hash of the signed statement is published: the same short text is
    # signed under another hash each time.
    signed = []
    for _ in range(2):
        _sealed(_ctx(seal="0" * 32), texts=("yes",),
                sign=lambda p: signed.append(p["originals"]) or _statement(p))
    assert signed[0] != signed[1] and "yes" not in json.dumps(signed)


def test_a_signature_proves_one_text_for_one_result_of_one_run():
    ctx, text = _ctx(), Text(b"s" * 32, '{"reasoning":"first"}')
    signed = {"predicateType": PREDICATE_TYPE, "predicate": {
        **ctx, "originals": [["a0", 2, text.hash(ctx, "a0", 2)]]}}
    check_text(signed, ctx, "a0", 2, text)
    for aid, tier, other in (("a1", 2, text), ("a0", 1, text),
                             ("a0", 2, Text(text.salt, '{"reasoning":"else"}')),
                             ("a0", 2, Text(b"t" * 32, text.text))):
        with pytest.raises(OriginalsError, match="not the one CI signed"):
            check_text(signed, ctx, aid, tier, other)
    for field in ctx:
        with pytest.raises(OriginalsError, match="another run's"):
            check_text(signed, {**ctx, field: "x"}, "a0", 2, text)
    for bad in ({**signed, "predicateType": "x"}, {"predicateType": PREDICATE_TYPE}):
        with pytest.raises(OriginalsError, match="not over a run's originals"):
            check_text(bad, ctx, "a0", 2, text)
    signed["predicate"]["originals"] = None
    with pytest.raises(OriginalsError, match="not the one CI signed"):
        check_text(signed, ctx, "a0", 2, text)


def test_a_lock_relabelled_for_another_reader_does_not_open():
    rows, body = _sealed()
    body["locks"][0]["key_id"] = _reader("eve", EVE).key_id
    with pytest.raises(OriginalsError, match="does not open"):
        _open(rows, body, EVE)


def test_another_results_original_is_refused():
    rows, body = _sealed()
    body["originals"][0], body["originals"][1] = body["originals"][1], body["originals"][0]
    with pytest.raises(OriginalsError, match="altered"):
        _open(rows, body, ALICE)


def test_another_runs_originals_are_refused():
    rows, _ = _sealed()
    _, other = _sealed(_ctx(run="8"))
    with pytest.raises(OriginalsError, match="not the one its signed results name"):
        _open(rows, other, ALICE)


@pytest.mark.parametrize("field", ["model_id", "repo", "commit", "run", "seal"])
def test_every_part_of_the_context_is_bound(field):
    rows, body = _sealed()
    body["context"][field] = "x"
    with pytest.raises(OriginalsError):
        _open(rows, body, ALICE)


def test_a_run_key_the_server_made_is_refused_before_it_is_used_or_passed_on():
    rows, body = _sealed()
    body["locks"] = [lock(b"\x01" * 32, _reader("alice", ALICE), body["context"])]
    with pytest.raises(OriginalsError, match="not the one its signed results name"):
        _open(rows, body, ALICE)


def test_a_key_put_beside_a_genuine_one_keeps_nobody_from_opening_the_run():
    rows, body = _sealed()
    alice, ctx = _reader("alice", ALICE), body["context"]
    genuine, = body["locks"]
    planted = [lock(b"\x01" * 32, alice, ctx), lock(b"short", alice, ctx),
               {**genuine, "wrapped_key": "AAAA"}, {**genuine, "type": "later-v2"}]
    for bad in planted:
        for locks in ([bad, genuine], [genuine, bad]):
            assert _open(rows, {**body, "locks": locks}, ALICE) == {"reasoning": "first"}


def _flipped(text):
    raw = bytearray(base64.b64decode(text))
    raw[-1] ^= 1
    return base64.b64encode(bytes(raw)).decode()


def test_a_flipped_bit_is_refused():
    rows, body = _sealed()
    for changed in ({**body, "signature": _flipped(body["signature"])},
                    {**body, "originals": [{"ciphertext": _flipped(o["ciphertext"])}
                                           for o in body["originals"]]}):
        with pytest.raises(OriginalsError, match="altered"):
            _open(rows, changed, ALICE)


def test_a_reader_added_later_opens_the_run_and_no_text_is_encrypted_again():
    rows, body = _sealed()
    before = copy.deepcopy(body["originals"])
    run_key = open_run_key(body["locks"], ALICE, body["context"],
                           rows[0]["original"]["commitment"])
    body["locks"].append(lock(run_key, _reader("bob", BOB), body["context"]))
    assert _open(rows, body, BOB) == {"reasoning": "first"}
    assert body["originals"] == before


def test_a_shared_result_opens_with_its_signature_and_no_other():
    rows, body = _sealed()
    ctx = body["context"]
    run_key = open_run_key(body["locks"], ALICE, ctx, rows[0]["original"]["commitment"])
    locks = [*body["locks"], share(run_key, ctx, [("a0", 2)], _reader("bob", BOB, True))]
    (keys, signature), = shared_keys(locks, BOB, ctx)
    assert set(keys) == {("a0", 2)}
    text = open_text(keys[("a0", 2)], ctx, rows[0], body["originals"][0]["ciphertext"])
    inner = json.loads(open_signature(signature, ctx, rows[0], body["signature"]))
    check_text(inner, ctx, "a0", 2, text)
    assert text.original == {"reasoning": "first"}
    for key in (keys[("a0", 2)], signature):
        with pytest.raises(OriginalsError, match="does not open"):
            open_text(key, ctx, rows[1], body["originals"][1]["ciphertext"])
    with pytest.raises(OriginalsError, match="not among"):
        open_run_key(locks, BOB, ctx, rows[0]["original"]["commitment"])
    # Renamed as a run key, it still does not open as one.
    with pytest.raises(OriginalsError):
        open_run_key([{**locks[-1], "scope": "run"}], BOB, ctx,
                     rows[0]["original"]["commitment"])
    with pytest.raises(OriginalsError, match="nothing of this run"):
        shared_keys(locks, EVE, ctx)


def test_a_whole_run_is_never_locked_to_a_reader_of_shared_results():
    limited = _reader("auditor", BOB, True)
    _, body = _sealed(readers=[_reader("alice", ALICE), limited])
    assert [e["reader"] for e in body["locks"]] == ["alice"]
    with pytest.raises(OriginalsError, match="shared results only"):
        lock(b"k" * 32, limited, body["context"])
    with pytest.raises(OriginalsError, match="no reader of whole runs"):
        Seal(_ctx(), [limited])


def test_length_shows_only_the_block():
    _, short = _sealed(texts=("x",))
    _, longer = _sealed(texts=("x" * 100,))
    _, longest = _sealed(texts=("x" * 400,))
    sizes = [len(b["originals"][0]["ciphertext"]) for b in (short, longer, longest)]
    assert sizes[0] == sizes[1] < sizes[2]


def test_a_newer_kind_of_lock_says_so():
    rows, body = _sealed()
    body["locks"][0]["type"] = "later-v2"
    with pytest.raises(OriginalsError, match="newer version"):
        _open(rows, body, ALICE)


def test_two_seals_share_no_key():
    ctx = _ctx()
    (first, *_), _ = _sealed(ctx)
    (second, *_), _ = _sealed(ctx)
    assert first["original"]["commitment"] != second["original"]["commitment"]
    assert commitment(b"\0" * 32, ctx) != commitment(b"\0" * 32, _ctx())


def test_bounds_an_empty_seal_and_text_no_encoding_holds():
    with pytest.raises(OriginalsError, match="no reader"):
        Seal(_ctx(), [])
    seal = Seal(_ctx(), [_reader("alice", ALICE)])
    assert seal.close(_statement) == ({}, None)
    with pytest.raises(OriginalsError, match="at most"):
        seal.add("a", 2, {"reasoning": "x" * (256 * 1024)})
    # Measured as it is encrypted: a quote takes four bytes there, not one.
    with pytest.raises(OriginalsError, match="at most"):
        seal.add("a", 2, {"reasoning": '"' * (100 * 1024)})
    longest = Seal(_ctx(), [_reader("alice", ALICE)])
    longest.add("a", 2, {"reasoning": '"' * (65 * 1000)})
    (held,) = longest.close(_statement)[1]["originals"]
    assert len(base64.b64decode(held["ciphertext"])) <= 256 * 1024 + 64
    seal.add("a", 2, {})
    with pytest.raises(OriginalsError, match="twice"):
        seal.add("a", 2, {})
    with pytest.raises(OriginalsError, match="signature of"):
        seal.close(lambda p: "x" * (1024 * 1024 + 1))
    rows, body = _sealed(texts=("half a pair: \ud800, and é",))
    assert _open(rows, body, ALICE)["reasoning"].startswith("half a pair: \ud800")


def test_a_bad_line_refuses_the_whole_readers_file():
    good = reader_line("alice", ALICE.public_key().public_bytes_raw())
    assert [r.name for r in parse_readers(f"# readers\n{good}  # me\n")] == ["alice"]
    assert [r.results_only for r in parse_readers(
        f"{good} results-only\n" + reader_line("bob", BOB.public_key().public_bytes_raw()))] == [
        True, False]
    assert parse_readers(None) == []
    for text in (f"{good}\nbob", f"{good}\nbob mlkem1024:AAAA", f"{good}\n{good}",
                 good + "\n" + good.replace("alice", "again"), f"{good} result-only",
                 f"{good} results-only too"):
        with pytest.raises(OriginalsError):
            parse_readers(text)
