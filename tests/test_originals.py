"""Encrypted originals (``mipiti_verify.originals``): a listed reader opens
them, nobody else does, and nothing exchanged for them is shown."""

from __future__ import annotations

import base64
import copy
import json

import pytest
from cryptography.hazmat.primitives.asymmetric import mlkem

from mipiti_verify.originals import (
    OriginalsError,
    Reader,
    Seal,
    commitment,
    context,
    lock,
    open_original,
    open_run_key,
    open_shared,
    parse_readers,
    reader_line,
    share,
)

ALICE, BOB, EVE = (mlkem.MLKEM1024PrivateKey.generate() for _ in range(3))


def _reader(name, key):
    return Reader(name, key.public_key().public_bytes_raw())


def _ctx(**changed):
    return context(**{"model_id": "m1", "repo": "acme/app", "commit": "c" * 40, "run": "7",
                      **changed})


def _sealed(ctx=None, readers=None, texts=("first", "second")):
    seal = Seal(ctx or _ctx(), readers or [_reader("alice", ALICE)])
    rows = [{"assertion_id": f"a{i}", "tier": 2,
             "original": seal.add(f"a{i}", 2, {"reasoning": t})} for i, t in enumerate(texts)]
    return rows, seal.body()


def _open(rows, body, key, i=0):
    run_key = open_run_key(body["locks"], key, body["context"],
                           rows[i]["original"]["commitment"])
    return open_original(run_key, body["context"], rows[i], body["originals"][i]["ciphertext"])


def test_a_listed_reader_opens_every_original_and_nobody_else_does():
    rows, body = _sealed(readers=[_reader("alice", ALICE), _reader("bob", BOB)])
    assert _open(rows, body, ALICE) == {"reasoning": "first"}
    assert _open(rows, body, BOB, 1) == {"reasoning": "second"}
    with pytest.raises(OriginalsError, match="not among the run's readers"):
        _open(rows, body, EVE)
    assert "first" not in json.dumps(body)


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


def test_a_flipped_bit_is_refused():
    rows, body = _sealed()
    raw = bytearray(base64.b64decode(body["originals"][0]["ciphertext"]))
    raw[-1] ^= 1
    body["originals"][0]["ciphertext"] = base64.b64encode(bytes(raw)).decode()
    with pytest.raises(OriginalsError, match="altered"):
        _open(rows, body, ALICE)


def test_a_reader_added_later_opens_the_run_and_no_text_is_encrypted_again():
    rows, body = _sealed()
    before = copy.deepcopy(body["originals"])
    run_key = open_run_key(body["locks"], ALICE, body["context"],
                           rows[0]["original"]["commitment"])
    body["locks"].append(lock(run_key, _reader("bob", BOB), body["context"]))
    assert _open(rows, body, BOB) == {"reasoning": "first"}
    assert body["originals"] == before


def test_a_shared_result_opens_and_no_other():
    rows, body = _sealed()
    ctx = body["context"]
    run_key = open_run_key(body["locks"], ALICE, ctx, rows[0]["original"]["commitment"])
    locks = [*body["locks"], share(run_key, ctx, [("a0", 2)], _reader("bob", BOB))]
    texts = [o["ciphertext"] for o in body["originals"]]
    assert open_shared(locks, BOB, ctx, rows[0], texts[0]) == {"reasoning": "first"}
    with pytest.raises(OriginalsError, match="was not shared"):
        open_shared(locks, BOB, ctx, rows[1], texts[1])
    with pytest.raises(OriginalsError, match="not among"):
        open_run_key(locks, BOB, ctx, rows[0]["original"]["commitment"])
    # Renamed as a run key, it still does not open as one.
    with pytest.raises(OriginalsError):
        open_run_key([{**locks[-1], "scope": "run"}], BOB, ctx,
                     rows[0]["original"]["commitment"])


def test_length_shows_only_the_block():
    _, short = _sealed(texts=("x",))
    _, longer = _sealed(texts=("x" * 200,))
    _, longest = _sealed(texts=("x" * 300,))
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


def test_bounds_and_an_empty_seal():
    with pytest.raises(OriginalsError, match="no reader"):
        Seal(_ctx(), [])
    seal = Seal(_ctx(), [_reader("alice", ALICE)])
    assert seal.body() is None
    with pytest.raises(OriginalsError, match="at most"):
        seal.add("a", 2, {"reasoning": "x" * (256 * 1024)})
    seal.add("a", 2, {})
    with pytest.raises(OriginalsError, match="twice"):
        seal.add("a", 2, {})


def test_a_bad_line_refuses_the_whole_readers_file():
    good = reader_line("alice", ALICE.public_key().public_bytes_raw())
    assert [r.name for r in parse_readers(f"# readers\n{good}  # me\n")] == ["alice"]
    assert parse_readers(None) == []
    for text in (f"{good}\nbob", f"{good}\nbob mlkem1024:AAAA", f"{good}\n{good}",
                 good + "\n" + good.replace("alice", "again")):
        with pytest.raises(OriginalsError):
            parse_readers(text)
