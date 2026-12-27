"""The path key as a repository commits it (``mipiti_verify.path_key``): a
copy for each holder, which only that holder's private key opens, and a seal
over who was given one."""

from __future__ import annotations

import base64
from dataclasses import replace

import pytest
from cryptography.hazmat.primitives.asymmetric import mlkem

from mipiti_verify import path_key as K
from mipiti_verify.code_refs import MAX_KEYS, PATH_KEY_FILE, RefError
from mipiti_verify.machine_keys import NoMachineKey

PRIVATE = {n: mlkem.MLKEM1024PrivateKey.generate() for n in ("ann", "bob", "ci")}


def _public(name):
    return PRIVATE[name].public_key().public_bytes_raw()


def _file(held):
    """``held`` as it is after being written and read."""
    return K.parse(K.rewritten("", held))


def _keys(held, name):
    return K.open_keys(_file(held), PRIVATE[name])


def _names(held):
    return [h.name for h in held.holders]


@pytest.fixture
def shared():
    """Ann made the key and gave it to Bob and to CI."""
    held = K.waiting(K.waiting(K.start("ann", _public("ann")), "bob", _public("bob")),
                     "ci", _public("ci"))
    return K.give(held, PRIVATE["ann"], ["bob", "ci"])


def test_every_holder_opens_the_same_key_and_the_file_holds_none(shared):
    keys = _keys(shared, "ann")
    assert keys == _keys(shared, "bob") == _keys(shared, "ci") and len(keys.keys) == 1
    raw, text = keys.keys[0].raw, K.rewritten("", shared)
    for form in (base64.b64encode(raw).decode(), raw.hex()):
        assert form not in text
    for word in text.split():
        body = word.rpartition(":")[2]
        if word.count(":") and len(body) > 20:
            assert raw not in base64.b64decode(body)


def test_who_is_not_listed_or_waits_opens_nothing():
    held = K.start("ann", _public("ann"))
    with pytest.raises(RefError, match="does not list this machine"):
        _keys(held, "bob")
    asked = K.waiting(held, "bob", _public("bob"))
    with pytest.raises(RefError, match="path-key add bob"):
        _keys(asked, "bob")
    # A machine that waits stops nobody else, and gives nobody a key.
    assert _keys(asked, "ann") == _keys(held, "ann")
    with pytest.raises(RefError, match="path-key add bob"):
        K.give(asked, PRIVATE["bob"], ["bob"])
    assert _names(K.rotate(asked, PRIVATE["ann"])) == ["ann", "bob"]
    assert not K.rotate(asked, PRIVATE["ann"]).named("bob").copies


def test_one_removed_is_not_given_the_new_key(shared):
    token = _keys(shared, "bob").seal_path("src/a.py")
    now = K.rotate(shared, PRIVATE["ann"], "bob")
    assert _names(now) == ["ann", "ci"]
    keys = _keys(now, "ann")
    assert keys == _keys(now, "ci") and keys.open_path(token) == "src/a.py"
    made = keys.seal_path("src/a.py")
    assert made != token and keys.seal_path(token) == made
    assert not _keys(shared, "bob").opens(made)
    with pytest.raises(RefError, match="another holder"):
        K.rotate(shared, PRIVATE["ann"], "ann")
    with pytest.raises(RefError, match="lists no eve"):
        K.rotate(shared, PRIVATE["ann"], "eve")


def test_an_earlier_key_is_retired_and_the_one_in_use_is_not(shared):
    (old,), now = shared.holders[0].keys, K.rotate(shared, PRIVATE["ci"])
    with pytest.raises(RefError, match="in use"):
        K.retire(now, PRIVATE["ann"], now.holders[0].keys[0])
    with pytest.raises(RefError, match="holds no key"):
        K.retire(now, PRIVATE["ann"], "0" * 8)
    left = K.retire(now, PRIVATE["ann"], old)
    assert _keys(left, "bob").keys == _keys(now, "bob").keys[:1]


def test_no_more_keys_are_kept_than_are_read(shared):
    held = shared
    for _ in range(MAX_KEYS - 1):
        held = K.rotate(held, PRIVATE["ann"])
    assert len(_keys(held, "bob").keys) == MAX_KEYS
    with pytest.raises(RefError, match="retire"):
        K.rotate(held, PRIVATE["ann"])


# --- the seal --------------------------------------------------------------------


def _by_hand(held, *holders):
    return replace(held, holders=holders)


def test_what_no_command_wrote_opens_nothing_until_settled(shared):
    ann, bob, ci = shared.holders
    rotated = K.rotate(shared, PRIVATE["ann"])
    changed = [
        _by_hand(shared, ann, bob),                             # a line deleted
        _by_hand(shared, ann, bob, replace(ci, name="ci2")),    # renamed
        _by_hand(shared, ann, bob, replace(ci, public=mlkem.MLKEM1024PrivateKey.generate()
                                           .public_key().public_bytes_raw())),
        _by_hand(rotated, rotated.holders[0], bob, rotated.holders[2]),  # an old line kept
        _by_hand(rotated, *shared.holders),                     # one side's seal, another's lines
        replace(shared, seal=b""), replace(shared, seal=bytes(32))]
    for held in changed:
        with pytest.raises(RefError, match="path-key rotate"):
            _keys(held, "ann")
        for change in (lambda: K.give(held, PRIVATE["ann"], ["ann"]),
                       lambda: K.rotate(held, PRIVATE["ann"]),
                       lambda: K.retire(held, PRIVATE["ann"], "0" * 8)):
            with pytest.raises(RefError, match="path-key rotate"):
                change()
        settled = K.rotate(held, PRIVATE["ann"], confirmed=True)
        assert _keys(settled, "ann").keys[0] not in _keys(rotated, "ann").keys


def test_two_removals_merged_leave_no_removed_machine_a_key_in_use(shared):
    """Each branch gave its new key to the one the other removed."""
    by_ann = K.rotate(shared, PRIVATE["ann"], "bob")
    by_ci = K.rotate(shared, PRIVATE["ann"], "ci")
    merged = _by_hand(by_ann, by_ann.named("ann"))
    assert by_ci.named("bob") and by_ann.named("ci")
    with pytest.raises(RefError, match="path-key rotate"):
        _keys(merged, "ann")
    settled = _keys(K.rotate(merged, PRIVATE["ann"], confirmed=True), "ann")
    token = settled.seal_path("src/a.py")
    assert not _keys(by_ann, "ci").opens(token) and not _keys(by_ci, "bob").opens(token)


def test_both_seals_of_a_merge_are_none(shared):
    text = K.rewritten("", shared)
    seal = text.splitlines()[-1]
    assert seal.startswith("seal: hmac-sha256:")
    with pytest.raises(RefError, match="path-key rotate"):
        K.open_keys(K.parse(f"{text}{seal}\n"), PRIVATE["ann"])


def test_a_rotation_loses_no_key(shared):
    ann, bob, ci = shared.holders
    rotated = K.rotate(shared, PRIVATE["ann"])
    behind = _by_hand(rotated, ann, *rotated.holders[1:])
    with pytest.raises(RefError, match="bob, ci has a key ann does not"):
        K.rotate(behind, PRIVATE["ann"], confirmed=True)
    settled = K.rotate(behind, PRIVATE["bob"], confirmed=True)
    assert _keys(settled, "ann") == _keys(settled, "ci") and len(_keys(settled, "ann").keys) == 3


# --- a copy ----------------------------------------------------------------------


def _with(holder, change):
    ((key_id, copy),) = holder.copies
    return K.KeyFile((replace(holder, copies=((key_id, change(copy)),)),))


@pytest.mark.parametrize("at", [0, 1567, 1568, 1580, -1])
def test_an_altered_copy_does_not_open(shared, at):
    def flip(copy):
        raw = bytearray(copy)
        raw[at] ^= 1
        return bytes(raw)
    with pytest.raises(RefError, match="does not open"):
        _keys(_with(shared.holders[0], flip), "ann")


def test_a_damaged_copy_is_told_to_everyone_and_made_again(shared):
    """Not to its holder alone, who may be CI; and a rotation, which cannot
    open another's copy, keeps none."""
    ann, bob, ci = shared.holders
    ((key_id, copy),) = ci.copies
    hurt = _by_hand(shared, ann, bob,
                    replace(ci, copies=((key_id, copy[:-1] + bytes([copy[-1] ^ 1])),)))
    with pytest.raises(RefError, match="path-key rotate"):
        _keys(hurt, "ann")
    with pytest.raises(RefError, match="path-key rotate"):
        K.give(hurt, PRIVATE["ann"], ["ci"])
    settled = K.rotate(hurt, PRIVATE["ann"], confirmed=True)
    assert _keys(settled, "ci") == _keys(settled, "bob") == _keys(settled, "ann")
    assert key_id in settled.named("ci").keys


def test_a_copy_moved_to_another_line_or_key_id_does_not_open(shared):
    ann, bob, _ = shared.holders
    for copies in (bob.copies, (("0" * 8, ann.copies[0][1]),)):
        with pytest.raises(RefError, match="does not open"):
            _keys(K.KeyFile((replace(ann, copies=copies),)), "ann")


def test_a_copy_of_another_key_under_this_ones_id_is_refused(shared, monkeypatch):
    """Whoever writes a line can make a copy, and cannot pass one key off as
    another."""
    ann = shared.holders[0]
    monkeypatch.setattr(K.PathKey, "key_id", ann.keys[0])
    forged = K._copy(K.new_path_key(), ann.public)
    monkeypatch.undo()
    with pytest.raises(RefError, match="holds another key"):
        _keys(K.KeyFile((replace(ann, copies=(forged,)),)), "ann")


# --- the file --------------------------------------------------------------------


def test_a_file_that_is_not_one_is_refused_whole(shared):
    ann, bob, *_ = K.rewritten("", shared).splitlines()
    clear = "v1:" + base64.b64encode(bytes(64)).decode()
    for bad, why in [
            (clear, "expected"), (f"laptop {clear}", "expected"), ("ann", "expected"),
            ("ann mlkem1024:AAAA", "expected"), ("ann mlkem1024:!", "expected"),
            (f"{ann} {'0' * 8}:AAAA", "malformed"), (f"{ann} {clear}", "malformed"),
            (f"{ann} {ann.split()[2]}", "listed twice"), (f"{ann}\n{ann}", "listed twice"),
            (f"{ann}\nann {bob.split(' ', 1)[1]}", "listed twice"),
            (f"{ann}\neve {ann.split(' ', 1)[1]}", "listed twice")]:
        with pytest.raises(RefError, match=why) as caught:
            K.parse(f"{bad}\n")
        assert clear not in str(caught.value)
    many = [K.Holder(f"m{i}", mlkem.MLKEM1024PrivateKey.generate().public_key()
                     .public_bytes_raw()) for i in range(K.MAX_HOLDERS + 1)]
    with pytest.raises(RefError, match="at most"):
        _file(K.KeyFile(tuple(many)))


def test_comments_and_order_are_kept(shared):
    ann, bob, ci, seal = K.rewritten("", shared).splitlines()
    text = f"# who opens it\n{bob}  # desk\n\n{ann}\n{ci}\n{seal}\n"
    assert K.rewritten(text, K.parse(text)) == text
    assert K.open_keys(K.parse(text), PRIVATE["ann"]) == _keys(shared, "ann")
    now = K.rotate(K.parse(text), PRIVATE["ann"], "bob")
    assert K.rewritten(text, now).startswith("# who opens it\n\nann ")


def test_a_checkout_is_opened_with_the_key_it_is_given(shared, tmp_path):
    with pytest.raises(RefError, match="mipiti-verify init"):
        K.load_keys(tmp_path, lambda: PRIVATE["ann"])
    (tmp_path / ".mipiti").mkdir()
    (tmp_path / PATH_KEY_FILE).write_text(K.rewritten("", shared))
    assert K.load_keys(tmp_path, lambda: PRIVATE["ci"]) == _keys(shared, "ann")

    def none():
        raise NoMachineKey("none")
    with pytest.raises(RefError, match="MIPITI_CI_KEY"):
        K.load_keys(tmp_path, none)
