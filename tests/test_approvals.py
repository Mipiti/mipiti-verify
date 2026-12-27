"""CI runs only what a listed key approved (``mipiti_verify.approvals``)."""

from __future__ import annotations

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from mipiti_verify.approvals import (
    ApprovalError,
    Tie,
    approver_line,
    parse_approvers,
    problem,
    text_hash,
    tie_of,
    tie_problem,
)
from mipiti_verify.approvals import approve as _approve

ALICE, BOB = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()


def _listed(**keys):
    return parse_approvers("\n".join(
        approver_line(name, k.public_key().public_bytes_raw()) for name, k in keys.items()))


ONE = ("m1", "function_exists", {"file": "mp1.x", "name": "check"}, "The check exists.")
TEXT = "Sessions expire after an hour."
TIE = Tie("CTRL-05", text_hash(TEXT))


def approve(key, *work, tie=TIE):
    return _approve(key, *work, tie)


def test_what_a_listed_key_approved_runs():
    assert problem(approve(ALICE, *ONE), _listed(alice=ALICE, bob=BOB), *ONE) == ""


@pytest.mark.parametrize("changed", [
    ("m2", *ONE[1:]),
    (ONE[0], "function_calls", *ONE[2:]),
    (*ONE[:2], {"file": "mp1.y", "name": "check"}, ONE[3]),
    (*ONE[:2], {**ONE[2], "extra": 1}, ONE[3]),
    (*ONE[:3], "Another claim."),
])
def test_anything_changed_since_is_refused(changed):
    assert "changed" in problem(approve(ALICE, *ONE), _listed(alice=ALICE), *changed)


@pytest.mark.parametrize("name", ["submitted_at_version", "target_content",
                                  "target_model_version"])
def test_what_the_server_fills_in_is_left_out_only_where_a_target_is_named(name):
    """The server holds the text a target names. Given to a check of the
    repository's own files, it would be judged in their place."""
    filled = (*ONE[:2], {**ONE[2], name: "text"}, ONE[3])
    assert "changed" in problem(approve(ALICE, *ONE), _listed(alice=ALICE), *filled)
    of_target = {"target": "feature_description", "pattern": "x"}
    approval = approve(ALICE, *ONE[:2], of_target, *ONE[3:])
    assert problem(approval, _listed(alice=ALICE), *ONE[:2],
                   {**of_target, name: "text"}, ONE[3]) == ""
    # Nor can the server name the target itself.
    named = (*ONE[:2], {**ONE[2], "target": "feature_description", name: "text"}, ONE[3])
    assert "changed" in problem(approve(ALICE, *ONE), _listed(alice=ALICE), *named)


@pytest.mark.parametrize("approval", [None, "", "v1", "v2.a.b.c.d", 7, "v1....", "v1.a.b.c.d",
                                      "v1.a.Q1RSTC0wNQ.short.d"])
def test_no_approval_or_one_that_is_not_one_is_refused(approval):
    assert problem(approval, _listed(alice=ALICE), *ONE)


def test_an_unlisted_or_removed_key_approves_nothing():
    assert "does not list" in problem(approve(BOB, *ONE), _listed(alice=ALICE), *ONE)
    assert "no approver" in problem(approve(ALICE, *ONE), [], *ONE)


def test_a_signature_under_another_keys_name_is_refused():
    parts = approve(BOB, *ONE).split(".")
    parts[1] = _listed(alice=ALICE)[0].key_id
    assert problem(".".join(parts), _listed(alice=ALICE, bob=BOB), *ONE)


def test_what_it_was_approved_for_is_signed():
    """The control and its text are in the approval, and changing either in
    it leaves an approval of nothing."""
    listed, given = _listed(alice=ALICE), approve(ALICE, *ONE)
    assert tie_of(given) == TIE
    for other in (Tie("CTRL-09", TIE.text), Tie("CTRL-05", text_hash("Another text.")),
                  Tie("CTRL-05")):
        parts, theirs = given.split("."), approve(BOB, *ONE, tie=other).split(".")
        parts[2:4] = theirs[2:4]
        assert "changed" in problem(".".join(parts), listed, *ONE)


def test_evidence_filed_elsewhere_or_under_a_reworded_control_still_runs_and_is_told_apart():
    given = approve(ALICE, *ONE)
    assert problem(given, _listed(alice=ALICE), *ONE) == ""
    assert tie_problem(given, "CTRL-05", TEXT) == ""
    assert tie_problem(given, "CTRL-05", "Sessions  expire\nafter an hour. ") == ""
    assert "approved as evidence for CTRL-05, not CTRL-09" == tie_problem(given, "CTRL-09", TEXT)
    assert "changed since" in tie_problem(given, "CTRL-05", "Admins use MFA.")
    assert "without the text" in tie_problem(approve(ALICE, *ONE, tie=Tie("CTRL-05")),
                                             "CTRL-05", TEXT)
    # A subject that has no text is approved without one, once.
    assert tie_problem(approve(ALICE, *ONE, tie=Tie("CTRL-05")), "CTRL-05", " ") == ""
    assert "no approval" in tie_problem("", "CTRL-05", TEXT)
    with pytest.raises(ApprovalError):
        approve(ALICE, *ONE, tie=Tie(""))


def test_a_bad_line_refuses_the_whole_file():
    good = approver_line("alice", ALICE.public_key().public_bytes_raw())
    for text in (f"{good}\nbob", f"{good}\nbob ed25519:AAAA", f"{good}\nbob rsa:AAAA",
                 f"{good}\n{good}", good.replace("alice", "x") + "\n" + good):
        with pytest.raises(ApprovalError):
            parse_approvers(text)
    assert parse_approvers(None) == [] and parse_approvers("# none yet\n") == []
