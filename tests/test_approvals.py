"""CI runs only what a listed key approved (``mipiti_verify.approvals``)."""

from __future__ import annotations

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from mipiti_verify.approvals import (
    ApprovalError,
    approve,
    approver_line,
    parse_approvers,
    problem,
)

ALICE, BOB = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()


def _listed(**keys):
    return parse_approvers("\n".join(
        approver_line(name, k.public_key().public_bytes_raw()) for name, k in keys.items()))


ONE = ("m1", "function_exists", {"file": "mp1.x", "name": "check"}, "The check exists.")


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


def test_what_the_server_fills_in_is_not_part_of_it():
    served = (*ONE[:2], {**ONE[2], "submitted_at_version": 7, "target_content": "text",
                         "target_model_version": 7}, ONE[3])
    assert problem(approve(ALICE, *ONE), _listed(alice=ALICE), *served) == ""


@pytest.mark.parametrize("approval", [None, "", "v1", "v2.a.b", 7, "v1..", "v1.a.b"])
def test_no_approval_or_one_that_is_not_one_is_refused(approval):
    assert problem(approval, _listed(alice=ALICE), *ONE)


def test_an_unlisted_or_removed_key_approves_nothing():
    assert "does not list" in problem(approve(BOB, *ONE), _listed(alice=ALICE), *ONE)
    assert "no approver" in problem(approve(ALICE, *ONE), [], *ONE)


def test_a_signature_under_another_keys_name_is_refused():
    _, _, body = approve(BOB, *ONE).split(".")
    alice_id = _listed(alice=ALICE)[0].key_id
    assert problem(f"v1.{alice_id}.{body}", _listed(alice=ALICE, bob=BOB), *ONE)


def test_a_bad_line_refuses_the_whole_file():
    good = approver_line("alice", ALICE.public_key().public_bytes_raw())
    for text in (f"{good}\nbob", f"{good}\nbob ed25519:AAAA", f"{good}\nbob rsa:AAAA",
                 f"{good}\n{good}", good.replace("alice", "x") + "\n" + good):
        with pytest.raises(ApprovalError):
            parse_approvers(text)
    assert parse_approvers(None) == [] and parse_approvers("# none yet\n") == []
