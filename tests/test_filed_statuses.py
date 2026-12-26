"""A status a package files is held to the signed run it names, and to every
other signed result the package holds of the assertion
(``mipiti_verify.evidence_ties.standing``, ``formal/FiledStatuses.tla``)."""

from __future__ import annotations

import json

import pytest

from mipiti_verify.evidence_ties import standing

from ._ci_signing import predicate
from .test_shown_as_signed import PIPELINE, _check, _entry, _filed, _package, _pinned, _statement

A, B = "hk1:" + "a" * 64, "hk1:" + "b" * 64


def _at(day: int) -> str:
    return f"2026-05-{day:02d}T00:00:00+00:00"


def _row(aid="a1", tier=1, result="pass", day=1, **more) -> dict:
    return {"assertion_id": aid, "tier": tier, "result": result, "details": "",
            "signed_at": _at(day), **more}


def _not_run(aid="a1", tier=1, day=1) -> dict:
    return _row(aid, tier, "skipped", day, not_run="not_approved")


def _signed(run_id: str, *rows, checks=None, model_id="m1") -> tuple:
    named = checks if checks is not None else [
        _check(a) for a in dict.fromkeys(r["assertion_id"] for r in rows)]
    return run_id, predicate(rows, assertions=named, model_id=model_id)


def _file(aid="a1", one="pending", two="pending", first="", second="", **more) -> dict:
    return {**_check(aid), "tier1_status": one, "tier1_run_id": first,
            "tier2_status": two, "tier2_run_id": second, **more}


def _pkg(*filed, section="controls", **more) -> dict:
    return {"model": {"id": "m1"},
            section: [{"id": "C1", "description": "d", "assertions": list(filed)}], **more}


def _said(pkg, *runs, **kw) -> tuple:
    """(passing, failing, contradicted, not shown), by assertion id."""
    got = standing(pkg, runs, **kw)
    return ([f[0] for f in got.passing], [f[0] for f in got.failing],
            [f.assertion_id for f in got.contradicted], [f.assertion_id for f in got.not_shown])


SHOWN = (["a1"], [], [], [])
CONTRADICTED = ([], [], ["a1"], [])
NOT_SHOWN = ([], [], [], ["a1"])


# --- shown -------------------------------------------------------------------

@pytest.mark.parametrize("section", ["controls", "assumptions", "functional_tests",
                                     "node_assertions"])
def test_a_pass_its_run_signed_is_shown(section):
    assert _said(_pkg(_file(one="pass", first="r1"), section=section),
                 _signed("r1", _row())) == SHOWN


def test_two_tiers_of_two_runs_are_shown_by_the_evidence_they_share():
    filed = _pkg(_file(one="pass", two="pass", first="r2", second="r1"))
    first = _signed("r1", _row(tier=1, evidence_hash=A), _row(tier=2, evidence_hash=A))
    for later, want in ((_row(day=2, evidence_hash=A), SHOWN),
                        (_row(day=2, evidence_hash=B), NOT_SHOWN),
                        # A new key: the same evidence under another fingerprint.
                        (_row(day=2, evidence_hash=B, restates=A), SHOWN),
                        (_row(day=2, evidence_hash=B, restates="hk1:" + "c" * 64), NOT_SHOWN),
                        (_row(day=2), NOT_SHOWN)):
        assert _said(filed, first, _signed("r2", later)) == want, later


def test_a_verdict_that_names_no_evidence_is_not_shown_beside_one_that_found_some():
    filed = _pkg(_file(one="pass", two="pass", first="r1", second="r1"))
    assert _said(filed, _signed("r1", _row(evidence_hash=A), _row(tier=2))) == NOT_SHOWN
    assert _said(filed, _signed("r1", _row(), _row(tier=2))) == SHOWN
    # An empty `restates` is no fingerprint of none.
    assert _said(filed, _signed("r1", _row(evidence_hash=A, restates=""),
                                _row(tier=2))) == NOT_SHOWN


def test_a_verdict_beside_a_pending_first_tier_is_shown_only_without_evidence():
    filed = _pkg(_file(two="pass", second="r1"))
    assert _said(filed, _signed("r1", _row(tier=2))) == SHOWN
    assert _said(filed, _signed("r1", _row(tier=2, evidence_hash=A))) == NOT_SHOWN


# --- not shown ---------------------------------------------------------------

@pytest.mark.parametrize("filed", [
    _file(one="pass"),                         # names no run
    _file(one="pass", first="r9"),             # one the package does not hold
    _file(two="pass", second="r1"),            # one with no such tier
    _file("a2", one="pass", first="r1"),       # one that says nothing of it
    {**_file(one="pass", first="r1"), "description": "another claim"},
    {**_file(one="pass", first="r1"), "params": {"file": "app.py", "name": "other"}},
    {**_file(one="pass", first="r1"), "type": "class_exists"},
    _check("a1"),                              # no status at all
    "a1",                                      # no record at all
    {**_file(first="r1"), "tier1_status": ["pass"]},
])
def test_a_pass_no_signed_result_shows_is_named(filed):
    got = standing(_pkg(filed), [_signed("r1", _row())])
    assert len(got.not_shown) == 1 and not got.passing and got.not_shown[0].problem


def test_a_run_of_another_model_shows_nothing():
    assert _said(_pkg(_file(one="pass", first="r1")),
                 _signed("r1", _row(), model_id="m2")) == NOT_SHOWN


def test_a_result_that_does_not_say_when_shows_nothing():
    """What it is not known to follow, it cannot answer."""
    for when in ("", None, "yesterday", "2026-05-01T00:00:00"):
        assert _said(_pkg(_file(one="pass", first="r1")),
                     _signed("r1", _row(signed_at=when))) == NOT_SHOWN, when


def test_one_statement_signing_two_checks_under_one_id_shows_neither():
    two = [_check("a1"), {**_check("a1"), "description": "another claim"}]
    assert _said(_pkg(_file(one="pass", first="r1")),
                 _signed("r1", _row(), checks=two)) == NOT_SHOWN


def test_an_assertion_left_out_hides_no_result_shown_of_it():
    got = standing(_pkg(_file(one="pass", first="r1")), [_signed("r1", _row())],
                   reported=["a1", "a2"])
    assert [f.assertion_id for f in got.not_shown] == ["a2"]
    # A retired one is filed, as retired.
    assert not standing(_pkg(_file("a2", deleted=True)), [], reported=["a2"]).not_shown


# --- contradicted ------------------------------------------------------------

@pytest.mark.parametrize("named, others, want", [
    # The run it names says otherwise.
    (_row(result="fail"), [], CONTRADICTED),
    (_not_run(), [], CONTRADICTED),
    # A later one does, whatever run ids the package gives them.
    (_row(day=1), [_row(result="fail", day=2)], CONTRADICTED),
    (_row(day=1), [_row(result="skipped", day=2)], CONTRADICTED),
    (_row(day=1), [_not_run(day=2)], CONTRADICTED),
    (_row(day=1), [_not_run(day=2, tier=2)], CONTRADICTED),
    # One signed at the same time is no earlier.
    (_row(day=2), [_row(result="fail", day=2)], CONTRADICTED),
    # An earlier one, or a later pass, does not.
    (_row(day=2), [_row(result="fail", day=1), _not_run(day=1)], SHOWN),
    (_row(day=1), [_row(day=2)], SHOWN),
    # Another tier's or another assertion's failure is not this one's.
    (_row(day=1), [_row(tier=2, result="fail", day=2), _row("a2", result="fail", day=2)], SHOWN),
])
def test_a_signed_result_that_says_otherwise_denies_it(named, others, want):
    filed = _pkg(_file(one="pass", first="r1"))
    assert _said(filed, _signed("r1", named), *(
        _signed(f"x{i}", o) for i, o in enumerate(others))) == want


def test_a_run_that_did_not_run_it_stops_counting_once_a_first_tier_has():
    verdict = _signed("r1", _row(evidence_hash=A), _row(tier=2, evidence_hash=A))
    idle, again = _signed("r2", _not_run(day=2)), _signed("r3", _row(day=3, evidence_hash=A))
    both = _file(one="pass", two="pass", first="r3", second="r1")
    assert _said(_pkg(both), verdict, idle, again) == SHOWN
    stale = _file(one="pass", two="pass", first="r1", second="r1")
    assert _said(_pkg(stale), verdict, idle) == CONTRADICTED


def test_a_label_given_to_two_runs_hides_neither():
    """The run ids are the server's: a failure under the label of the pass is
    still a failure signed later."""
    filed = _pkg(_file(one="pass", first="r1"))
    for rows in ((_row(day=1), _row(result="fail", day=2)),
                 (_row(result="fail", day=2), _row(day=1))):
        assert _said(filed, *(_signed("r1", r) for r in rows)) == CONTRADICTED


def test_a_failure_filed_as_a_failure_counts_as_one():
    got = _said(_pkg(_file(one="fail", first="r1")), _signed("r1", _row(result="fail")))
    assert got == ([], ["a1"], [], [])
    # Filed as failed where the run passed it: the package is not what was signed.
    assert _said(_pkg(_file(one="fail", first="r1")), _signed("r1", _row()))[2] == ["a1"]
    assert _said(_pkg(_file(not_run="not_approved", not_run_run_id="r1")),
                 _signed("r1", _not_run())) == ([], ["a1"], [], [])


# --- what is held ------------------------------------------------------------

def test_every_live_filing_is_held_and_no_retired_one():
    fail = _signed("r1", _row(result="fail"))
    lie = _file(one="pass", first="r1")
    assert _said(_pkg(assertions_by_control={"C1": [lie]}), fail) == CONTRADICTED
    # The same in both places is one; a different one is another.
    honest = _file(one="fail", first="r1")
    assert _said(_pkg(honest, assertions_by_control={"C1": [honest]}), fail)[1] == ["a1"]
    assert _said(_pkg(honest, assertions_by_control={"C1": [lie]}), fail)[2] == ["a1"]
    for retired in ({"deleted": True}, {"superseded": True}):
        assert standing(_pkg({**lie, **retired}), [fail]).filed == []
    gone = _pkg(lie, assertions_by_control={"C1": [lie]})
    gone["controls"][0]["deleted"] = True
    assert standing(gone, [fail]).filed == []


@pytest.mark.parametrize("pkg", [None, [], {}, {"controls": 7, "assertions_by_control": []},
                                 {"model": 1, "controls": [None, {"assertions": 3}]}])
def test_a_package_of_another_shape_files_nothing(pkg):
    assert standing(pkg, [_signed("r1", _row()), ("r2", None), ("r3", "x")]).filed == []


# --- the command -------------------------------------------------------------

def _run(run_id: str, *rows, keyless=False) -> dict:
    return {"run_id": run_id, "submitted_at": "", "pipeline": PIPELINE,
            "assertion_ids": sorted({r["assertion_id"] for r in rows}),
            "results_canonical": json.dumps(rows, sort_keys=True, separators=(",", ":")),
            **_entry(keyless, _statement(list(rows)), list(rows))}


def _two_runs(keyless: bool, *, filed_a2: str, hold: bool, health: bool = True) -> dict:
    """The latest run passed a1. An earlier one failed a2, which the package
    files as ``filed_a2`` and whose run it holds or leaves out."""
    latest, earlier = [_row("a1", day=2)], [_row("a2", result="fail", day=1)]
    package = _package(keyless, shown=latest, bundle=_statement(latest), filed=latest,
                       contributing={"assertion_ids": ["a1"]})
    package["controls"][0]["assertions"] += _filed(
        [{**earlier[0], "result": filed_a2}], run_id="r0")
    if hold:
        package["contributing_runs"].append(_run("r0", *earlier, keyless=keyless))
    if health:
        package["provenance_health"] = {
            "assertions_verified": 2, "assertions_run_covered": 2,
            "assertions_manifest_only": 0, "runs_embedded": 1 + hold, "warnings": []}
    return package


@pytest.mark.parametrize("keyless", [False, True])
@pytest.mark.parametrize("hold", [False, True])
def test_a_failure_filed_as_a_pass_fails_the_audit_held_or_left_out(tmp_path, keyless, hold):
    code, out = _pinned(tmp_path, keyless, _two_runs(keyless, filed_a2="pass", hold=hold))
    assert code == 1 and "Verdict: FAILED" in out and "1/2 control assertions pass" in out, out
    assert ("Contradicted: a2" if hold else "Not shown: a2") in out, out
    if not hold:
        assert "Producer disclosure disagreement" in out, out


@pytest.mark.parametrize("keyless", [False, True])
def test_a_pass_a_later_run_denies_fails_the_audit(tmp_path, keyless):
    """The run the package names did pass it: another one it holds, signed
    since, did not."""
    package = _two_runs(keyless, filed_a2="pass", hold=False)
    package["contributing_runs"].append(_run("r0", _row("a2", day=1), keyless=keyless))
    assert _pinned(tmp_path, keyless, package)[0] == 0
    package["contributing_runs"].append(
        _run("r3", _row("a2", result="fail", day=3), keyless=keyless))
    code, out = _pinned(tmp_path, keyless, package)
    assert code == 1 and "Verdict: FAILED" in out and "Contradicted: a2" in out, out


@pytest.mark.parametrize("keyless", [False, True])
def test_a_failure_of_an_earlier_run_fails_the_audit(tmp_path, keyless):
    """What is counted is what is filed, not the latest run's rows."""
    code, out = _pinned(tmp_path, keyless, _two_runs(keyless, filed_a2="fail", hold=True))
    assert code == 1 and "1 filed as failed, undecided or not run: a2" in out, out


@pytest.mark.parametrize("keyless", [False, True])
def test_a_run_shown_otherwise_than_signed_shows_no_status(tmp_path, keyless):
    """What such a run signed is not counted: the package is not to be
    believed about which run it is."""
    package = _two_runs(keyless, filed_a2="pass", hold=False)
    genuine = _run("r0", _row("a2", day=1), keyless=keyless)
    package["contributing_runs"].append(genuine)
    code, out = _pinned(tmp_path, keyless, package)
    assert code == 0 and "2/2 control assertions pass" in out, out
    genuine["pipeline"] = {**PIPELINE, "commit_sha": "f" * 40}
    code, out = _pinned(tmp_path, keyless, package)
    assert code == 1 and "Not shown: a2" in out and "1/2 control assertions pass" in out, out


def test_without_a_pin_a_pass_not_shown_leaves_the_verdict_partial(tmp_path):
    from .test_shown_as_signed import _audit
    package = _two_runs(True, filed_a2="pass", hold=False)
    code, out = _audit(tmp_path, package)
    assert code == 0 and "Verdict: PARTIALLY VERIFIED" in out and "Not shown: a2" in out, out
    code, out = _audit(tmp_path, _two_runs(True, filed_a2="pass", hold=True))
    assert code == 1 and "Contradicted: a2" in out, out


@pytest.mark.parametrize("full", [False, True])
@pytest.mark.parametrize("section, flat", [
    ("functional_tests", "assertions_by_functional_test"), ("node_assertions", "")])
def test_a_functional_tests_result_is_no_orphan(tmp_path, full, section, flat):
    rows = [_row("a1")]
    package = _package(False, shown=rows, bundle=_statement(rows), filed=rows,
                       contributing={"assertion_ids": ["a1"]})
    package[section] = [{"id": "F1", "description": "d",
                         "assertions": package["controls"][0].pop("assertions")}]
    if flat:
        package[flat] = {"F1": package[section][0]["assertions"]}
    for r in package["verification_run"]["results"]:
        r.pop("control_id")
    package["content_integrity"] = package["contributing_runs"][0]["content_integrity"]
    package["controls"], package["sufficiency"] = [], {}
    code, out = _pinned(tmp_path, False, package, *(["--full"] if full else []))
    assert code == 0 and "Unmapped" not in out and "F1" in out, out
    assert "1/1 " + ("functional-test" if flat else "model") + " assertions pass" in out, out


def test_a_run_a_statement_verifies_needs_no_word_of_the_platforms(tmp_path):
    rows = [_row("a1")]
    package = _package(False, shown=rows, bundle=_statement(rows), filed=rows,
                       contributing={"assertion_ids": ["a1"]})
    run = package["contributing_runs"][0]
    run.pop("results_canonical")
    run["content_integrity"].pop("results_hash")
    code, out = _pinned(tmp_path, False, package)
    assert code == 0 and "Run-level provenance: VERIFIED (1/1 run(s)" in out, out
