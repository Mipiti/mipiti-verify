"""A first-tier result says no more than its fixed sentence
(``mipiti_verify.reasons``), and an explanation repeats nothing the server
holds encrypted (``mipiti_verify.outbound``)."""

from __future__ import annotations

import json

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from mipiti_verify.outbound import FILE, LINE, VALUE, Outbound
from mipiti_verify.reasons import REASONS
from mipiti_verify.runner import Runner
from mipiti_verify.verifiers import VERIFIER_REGISTRY, _load_all

from .test_code_privacy import Judge, _ci, _git, _protected, _rows, repo, server  # noqa: F401

pytestmark = pytest.mark.usefixtures("real_checkout")

_load_all()
FOLDER, STEM, HELD, HASH, SITE = "zqacquisition", "zqdeal", "zqheld", "ab" * 32, "cd" * 32 + "@7.1-9.4"
FILE_PATH = f"src/{FOLDER}/{STEM}.py"


def _params(type_):
    """Every field a check of any type reads, each place naming a sentinel."""
    params = {
        "file": FILE_PATH, "scope_file": FILE_PATH, "manifest": f"src/{FOLDER}/requirements.txt",
        "name": "run", "function": "run", "caller": "run", "callee": "eval", "class": "Run",
        "decorator": "safe", "package": "flask", "version": ">=1", "key": "mode", "value": "x",
        "expected_value": "x", "expected": "x", "variable": "MODE", "parameter": "given",
        "header": "X-A", "middleware": "Guard", "exception": "ValueError", "module": "hmac",
        "instance": "u0", "port": "clk", "signal": "clk", "register": "q", "pattern": "nothing",
        "algorithm": "sha256", "expected_hash": HASH, "property": "p", "type": "Safe",
        "scope": [f"src/{FOLDER}/**/*.py"], "safe_forms": ["literal"],
        "sinks": [{"callee": "eval", "positions": [0]}],
        "allowlist": [{"file": f"src/{FOLDER}/{STEM}_old.py", "site": SITE, "callee": "eval",
                       "reason": "fixed", "reviewed_by": "a"}]}
    if type_ == "test_exists":
        params["pattern"] = f"tests/{FOLDER}/**/{STEM}_*.py"
    if type_ == "test_attested":
        params.update(test=f"tests/{FOLDER}/{STEM}.py::test_a", mechanism=f"{FILE_PATH}::run")
        del params["pattern"]
    if type_ == "import_present":
        params["module"] = f"./{FOLDER}/{STEM}"
    return params


@pytest.mark.parametrize("there", [True, False], ids=["there", "missing"])
def test_a_first_tier_row_of_any_type_names_no_place_and_no_value(repo, server, there):  # noqa: F811
    if there:
        (repo / "src" / FOLDER).mkdir()
        (repo / FILE_PATH).write_text(
            f'MODE = "{HELD}"\n\n\ndef run(given):\n    return eval(given)\n')
        (repo / "src" / FOLDER / "requirements.txt").write_text(f"{HELD}==1\n")
        _git(repo, "add", "-A")
        _git(repo, "commit", "-qm", "c")
    server.assertions = {t: {"id": t, "type": t, "repo": "acme/app", "description": "d",
                             "params": _params(t)} for t in VERIFIER_REGISTRY}
    _protected(repo)
    _ci(repo)
    rows = _rows(server, 1)
    assert set(rows) == set(VERIFIER_REGISTRY)
    for row in rows.values():
        assert row["details"] in REASONS.values() and not row["reasoning"]
        said = json.dumps(row).lower()
        assert not [w for w in (FOLDER, STEM, HELD, HASH, SITE, "sha256:") if w in said], row


def test_a_plain_hash_is_never_answered(repo, server, monkeypatch):  # noqa: F811
    _protected(repo)
    right = "sha256:" + "cd" * 32
    monkeypatch.setattr(Runner, "_verify_tier1", lambda self, a: {
        "status": "pass", "details": "d", "evidence_hash": right})
    said = []
    for held in (right, "sha256:" + "ef" * 32):
        server.runs.clear()
        server.assertions["a1"]["evidence_hash"] = held
        _ci(repo)
        row = _rows(server, 1)["a1"]
        assert row["evidence_hash"].startswith("hk1:")
        said.append({k: v for k, v in row.items() if k != "signed_at"})
    # The one that is right and one that is not get the same row.
    assert said[0] == said[1] and "restates" not in said[0]


def test_a_judge_s_text_leaves_without_the_places_of_its_check(repo, server):  # noqa: F811
    _protected(repo)
    _ci(repo, Judge("YES\nzebra: src/auth.py, src.auth and SRC\\AUTH.PY hold check_token."))
    said = _rows(server, 2)["a1"]["reasoning"].lower()
    assert "auth" not in said and "check_token" in said


HIDDEN = Outbound(stated=["test_ok"], hidden=[
    "src/payments/stripe_live.py", "../lib/session", "tests/my cases/test_ok.py",
    "src/db/**/*.py", HASH, "42", "10-12"])


@pytest.mark.parametrize("text,said", [
    ("In src/payments/stripe_live.py it holds.", f"In {FILE} it holds."),
    ("In payments.stripe_live it holds.", f"In {FILE} it holds."),
    ("In Payments\\Stripe_Live.PY it holds.", f"In {FILE} it holds."),
    ("The module stripe_live holds.", f"The module {FILE} holds."),
    ("It imports lib/session.", f"It imports {FILE}."),
    ("Under src/db/ all is well.", f"Under {FILE}/ all is well."),
    ("The hash abababab is wrong.", f"The hash {VALUE} is wrong."),
    ("Site 42 is one, 10 another.", f"Site {LINE} is one, {LINE} another."),
    ("test_ok checks the session.", "test_ok checks the session."),
])
def test_what_the_server_holds_encrypted_goes_however_it_is_spelled(text, said):
    assert HIDDEN.text(text) == said == HIDDEN.text(said)
    # Read against the server's own text, the same places go.
    assert HIDDEN.described(text) == said


def test_a_hidden_path_with_a_space_goes_whole():
    assert "cases" not in HIDDEN.text("See tests/my cases/test_ok.py for it.")


_WORD = st.from_regex(r"[a-z]{3,8}", fullmatch=True)


@settings(max_examples=200)
@given(st.lists(_WORD, min_size=2, max_size=5), st.sampled_from(["/", ".", "\\"]),
       st.data())
def test_no_two_parts_of_a_hidden_path_stay_together(parts, join, data):
    start = data.draw(st.integers(0, len(parts) - 2))
    end = data.draw(st.integers(start + 2, len(parts)))
    piece = join.join(parts[start:end])
    out = Outbound(hidden=["/".join(parts)])
    assert piece not in out.text(f"It is {piece} here.")
    assert piece not in out.described(f"It is {piece} here.")
