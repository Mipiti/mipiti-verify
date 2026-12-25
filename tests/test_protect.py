"""A request, and what a model already holds, encrypted and approved."""

from __future__ import annotations

import json

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from mipiti_verify.approvals import Approver, Tie, problem, text_hash, tie_of
from mipiti_verify.code_refs import PathKey, PathKeys, RefError
from mipiti_verify.file_access import digest_lines
from mipiti_verify.protect import (
    CHECK_TYPES,
    Repository,
    changes,
    digest,
    open_references,
    read_items,
    seal_request,
)
from mipiti_verify.verifiers import VERIFIER_REGISTRY, get_verifier

KEYS = PathKeys((PathKey(bytes(range(64))),))
OTHER = PathKeys((PathKey(b"x" * 64),))
PRIVATE = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
APPROVERS = [Approver("a", PRIVATE.public_key().public_bytes_raw())]
FILES = {"src/auth.py", "README.md", "Makefile"}
FOR = {"id": "CTRL-01", "text": "Logins check the password."}
TIE = Tie("CTRL-01", text_hash(FOR["text"]))


@pytest.fixture
def root(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "auth.py").write_text("a = 1\nb = 2\n")
    return tmp_path


def _never():
    raise AssertionError("asked for a key the request does not need")


def _seal(value, root, **more):
    model_id = more.pop("model_id", "")
    return seal_request(value, Repository(**{
        "root": root, "keys": lambda: KEYS, "approval_key": lambda: PRIVATE, **more}), model_id)


def test_assertions_are_encrypted_and_approved_for_their_model(root):
    sent = {"model_id": "m1", "evidence_for": FOR, "assertions": [
        {"type": "function_exists", "params": {"file": "src/auth.py", "name": "login"},
         "description": "login checks the password", "covers": ["C1"]}]}
    got = _seal(sent, root)
    a = got["assertions"][0]
    assert "src/auth.py" not in json.dumps(got) and a["covers"] == ["C1"]
    assert problem(a["approval"], APPROVERS, "m1", a["type"], a["params"],
                   a["description"]) == ""
    # What it is evidence for is signed, and not sent.
    assert tie_of(a["approval"]) == TIE and "evidence_for" not in got
    assert _seal({**got, "evidence_for": FOR}, root) == got
    bare = {"evidence_for": FOR, "assertions": sent["assertions"]}
    with pytest.raises(RefError, match="approved for one model"):
        _seal(bare, root)
    assert _seal(bare, root, model_id="m1") == {"assertions": got["assertions"]}


@pytest.mark.parametrize("named", [None, {}, {"text": "x"}, "CTRL-01"])
def test_an_assertion_that_names_nothing_it_is_evidence_for_is_refused(root, named):
    sent = {"model_id": "m1", "evidence_for": named, "assertions": [
        {"type": "file_exists", "params": {"file": "src/auth.py"}, "description": "there"}]}
    with pytest.raises(RefError, match="evidence_for"):
        _seal(sent, root)


def test_a_key_is_asked_for_only_where_the_request_needs_it(root):
    plain = {"title": "Payments", "assets": [{"name": "card data"}], "n": 3, "path": ""}
    assert _seal(plain, root, keys=_never, approval_key=_never) == plain
    _seal({"file_path": "src/auth.py"}, root, approval_key=_never)


@pytest.mark.parametrize("said", ["checks the password", "Read from src/auth.py:3."])
def test_free_text_is_sent_word_for_word(root, said):
    """A quote is one: the server compares it with the words it holds."""
    sent = {"description": said, "citations": [{"kind": "quote", "text": said}],
            "items": [{"quote": said, "claim": {"quote": said}}]}
    assert _seal(sent, root, keys=_never, approval_key=_never) == sent


@pytest.mark.parametrize("field", ["repo", "repo_url"])
def test_a_repositorys_address_is_sent_as_the_repository_alone(root, field):
    for link in ("https://github.com/acme/app/tree/main/services/unannounced",
                 "https://github.com/acme/app/blob/main/src/auth.py#L3",
                 "https://user:secret@github.com/acme/app?path=src"):
        assert _seal({field: link}, root) == {field: "https://github.com/acme/app"}
    for whole in ("acme/app", "github.com/acme/app", "git@github.com:acme/app.git", ""):
        assert _seal({"components": [{field: whole}]}, root) == {"components": [{field: whole}]}


def _assertion(**more):
    return {"model_id": "m1", "evidence_for": FOR, "assertions": [
        {"type": "pattern_matches", "params": {"file": "src/auth.py", "pattern": "check"},
         "description": "it checks", **more}]}


@pytest.mark.parametrize("beside", [
    {"mechanism": "src/auth.py::login"}, {"scope": ["src/**"]}, {"expected_hash": "a" * 64},
    {"allowlist": [{"site": "3"}]}, {"file": "src/auth.py"}, {"file_path": "src/auth.py"},
    {"evidence": {"paths": ["src/auth.py"]}}, {"id": "AS1"}], ids=json.dumps)
def test_an_assertion_with_a_field_of_its_check_beside_its_params_is_refused(root, beside):
    """The server would drop it: the place would have left in clear, and the
    check would run without it."""
    with pytest.raises(RefError, match=r"assertions\[0\].*goes in params") as e:
        _seal(_assertion(**beside), root)
    assert "auth.py" not in str(e.value)


@pytest.mark.parametrize("type_", ["test_exist", "Test_Exists", "test_attest", ""])
def test_an_assertion_of_a_type_there_is_not_is_refused(root, type_):
    """Nothing says which of its parameters are paths."""
    with pytest.raises(RefError, match="its type is none this version knows"):
        _seal(_assertion(type=type_, params={"pattern": "src/auth.py"}), root)


def test_the_types_known_are_those_there_are_verifiers_for():
    get_verifier("file_exists")
    assert CHECK_TYPES == set(VERIFIER_REGISTRY)


def test_an_assertions_pattern_is_sent_as_it_is_written(root):
    named = _assertion(params={"file": "src/auth.py", "pattern": r"python src/auth\.py"})
    assert _seal(named, root)["assertions"][0]["params"]["pattern"] == r"python src/auth\.py"


def test_what_the_server_sends_back_is_written_out_for_the_agent(root):
    code = {"path": "src/auth.py", "lines": "1-2", "digest": digest_lines(["a = 1", "b = 2"])}
    sent = {"cites": [code], "path": "src/auth.py", "note": "ok",
            "checked_locations": [{"file": "src/auth.py", "lines": "3-9"}]}
    sealed = _seal(sent, root)
    foreign = OTHER.seal_path("a")
    params = KEYS.seal_params("sink_default_deny", {
        "mechanism": "src/auth.py::login", "scope": ["src/**"], "expected_hash": "a" * 64})
    # A sentence is the server's: a line, a hash or a directory opened in it
    # would be sent back by whoever repeats it, and nothing tells it is one.
    said = {"text": f"at {KEYS.seal_cite(code)}, or {foreign}",
            "note": f"{KEYS.seal_path('src/auth.py')}::login checks it",
            "asked": f"in {KEYS.seal_path('src')} alone?"}
    assert open_references({**sealed, **said, "foreign": foreign, "params": params, "n": 1,
                            "named": f"{KEYS.seal_path('src/auth.py')}::login"},
                           lambda: KEYS) == {
        **sent, **said, "foreign": foreign, "n": 1, "named": "src/auth.py::login",
        "params": {"mechanism": "src/auth.py::login", "scope": ["src/**"],
                   "expected_hash": "a" * 64}}

    def missing():
        raise RefError("no key")
    assert open_references(sealed, missing) == sealed


def test_every_field_that_names_a_place_is_encrypted(root):
    code = {"path": "src/auth.py", "lines": "1-2", "digest": digest_lines(["a = 1", "b = 2"])}
    cited = KEYS.seal_cite(code)
    path = KEYS.seal_path("src/auth.py")
    assert _seal({"cites": [code]}, root) == {"cites": [cited]}
    # No digest: made here, from the checkout.
    assert _seal([{"kind": "code", "path": "src/auth.py", "lines": "1-2", "commit": "c"}],
                 root) == [{"kind": "code", "commit": "c", "cite": cited}]
    assert _seal({"claim": {"path": "src/auth.py", "line": 1, "quote": "x"}}, root)["claim"] == {
        "quote": "x", "cite": KEYS.seal_cite({**code, "lines": "1",
                                              "digest": digest_lines(["a = 1"])})}
    # One line, its digest given.
    assert _seal({"claim": {"path": "src/auth.py", "line": 7, "digest": "b" * 64}}, root) == {
        "claim": KEYS.seal_cite({"path": "src/auth.py", "lines": "7", "digest": "b" * 64})}
    assert _seal({"kind": "code", "path": "src/auth.py"}, root) == {"kind": "code", "path": path}
    assert _seal({"evidence": {"paths": ["src/auth.py"], "note": "ok"}}, root) == {
        "evidence": {"paths": [path], "note": "ok"}}
    assert _seal({"tests": [{"test_name": "t", "file_path": "src/auth.py"}]}, root) == {
        "tests": [{"test_name": "t", "file_path": path}]}
    assert _seal({"path": ["src/auth.py"]}, root) == {"path": [path]}
    got = _seal({"checked_locations": [{"file": "src/auth.py", "start_line": 3, "end_line": 9},
                                       {"file": "src/auth.py"}]}, root)
    assert got == {"checked_locations": [{"file": path, "lines": KEYS.seal_lines("3-9")},
                                         {"file": path}]}


@pytest.mark.parametrize("value,why", [
    ({"path": "../x"}, "climbs"), ({"path": ".env"}, "secret"), ({"path": ["a", "../x"]}, "climbs"),
    ({"assertions": [{"params": {"file": "src/auth.py"}, "description": "d"}]}, "type"),
    ({"assertions": [{"type": "file_exists", "params": [{"file": "src/auth.py"}]}]}, "one object"),
    ({"path": OTHER.seal_path("a")}, "does not open"),
    ({"cites": [{"path": "src/auth.py", "lines": "9"}]}, "line"),
    ({"checked_locations": [{"file": "a", "snippet": "x = 1"}]}, "no code"),
])
def test_what_cannot_be_sent_is_refused_with_the_reason(root, value, why):
    with pytest.raises(RefError, match=why):
        _seal(value, root)


CLEAR = "src/auth.py"
SHAPES = [CLEAR, f"{CLEAR}:1-2", [CLEAR], [[CLEAR]], {"0": CLEAR}, {CLEAR: 1}, [{"file": CLEAR}],
          {"file": CLEAR, "lines": "1-2"}, {"path": CLEAR}, {"name": CLEAR}, [{"0": [CLEAR]}]]


def _cannot_leave(value, root):
    try:
        got = _seal({"model_id": "m1", "evidence_for": FOR, "sent": value}, root)
    except RefError as e:
        assert CLEAR not in str(e)
    else:
        assert CLEAR not in json.dumps(got)


@pytest.mark.parametrize("shape", SHAPES, ids=json.dumps)
@pytest.mark.parametrize("name", [
    "path", "file_path", "paths", "file", "scope_file", "manifest", "cite", "cites",
    "checked_locations", "changed_paths"])
def test_a_field_for_a_place_sends_none_in_clear_whatever_its_shape(root, name, shape):
    for value in ({name: shape}, [{name: shape}], {"evidence": {name: shape}},
                  {"citations": [{"kind": "code", name: shape}]},
                  {"type": "file_exists", "params": {"file": CLEAR, name: shape}}):
        _cannot_leave(value, root)


@pytest.mark.parametrize("shape", [s for s in SHAPES if not isinstance(s, dict)] + [None],
                         ids=json.dumps)
def test_an_assertions_parameters_leave_as_one_object_or_not_at_all(root, shape):
    given = json.dumps({"file": CLEAR}) if shape is None else shape
    for value in ({"type": "file_exists", "params": given},
                  {"assertions": [{"type": "file_exists", "params": given}]},
                  {"assertions": [{"type": "file_exists", "scope": [CLEAR]}]},
                  {"assertions": [CLEAR]},
                  {"type": "sink_default_deny", "params": {"allowlist": {"0": given}}}):
        _cannot_leave(value, root)


@pytest.mark.parametrize("entry", [CLEAR, f"{CLEAR}:3", [CLEAR], {"file": CLEAR, "site": "3"},
                                   {"file": [CLEAR]}, {"path": CLEAR}, {"file": CLEAR, "line": 3}],
                         ids=json.dumps)
def test_an_allowlist_names_its_places_encrypted_or_is_refused(root, entry):
    for held in (entry, [entry]):
        _cannot_leave({"type": "sink_default_deny", "params": {"allowlist": held}}, root)


@pytest.mark.parametrize("location", [
    {"file": CLEAR, "line": 3}, {"file": CLEAR, "end_line": 5}, {"file": CLEAR, "path": CLEAR},
    {"file": CLEAR, "lines": "3", "start_line": 3}, {"file": CLEAR, CLEAR: 1}, {"file": [CLEAR]}],
    ids=json.dumps)
def test_a_location_is_refused_rather_than_sent_short(root, location):
    with pytest.raises(RefError, match="a location is its file|not text") as e:
        _seal({"checked_locations": [location]}, root)
    assert CLEAR not in str(e.value)


def test_a_location_on_its_own_is_told_where_it_goes(root):
    for alone in ({"file": CLEAR, "start_line": 3}, [{"file": CLEAR}]):
        with pytest.raises(RefError, match='listed in "checked_locations"'):
            _seal(alone, root)


@pytest.mark.parametrize("name", ["line", "lines", "start_line", "end_line"])
def test_the_lines_of_code_do_not_leave_in_clear(root, name):
    for given in (12, "12-14", ["12"], {"0": "12"}):
        with pytest.raises(RefError, match=name):
            _seal({"citations": [{"kind": "code", name: given}]}, root)
    # A page's lines name no place in the code.
    page = {"citations": [{"kind": "url", "url": "https://example.com/spec", "lines": "12-14"}]}
    assert _seal(page, root) == page


def test_a_models_own_element_and_an_empty_place_are_sent_as_they_are(root):
    sent = {"edits": [{"function": {"params": [{"kind": "ref"}], "file": "a record's own field"}}],
            "path": "", "cites": [], "file_path": None, "checked_locations": []}
    assert _seal(sent, root) == sent
    # Whatever a field inside is called: an action's name, or a side chosen.
    for whole in ({"structured": {"changes": {"path": ["rename_file"], "file": ["open"]}}},
                  {"edits": [{"zones": {"path": "z1", "lines": "3"}}]},
                  {"field_resolutions": {"path": "keep_b", "repo_url": "keep_a"},
                   "attached_state_resolutions": {"path": "keep_both"}}):
        assert _seal({"answers": [whole]}, root, keys=_never) == {"answers": [whole]}


def _served():
    return [
        {"ref": "assertion:a1", "etag": "1", "kind": "assertion", "type": "file_exists",
         "params": {"file": "src/auth.py"}, "description": "there",
         "subject": "CTRL-01", "subject_text": FOR["text"]},
        {"ref": "assertion:a2", "etag": "2", "kind": "assertion", "type": "file_exists",
         "params": {"file": KEYS.seal_path("README.md")}, "description": "there",
         "subject": "CTRL-02", "subject_text": ""},
        {"ref": "component:c1", "etag": "3", "kind": "path", "value": "src"},
        {"ref": "component:c2", "etag": "4", "kind": "path", "value": KEYS.seal_path("src")},
        {"ref": "span:s1", "etag": "5", "kind": "cite", "path": "src/auth.py", "lines": [1, 2],
         "digest": "0" * 64},
        {"ref": "component:c3", "etag": "6", "kind": "path", "value": OTHER.seal_path("src")}]


def test_a_model_is_protected_whole_and_only_where_something_changes():
    items = read_items(_served(), KEYS, "m1", PRIVATE)
    assert [i.shown for i in items[:5]] == [
        {"type": "file_exists", "params": {"file": "src/auth.py"}, "description": "there",
         "evidence for": "CTRL-01: Logins check the password."},
        {"type": "file_exists", "params": {"file": "README.md"}, "description": "there",
         "evidence for": "CTRL-02"},
        {"path": "src"}, {"path": "src"},
        {"path": "src/auth.py", "lines": "1-2", "digest": "0" * 64}]
    assert "does not open" in items[5].problem and not items[5].now
    sent = changes(items)
    assert [(c["ref"], c["etag"]) for c in sent] == [
        ("assertion:a1", "1"), ("component:c1", "3"), ("span:s1", "5")]
    assert "src" not in json.dumps([{k: v for k, v in c.items() if k != "ref"} for c in sent])
    assert problem(sent[0]["approval"], APPROVERS, "m1", "file_exists", sent[0]["params"],
                   "there") == ""
    assert tie_of(sent[0]["approval"]) == TIE
    assert sent[1]["value"] == KEYS.seal_path("src")
    # Approving takes the unapproved one too, though nothing of it is clear.
    more = changes(read_items(_served(), KEYS, "m1", PRIVATE, lambda s: True))
    assert "assertion:a2" in [c["ref"] for c in more]


def test_after_a_rotation_everything_is_written_with_the_new_key():
    """Whatever kind of thing is listed; what is under the new key is left."""
    first = {i.ref: i.now for i in read_items(_served(), KEYS, "m1", PRIVATE)}
    held = [{**s, **{k: v for k, v in first[s["ref"]].items() if k != "value"},
             **({"value": first[s["ref"]]["value"]} if "value" in first[s["ref"]] else {})}
            for s in _served()[:4]]
    now = PathKeys((PathKey(b"n" * 64), *KEYS.keys))
    items = read_items(held, now, "m1", PRIVATE)
    assert [i.ref for i in items if i.now] == [s["ref"] for s in held]
    assert KEYS.keys[0].key_id not in json.dumps(changes(items))
    a1 = items[0]
    assert a1.shown["params"] == {"file": "src/auth.py"}
    assert problem(a1.now["approval"], APPROVERS, "m1", "file_exists", a1.now["params"],
                   "there") == ""
    done = [{**s, **{k: v for k, v in i.now.items() if k != "value"},
             **({"value": i.now["value"]} if "value" in i.now else {})}
            for s, i in zip(held, items)]
    assert changes(read_items(done, now, "m1", PRIVATE)) == []


@pytest.mark.parametrize("place", [
    KEYS.seal_path("src/auth.py"),
    KEYS.seal_cite({"path": "src/auth.py", "lines": "1-2", "digest": "0" * 64})])
def test_a_place_that_is_a_path_or_a_citation_is_renewed_as_what_it_is(place):
    """The server cannot tell which it holds; the key can."""
    held = {"ref": "finding:f1:claim", "etag": "7", "kind": "place", "value": place}
    (same,) = read_items([held], KEYS, "m1", PRIVATE)
    assert same.shown == {"path": "src/auth.py"} and not same.now and not same.problem
    now = PathKeys((PathKey(b"n" * 64), *KEYS.keys))
    (item,) = read_items([held], now, "m1", PRIVATE)
    token = item.now["value"]
    assert token.split(".")[1] == now.keys[0].key_id
    assert open_references(token, lambda: now) == open_references(place, lambda: KEYS)
    (theirs,) = read_items([{**held, "unplaced": True}], OTHER, "m1", PRIVATE)
    assert theirs.elsewhere and not theirs.now


def test_what_another_repositorys_key_wrote_is_left_to_it():
    held = {"ref": "component:c3", "etag": "6", "kind": "path", "value": OTHER.seal_path("src")}
    (marked,) = read_items([{**held, "unplaced": True}], KEYS, "m1", PRIVATE)
    assert marked.elsewhere and not marked.now
    # One the server says is this repository's is a problem to be told.
    (placed,) = read_items([held], KEYS, "m1", PRIVATE)
    assert placed.problem and not placed.elsewhere


def test_an_assertion_the_server_files_under_nothing_is_not_approved():
    held = {k: v for k, v in _served()[0].items() if not k.startswith("subject")}
    (item,) = read_items([held], KEYS, "m1", PRIVATE)
    assert "evidence for" in item.problem and not item.now


@pytest.mark.parametrize("held,here", [
    ({"kind": "path", "value": "src"}, True),
    ({"kind": "path", "value": "src/auth.py"}, True),
    ({"kind": "path", "value": "lib"}, False),
    ({"kind": "path", "value": "sr"}, False),
    ({"kind": "glob", "value": "src/**/*.py"}, True),
    ({"kind": "glob", "value": "**/*.py"}, False),
    ({"kind": "cite", "path": "src/auth.py", "lines": [1, 1], "digest": "0" * 64}, True),
    ({"kind": "cite", "path": "gone.py", "lines": [1, 1], "digest": "0" * 64}, False),
    ({"kind": "assertion", "type": "file_exists", "params": {"file": "src/auth.py"}}, True),
    ({"kind": "assertion", "type": "file_exists", "params": {"file": "gone.py"}}, False),
    # Encrypted with this repository's key: this repository's, file or not.
    ({"kind": "assertion", "type": "file_exists",
      "params": {"file": KEYS.seal_path("gone.py")}}, True)])
def test_what_names_no_repository_is_taken_only_where_it_names_a_file_here(held, here):
    served = {"ref": "r", "etag": "1", "subject": "CTRL-01", **held}
    (marked,) = read_items([{**served, "unplaced": True}], KEYS, "m1", PRIVATE, lambda s: True,
                           lambda: frozenset(FILES))
    assert bool(marked.now) is here and bool(marked.problem) is not here
    (placed,) = read_items([served], KEYS, "m1", PRIVATE, lambda s: True)
    assert placed.now and not placed.problem


def test_the_digest_names_the_list_that_was_read():
    items = read_items(_served(), KEYS, "m1", PRIVATE)
    assert digest(items) == digest(read_items(_served(), KEYS, "m1", PRIVATE))
    # Whole: the server writes much of the list, and could look for two that a
    # short one does not tell apart.
    assert len(digest(items)) == 64
    for field, value in (("description", "elsewhere"), ("label", "CTRL-9"), ("ref", "assertion:b"),
                         ("subject_text", "another"), ("type", "function_exists")):
        changed = _served()
        changed[0][field] = value
        assert digest(items) != digest(read_items(changed, KEYS, "m1", PRIVATE)), field


def test_one_check_that_cannot_be_encrypted_leaves_the_others():
    whole = {**_served()[0], "ref": "assertion:w", "type": "sink_default_deny",
             "params": {"scope": ["."]}}
    empty = {**whole, "ref": "assertion:e", "params": {"scope": [""]}}
    items = read_items([_served()[0], whole, empty], KEYS, "m1", PRIVATE)
    assert [bool(i.now) for i in items] == [True, True, False]
    assert "names no file" in items[2].problem and items[1].shown["params"] == {"scope": ["."]}
