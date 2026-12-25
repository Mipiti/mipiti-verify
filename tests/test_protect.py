"""A request, and what a model already holds, encrypted and approved."""

from __future__ import annotations

import json
import time

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from hypothesis import given, settings
from hypothesis import strategies as st

from mipiti_verify.approvals import Approver, Tie, problem, text_hash, tie_of
from mipiti_verify.code_refs import PathKey, PathKeys, RefError
from mipiti_verify.file_access import digest_lines
from mipiti_verify.protect import (
    Repository,
    changes,
    digest,
    named_files,
    open_references,
    read_items,
    repository_at,
    seal_request,
)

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
        "root": root, "keys": lambda: KEYS, "files": lambda: FILES,
        "approval_key": lambda: PRIVATE, "name": "acme/app", **more}), model_id)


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


SAID = "Read from src/auth.py."


@pytest.mark.parametrize("sent", [
    {"citations": [{"kind": "quote", "source": "description", "text": SAID}]},
    {"items": [{"direction": "code_does_more", "quote": SAID}]},
    {"edits": [{"trace": [{"quote": SAID}]}]},
    {"unexpressed": [{"quote": SAID}]},
    {"claim": {"path": "README.md", "quote": SAID}},
    {"items": [{"path": "README.md", "lines": "1", "quote": SAID}]},
    {"kind": "quote", "text": "ok", "source": "src/auth.py"}])
def test_a_quote_is_a_text_like_any_other(root, sent):
    """The server writes the words that are quoted, so one sent unread would
    send whatever path stands in them."""
    (root / "README.md").write_text("x\n")
    with pytest.raises(RefError, match="names a file"):
        _seal(sent, root)


def test_a_quote_that_names_no_file_is_sent_word_for_word(root):
    sent = {"citations": [{"kind": "quote", "source": "description", "text": "Read at the start."}],
            "items": [{"quote": "checks the password", "claim": {"quote": "a login"}}]}
    assert _seal(sent, root) == sent


@pytest.mark.parametrize("field", ["repo", "repo_url"])
def test_a_repositorys_address_is_sent_as_the_repository_alone(root, field):
    for link in ("https://github.com/acme/app/tree/main/services/unannounced",
                 "https://github.com/acme/app/blob/main/src/auth.py#L3",
                 "https://user:secret@github.com/acme/app?path=src"):
        assert _seal({field: link}, root) == {field: "https://github.com/acme/app"}
    for whole in ("acme/app", "github.com/acme/app", "git@github.com:acme/app.git", ""):
        assert _seal({"components": [{field: whole}]}, root) == {"components": [{field: whole}]}
    # A host laid out another way: what is left still leads to a file.
    with pytest.raises(RefError, match="names a file"):
        _seal({field: "https://git.example.com/acme/app/view/src/auth.py"}, root)


@pytest.mark.parametrize("field", ["id", "model_id", "commit", "commit_sha"])
def test_no_field_is_sent_unread_for_its_name(root, field):
    with pytest.raises(RefError, match="names a file"):
        _seal({"item": {field: "HEAD:src/auth.py"}}, root)


def _assertion(**more):
    return {"model_id": "m1", "evidence_for": FOR, "assertions": [
        {"type": "file_contains", "params": {"file": "src/auth.py", "pattern": "check"},
         "description": "it checks", **more}]}


@pytest.mark.parametrize("more,where", [
    ({"note": "see src/auth.py"}, "note"),
    ({"evidence": {"note": "see src/auth.py"}}, "evidence.note"),
    ({"src/auth.py": True}, "field's own name"),
    ({"params": {"file": "src/auth.py", "pattern": "python src/auth.py --check"}}, "params"),
    ({"params": {"file": "src/auth.py", "pattern": r"src/auth\.py$"}}, "params"),
    ({"params": {"file": "src/auth.py", "pattern": r"^.*\bsrc/auth\.py\b"}}, "params"),
    ({"params": {"file": "src/auth.py", "extra": [{"a": "src/auth.py"}]}}, "params"),
    ({"params": {"file": "src/auth.py", "src/auth.py": 1}}, "params"),
])
def test_no_field_of_an_assertion_carries_a_path(root, more, where):
    with pytest.raises(RefError, match=where):
        _seal(_assertion(**more), root)


def test_an_assertions_other_fields_are_encrypted_as_any_requests_are(root):
    path = KEYS.seal_path("src/auth.py")
    got = _seal(_assertion(evidence={"paths": ["src/auth.py"]}, file_path="src/auth.py"), root)
    a = got["assertions"][0]
    assert a["evidence"] == {"paths": [path]} and a["file_path"] == path
    # A file's own name is one of the names a pattern may hold.
    named = _assertion(params={"file": "src/auth.py", "pattern": r"python auth\.py|README.md"})
    assert _seal(named, root)["assertions"][0]["params"]["pattern"] == \
        r"python auth\.py|README.md"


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
    got = _seal({"checked_locations": [{"file": "src/auth.py", "start_line": 3, "end_line": 9},
                                       {"file": "src/auth.py"}]}, root)
    assert got == {"checked_locations": [{"file": path, "lines": KEYS.seal_lines("3-9")},
                                         {"file": path}]}


@pytest.mark.parametrize("value,why", [
    ({"description": "see src/auth.py:12"}, "names a file"),
    ({"assertions": [{"type": "t", "params": {}, "description": "in `README.md`."}]},
     "names a file"),
    ({"path": "../x"}, "climbs"), ({"path": ".env"}, "secret"),
    ({"path": OTHER.seal_path("a")}, "does not open"),
    ({"cites": [{"path": "src/auth.py", "lines": "9"}]}, "line"),
    ({"checked_locations": [{"file": "a", "snippet": "x = 1"}]}, "no code"),
])
def test_what_cannot_be_sent_is_refused_with_the_reason(root, value, why):
    with pytest.raises(RefError, match=why):
        _seal(value, root)


def test_a_word_is_a_file_only_where_the_repository_holds_it():
    assert named_files("Edit ./src/auth.py:3-9, then (README.md).", FILES) == \
        ["src/auth.py", "README.md"]
    assert named_files("Makefile and e.g. src/other.py or auth", FILES) == []
    # A link into the repository names the file; one elsewhere does not.
    inside = "https://github.com/Acme/app/blob/main/src/auth.py#L3"
    assert named_files(f"See {inside}.", FILES, "acme/app") == [inside]
    assert named_files("https://github.com/other/x/blob/main/src/auth.py", FILES,
                       "acme/app") == []
    assert named_files("https://github.com/acme/app/issues/3", FILES, "acme/app") == []


def test_a_file_is_named_however_its_path_is_written():
    files = {"services/pay/src/Auth.py", "docs/My Notes.md"}
    for said in ("services/pay/src/Auth.py", "SERVICES/pay/src/auth.py", "src/Auth.py",
                 r"src\Auth.py", "src/Auth.py::login", "src/Auth.py#L3", "--file=src/Auth.py",
                 "a|src/Auth.py", "./src/Auth.py:3-9", "src/Auth.py:12:5", "src/Auth.py:login",
                 "HEAD:services/pay/src/Auth.py", "/home/me/app/services/pay/src/Auth.py:7",
                 "file:///home/me/app/services/pay/src/Auth.py", "a/services/pay/src/Auth.py",
                 r"C:\app\services\pay\src\Auth.py"):
        assert named_files(f"see {said} there", files), said
    # What is not told from other words: a name alone, and one with a space.
    for said in ("Auth.py", "docs/My Notes.md", "ay/src/Auth.py", "pay/src", "src/Auth",
                 "https://example.com/services/pay/src/Auth.py", "/other/src/Auth.py"):
        assert named_files(f"see {said} there", files) == [], said


TREE = ["src/billing/auth.py", "app/services/billing.py", "README.md", ".github/workflows/ci.yml",
        "app/[id]/page.tsx", "app/(admin)/x#y/page.tsx", "package.json"]


@pytest.mark.parametrize("said", [
    "**src/billing/auth.py**", "*src/billing/auth.py*", "_src/billing/auth.py_",
    "@src/billing/auth.py", "src/billing/auth.py\u2026", "a\u2192src/billing/auth.py\u2192b",
    "src/billing/auth.py\u2014the check", "\u201csrc/billing/auth.py\u201d",
    "\u2018src/billing/auth.py\u2019s", "src//billing/auth.py", "src/./billing/auth.py",
    "src/billing/auth.py%23L3", "src%2Fbilling%2Fauth.py", "src/billing/auth.py/",
    "src/billing/auth.py+x", "src/billing/auth.py@abc", "../billing/auth.py",
    "(../billing/auth.py)", "app/[id]/page.tsx", "(app/(admin)/x#y/page.tsx)", "**README.md**",
    "_README.md_", "README.md\u2019s", "\u5728src/billing/auth.py\u4e2d",
    "vscode://file/home/me/src/billing/auth.py:3", "src/billing/\u200bauth.py",
    "https://github.com/acme/app/blob/main/README.md**",
    "https://github.com/acme/app/blob/main/src%2Fbilling/auth.py", "src/billing/auth.py.bak",
    "x=src\\billing\\auth.py;", "`billing/auth.py`", ".github/workflows/ci.yml,",
    "./README.md", ".\\README.md", "././README.md", "`./README.md`", "[it](./README.md)",
    "main:./README.md", "../README.md", "github.com/acme/app/blob/main/README.md#L4",
    "www.github.com/Acme/app/blob/main/src%2Fbilling/auth.py"])
def test_what_stands_around_a_path_does_not_hide_it(said):
    assert named_files(f"see {said} there", TREE, "acme/app"), said


@pytest.mark.parametrize("said", [
    "docs-README.md", "README.md.bak", "auth.py", "x/billing/auth.py", "/billing/auth.py",
    "https://github.com/o/x/blob/main/src/billing/auth.py", "src/billing", "and/or",
    "my_src/billings/auth.py", "read/write.", "@/components/Other.tsx", "billing/auth.pyc",
    "https://github.com/acme/app/issues/3", "github.com/acme/app/issues/3", "/README.md",
    "docs/README.md", "docs/./README.md", "github.com/o/x/blob/main/README.md"])
def test_what_is_no_file_of_the_repository_is_not_taken_for_one(said):
    assert named_files(f"see {said} there", TREE, "acme/app") == [], said


#: What may stand beside a path in a sentence: whatever shows, is no letter or
#: digit a name would go on with, and separates no directories.
BESIDE = st.text(st.characters(exclude_categories=("L", "N", "M", "C", "Z"),
                               exclude_characters="/\\%:"), max_size=4)
STEP = st.from_regex(r"[a-z0-9_@(\[][a-z0-9_.()\[\]$#@+-]{0,8}[a-z0-9\])]", fullmatch=True)


@settings(max_examples=400, deadline=None)
@given(st.lists(STEP, min_size=2, max_size=4), BESIDE, st.sampled_from(["", "./", "../"]), BESIDE)
def test_no_path_leaves_whatever_its_name_and_whatever_surrounds_it(parts, before, lead, after):
    path = "/".join(parts)
    assert named_files(f"it is {before}{lead}{path}{after} that decides", [path])


#: Beside a file at the root, a dash, a dot or an underscore may be another name's.
APART = st.text(st.characters(exclude_categories=("L", "N", "M", "C", "Z"),
                              exclude_characters="/\\%:.-_@~"), max_size=4)


@settings(max_examples=400, deadline=None)
@given(st.from_regex(r"[a-z0-9]{1,6}\.[a-z0-9]{1,4}", fullmatch=True), APART,
       st.sampled_from(["", "./", ".\\", "../", "././"]), APART)
def test_no_file_at_the_root_leaves_however_it_is_written(name, before, lead, after):
    assert named_files(f"it is {before}{lead}{name}{after} that decides", [name])


def test_a_long_text_is_read_in_a_moment():
    began = time.monotonic()
    named_files("./" * 20000 + "a.b-" * 20000, TREE)
    assert time.monotonic() - began < 10


def test_the_files_are_the_disks_where_git_cannot_list_them(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "auth.py").write_text("a = 1\n")
    at = repository_at(tmp_path, _never)
    # No repository: its disk is not walked.
    assert at.files() == frozenset()
    (tmp_path / ".mipiti").mkdir()
    held = repository_at(tmp_path / "src", _never)
    assert held.files() == frozenset()
    here = repository_at(tmp_path, _never)
    assert here.files() == {"src/auth.py"}
    with pytest.raises(RefError, match="names a file"):
        seal_request({"description": "see src/auth.py"}, here)
    # A working copy git does not answer for.
    (tmp_path / ".hg").mkdir()
    with pytest.raises(RefError, match="names a file"):
        seal_request({"description": "see src/auth.py"}, repository_at(tmp_path / "src", _never))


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
