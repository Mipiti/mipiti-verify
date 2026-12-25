"""The check of what a model has not seen (docs: the platform's code-seen
spec): the chunker, the units, the key, and the check on real git history.

Every kind of change the spec names is made on a real repository and must be
reported unseen until it is marked; a baseline holding it reads it seen; a
run without a key sends no path and no token; and the report is the same
whatever ref the run is on.
"""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest

from mipiti_verify import machine_keys
from mipiti_verify import seen as S
from mipiti_verify import seen_check as C
from mipiti_verify import seen_locations as L
from mipiti_verify.code_refs import PathKey, PathKeys

SECRET = "k" * 40


def git(root: Path, *args: str) -> str:
    env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com",
           "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.com",
           "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
    return subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True,
                          text=True, env=env).stdout.strip()


def body_lines(tag: str, n: int) -> list[str]:
    return [f"{tag} line {i} value {i * 7919 % 1013}" for i in range(n)]


def write(root: Path, rel: str, lines: list[str]) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + "\n")


def commit(root: Path, msg: str = "c") -> str:
    git(root, "add", "-A")
    git(root, "commit", "-q", "-m", msg)
    return git(root, "rev-parse", "HEAD")


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    root = tmp_path / "r"
    root.mkdir()
    git(root, "init", "-q", "-b", "main")
    git(root, "remote", "add", "origin", "https://github.com/Acme/Shop.git")
    write(root, "src/a.py", body_lines("a", 300))
    write(root, "src/b.py", body_lines("b", 120))
    write(root, "docs/x.md", body_lines("x", 40))
    commit(root, "base")
    return root


def state(base: str, comps=None, protected=(), base_scope=("*",), others=()) -> dict:
    return {"components": comps or [{"id": "C1", "repo_url": "github.com/acme/shop",
                                     "path": "src"}],
            "other_components": list(others),
            "baselines": [{"commit": base, "repo": "github.com/acme/shop",
                           "components": list(base_scope)}],
            "protected_paths": list(protected)}


def run(root: Path, base: str, marks=None, key=SECRET, **kw) -> C.Result:
    k = S.load_key(key) if key else None
    held = marks or {}
    return C.check(root, state(base, **kw), k, env={},
                   marks_for=lambda toks: {t: held[t] for t in toks if t in held})


def mark_all(result: C.Result) -> dict[str, list[str]]:
    key = S.load_key(SECRET)
    out: dict[str, list[str]] = {}
    for item in result.items:
        out.setdefault(key.path_token(item.path), []).append(key.unit_token(item.path, item.unit))
    return out


# --- the chunker -------------------------------------------------------------------


def test_chunks_are_content_defined_and_bounded():
    lines = [b"%d" % (i * 31 % 977) for i in range(5000)]
    cut = S.chunks(lines)
    assert all(S.MIN_LINES <= c.end - c.start + 1 <= S.MAX_LINES for c in cut[:-1])
    assert cut[0].start == 1 and cut[-1].end == 5000
    # An insertion near the start leaves the later chunks' digests as they were.
    edited = lines[:20] + [b"inserted"] + lines[20:]
    later = {c.digest for c in cut[5:]}
    assert later <= {c.digest for c in S.chunks(edited)}


def test_identical_lines_are_cut_at_the_maximum():
    cut = S.chunks([b"same"] * 1000)
    assert [c.end - c.start + 1 for c in cut] == [256, 256, 256, 232]


def test_only_line_endings_are_normalised():
    assert S.file_units(b"a\r\nb\r\n") == S.file_units(b"a\nb\n")
    assert S.file_units(b"a\n  b\n") != S.file_units(b"a\nb\n")


def test_a_duplicated_pair_raises_its_occurrence_index():
    lines = [b"q"] * 600  # chunks 256, 256, 88: the pair (256, 256) once
    units = S.text_units(S.chunks(lines))
    doubled = S.text_units(S.chunks(lines + lines[:256]))
    assert {(u.prev, u.cur, u.k) for u in doubled} - {(u.prev, u.cur, u.k) for u in units}


def test_tokens_depend_on_key_path_and_unit():
    k1, k2 = S.load_key(SECRET), S.load_key("z" * 40)
    u = S.file_units(b"x\n")[0]
    assert k1.unit_token("a", u) != k2.unit_token("a", u)
    assert k1.unit_token("a", u) != k1.unit_token("b", u)
    assert k1.fingerprint != k2.fingerprint


def test_a_short_secret_is_refused():
    with pytest.raises(ValueError):
        S.load_key("short")


def test_no_key_configured_is_none(monkeypatch):
    monkeypatch.delenv("MIPITI_SEEN_KEY", raising=False)
    assert S.load_key(None) is None


def test_aws_key_service_derives_the_key_with_one_mac():
    calls = []

    class Kms:
        def generate_mac(self, **kw):
            calls.append(kw)
            return {"Mac": b"m" * 32}

    a = S.SeenKey(S._from_aws("arn:aws:kms:us-east-1:1:key/k", Kms()))
    b = S.SeenKey(S._from_aws("arn:aws:kms:us-east-1:1:key/k", Kms()))
    assert len(calls) == 2 and calls[0]["Message"] == S.KEY_LABEL
    assert a.fingerprint == b.fingerprint


# --- the check on git history -----------------------------------------------------


def test_nothing_changed_is_nothing_unseen(repo):
    base = git(repo, "rev-parse", "HEAD")
    assert run(repo, base).items == []


@pytest.mark.parametrize("change,kind", [
    ("insert", "added"), ("delete", "joined"), ("reorder", None), ("copy", "added"),
    ("delete_file", "deleted_path"), ("chmod", "mode"), ("duplicate", None)])
def test_every_kind_of_change_is_unseen_until_marked(repo, change, kind):
    base = git(repo, "rev-parse", "HEAD")
    a = (repo / "src/a.py").read_text().splitlines()
    if change == "insert":
        write(repo, "src/a.py", a[:150] + ["new behaviour"] + a[150:])
    elif change == "delete":
        write(repo, "src/a.py", a[:100] + a[140:])
    elif change == "reorder":
        write(repo, "src/a.py", a[150:] + a[:150])
    elif change == "copy":
        write(repo, "src/c.py", a[:60])
    elif change == "delete_file":
        (repo / "src/b.py").unlink()
    elif change == "chmod":
        (repo / "src/b.py").chmod(0o755)
    elif change == "duplicate":
        write(repo, "src/a.py", a + a)
    commit(repo)
    first = run(repo, base)
    assert first.items, change
    if kind:
        assert kind in {i.kind for i in first.items}
    assert run(repo, base, marks=mark_all(first)).items == []


def test_a_repeat_that_makes_no_new_pair_is_unseen_by_its_index(repo):
    # 600 identical lines cut 256, 256, 88; 856 cut 256, 256, 256, 88: the
    # one new unit is the pair (256, 256) a second time.
    write(repo, "src/q.py", ["same"] * 600)
    base = commit(repo)
    write(repo, "src/q.py", ["same"] * 856)
    commit(repo)
    result = run(repo, base)
    assert [(i.path, i.unit.k, i.kind) for i in result.items] == [("src/q.py", 2, "duplicated")]


def test_a_marked_unit_under_another_path_is_not_seen(repo):
    base = git(repo, "rev-parse", "HEAD")
    write(repo, "src/c.py", (repo / "src/b.py").read_text().splitlines())
    commit(repo)
    result = run(repo, base)
    assert {i.path for i in result.items} == {"src/c.py"}


def test_outside_every_component_is_counted_not_listed(repo):
    base = git(repo, "rev-parse", "HEAD")
    write(repo, "docs/x.md", ["changed"])
    commit(repo)
    result = run(repo, base)
    assert result.items == [] and result.outside == 1 and result.in_no_model == 1
    body = C.report_body(result, S.load_key(SECRET), ref="main")
    assert body["outside_files"] == 1 and body["in_no_model"] == 1
    assert "docs" not in json.dumps(body)


def test_a_file_another_model_holds_is_outside_this_one_and_in_a_model(repo):
    base = git(repo, "rev-parse", "HEAD")
    write(repo, "docs/x.md", ["changed"])
    write(repo, "ops/y.sh", ["new"])
    commit(repo)
    result = run(repo, base, others=[{"id": "D", "repo_url": "https://github.com/Acme/Shop",
                                      "path": "docs"},
                                     {"id": "E", "repo_url": "github.com/acme/other",
                                      "path": ""}])
    assert result.outside == 2 and result.in_no_model == 1


def test_no_component_names_the_repo_so_the_whole_repo_is_in_scope(repo):
    base = git(repo, "rev-parse", "HEAD")
    write(repo, "docs/x.md", ["changed"])
    commit(repo)
    result = run(repo, base, comps=[{"id": "O", "repo_url": "github.com/other/x", "path": ""}])
    assert result.whole_repo and {i.path for i in result.items} == {"docs/x.md"}


def test_the_exclusion_file_counts_only_once_its_own_change_is_seen(repo):
    base = git(repo, "rev-parse", "HEAD")
    write(repo, ".mipiti/seen-exclude", ["src/gen/"])
    write(repo, "src/gen/out.py", ["generated"])
    commit(repo)
    comps = [{"id": "C1", "repo_url": "github.com/acme/shop", "path": ""}]
    first = run(repo, base, comps=comps)
    assert {i.path for i in first.items} == {".mipiti/seen-exclude", "src/gen/out.py"}
    key = S.load_key(SECRET)
    exc = [i for i in first.items if i.path == ".mipiti/seen-exclude"]
    marks = {key.path_token(i.path): [key.unit_token(i.path, i.unit) for i in exc] for i in exc}
    second = run(repo, base, marks=marks, comps=comps)
    assert second.items == []


def test_code_excluded_at_the_baseline_is_not_seen_through_it(repo):
    write(repo, ".mipiti/seen-exclude", ["src/b.py"])
    base = commit(repo)
    # Un-excluding src/b.py, unchanged since the baseline: the baseline
    # never answered for it.
    (repo / ".mipiti/seen-exclude").unlink()
    commit(repo)
    paths = {i.path for i in run(repo, base).items}
    assert "src/b.py" in paths


def test_a_component_outside_the_baselines_scope_is_examined_whole(repo):
    base = git(repo, "rev-parse", "HEAD")
    comps = [{"id": "C1", "repo_url": "github.com/acme/shop", "path": "src"},
             {"id": "C2", "repo_url": "github.com/acme/shop", "path": "docs"}]
    # Nothing changed, but the baseline was taken with only C1 in scope.
    result = run(repo, base, comps=comps, base_scope=("C1",))
    assert {i.path for i in result.items} == {"docs/x.md"}
    assert run(repo, base, comps=comps, base_scope=("C1", "C2")).items == []


def test_a_baseline_naming_no_scope_answers_for_nothing(repo):
    base = git(repo, "rev-parse", "HEAD")
    result = run(repo, base, base_scope=())
    assert {i.path for i in result.items} == {"src/a.py", "src/b.py"}


def test_attributes_changed_alongside_code_hide_nothing_until_seen(repo):
    """A change cannot mark its own code generated: git's attributes, like the
    exclusion file, exclude nothing until their own change is seen, wherever
    the attributes file stands."""
    base = git(repo, "rev-parse", "HEAD")
    (repo / ".gitattributes").write_text("src/new.py linguist-generated\n")
    write(repo, "src/new.py", ["code nobody reviewed"])
    commit(repo)
    first = run(repo, base)
    assert {i.path for i in first.items} == {".gitattributes", "src/new.py"}
    assert {i.component for i in first.items if i.path == ".gitattributes"} == {""}
    key = S.load_key(SECRET)
    attrs = [i for i in first.items if i.path == ".gitattributes"]
    marks = {key.path_token(".gitattributes"): [key.unit_token(i.path, i.unit) for i in attrs]}
    assert run(repo, base, marks=marks).items == []


def test_an_excluded_path_a_model_points_at_is_a_conflict(repo):
    (repo / ".gitattributes").write_text("src/b.py linguist-generated\n")
    base = commit(repo)
    write(repo, "src/b.py", ["regenerated"])
    commit(repo)
    result = run(repo, base, protected=["src/b.py"])
    assert result.conflicts == ["src/b.py"]
    # A directory an assertion's scope names protects what is under it.
    assert run(repo, base, protected=["src"]).conflicts == ["src/b.py"]
    assert run(repo, base, protected=["sr"]).conflicts == []


def test_a_component_that_is_one_file_cannot_be_excluded(repo):
    (repo / ".gitattributes").write_text("src/b.py linguist-generated\n")
    base = commit(repo)
    write(repo, "src/b.py", ["regenerated"])
    commit(repo)
    one_file = [{"id": "C1", "repo_url": "github.com/acme/shop", "path": "src/b.py"}]
    assert run(repo, base, comps=one_file).conflicts == ["src/b.py"]
    # A component's directory does not stop an exclusion inside it.
    assert run(repo, base).conflicts == []


def test_a_secret_bearing_file_is_never_read_and_reads_refused(repo):
    base = git(repo, "rev-parse", "HEAD")
    write(repo, "src/.env", ["TOKEN=1"])
    commit(repo)
    result = run(repo, base)
    assert [(i.path, i.kind) for i in result.items] == [("src/.env", "refused")]
    assert run(repo, base, marks=mark_all(result)).items == []


def test_a_branch_squash_merged_reads_clean_with_the_branch_marks(repo):
    base = git(repo, "rev-parse", "HEAD")
    git(repo, "checkout", "-q", "-b", "feat")
    a = (repo / "src/a.py").read_text().splitlines()
    write(repo, "src/a.py", a[:150] + ["feature"] + a[150:])
    commit(repo, "feat")
    marks = mark_all(run(repo, base))
    git(repo, "checkout", "-q", "main")
    git(repo, "merge", "-q", "--squash", "feat")
    commit(repo, "squash")
    assert run(repo, base, marks=marks).items == []


def test_maximal_ancestor_baselines_only(repo):
    b0 = git(repo, "rev-parse", "HEAD")
    write(repo, "src/b.py", ["one"])
    b1 = commit(repo)
    git(repo, "checkout", "-q", "-b", "side", b0)
    write(repo, "src/z.py", ["side"])
    side = commit(repo)
    git(repo, "checkout", "-q", "main")
    assert C.maximal_ancestors(repo, [b0, b1, side], b1) == [b1]


def test_no_baseline_ancestor_reports_it(repo):
    git(repo, "checkout", "-q", "--orphan", "other")
    write(repo, "src/q.py", ["q"])
    commit(repo)
    result = run(repo, "0" * 40)
    assert result.no_baseline and result.items == []


def test_a_keyless_report_carries_no_path_and_no_token(repo):
    base = git(repo, "rev-parse", "HEAD")
    write(repo, "src/secret_name_here.py", ["x"])
    commit(repo)
    result = run(repo, base, key=None)
    body = C.report_body(result, None, ref="main")
    text = json.dumps(body)
    assert "secret_name_here" not in text and "unseen" not in body
    assert body["changed_files"] == {"C1": 1} and body["keyed"] is False


@pytest.mark.parametrize("key", [SECRET, None])
def test_a_report_names_the_scope_it_was_served(repo, key):
    """So a component moved while the run was under way is not taken as read."""
    held = S.load_key(key) if key else None
    served = state(git(repo, "rev-parse", "HEAD"))
    for scope, want in (({"scope_id": "s1"}, "s1"), ({}, None)):
        result = C.check(repo, {**served, **scope}, held, env={}, marks_for=lambda t: {})
        assert C.report_body(result, held, ref="main").get("scope_id") == want


def test_a_keyed_report_carries_no_path(repo):
    base = git(repo, "rev-parse", "HEAD")
    write(repo, "src/secret_name_here.py", ["x"])
    commit(repo)
    key = S.load_key(SECRET)
    body = C.report_body(run(repo, base), key, ref="main")
    assert "secret_name_here" not in json.dumps(body)
    assert body["unseen"]["C1"][0]["path_token"] == key.path_token("src/secret_name_here.py")


def test_the_report_is_the_same_whatever_the_ref(repo):
    base = git(repo, "rev-parse", "HEAD")
    write(repo, "src/n.py", ["n"])
    commit(repo)
    key = S.load_key(SECRET)
    a = C.report_body(run(repo, base), key, ref="main")
    b = C.report_body(run(repo, base), key, ref="feature/x")
    a.pop("ref"), b.pop("ref")
    assert a == b


def test_only_the_commit_is_compared_never_the_working_tree(repo):
    """CI names units at a commit; what is not committed is not reported."""
    base = git(repo, "rev-parse", "HEAD")
    write(repo, "src/w.py", ["uncommitted"])
    git(repo, "add", "src/w.py")
    write(repo, "src/untracked.py", ["not added"])
    assert run(repo, base).items == []
    commit(repo)
    assert {i.path for i in run(repo, base).items} == {"src/w.py", "src/untracked.py"}


# --- the locations, sealed to the agents the repository lists ---------------------


def _agent(name: str = "alice-laptop"):
    from cryptography.hazmat.primitives.asymmetric import mlkem

    private = mlkem.MLKEM1024PrivateKey.generate()
    return private, L.roster_line(name, private.public_key().public_bytes_raw())


def _aad(body: dict, model_id: str = "", order=None) -> bytes:
    return L.associated_data(model_id=model_id, repo=body["repo"], ref=body["ref"],
                             commit=body["commit"], chunker_version=body["chunker_version"],
                             key_fingerprint=body["key_fingerprint"],
                             unit_tokens=L.unit_order(body["unseen"]) if order is None else order)


def _opened(body: dict, private, model_id: str = "m") -> dict:
    order = L.unit_order(body["unseen"])
    return dict(zip(order, L.open_sealed(body["locations"], private, _aad(body, model_id),
                                         len(order))))


def _listed_change(repo: Path, roster: list[str]) -> tuple[str, dict]:
    base = git(repo, "rev-parse", "HEAD")
    write(repo, L.AGENTS_FILE, roster)
    write(repo, "src/secret_name_here.py", body_lines("s", 30))
    commit(repo)
    key = S.load_key(SECRET)
    return base, C.report_body(run(repo, base), key, ref="refs/heads/main", model_id="m")


def test_a_listed_agent_opens_each_units_file_and_lines(repo):
    alice, line = _agent()
    base, body = _listed_change(repo, [line])
    where = _opened(body, alice)
    key = S.load_key(SECRET)
    expected = {key.unit_token(i.path, i.unit): (i.path, i.unit.lines)
                for i in run(repo, base).items}
    assert where == expected and where


def test_the_report_carries_no_path_and_no_line_range_in_the_clear(repo):
    _, line = _agent()
    _, body = _listed_change(repo, [line])
    assert "secret_name_here" not in json.dumps(body)
    assert all(set(u) == {"path_token", "unit_token", "kind"}
               for units in body["unseen"].values() for u in units)


def test_an_agent_not_listed_cannot_open_the_locations(repo):
    _, line = _agent()
    mallory, _ = _agent("mallory")
    _, body = _listed_change(repo, [line])
    with pytest.raises(L.LocationsError, match="not among the report's recipients"):
        _opened(body, mallory)


def test_the_agents_are_read_from_the_commit_never_from_the_platform(repo):
    alice, line = _agent()
    platform, platform_line = _agent("platform")
    base = git(repo, "rev-parse", "HEAD")
    write(repo, L.AGENTS_FILE, [line])
    write(repo, "src/n.py", ["n"])
    commit(repo)
    served = {**state(base), "agents": [platform_line], "seen_agents": [platform_line]}
    result = C.check(repo, served, S.load_key(SECRET), env={}, marks_for=lambda t: {})
    body = C.report_body(result, S.load_key(SECRET), ref="main", model_id="m")
    ids = {r["key_id"] for r in body["locations"]["recipients"]}
    assert ids == {L.parse_roster(line)[0].key_id}
    # An uncommitted roster line is not read either.
    write(repo, L.AGENTS_FILE, [line, platform_line])
    result = C.check(repo, served, S.load_key(SECRET), env={}, marks_for=lambda t: {})
    assert [a.key_id for a in result.agents] == [L.parse_roster(line)[0].key_id]


def test_an_agent_removed_from_the_roster_cannot_open_the_next_report(repo):
    alice, a_line = _agent()
    bob, b_line = _agent("bob")
    base, _ = _listed_change(repo, [a_line, b_line])
    write(repo, L.AGENTS_FILE, [a_line])
    write(repo, "src/later.py", ["later"])
    commit(repo)
    body = C.report_body(run(repo, base), S.load_key(SECRET), ref="main", model_id="m")
    assert _opened(body, alice)
    with pytest.raises(L.LocationsError):
        _opened(body, bob)


def test_locations_moved_to_another_report_or_reordered_do_not_open(repo):
    alice, line = _agent()
    _, body = _listed_change(repo, [line])
    order = L.unit_order(body["unseen"])
    assert len(order) > 1

    def opens(aad):
        return L.open_sealed(body["locations"], alice, aad, len(order))
    for field, value in (("commit", "0" * 40), ("repo", "github.com/acme/other"),
                         ("ref", "refs/heads/x"), ("key_fingerprint", "f" * 32),
                         ("chunker_version", 99)):
        with pytest.raises(L.LocationsError, match="do not open"):
            opens(_aad({**body, field: value}, "m"))
    with pytest.raises(L.LocationsError, match="do not open"):
        opens(_aad(body, "another-model"))
    # Units listed in another order would take each other's locations.
    with pytest.raises(L.LocationsError, match="do not open"):
        opens(_aad(body, "m", order=order[::-1]))


def test_the_locations_open_whatever_order_a_store_returns_the_components_in(repo):
    alice, line = _agent()
    base = git(repo, "rev-parse", "HEAD")
    write(repo, L.AGENTS_FILE, [line])
    write(repo, "src/n.py", ["n"])
    write(repo, "docs/new.md", ["d"])
    commit(repo)
    comps = [{"id": "Z", "repo_url": "github.com/acme/shop", "path": "docs"},
             {"id": "A", "repo_url": "github.com/acme/shop", "path": "src"}]
    result = C.check(repo, state(base, comps=comps), S.load_key(SECRET), env={},
                     marks_for=lambda t: {})
    body = C.report_body(result, S.load_key(SECRET), ref="main", model_id="m")
    assert list(body["unseen"]) == ["Z", "A"]
    for unseen in (dict(reversed(list(body["unseen"].items()))),
                   json.loads(json.dumps(body["unseen"], sort_keys=True))):
        where = _opened({**body, "unseen": unseen}, alice)
        assert {p for p, _ in where.values()} == {"docs/new.md", "src/n.py"}


def test_no_agent_listed_sends_no_locations(repo):
    base = git(repo, "rev-parse", "HEAD")
    write(repo, "src/n.py", ["n"])
    commit(repo)
    body = C.report_body(run(repo, base), S.load_key(SECRET), ref="main")
    assert body["locations"] is None and body["unseen"]["C1"]


def test_the_ciphertexts_size_depends_on_the_counts_not_the_names():
    from cryptography.hazmat.primitives.asymmetric import mlkem

    import base64

    agent = L.Agent("a", mlkem.MLKEM1024PrivateKey.generate().public_key().public_bytes_raw())

    def size(entries):
        return len(base64.b64decode(L.seal(entries, [agent], b"x")["ciphertext"])) - 16
    assert size([("a.py", "1-9")]) == size([("src/" + "n" * 150 + ".py", "1000-1255")]) \
        == 256 + 16
    assert size([("a.py", "1"), ("a.py", "2")]) == 256 + 2 * 16
    assert size([("a.py", "1"), ("b.py", "2")]) == 2 * 256 + 2 * 16
    # A path past its slot: the next power of two above what is needed.
    assert size([("d/" * 200 + "f.py", "1")]) == 1024


def test_a_path_longer_than_its_slot_still_opens():
    from cryptography.hazmat.primitives.asymmetric import mlkem

    private = mlkem.MLKEM1024PrivateKey.generate()
    agent = L.Agent("a", private.public_key().public_bytes_raw())
    long_path = "d/" * 400 + "f.py"
    entries = [(long_path, "1-3"), ("b.py", "0"), (long_path, "7")]
    sealed = L.seal(entries, [agent], b"x")
    assert L.open_sealed(sealed, private, b"x", 3) == entries


def test_units_past_what_one_reports_locations_hold_are_counted_not_listed():
    long_paths = [f"{i:04d}/" + "p" * 600 for i in range(900)]
    result = C.Result(commit="c" * 40, repo="github.com/acme/shop", baselines=[],
                      whole_repo=False, agents=[L.parse_roster(_agent()[1])[0]])
    result.items = [C.Item("C1", p, S.file_units(b"x\n")[0], "added") for p in long_paths]
    body = C.report_body(result, S.load_key(SECRET), ref="main", model_id="m")
    listed = len(body["unseen"]["C1"])
    import base64
    assert 0 < listed < 900 and body["unseen_over_caps"] == 900 - listed
    assert len(base64.b64decode(body["locations"]["ciphertext"])) - 16 <= L.MAX_PLAINTEXT


def test_a_roster_line_that_is_not_one_is_refused():
    _, line = _agent()
    assert len(L.parse_roster(f"# agents\n{line}  # alice\n\n{line}\n")) == 1
    for bad in ("alice", "alice rsa:AAAA", "alice mlkem1024:not-base64!",
                "alice mlkem1024:QUFBQQ==", f"{line} extra"):
        with pytest.raises(L.LocationsError):
            L.parse_roster(bad)


def test_more_agents_than_the_platform_takes_are_refused():
    lines = [_agent(f"a{i}")[1] for i in range(L.MAX_RECIPIENTS + 1)]
    with pytest.raises(L.LocationsError, match="at most"):
        L.parse_roster("\n".join(lines))


# --- an agent's own key -----------------------------------------------------------


@pytest.fixture
def no_keychain(monkeypatch):
    monkeypatch.setattr(machine_keys, "_keyring", lambda: None)


def test_a_new_agent_key_is_kept_owner_only_outside_the_repository(tmp_path, no_keychain):
    env = {"XDG_CONFIG_HOME": str(tmp_path / "cfg")}
    line, where = L.agent_line("alice-laptop", env)
    assert where == str(tmp_path / "cfg" / "mipiti" / "seen-agent.key")
    assert os.stat(where).st_mode & 0o777 == 0o600
    private = L.load_agent_key(env)
    assert L.parse_roster(line)[0].public == private.public_key().public_bytes_raw()
    assert "alice-laptop mlkem1024:" in line and open(where).read().strip() not in line
    # Asked again, the same key: one is never replaced.
    assert L.agent_line("alice-laptop", env) == (line, "")


def test_a_key_file_others_can_read_is_refused(tmp_path, no_keychain):
    env = {"XDG_CONFIG_HOME": str(tmp_path / "cfg")}
    _, where = L.agent_line("a", env)
    os.chmod(where, 0o644)
    with pytest.raises(L.LocationsError, match="other users"):
        L.load_agent_key(env)


def test_a_key_file_inside_a_working_tree_is_refused(repo, no_keychain):
    env = {"XDG_CONFIG_HOME": str(repo / "cfg")}
    with pytest.raises(L.LocationsError, match="working tree"):
        L.agent_line("a", env)
    path = repo / "cfg" / "mipiti" / "seen-agent.key"
    path.parent.mkdir(parents=True)
    path.write_text("x")
    path.chmod(0o600)
    with pytest.raises(L.LocationsError, match="working tree"):
        L.load_agent_key(env)


def test_the_keychain_is_used_where_there_is_one(tmp_path, monkeypatch):
    held: dict = {}

    class Keychain:
        def get_password(self, service, account):
            return held.get((service, account))

        def set_password(self, service, account, value):
            held[(service, account)] = value

    monkeypatch.setattr(machine_keys, "_keyring", lambda: Keychain())
    env = {"XDG_CONFIG_HOME": str(tmp_path / "cfg")}
    line, where = L.agent_line("a", env)
    assert where == "the keychain" and not (tmp_path / "cfg").exists()
    assert L.parse_roster(line)[0].public == \
        L.load_agent_key(env).public_key().public_bytes_raw()
    assert L.agent_line("a", env) == (line, "")


def test_the_environment_key_is_read_first(tmp_path, no_keychain):
    import base64

    private, line = _agent()
    env = {"MIPITI_MACHINE_KEY": base64.b64encode(private.private_bytes_raw()).decode(),
           "XDG_CONFIG_HOME": str(tmp_path / "none")}
    assert L.load_agent_key(env).public_key().public_bytes_raw() == \
        L.parse_roster(line)[0].public


def test_no_agent_key_says_how_to_make_one(tmp_path, no_keychain):
    with pytest.raises(L.LocationsError, match="mipiti-verify init"):
        L.load_agent_key({"XDG_CONFIG_HOME": str(tmp_path / "none")})


#: The key the fixtures' repositories hold (``conftest.py``).
KEYS = PathKeys((PathKey(bytes(range(64))),))


def _served(s: dict) -> dict:
    """A read as the platform holds it: every path encrypted."""
    def sealed(comps):
        return [{**c, "path": KEYS.seal_path(c["path"])} for c in comps]
    return {**s, "components": sealed(s["components"]),
            "other_components": sealed(s["other_components"]),
            "protected_paths": [KEYS.seal_path(p) for p in s["protected_paths"]]}


def test_a_read_opens_with_this_repositorys_keys(repo):
    here, repo_id = "github.com/acme/shop", "github.com/acme/shop"
    foreign = PathKeys((PathKey(b"x" * 64),))
    s = _served(state("b", others=[{"id": "O", "repo_url": here, "path": "docs"}],
                      protected=["src/a.py"]))
    s["protected_paths"] += [
        KEYS.seal_path("src/**/*.py", "glob"), foreign.seal_path("elsewhere"),
        KEYS.seal_cite({"path": "src/b.py", "lines": "1-2", "digest": "0" * 64})]
    s["other_components"].append({"id": "P", "repo_url": here, "path": foreign.seal_path("x")})
    s["components"].append({"id": "E", "repo_url": "github.com/acme/else",
                            "path": foreign.seal_path("x")})
    got = C.opened_state(s, repo, repo_id)
    assert [c["path"] for c in got["components"]] == ["src", s["components"][1]["path"]]
    assert [c["id"] for c in got["other_components"]] == ["O"]
    assert got["protected_paths"] == ["src/a.py", "src/b.py"]
    for path in ("src", foreign.seal_path("src")):
        s["components"][0]["path"] = path
        with pytest.raises(C.SeenError, match="component C1"):
            C.opened_state(s, repo, repo_id)


def test_a_baseline_covers_a_component_written_again_only_where_it_is_the_same_place(repo):
    """The server serves the path a baseline was taken in beside the one the
    component has now; whether both are one place is read here."""
    from mipiti_verify.code_refs import normalise

    old = PathKeys((PathKey(b"k" * 64),))
    keys = PathKeys((PathKey(b"n" * 64), *old.keys))
    repo_id = "github.com/acme/shop"
    cases = {"clear": ("src", True), "earlier key": (old.seal_path("src"), True),
             "now": (keys.seal_path("src"), True), "elsewhere": (old.seal_path("web"), False),
             "elsewhere, clear": ("web", False), "nothing": ("", False), "garbled": (7, False),
             "lost key": (PathKeys((PathKey(b"x" * 64),)).seal_path("src"), False)}
    (repo / ".mipiti").mkdir(exist_ok=True)
    s = state("a" * 40, base_scope=())
    s["components"][0]["path"] = keys.seal_path("src")
    with pytest.MonkeyPatch.context() as m:
        m.setattr("mipiti_verify.checkout.Checkout.keys", keys)
        for name, (was, covered) in cases.items():
            s["baselines"][0]["restated"] = {"C1": was, "gone": was}
            got = C.opened_state(s, repo, repo_id)["baselines"][0]
            assert got["components"] == (["C1"] if covered else []), name
            # What the run says of it: the reference it has now, as served.
            assert got["restated"] == ({"C1": keys.seal_path("src")} if covered else {}), name
        s["baselines"][0]["restated"] = "C1"
        got = C.opened_state(s, repo, repo_id)["baselines"][0]
        assert got["components"] == [] and got["restated"] == {}
    assert normalise("src") == "src"


def test_a_report_names_the_baselines_it_found_a_component_unmoved_since(repo):
    """Signed with the rest, so the platform keeps what the run saw and the
    earlier key can be dropped. Of the baselines used alone, with or without a
    token key, and never a path."""
    base = git(repo, "rev-parse", "HEAD")
    write(repo, "src/a.py", ["changed"])
    commit(repo)
    ref = KEYS.seal_path("src")
    s = state(base)
    s["baselines"][0]["restated"] = {"C1": ref}
    s["baselines"].append({"commit": "f" * 40, "components": ["C1"], "restated": {"C1": ref}})
    for key in (S.load_key(SECRET), None):
        body = C.report_body(C.check(repo, s, key, env={}), key, ref="main", model_id="m")
        assert body["restated"] == {base: {"C1": ref}}
        assert "src" not in json.dumps(body)
    s["baselines"][0]["restated"] = {}
    assert "restated" not in C.report_body(C.check(repo, s, None, env={}), None, ref="main")


def test_only_a_whole_commit_id_of_the_servers_is_given_to_git(repo, tmp_path):
    """The server names a baseline's commit: what is no commit id could be an
    option of git's, or a branch here to write over."""
    git(repo, "branch", "mine")
    mine, ran = git(repo, "rev-parse", "mine"), tmp_path / "ran"
    write(repo, "src/a.py", ["another"])
    commit(repo, "another")
    git(repo, "update-ref", "refs/pull/7/head", "HEAD")
    git(repo, "remote", "set-url", "origin", str(repo))
    asked = []
    real = C._ok
    with pytest.MonkeyPatch.context() as m:
        m.setattr(C, "_ok", lambda root, *args: asked.append(args) or real(root, *args))
        for sha in ("+refs/pull/7/head:refs/heads/mine", "refs/pull/7/head", "HEAD", "main", "",
                    f"--upload-pack=touch {ran}; git-upload-pack", mine[:12], mine + "\n",
                    mine.upper().replace("0", "O")):
            assert C.has_commit(repo, sha) is False, sha
            assert C.maximal_ancestors(repo, [sha], "HEAD") == []
        assert asked == [] and git(repo, "rev-parse", "mine") == mine and not ran.exists()
        assert C.has_commit(repo, mine) is True


class _Client:
    """The platform as the seen command reads it: models, each one's read,
    and the reports it is sent."""

    def __init__(self, states: dict[str, dict]):
        self.states, self.reports = {m: _served(s) for m, s in states.items()}, []

    def list_models(self):
        return [{"id": m} for m in self.states]

    def get_seen(self, model_id, repo, tokens=None, fp="", chunker=0):
        return {**self.states[model_id], "marks": {}} if tokens else self.states[model_id]

    def report_seen(self, model_id, body):
        self.reports.append((model_id, body))
        return {}

    def close(self):
        pass


def _cli(monkeypatch, repo: Path, client: _Client, *args: str, key: str | None = SECRET):
    from click.testing import CliRunner

    from mipiti_verify import cli

    monkeypatch.setattr(cli, "MipitiClient", lambda **kw: client)
    monkeypatch.setenv("GITHUB_REPOSITORY", "Acme/Shop")
    monkeypatch.delenv("ACTIONS_ID_TOKEN_REQUEST_URL", raising=False)
    env = {"MIPITI_SEEN_KEY": key} if key else {}
    if not key:
        monkeypatch.delenv("MIPITI_SEEN_KEY", raising=False)
    return CliRunner().invoke(cli.main, ["seen", "--project-root", str(repo), *args], env=env)


def test_all_reports_for_every_model_with_a_component_in_the_repository(repo, monkeypatch):
    base = git(repo, "rev-parse", "HEAD")
    write(repo, "src/n.py", body_lines("n", 5))
    commit(repo)
    other = state(base, comps=[{"id": "X", "repo_url": "github.com/acme/else", "path": ""}])
    client = _Client({"m-shop": state(base), "m-else": other})
    out = _cli(monkeypatch, repo, client, "--all", "--report", "--fail")
    assert out.exit_code == 1, out.output
    assert [m for m, _ in client.reports] == ["m-shop"]
    assert client.reports[0][1]["unseen"]["C1"]
    # The model is named inside what a run signs, so a report signed for one
    # model is not taken for another.
    assert client.reports[0][1]["model_id"] == "m-shop"


def test_fail_is_opt_in_and_clean_passes(repo, monkeypatch):
    base = git(repo, "rev-parse", "HEAD")
    write(repo, "src/n.py", body_lines("n", 5))
    commit(repo)
    client = _Client({"m": state(base)})
    assert _cli(monkeypatch, repo, client, "m").exit_code == 0
    assert _cli(monkeypatch, repo, client, "m", "--fail").exit_code == 1
    clean = _Client({"m": state(git(repo, "rev-parse", "HEAD"))})
    assert _cli(monkeypatch, repo, clean, "m", "--fail").exit_code == 0


def test_fail_tier_fails_only_on_code_in_components_at_that_tier_or_above(repo, monkeypatch):
    base = git(repo, "rev-parse", "HEAD")
    write(repo, "src/n.py", body_lines("n", 5))
    commit(repo)

    def at(tiers):
        return _Client({"m": {**state(base), "tiers": tiers}})
    medium = at({"C1": "medium", "": "critical"})
    assert _cli(monkeypatch, repo, medium, "m", "--fail-tier", "high").exit_code == 0
    assert _cli(monkeypatch, repo, medium, "m", "--fail-tier", "medium").exit_code == 1
    # A tier the platform does not serve is the highest.
    assert _cli(monkeypatch, repo, at({}), "m", "--fail-tier", "critical").exit_code == 1
    # What is not placed in a component (here, no key) is at the model's tier.
    out = _cli(monkeypatch, repo, medium, "m", "--fail-tier", "high", key=None)
    assert out.exit_code == 1, out.output


def test_a_run_without_a_key_fails_on_changes_it_cannot_place(repo, monkeypatch):
    base = git(repo, "rev-parse", "HEAD")
    write(repo, "src/n.py", body_lines("n", 5))
    commit(repo)
    out = _cli(monkeypatch, repo, _Client({"m": state(base)}), "m", "--fail", key=None)
    assert out.exit_code == 1, out.output
    assert "No seen key" in out.output


def test_json_names_the_model_and_shows_the_paths_in_ci_alone(repo, monkeypatch):
    base = git(repo, "rev-parse", "HEAD")
    write(repo, "src/n.py", body_lines("n", 5))
    commit(repo)
    client = _Client({"m": state(base)})
    out = _cli(monkeypatch, repo, client, "m", "--output", "json", "--report")
    shown = json.loads(out.output)
    key = S.load_key(SECRET)
    assert shown["model_id"] == "m"
    assert shown["items"][0]["path"] == "src/n.py"
    assert shown["unseen"]["C1"][0]["path_token"] == key.path_token("src/n.py")
    assert "src/n.py" not in json.dumps(client.reports[0][1])


# --- --open: an agent reads what CI reported --------------------------------------


class _ReportClient:
    def __init__(self, stored):
        self.stored, self.asked = stored, []

    def get_seen_report(self, model_id, repo, ref):
        self.asked.append((model_id, repo, ref))
        return self.stored

    def close(self):
        pass


def _open(monkeypatch, repo: Path, stored, *args, signed: str = "", agent=None):
    import base64

    from click.testing import CliRunner

    from mipiti_verify import cli

    client = _ReportClient(stored)
    monkeypatch.setattr(cli, "MipitiClient", lambda **kw: client)
    monkeypatch.setattr(L, "signature_problem", lambda bundle, body, verifier=None: signed)
    monkeypatch.setenv("GITHUB_REPOSITORY", "Acme/Shop")
    env = {"MIPITI_MACHINE_KEY": base64.b64encode(agent.private_bytes_raw()).decode()} if agent else {}
    out = CliRunner().invoke(cli.main, ["seen", "m", "--open", "--project-root", str(repo),
                                        *args], env=env)
    return out, client


def test_open_lists_the_units_not_yet_marked_with_their_tokens(repo, monkeypatch):
    alice, line = _agent()
    _, body = _listed_change(repo, [line])
    units = [u for us in body["unseen"].values() for u in us]
    stored = {"report": body, "sigstore_bundle": "{}", "marked": [units[0]["unit_token"]]}
    out, client = _open(monkeypatch, repo, stored, "--output", "json", agent=alice)
    assert out.exit_code == 0, out.output
    shown = json.loads(out.output)
    assert client.asked == [("m", "github.com/acme/shop", "refs/heads/main")]
    assert shown["signed"] is True and shown["commit"] == body["commit"]
    got = {u["unit_token"] for u in shown["units"]}
    assert got == {u["unit_token"] for u in units[1:]}
    assert all(u["path"] and u["lines"] and u["path_token"] for u in shown["units"])


def test_open_refuses_a_report_ci_did_not_sign_unless_asked(repo, monkeypatch):
    alice, line = _agent()
    _, body = _listed_change(repo, [line])
    stored = {"report": body, "sigstore_bundle": "", "marked": []}
    out, _ = _open(monkeypatch, repo, stored, signed="the report is unsigned", agent=alice)
    assert out.exit_code == 1 and "--allow-unsigned" in out.output
    out, _ = _open(monkeypatch, repo, stored, "--allow-unsigned", "--output", "json",
                   signed="the report is unsigned", agent=alice)
    assert out.exit_code == 0 and json.loads(out.output)["signed"] is False


def test_open_without_this_machines_key_listed_says_to_list_it(repo, monkeypatch):
    _, line = _agent()
    bob, _ = _agent("bob")
    _, body = _listed_change(repo, [line])
    out, _ = _open(monkeypatch, repo, {"report": body, "sigstore_bundle": "{}", "marked": []},
                   agent=bob)
    assert out.exit_code == 1 and "seen-agents" in out.output


def test_open_with_no_report_standing_says_so(repo, monkeypatch):
    alice, _ = _agent()
    out, _ = _open(monkeypatch, repo, None, agent=alice)
    assert out.exit_code == 1 and "No report stands" in out.output


def test_signature_problem_refuses_what_is_not_cis_report():
    assert L.signature_problem("", {}) == "the report is unsigned"
    assert L.signature_problem("not a bundle", {}).startswith("the signature does not verify")


@pytest.mark.parametrize("part, said, why", [
    ("commit", "d" * 40, "another commit"),
    ("repo", "github.com/a/c", "signed by github.com/a/b, not by github.com/a/c"),
    ("ref", "refs/heads/main", "another branch"), ("ref", "", "another branch"),
    ("ref", "y", "another branch"), ("ref", "x", ""), ("ref", "refs/heads/x", "")])
def test_a_report_is_cis_only_for_the_commit_repository_and_ref_certified(
        monkeypatch, part, said, why):
    from types import SimpleNamespace

    from sigstore.models import Bundle

    from mipiti_verify.sigstore_signer import SEEN_PREDICATE_TYPE, seen_content_hash

    body = {"commit": "c" * 40, "repo": "github.com/a/b", "ref": "refs/heads/x", part: said}
    payload = json.dumps({"predicateType": SEEN_PREDICATE_TYPE, "subject": [
        {"digest": {"sha256": seen_content_hash(body).split(":")[1]}}]}).encode()
    monkeypatch.setattr(Bundle, "from_json", lambda text: SimpleNamespace(
        signing_certificate=None))
    monkeypatch.setattr(L, "_extension", lambda cert, oid: {
        ".8": "https://token.actions.githubusercontent.com",
        "12": "https://github.com/a/b", "13": "c" * 40, "14": "refs/heads/x"}[oid[-2:]])
    verifier = SimpleNamespace(verify_dsse=lambda bundle, policy: ("", payload))
    got = L.signature_problem("signed", body, verifier)
    assert (why in got) if why else got == ""


@pytest.mark.parametrize("cert, said, why", [
    ({}, {}, ""),
    ({"issuer": "https://gitlab.example.org", "repo": "https://gitlab.example.org/a/b"},
     {"repo": "https://gitlab.example.org/a/b.git"}, ""),
    ({"repo": "https://github.com/ACME/app"}, {}, ""),
    # A service that hosts no repository names one its own user typed.
    ({"issuer": "https://oidc.circleci.com/org/1"}, {}, "does not host"),
    ({"issuer": "https://gitlab.com"}, {}, "does not host"),
    ({"repo": "https://token.actions.githubusercontent.com/acme/app"},
     {"repo": "token.actions.githubusercontent.com/acme/app"}, "does not host"),
    ({"issuer": "http://token.actions.githubusercontent.com"}, {}, "does not host"),
    ({"issuer": "https://github.com"}, {}, ""),
    ({"issuer": "https://github.com.evil.test"}, {}, "does not host"),
    ({"issuer": "https://github.com@evil.test"}, {}, "does not host"),
    ({"issuer": ""}, {}, "does not host"),
    ({"repo": ""}, {}, "signed by no repository"),
    ({"repo": "https://github.com/eve/app"}, {}, "signed by github.com/eve/app"),
    ({"commit": "d" * 40}, {}, "another commit"),
    ({"commit": ""}, {}, "no commit"),
    ({"commit": ""}, {"commit": ""}, "no commit"),
    ({}, {"commit": ""}, "another commit"),
    ({}, {"repo": None}, ""),
    ({"issuer": "https://oidc.circleci.com/org/1"}, {"repo": None}, "does not host"),
])
def test_a_certificate_speaks_for_a_repository_its_issuer_hosts_at_a_commit(cert, said, why):
    from ._ci_signing import COMMIT, REPO, ci_certificate

    got = L.certificate_problem(ci_certificate(**cert), **{
        "repo": REPO, "commit": COMMIT, **said})
    assert (why in got) if why else got == ""


@pytest.mark.parametrize("length", [1, 127, 128, 255, 256, 300])
def test_a_certificates_text_is_read_whole_whatever_its_length(length):
    """A repository's address of 128 bytes or more is encoded with a longer
    length, and names the same repository."""
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec

    text = "r" * length
    size = length.to_bytes((length.bit_length() + 7) // 8, "big")
    der = b"\x0c" + (size if length < 128 else bytes([0x80 | len(size)]) + size) + text.encode()
    key, name, now = ec.generate_private_key(ec.SECP256R1()), x509.Name([]), \
        datetime.datetime(2026, 1, 1)
    oid = "1.3.6.1.4.1.57264.1.12"
    cert = x509.CertificateBuilder().subject_name(name).issuer_name(name) \
        .public_key(key.public_key()).serial_number(1).not_valid_before(now) \
        .not_valid_after(now + datetime.timedelta(days=1)) \
        .add_extension(x509.UnrecognizedExtension(x509.ObjectIdentifier(oid), der), False) \
        .sign(key, hashes.SHA256())
    assert L._extension(cert, oid) == text
    assert L._extension(cert, "1.3.6.1.4.1.57264.1.13") == ""


def test_new_agent_key_prints_the_roster_line_only(tmp_path, monkeypatch, no_keychain):
    from click.testing import CliRunner

    from mipiti_verify import cli

    out = CliRunner().invoke(cli.main, ["seen", "--new-agent-key", "alice-laptop"],
                             env={"XDG_CONFIG_HOME": str(tmp_path / "cfg")})
    assert out.exit_code == 0, out.output
    assert L.parse_roster(out.stdout)[0].name == "alice-laptop"


def test_a_model_or_all_is_named_not_both(repo, monkeypatch):
    client = _Client({})
    assert _cli(monkeypatch, repo, client).exit_code == 2
    assert _cli(monkeypatch, repo, client, "m", "--all").exit_code == 2


def _shallow_clone(repo: Path, at: Path) -> Path:
    subprocess.run(["git", "clone", "-q", "--depth", "1", f"file://{repo}", str(at)],
                   check=True, capture_output=True)
    return at


def test_a_shallow_history_that_cannot_be_deepened_is_refused(repo, tmp_path):
    """A baseline cut from the history would read as no baseline: a checkout
    left shallow is refused, never reported as having none."""
    base = git(repo, "rev-parse", "HEAD")
    write(repo, "src/n.py", ["n"])
    commit(repo)
    clone = _shallow_clone(repo, tmp_path / "shallow")
    git(clone, "remote", "set-url", "origin", str(tmp_path / "gone"))
    with pytest.raises(C.SeenError, match="fetch-depth: 0"):
        run(clone, base)


def test_a_shallow_history_is_deepened_where_it_can_be(repo, tmp_path):
    base = git(repo, "rev-parse", "HEAD")
    write(repo, "src/n.py", ["n"])
    commit(repo)
    clone = _shallow_clone(repo, tmp_path / "shallow")
    # Its origin is the local repository it deepens from; CI names the
    # repository as Actions does.
    result = C.check(clone, state(base), S.load_key(SECRET),
                     env={"GITHUB_REPOSITORY": "Acme/Shop"}, marks_for=lambda t: {})
    assert not result.no_baseline
    assert {i.path for i in result.items} == {"src/n.py"}


def test_repo_identity_forms_agree():
    assert C.normalise_repo("https://github.com/Acme/Shop.git") == "github.com/acme/shop"
    assert C.normalise_repo("git@github.com:Acme/Shop") == "github.com/acme/shop"
    assert C.normalise_repo("https://user@github.com/Acme/Shop") == "github.com/acme/shop"
    # The port of an SSH address is the SSH service's, not the repository's.
    for ssh in ("ssh://git@git.acme.io:2222/Acme/Shop.git", "git+ssh://git.acme.io:22/acme/shop"):
        assert C.normalise_repo(ssh) == "git.acme.io/acme/shop"
    assert C.normalise_repo("ssh://git@[::1]:22/acme/shop") == "[::1]/acme/shop"
    assert C.normalise_repo("http://localhost:3000/acme/shop") == "localhost:3000/acme/shop"
