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

from mipiti_verify import seen as S
from mipiti_verify import seen_check as C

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


def test_the_working_tree_is_compared_when_asked(repo):
    base = git(repo, "rev-parse", "HEAD")
    write(repo, "src/w.py", ["uncommitted"])
    git(repo, "add", "src/w.py")
    k = S.load_key(SECRET)
    result = C.check(repo, state(base), k, working_tree=True, env={}, marks_for=lambda t: {})
    assert {i.path for i in result.items} == {"src/w.py"}
    # A file never added is in the working tree too; an ignored one is not.
    write(repo, "src/untracked.py", ["not added"])
    (repo / ".gitignore").write_text("src/ignored.py\n")
    write(repo, "src/ignored.py", ["ignored"])
    result = C.check(repo, state(base), k, working_tree=True, env={}, marks_for=lambda t: {})
    assert {i.path for i in result.items} == {"src/w.py", "src/untracked.py"}


class _Client:
    """The platform as the seen command reads it: models, each one's read,
    and the reports it is sent."""

    def __init__(self, states: dict[str, dict]):
        self.states, self.reports = states, []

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


def test_json_names_the_model_and_carries_the_tokens(repo, monkeypatch):
    base = git(repo, "rev-parse", "HEAD")
    write(repo, "src/n.py", body_lines("n", 5))
    commit(repo)
    out = _cli(monkeypatch, repo, _Client({"m": state(base)}), "m", "--output", "json")
    shown = json.loads(out.output)
    key = S.load_key(SECRET)
    assert shown["model_id"] == "m"
    assert shown["items"][0]["path"] == "src/n.py"
    assert shown["items"][0]["path_token"] == key.path_token("src/n.py")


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
