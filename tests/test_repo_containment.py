"""Every path the runner reads or counts for an assertion stays under the
project root (formal/RepoContainment.tla), a glob's matches and a mechanism's
file as a file parameter's, and the project root is the one the run was given."""

from __future__ import annotations

import os
from unittest.mock import MagicMock

import pytest

from mipiti_verify import hook
from mipiti_verify.runner import Runner, _load_pattern_source
from mipiti_verify.verifiers import PathTraversalError, get_verifier, safe_glob


@pytest.fixture()
def tree(tmp_path):
    repo, outside = tmp_path / "repo", tmp_path / "outside"
    (repo / "tests").mkdir(parents=True)
    outside.mkdir()
    (outside / "secret.py").write_text("def f():\n    return 'SECRET'\n")
    (repo / "tests" / "test_a.py").write_text("def f():\n    return 'inside'\n")
    os.symlink(outside, repo / "link_dir")
    return repo, outside


@pytest.mark.parametrize("pattern", ["/etc/*", "../outside/*.py", "tests/../../outside/*",
                                     "{outside}/*.py"])
def test_a_pattern_that_leaves_the_root_is_refused(tree, pattern):
    """Refused by the guard, which the tier-1 runner reports as a failure,
    and read by tier two as nothing."""
    repo, outside = tree
    pattern = pattern.format(outside=outside)
    with pytest.raises(PathTraversalError):
        safe_glob(repo, pattern)
    with pytest.raises(PathTraversalError):
        get_verifier("test_exists").verify({"pattern": pattern}, repo)
    assert _load_pattern_source(repo, {"pattern": pattern}) == ""


def test_a_match_through_a_link_out_is_left_out(tree):
    repo, _outside = tree
    assert safe_glob(repo, "link_dir/*.py") == []
    assert not get_verifier("test_exists").verify({"pattern": "link_dir/*.py"}, repo).passed
    assert "SECRET" not in _load_pattern_source(repo, {"pattern": "**/*.py"})
    assert [p.name for p in safe_glob(repo, "tests/*.py")] == ["test_a.py"]


@pytest.mark.parametrize("file", ["../outside/secret.py", "link_dir/secret.py"])
def test_a_mechanism_file_outside_the_root_is_not_read(tree, file):
    repo, _outside = tree
    spans, why = hook.mechanism_spans(repo, f"{file}::f")
    assert spans == [] and "escapes" in why


@pytest.mark.parametrize("component", ["clear", "outside", "linked", "foreign", "inside", "none"])
def test_a_served_component_never_decides_which_file_a_check_reads(tree, component):
    """An approval says what a path is, not from where: a component served
    with another directory's path would otherwise point an approved check at
    another file of the same name."""
    from mipiti_verify.code_refs import PathKey, PathKeys

    repo, _outside = tree
    (repo / "test_a.py").write_text("def of_the_root():\n    return 1\n")
    client = MagicMock()
    client.key_scope = "verifier"
    runner = Runner(client=client, project_root=str(repo), repo="acme/w", dry_run=True,
                    reverify=False, component_id=None if component == "none" else "C")
    runner.checkout.admit = lambda model_id, a: (a, "", "")
    keys = runner.checkout.keys
    components = [{"id": "C", "path": {
        "clear": "tests", "outside": keys._seal("path", "../outside"),
        "linked": keys.seal_path("link_dir"), "inside": keys.seal_path("tests"),
        "foreign": PathKeys((PathKey(b"x" * 64),)).seal_path("tests"),
        "none": ""}[component]}]
    client.get_model.return_value = {"components": components}
    client.get_controls.return_value = {"controls": [{"id": "CTRL"}]}
    client.get_cited_spans.return_value = {}
    served = {"components": components, "controls": {"CTRL": [
        {"id": name, "type": "function_exists", "params": {"file": "test_a.py", "name": name}}
        for name in ("of_the_root", "f")]}}
    client.get_pending.side_effect = lambda model_id, tier, repo: served if tier == 1 else {}
    said = {d["assertion_id"]: d["passed"] for d in runner.run("m1")["details"]}
    assert said == {"of_the_root": True, "f": False}


def test_a_changed_file_is_known_where_the_run_starts_below_the_root(tree):
    """``git diff --name-only`` names files from the repository's root, a
    check from the project root."""
    repo, _outside = tree
    (repo / ".git").mkdir()
    client = MagicMock()
    client.key_scope = "verifier"
    client.get_cited_spans.return_value = {}
    client.get_pending.side_effect = lambda model_id, tier, repo: {"controls": {"CTRL": [
        {"id": name, "type": "function_exists", "params": {"file": name, "name": "f"}}
        for name in ("a.py", "b.py")]}} if tier == 1 else {}
    (repo / "tests" / "a.py").write_text("def f(): ...\n")
    (repo / "tests" / "b.py").write_text("def f(): ...\n")
    runner = Runner(client=client, project_root=str(repo / "tests"), repo="acme/w",
                    dry_run=True, reverify=False, changed_files={"tests/a.py"})
    assert runner.checkout.below == "tests"
    runner.checkout.admit = lambda model_id, a: (a, "", "")
    assert [d["assertion_id"] for d in runner.run("m1")["details"]] == ["a.py"]
