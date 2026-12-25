"""The one file-access rule for every file the verifier reads on the
platform's behalf (``mipiti_verify.file_access``): inside the project root,
not a secret-bearing file, not ignored or untracked where a VCS can say. An
assertion reading a refused file fails with the rule; a glob leaves it out;
a scope refuses a secret-bearing file and leaves out what the VCS calls no
source; the source digest records it as refused, never hashed."""

from __future__ import annotations

import os
import stat
import subprocess
from pathlib import Path

import pytest

from mipiti_verify import file_access
from mipiti_verify.file_access import REFUSED, listed, refusal
from mipiti_verify.verifiers import (
    FileRefused,
    get_verifier,
    resolve_scope_files,
    safe_glob,
    safe_resolve_path,
)


@pytest.fixture(autouse=True)
def _fresh_vcs_answers():
    file_access.clear_cache()
    yield
    file_access.clear_cache()


def _git(root: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(root), "-c", "user.email=t@example.com", "-c",
                    "user.name=t", "-c", "commit.gpgsign=false", *args],
                   check=True, capture_output=True)


def _tree(root: Path) -> Path:
    (root / "src").mkdir(parents=True, exist_ok=True)
    (root / "src" / "app.py").write_text("API_KEY_NAME = 'X'\n")
    (root / "config.yml").write_text("debug: false\n")
    (root / ".env").write_text("SECRET=hunter2\n")
    (root / ".github" / "workflows").mkdir(parents=True)
    (root / ".github" / "workflows" / "ci.yml").write_text("on: push\n")
    (root / "build").mkdir()
    (root / "build" / "out.py").write_text("generated = 1\n")
    return root


def _repo(root: Path) -> Path:
    _tree(root)
    (root / ".gitignore").write_text(".env\nbuild/\n")
    _git(root, "init", "-q")
    _git(root, "add", "src/app.py", "config.yml", ".github", ".gitignore")
    return root


# --- The list ------------------------------------------------------------


#: A path each entry of the list must refuse, and the entry.
EVERY_ENTRY = {
    ".env*": [".env", "deploy/.env.production", ".env.example", ".envrc"],
    "*.pem": ["certs/server.pem"],
    "*.key": ["tls/server.key"],
    "*.p12": ["signing/app.p12"],
    "*.pfx": ["signing/app.PFX"],
    "*.jks": ["android/release.jks"],
    "*.keystore": ["android/debug.keystore"],
    "id_rsa*": ["ops/id_rsa", "ops/id_rsa.pub"],
    "id_dsa*": ["ops/id_dsa"],
    "id_ecdsa*": ["ops/id_ecdsa"],
    "id_ed25519*": ["home/.ssh/id_ed25519"],
    ".npmrc": [".npmrc", "web/.npmrc"],
    ".pypirc": [".pypirc"],
    ".netrc": [".netrc"],
    "_netrc": ["_netrc"],
    ".git-credentials": [".git-credentials"],
    ".docker/config.json": [".docker/config.json", "ci/.docker/config.json"],
    "gha-creds-*.json": ["gha-creds-1a2b3c.json"],
    "application_default_credentials.json": [
        "gcloud/application_default_credentials.json"],
    ".aws/credentials": [".aws/credentials"],
    ".aws/credentials.json": [".aws/credentials.json"],
    ".gcp/credentials.json": [".gcp/credentials.json"],
    ".azure/credentials.json": [".azure/credentials.json"],
    ".azure/accesstokens.json": [".azure/accessTokens.json"],
    "kubeconfig": ["deploy/kubeconfig"],
    "*.kubeconfig": ["deploy/prod.kubeconfig"],
    ".kube/config": [".kube/config"],
}


def test_every_entry_of_the_list_is_exercised():
    assert {pattern for _label, pattern in REFUSED} == set(EVERY_ENTRY)


@pytest.mark.parametrize("pattern,path", [(p, x) for p, xs in EVERY_ENTRY.items() for x in xs])
def test_each_entry_refuses_its_files(pattern, path):
    rule = listed(path)
    assert rule is not None and rule.endswith(f", {pattern})")


@pytest.mark.parametrize("path", [
    "src/app.py", ".github/workflows/ci.yml", "config.json", "docker/config.json",
    "credentials.json", "aws/credentials", "keys.py", "README.md", "environment.yml",
    "src/env.py", "kube/config"])
def test_ordinary_files_are_not_on_the_list(path):
    assert listed(path) is None


# --- The rule, with and without a VCS ------------------------------------


@pytest.mark.parametrize("make", [_tree, _repo], ids=["no-vcs", "git"])
def test_a_secret_bearing_file_is_refused_with_or_without_a_vcs(tmp_path, make):
    root = make(tmp_path)
    assert refusal(root, ".env") == "the secret-file list (environment file, .env*)"
    assert refusal(root, "src/app.py") is None
    assert refusal(root, ".github/workflows/ci.yml") is None


def test_a_vcs_only_ever_refuses_more(tmp_path):
    """Without a VCS the ignored build output is read; with git it is
    refused, and nothing git tracks is."""
    plain = _tree(tmp_path / "plain")
    assert refusal(plain, "build/out.py") is None
    repo = _repo(tmp_path / "git")
    assert refusal(repo, "build/out.py") == "git (ignored or untracked)"
    (repo / "notes.txt").write_text("untracked\n")
    file_access.clear_cache()
    assert refusal(repo, "notes.txt") == "git (ignored or untracked)"
    for tracked in ("src/app.py", "config.yml", ".github/workflows/ci.yml"):
        assert refusal(repo, tracked) is None


def test_the_repositorys_files_hold_the_new_ones_and_its_submodules(tmp_path):
    inner = _repo(tmp_path / "inner")
    _git(inner, "commit", "-qm", "i")
    outer = _repo(tmp_path / "outer")
    _git(outer, "-c", "protocol.file.allow=always", "submodule", "add", "-q", str(inner),
         "libs/inner")
    (outer / "src" / "new é.py").write_text("n = 1\n")
    (outer / "libs" / "inner" / "src" / "new.py").write_text("n = 1\n")
    held = file_access.repository_files(outer)
    assert len(held) == len(set(held))
    own = {"src/app.py", "config.yml", ".github/workflows/ci.yml", ".gitignore"}
    assert set(held) == own | {".gitmodules", "src/new é.py", "libs/inner/src/new.py"} | {
        f"libs/inner/{p}" for p in own}
    # One not checked out is its directory alone.
    bare = tmp_path / "clone"
    _git(outer, "commit", "-qm", "o")
    subprocess.run(["git", "clone", "-q", str(outer), str(bare)], check=True)
    assert "libs/inner" in file_access.repository_files(bare)


def test_a_vcs_that_fails_leaves_the_list_alone(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    empty = tmp_path / "no-bin"
    empty.mkdir()
    monkeypatch.setenv("PATH", str(empty))
    assert file_access.vcs_view(repo) is None
    assert refusal(repo, "build/out.py") is None
    assert refusal(repo, ".env") is not None


def test_a_checkout_owned_by_another_user_still_answers(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    monkeypatch.setenv("GIT_TEST_ASSUME_DIFFERENT_OWNER", "1")
    plain = subprocess.run(["git", "-C", str(repo), "status"], capture_output=True)
    if plain.returncode == 0:
        pytest.skip("this git does not honour GIT_TEST_ASSUME_DIFFERENT_OWNER")
    assert refusal(repo, "build/out.py") == "git (ignored or untracked)"


def test_a_project_root_below_the_checkout_is_answered_for(tmp_path):
    repo = _repo(tmp_path)
    (repo / "src" / "local.py").write_text("x = 1\n")
    assert refusal(repo / "src", "local.py") == "git (ignored or untracked)"
    assert refusal(repo / "src", "app.py") is None


def _fake_cli(bindir: Path, name: str, script: str) -> None:
    path = bindir / name
    path.write_text("#!/bin/sh\n" + script)
    path.chmod(path.stat().st_mode | stat.S_IEXEC)


def test_mercurial_and_subversion_answer_where_their_command_is_installed(tmp_path, monkeypatch):
    """A Mercurial or Subversion working copy is asked through its own
    command; what it calls unknown or ignored is refused."""
    bindir = tmp_path / "bin"
    bindir.mkdir()
    hg = _tree(tmp_path / "hgrepo")
    (hg / ".hg").mkdir()
    _fake_cli(bindir, "hg", "printf 'build/out.py\\0notes.txt\\0'\n")
    svn = _tree(tmp_path / "svnrepo")
    (svn / ".svn").mkdir()
    _fake_cli(bindir, "svn",
              f"printf '?       {svn}/build\\nI       {svn}/.env\\nM       {svn}/src/app.py\\n'\n")
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ['PATH']}")
    assert refusal(hg, "build/out.py") == "hg (ignored or untracked)"
    assert refusal(hg, "notes.txt") is None  # not a file in the tree
    assert refusal(hg, "src/app.py") is None
    assert refusal(svn, "build/out.py") == "svn (ignored or untracked)"
    assert refusal(svn, "src/app.py") is None


def test_a_link_to_a_listed_file_is_refused_under_any_name(tmp_path):
    root = _tree(tmp_path)
    (root / "src" / "settings.py").symlink_to(root / ".env")
    assert refusal(root, "src/settings.py") == "the secret-file list (environment file, .env*)"


def test_a_path_or_link_leaving_the_root_is_refused(tmp_path):
    root = _tree(tmp_path / "repo")
    (tmp_path / "out.py").write_text("x = 1\n")
    (root / "src" / "out.py").symlink_to(tmp_path / "out.py")
    for path in ("../out.py", "/etc/passwd", "src/out.py"):
        assert refusal(root, path).startswith(file_access.OUTSIDE)


def test_the_size_cap(tmp_path):
    root = _tree(tmp_path)
    assert refusal(root, "config.yml", max_bytes=4) == "the size cap (4 bytes)"
    assert refusal(root, "config.yml", max_bytes=4096) is None


# --- Every reader --------------------------------------------------------


@pytest.mark.parametrize("make", [_tree, _repo], ids=["no-vcs", "git"])
@pytest.mark.parametrize("a_type,params", [
    ("config_key_exists", {"file": ".env", "key": "SECRET"}),
    ("config_value_matches", {"file": ".env", "key": "SECRET", "pattern": "hunter"}),
    ("pattern_matches", {"file": ".env", "pattern": "SECRET"}),
    ("pattern_absent", {"file": ".env", "pattern": "NOT_THERE"}),
    ("no_plaintext_secret", {"file": ".env"}),
    ("file_hash", {"file": ".env", "expected_hash": "0" * 64}),
    ("file_exists", {"file": ".env"}),
])
def test_an_assertion_reading_a_secret_bearing_file_fails_with_the_rule(
        tmp_path, make, a_type, params):
    """Never a pass, never a skip: the verdict is a failure naming the rule,
    including for pattern_absent, which a file never read would otherwise
    satisfy."""
    root = make(tmp_path)
    result = get_verifier(a_type).verify(params, root)
    assert result.passed is False
    assert result.details == \
        "file refused by the secret-file list (environment file, .env*): .env"


def test_an_assertion_on_an_ignored_file_fails_where_git_says_so(tmp_path):
    repo = _repo(tmp_path)
    result = get_verifier("pattern_matches").verify(
        {"file": "build/out.py", "pattern": "generated"}, repo)
    assert result.passed is False
    assert result.details == "file refused by git (ignored or untracked): build/out.py"
    plain = _tree(tmp_path / "plain")
    assert get_verifier("pattern_matches").verify(
        {"file": "build/out.py", "pattern": "generated"}, plain).passed is True


def test_safe_resolve_path_refuses_and_names_the_rule(tmp_path):
    root = _tree(tmp_path)
    with pytest.raises(FileRefused, match=r"file refused by the secret-file list"):
        safe_resolve_path(root, ".env")
    assert safe_resolve_path(root, "src") == (root / "src").resolve()


def test_a_glob_leaves_refused_matches_out(tmp_path):
    root = _repo(tmp_path)
    (root / "certs").mkdir()
    (root / "certs" / "tls.key").write_text("-----BEGIN PRIVATE KEY-----\n")
    def names(pattern):
        return {p.relative_to(root).as_posix() for p in safe_glob(root, pattern)}

    assert names(".env*") == set()
    assert names("certs/*") == set()
    assert names("build/*.py") == set()
    assert names("**/*.py") == {"src/app.py"}
    assert names(".github/workflows/*.yml") == {".github/workflows/ci.yml"}


def test_a_scope_holding_a_secret_bearing_file_is_refused(tmp_path):
    root = _tree(tmp_path)
    with pytest.raises(FileRefused, match=r"\.env.*narrow the scope"):
        resolve_scope_files(root, ["."])
    assert [p.name for p in resolve_scope_files(root, ["src"])] == ["app.py"]


def test_a_scope_leaves_out_what_the_vcs_calls_no_source(tmp_path):
    root = _repo(tmp_path)
    (root / "src" / "cache.pyc").write_bytes(b"\0")
    (root / ".gitignore").write_text(".env\nbuild/\n*.pyc\n")
    file_access.clear_cache()
    assert [p.name for p in resolve_scope_files(root, ["src"])] == ["app.py"]
    with pytest.raises(FileRefused, match="git"):
        resolve_scope_files(root, ["src/cache.pyc"])


def test_the_source_digest_never_hashes_a_refused_file(tmp_path):
    from mipiti_verify.runner import _source_digest

    root = _tree(tmp_path)
    before = _source_digest(root, [{"params": {"file": ".env"}}])
    (root / ".env").write_text("SECRET=another\n")
    assert _source_digest(root, [{"params": {"file": ".env"}}]) == before
    plain = _source_digest(root, [{"params": {"file": "config.yml"}}])
    (root / "config.yml").write_text("debug: true\n")
    assert _source_digest(root, [{"params": {"file": "config.yml"}}]) != plain


def test_tier_two_never_loads_a_refused_file(tmp_path):
    from mipiti_verify.runner import _load_pattern_source

    root = _tree(tmp_path)
    loaded = _load_pattern_source(root, {"pattern": "**/*"})
    assert "hunter2" not in loaded and "API_KEY_NAME" in loaded
