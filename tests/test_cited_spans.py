"""The code an answer cites, read on the checkout and reported: unchanged,
moved, changed, missing or refused. What leaves the checkout is a status per
span, never a digest or the code: a span without a digest is never hashed, a
file the file-access rule refuses is never read, and a run reads a bounded
number of spans."""

from __future__ import annotations

import subprocess
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from mipiti_verify import cited_spans as cs
from mipiti_verify import file_access
from mipiti_verify.cited_spans import check_all, digest_lines
from mipiti_verify.code_refs import PathKey, PathKeys

CODE = ["import os", "", "def check(op):", "    if op.cls != 'admin':", "        raise Denied()",
        "    return True"]
CITED = CODE[2:5]
SECRET = digest_lines(["SECRET=hunter2"])


@pytest.fixture(autouse=True)
def _fresh_vcs_answers():
    file_access.clear_cache()
    yield
    file_access.clear_cache()


def _git(root: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(root), "-c", "user.email=t@example.com", "-c",
                    "user.name=t", "-c", "commit.gpgsign=false", *args],
                   check=True, capture_output=True)


def _tree(root: Path, lines=CODE) -> Path:
    """src/auth.py, a .env holding a secret, and an untracked scratch file."""
    (root / "src").mkdir(parents=True, exist_ok=True)
    (root / "src" / "auth.py").write_text("\n".join(lines) + "\n")
    (root / ".env").write_text("A=1\nB=2\nSECRET=hunter2\n")
    (root / "scratch.py").write_text("x = 1\n")
    return root


def _repo(root: Path, lines=CODE) -> Path:
    """The same tree as a git checkout tracking src/auth.py, ignoring .env."""
    _tree(root, lines)
    (root / ".gitignore").write_text(".env\n")
    _git(root, "init", "-q")
    _git(root, "add", "src/auth.py", ".gitignore")
    return root


def _rewrite(root: Path, lines) -> None:
    (root / "src" / "auth.py").write_text("\n".join(lines) + "\n")


def _span(**more):
    return {"span_id": "sp-1", "path": "src/auth.py", "lines": [3, 5],
            "digest": digest_lines(CITED), **more}


def _one(root, span):
    return check_all(root, [span])[0]


@pytest.mark.parametrize("make", [_tree, _repo], ids=["no-vcs", "git"])
def test_the_lines_at_their_range_are_unchanged(tmp_path, make):
    assert _one(make(tmp_path), _span()) == {"span_id": "sp-1", "status": "unchanged"}


def test_trailing_whitespace_changes_nothing(tmp_path):
    root = _repo(tmp_path)
    _rewrite(root, [line + "   " for line in CODE])
    assert _one(root, _span())["status"] == "unchanged"


def test_lines_moved_down_are_found_with_their_new_range(tmp_path):
    root = _repo(tmp_path)
    _rewrite(root, ["# header", "# more"] + CODE)
    assert _one(root, _span()) == {"span_id": "sp-1", "status": "moved", "lines": "5-7"}


def test_lines_rewritten_are_changed(tmp_path):
    root = _repo(tmp_path)
    _rewrite(root, CODE[:3] + ["    if not op.is_admin():"] + CODE[4:])
    assert _one(root, _span())["status"] == "changed"


def test_a_file_gone_is_missing(tmp_path):
    assert _one(_repo(tmp_path), _span(path="src/gone.py"))["status"] == "missing"


def test_a_path_leaving_the_checkout_is_refused(tmp_path):
    root = _tree(tmp_path / "repo")
    (tmp_path / "outside.py").write_text("\n".join(CODE) + "\n")
    for path in ("../outside.py", "/etc/passwd"):
        assert _one(root, _span(path=path))["status"] == "refused"


def test_a_span_with_no_digest_is_never_hashed_and_no_digest_comes_back(tmp_path):
    """A platform asking for the digest of .env's third line learns nothing:
    the span reads unverifiable, with no digest, wherever it points."""
    root = _tree(tmp_path)
    for path in ("src/auth.py", ".env"):
        got = _one(root, _span(path=path, lines=[3, 3], digest=""))
        assert got == {"span_id": "sp-1", "status": "unverifiable"}
    assert all("digest" not in r for r in check_all(root, [_span(), _span(digest="")]))


@pytest.mark.parametrize("make", [_tree, _repo], ids=["no-vcs", "git"])
def test_a_secret_bearing_file_is_refused_with_or_without_a_vcs(tmp_path, make):
    """Even with the right digest, .env is never read: the span is refused,
    never compared."""
    root = make(tmp_path)
    notes: list[str] = []
    report = check_all(root, [_span(path=".env", lines=[3, 3], digest=SECRET)], notes)
    assert report == [{"span_id": "sp-1", "status": "refused"}]
    assert notes == ["1 cited span(s) not read: file refused by the secret-file list "
                     "(environment file, .env*)"]


def test_an_untracked_file_is_refused_where_git_says_so_and_read_where_nothing_does(tmp_path):
    """The VCS only ever refuses more: without one, the untracked scratch file
    is read; in a git checkout it is refused."""
    scratch = _span(path="scratch.py", lines=[1, 1], digest=digest_lines(["x = 1"]))
    assert _one(_tree(tmp_path / "plain"), scratch)["status"] == "unchanged"
    notes: list[str] = []
    assert check_all(_repo(tmp_path / "git"), [scratch], notes)[0]["status"] == "refused"
    assert notes == ["1 cited span(s) not read: file refused by git (ignored or untracked)"]


def test_without_git_installed_nothing_is_unchecked(tmp_path, monkeypatch):
    """No VCS command: the secret-file list alone applies, and every other
    span is read as usual."""
    root = _repo(tmp_path)
    empty = tmp_path / "no-git-bin"
    empty.mkdir()
    monkeypatch.setenv("PATH", str(empty))
    report = check_all(root, [_span(), _span(span_id="sp-2", path=".env", lines=[3, 3],
                                             digest=SECRET)])
    assert [r["status"] for r in report] == ["unchanged", "refused"]


def test_a_checkout_owned_by_another_user_still_answers(tmp_path, monkeypatch):
    """In the action's container the checkout belongs to the runner's uid,
    and git refuses it as of dubious ownership unless told it is safe. The
    verifier names that checkout, and only it, as safe, so git's ignore list
    still applies."""
    root = _repo(tmp_path)
    monkeypatch.setenv("GIT_TEST_ASSUME_DIFFERENT_OWNER", "1")
    plain = subprocess.run(["git", "-C", str(root), "ls-files"], capture_output=True)
    if plain.returncode == 0:
        pytest.skip("this git does not honour GIT_TEST_ASSUME_DIFFERENT_OWNER")
    assert b"dubious ownership" in plain.stderr
    scratch = _span(path="scratch.py", lines=[1, 1], digest=digest_lines(["x = 1"]))
    assert _one(root, scratch)["status"] == "refused"
    assert file_access.vcs_view(root).name == "git"


def test_a_link_out_of_the_tree_is_refused(tmp_path):
    root = _repo(tmp_path / "repo")
    outside = tmp_path / "outside.py"
    outside.write_text("\n".join(CODE) + "\n")
    (root / "src" / "link.py").symlink_to(outside)
    _git(root, "add", "src/link.py")
    assert _one(root, _span(path="src/link.py"))["status"] == "refused"


def test_a_link_to_a_secret_bearing_file_is_never_followed(tmp_path):
    """The link's own name is harmless; what it resolves to is .env, and the
    rule reads the path it resolves to as well."""
    root = _tree(tmp_path)
    (root / "src" / "settings.py").symlink_to(root / ".env")
    assert _one(root, _span(path="src/settings.py", lines=[3, 3], digest=SECRET))["status"] \
        == "refused"


def test_a_file_past_the_size_cap_is_refused(tmp_path, monkeypatch):
    root = _repo(tmp_path)
    monkeypatch.setattr(cs, "MAX_FILE_BYTES", 10)
    assert _one(root, _span())["status"] == "refused"


def test_spans_past_the_cap_of_a_run_are_unchecked(tmp_path, monkeypatch):
    root = _repo(tmp_path)
    monkeypatch.setattr(cs, "MAX_SPANS_PER_RUN", 2)
    notes: list[str] = []
    report = check_all(root, [_span(span_id=f"sp-{i}") for i in range(4)], notes)
    assert [r["status"] for r in report] == ["unchanged", "unchanged", "unchecked", "unchecked"]
    assert notes == ["2 cited span(s) past the cap of 2 one run reads were not read"]


def test_a_span_past_the_end_of_the_file_is_changed(tmp_path):
    gone = digest_lines(["def removed():", "    pass", ""])
    assert _one(_repo(tmp_path), _span(lines=[40, 42], digest=gone))["status"] == "changed"


def test_the_run_reports_every_span_and_counts_them(tmp_path):
    from mipiti_verify.runner import Runner

    root = _repo(tmp_path)
    _rewrite(root, ["# moved"] + CODE)
    runner = Runner(client=MagicMock(key_scope="verifier"), project_root=str(root), repo="a/b")
    keys = runner.checkout.keys

    def sealed(sid, path="src/auth.py", lines="3-5", digest=digest_lines(CITED), by=keys):
        return {"span_id": sid, "cite": by.seal_cite(
            {"path": path, "lines": lines, "digest": digest})}

    (root / "gone").symlink_to(root / ".env")
    runner.client.get_cited_spans.return_value = {"spans": [
        sealed("sp-1"), sealed("sp-2", path="src/gone.py"),
        sealed("sp-3", path="gone", lines="3", digest=SECRET),
        sealed("another-repo", by=PathKeys((PathKey(b"x" * 64),))), _span(span_id="clear")]}
    runner.client.report_cited_spans.return_value = {"unconfirmed": ["Q2"]}
    out = runner._report_cited_spans("m1", {"commit_sha": "abc"})
    sent = runner.client.report_cited_spans.call_args
    model_id, body = sent.args
    assert model_id == "m1" == body["model_id"] and body["commit"] == "abc"
    assert "sigstore_bundle" not in body, "no identity to sign it with"
    moved = sealed("sp-1", lines="4-6")["cite"]
    assert body["spans"] == [{"span_id": "sp-1", "status": "moved", "cite": moved},
                            {"span_id": "sp-2", "status": "missing"},
                            {"span_id": "sp-3", "status": "refused"}]
    assert out == {"checked": 3, "unchanged": 0, "moved": 1, "changed": 0, "missing": 1,
                   "refused": 1, "unverifiable": 0, "unchecked": 0, "unconfirmed": ["Q2"]}


def test_an_id_served_for_two_spans_is_reported_for_neither(tmp_path):
    root, keys = _repo(tmp_path), PathKeys((PathKey(b"k" * 64),))

    def served(sid, lines):
        return {"span_id": sid, "cite": keys.seal_cite(
            {"path": "src/auth.py", "lines": lines, "digest": digest_lines(CITED)})}

    notes = []
    got = cs.check_sealed(root, [served("a", "3-5"), served("b", "3-5"), served("b", "1-3")],
                          keys, notes)
    assert got == [{"span_id": "a", "status": "unchanged"}]
    assert len(notes) == 1 and "more than once" in notes[0] and notes[0].endswith(": b")


def test_a_citation_an_earlier_key_made_is_written_again_where_its_lines_stand(tmp_path):
    """Only a run can say that the new citation names the lines of the old."""
    root, old = _repo(tmp_path), PathKeys((PathKey(b"k" * 64),))
    keys = PathKeys((PathKey(b"n" * 64), *old.keys))
    here = {"path": "src/auth.py", "lines": "3-5", "digest": digest_lines(CITED)}
    got = cs.check_sealed(root, [
        {"span_id": "same", "cite": old.seal_cite(here)},
        {"span_id": "changed", "cite": old.seal_cite({**here, "digest": "0" * 64})},
        {"span_id": "current", "cite": keys.seal_cite(here)}], keys, [])
    assert got == [{"span_id": "same", "status": "unchanged", "cite": keys.seal_cite(here)},
                   {"span_id": "changed", "status": "changed"},
                   {"span_id": "current", "status": "unchanged"}]


def _signing_runner(tmp_path, monkeypatch, sign):
    from mipiti_verify.runner import Runner

    root = _repo(tmp_path)
    runner = Runner(client=MagicMock(key_scope="verifier"), project_root=str(root), repo="a/b",
                    oidc_token="tok")
    runner.client.get_cited_spans.return_value = {"spans": [
        {"span_id": "sp-1", "cite": runner.checkout.keys.seal_cite(
            {"path": "src/auth.py", "lines": "3-5", "digest": "a" * 64})}]}
    monkeypatch.setattr("mipiti_verify.sigstore_signer.sign_cited_span_report", sign)
    monkeypatch.setenv("SOURCE_REVISION", "abc")
    monkeypatch.setenv("SOURCE_DEFAULT_BRANCH", "trunk")
    for name in ("GITHUB_ACTIONS", "GITLAB_CI"):
        monkeypatch.delenv(name, raising=False)
    return runner, root


def test_the_report_is_signed_whole_with_the_default_branch(tmp_path, monkeypatch, capsys):
    signed = {}

    def sign(token, *, body, **_):
        signed.update(token=token, body=dict(body))
        return "bundle", "sha256:h"
    runner, root = _signing_runner(tmp_path, monkeypatch, sign)
    runner.client.report_cited_spans.return_value = {
        "unconfirmed": [], "decisions": {"counted": False, "why_not": "not a run on the "
                                         "default branch", "needs_reconfirming": ["d1"],
                                         "would_change": ["d2", "d3"]}}
    out = runner._report_cited_spans("m1", {"commit_sha": "abc"})
    body = runner.client.report_cited_spans.call_args.args[1]
    assert signed["token"] == "tok"
    assert signed["body"] == {"commit": "abc", "model_id": "m1", "default_branch": "trunk",
                              "spans": [{"span_id": "sp-1", "status": "changed"}]}
    assert body == {**signed["body"], "sigstore_bundle": "bundle", "content_hash": "sha256:h"}
    assert out["decisions_to_reconfirm"] == ["d1"]
    assert out["decisions_would_change"] == ["d2", "d3"]


def test_a_report_that_cannot_be_signed_is_sent_unsigned(tmp_path, monkeypatch):
    def sign(*_, **__):
        raise RuntimeError("no transparency log")
    runner, root = _signing_runner(tmp_path, monkeypatch, sign)
    runner.client.report_cited_spans.return_value = {"unconfirmed": []}
    out = runner._report_cited_spans("m1", {"commit_sha": "abc"})
    body = runner.client.report_cited_spans.call_args.args[1]
    assert "sigstore_bundle" not in body and body["spans"]
    assert "decisions_to_reconfirm" not in out


def test_a_model_with_no_spans_or_no_such_read_reports_nothing(tmp_path):
    from mipiti_verify.runner import Runner

    runner = Runner.__new__(Runner)
    runner.client = MagicMock()
    runner.client.get_cited_spans.return_value = None
    assert runner._report_cited_spans("m1", {}) == {}
    runner.client.report_cited_spans.assert_not_called()
    runner.client.get_cited_spans.side_effect = RuntimeError("down")
    assert runner._report_cited_spans("m1", {}) == {}


def test_check_all_skips_what_is_not_a_span(tmp_path):
    assert len(check_all(_repo(tmp_path), [_span(), "x", None])) == 1


# --- mipiti-verify cite: the digest made on the customer's side ----------


def test_the_digest_is_the_one_every_package_computes():
    """A fixed vector: mipiti-mcp's tests assert the same value, so the two
    packages hash the same lines the same way (trailing whitespace dropped,
    lines joined by a line break)."""
    lines = ["def check(op):", "    if op.cls != 'admin':   ", "        raise Denied()"]
    assert digest_lines(lines) == \
        "042f9aed91fb5c80a1a01c4e654c4ffd74f918c63104d43543a0580b5fd7f302"


def test_a_citation_carries_the_digest_run_checks_and_no_code(tmp_path):
    root = _repo(tmp_path)
    got = cs.cite(root, "src/auth.py:3-5")
    assert got == {"path": "src/auth.py", "lines": "3-5", "digest": digest_lines(CITED)}
    assert _one(root, {"span_id": "sp-1", "path": got["path"], "lines": [3, 5],
                       "digest": got["digest"]})["status"] == "unchanged"
    assert cs.cite(root, "./src/auth.py:1") == {
        "path": "src/auth.py", "lines": "1", "digest": digest_lines(["import os"])}


@pytest.mark.parametrize("make", [_tree, _repo], ids=["no-vcs", "git"])
def test_a_secret_bearing_file_is_never_cited(tmp_path, make):
    root = make(tmp_path)
    with pytest.raises(cs.CiteRefused, match=r"file refused by the secret-file list"):
        cs.cite(root, ".env:3")


@pytest.mark.parametrize("spec,why", [
    ("src/auth.py", "<path>:<N>"), ("src/auth.py:0", "range from 1"),
    ("src/auth.py:5-3", "range from 1"), ("src/auth.py:x", "not N or N-M"),
    ("src/auth.py:6-9", "has 6 line"), ("src/gone.py:1", "no such file"),
    ("../outside.py:1", "project-root rule")])
def test_a_citation_that_cannot_be_made_says_why(tmp_path, spec, why):
    root = _repo(tmp_path / "repo")
    (tmp_path / "outside.py").write_text("x = 1\n")
    with pytest.raises(cs.CiteRefused, match=why):
        cs.cite(root, spec)


def test_the_cite_command_prints_json_and_refuses_a_secret(tmp_path):
    import json

    from click.testing import CliRunner

    from mipiti_verify.cli import main

    root = _repo(tmp_path)
    ok = CliRunner().invoke(main, ["cite", "--project-root", str(root), "src/auth.py:3-5",
                                   "src/auth.py:6"])
    assert ok.exit_code == 0, ok.output
    keys = PathKeys((PathKey(bytes(range(64))),))
    assert "src" not in ok.output
    assert [keys.open_cite(token) for token in json.loads(ok.output)] == [
        {"path": "src/auth.py", "lines": "3-5", "digest": digest_lines(CITED)},
        {"path": "src/auth.py", "lines": "6", "digest": digest_lines(["    return True"])}]
    # The path is from the repository's root, wherever in it this is run.
    (root / "src" / "src").mkdir()
    (root / "src" / "src" / "auth.py").write_text("another file\n" * 9)
    _git(root, "add", "src")
    file_access.clear_cache()
    below = CliRunner().invoke(main, ["cite", "--project-root", str(root / "src"),
                                      "src/auth.py:3-5"])
    assert json.loads(below.output) == json.loads(ok.output)[:1]
    refused = CliRunner().invoke(main, ["cite", "--project-root", str(root), ".env:3"])
    assert refused.exit_code == 1 and "hunter2" not in refused.output
    assert "file refused by the secret-file list" in refused.output
