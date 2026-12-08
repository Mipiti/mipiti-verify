"""The code an answer cites, read on the checkout and reported: unchanged,
moved, changed or missing. What leaves the checkout is a status per span,
never a digest or the code: a span without a digest is never hashed, files
git does not track are never read, and a run reads a bounded number of
spans. Where git cannot list the tracked files, every span is unchecked:
missing is said only on git's word."""

from __future__ import annotations

import subprocess
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from mipiti_verify import cited_spans as cs
from mipiti_verify.cited_spans import check_all, digest_lines

CODE = ["import os", "", "def check(op):", "    if op.cls != 'admin':", "        raise Denied()",
        "    return True"]
CITED = CODE[2:5]


def _git(root: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(root), "-c", "user.email=t@example.com", "-c",
                    "user.name=t", "-c", "commit.gpgsign=false", *args],
                   check=True, capture_output=True)


def _repo(tmp_path: Path, lines=CODE) -> Path:
    """A git checkout tracking src/auth.py, ignoring .env (which holds a
    secret), with an untracked scratch file."""
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "auth.py").write_text("\n".join(lines) + "\n")
    (tmp_path / ".gitignore").write_text(".env\n")
    (tmp_path / ".env").write_text("A=1\nB=2\nSECRET=hunter2\n")
    _git(tmp_path, "init", "-q")
    _git(tmp_path, "add", "src/auth.py", ".gitignore")
    (tmp_path / "scratch.py").write_text("x = 1\n")
    return tmp_path


def _rewrite(root: Path, lines) -> None:
    (root / "src" / "auth.py").write_text("\n".join(lines) + "\n")


def _span(**more):
    return {"span_id": "sp-1", "path": "src/auth.py", "lines": [3, 5],
            "digest": digest_lines(CITED), **more}


def _one(root, span):
    return check_all(root, [span])[0]


def test_the_lines_at_their_range_are_unchanged(tmp_path):
    assert _one(_repo(tmp_path), _span()) == {"span_id": "sp-1", "status": "unchanged"}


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


def test_a_file_gone_or_a_path_leaving_the_checkout_is_missing(tmp_path):
    root = _repo(tmp_path)
    assert _one(root, _span(path="src/gone.py"))["status"] == "missing"
    assert _one(root, _span(path="../outside.py"))["status"] == "missing"
    assert _one(root, _span(path="/etc/passwd"))["status"] == "missing"


def test_a_span_with_no_digest_is_never_hashed_and_no_digest_comes_back(tmp_path):
    """A platform asking for the digest of .env's third line learns nothing:
    the span reads unverifiable, with no digest, wherever it points."""
    root = _repo(tmp_path)
    for path in ("src/auth.py", ".env"):
        got = _one(root, _span(path=path, lines=[3, 3], digest=""))
        assert got == {"span_id": "sp-1", "status": "unverifiable"}
    assert all("digest" not in r for r in check_all(root, [_span(), _span(digest="")]))


def test_an_untracked_or_ignored_file_is_never_read(tmp_path):
    """Even with the right digest, a file git does not track reads missing:
    its content is never compared, so a run says nothing about it."""
    root = _repo(tmp_path)
    secret = digest_lines(["SECRET=hunter2"])
    assert _one(root, _span(path=".env", lines=[3, 3], digest=secret))["status"] == "missing"
    scratch = digest_lines(["x = 1"])
    assert _one(root, _span(path="scratch.py", lines=[1, 1], digest=scratch))["status"] == \
        "missing"


def test_a_link_out_of_the_tree_is_missing(tmp_path):
    root = _repo(tmp_path)
    outside = tmp_path.parent / f"{tmp_path.name}-outside.py"
    outside.write_text("\n".join(CODE) + "\n")
    (root / "src" / "link.py").symlink_to(outside)
    _git(root, "add", "src/link.py")
    assert _one(root, _span(path="src/link.py"))["status"] == "missing"


def test_a_tracked_link_to_an_ignored_file_is_never_followed(tmp_path):
    """git tracks the link, not what it points at: following it would read
    the ignored .env."""
    root = _repo(tmp_path)
    (root / "src" / "settings.py").symlink_to(root / ".env")
    _git(root, "add", "src/settings.py")
    secret = digest_lines(["SECRET=hunter2"])
    assert _one(root, _span(path="src/settings.py", lines=[3, 3], digest=secret))["status"] \
        == "missing"


def test_a_checkout_git_calls_no_repository_reads_unchecked(tmp_path):
    """A checkout fetched without its .git (an archive): its files may well
    be tracked, so nothing is read and nothing is called missing."""
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "auth.py").write_text("\n".join(CODE) + "\n")
    notes: list[str] = []
    report = check_all(tmp_path, [_span(), _span(span_id="sp-2", path="src/gone.py")], notes)
    assert [r["status"] for r in report] == ["unchecked", "unchecked"]
    assert len(notes) == 1 and notes[0].startswith("cited code not read: git could not list")


def test_without_git_every_span_is_unchecked_never_missing(tmp_path, monkeypatch):
    """A runner or image without git: git says nothing, so no span is called
    missing (which would leave every cited answer unconfirmed on every
    run)."""
    root = _repo(tmp_path)
    empty = tmp_path / "no-git-bin"
    empty.mkdir()
    monkeypatch.setenv("PATH", str(empty))
    notes: list[str] = []
    report = check_all(root, [_span(), _span(span_id="sp-2", path="src/gone.py")], notes)
    assert [r["status"] for r in report] == ["unchecked", "unchecked"]
    assert notes == ["cited code not read: git is not installed"]


def test_a_checkout_owned_by_another_user_is_read(tmp_path, monkeypatch):
    """In the action's container the checkout belongs to the runner's uid,
    and git refuses it as of dubious ownership unless told it is safe. The
    verifier names that checkout, and only it, as safe."""
    root = _repo(tmp_path)
    monkeypatch.setenv("GIT_TEST_ASSUME_DIFFERENT_OWNER", "1")
    plain = subprocess.run(["git", "-C", str(root), "ls-files"], capture_output=True)
    if plain.returncode == 0:
        pytest.skip("this git does not honour GIT_TEST_ASSUME_DIFFERENT_OWNER")
    assert b"dubious ownership" in plain.stderr
    assert _one(root, _span())["status"] == "unchanged"
    assert cs.tracked_files(root) == frozenset({"src/auth.py", ".gitignore"})


def test_a_file_past_the_size_cap_is_not_read(tmp_path, monkeypatch):
    root = _repo(tmp_path)
    monkeypatch.setattr(cs, "MAX_FILE_BYTES", 10)
    assert _one(root, _span())["status"] == "changed"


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
    runner = Runner.__new__(Runner)
    runner.client = MagicMock()
    runner.client.get_cited_spans.return_value = {"spans": [
        _span(), _span(span_id="sp-2", path="src/gone.py"), _span(span_id="sp-3", digest="")]}
    runner.client.report_cited_spans.return_value = {"unconfirmed": ["Q2"]}
    out = runner._report_cited_spans("m1", root, {"commit_sha": "abc"})
    sent = runner.client.report_cited_spans.call_args
    assert sent.args[0] == "m1" and sent.kwargs["commit"] == "abc"
    assert [r["status"] for r in sent.args[1]] == ["moved", "missing", "unverifiable"]
    assert all("digest" not in r for r in sent.args[1])
    assert out == {"checked": 3, "unchanged": 0, "moved": 1, "changed": 0, "missing": 1,
                   "unverifiable": 1, "unchecked": 0, "unconfirmed": ["Q2"]}


def test_a_model_with_no_spans_or_no_such_read_reports_nothing(tmp_path):
    from mipiti_verify.runner import Runner

    runner = Runner.__new__(Runner)
    runner.client = MagicMock()
    runner.client.get_cited_spans.return_value = None
    assert runner._report_cited_spans("m1", tmp_path, {}) == {}
    runner.client.report_cited_spans.assert_not_called()
    runner.client.get_cited_spans.side_effect = RuntimeError("down")
    assert runner._report_cited_spans("m1", tmp_path, {}) == {}


def test_check_all_skips_what_is_not_a_span(tmp_path):
    assert len(check_all(_repo(tmp_path), [_span(), "x", None])) == 1
