"""The code an answer cites, read on the checkout and reported: unchanged,
moved, changed or missing."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock

from mipiti_verify.cited_spans import check_all, check_span, digest_lines

CODE = ["import os", "", "def check(op):", "    if op.cls != 'admin':", "        raise Denied()",
        "    return True"]
CITED = CODE[2:5]


def _repo(tmp_path: Path, lines=CODE) -> Path:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "auth.py").write_text("\n".join(lines) + "\n")
    return tmp_path


def _span(**more):
    return {"span_id": "sp-1", "path": "src/auth.py", "lines": [3, 5],
            "digest": digest_lines(CITED), **more}


def test_the_lines_at_their_range_are_unchanged(tmp_path):
    assert check_span(_repo(tmp_path), _span()) == {"span_id": "sp-1", "status": "unchanged"}


def test_trailing_whitespace_changes_nothing(tmp_path):
    root = _repo(tmp_path, [line + "   " for line in CODE])
    assert check_span(root, _span())["status"] == "unchanged"


def test_lines_moved_down_are_found_with_their_new_range(tmp_path):
    root = _repo(tmp_path, ["# header", "# more"] + CODE)
    assert check_span(root, _span()) == {"span_id": "sp-1", "status": "moved", "lines": "5-7"}


def test_lines_rewritten_are_changed(tmp_path):
    root = _repo(tmp_path, CODE[:3] + ["    if not op.is_admin():"] + CODE[4:])
    assert check_span(root, _span())["status"] == "changed"


def test_a_file_gone_or_a_path_leaving_the_checkout_is_missing(tmp_path):
    root = _repo(tmp_path)
    assert check_span(root, _span(path="src/gone.py"))["status"] == "missing"
    assert check_span(root, _span(path="../outside.py"))["status"] == "missing"
    assert check_span(root, _span(path="/etc/passwd"))["status"] == "missing"


def test_a_span_with_no_digest_is_reported_with_the_digest_of_what_stands(tmp_path):
    got = check_span(_repo(tmp_path), _span(digest=""))
    assert got == {"span_id": "sp-1", "status": "unchanged", "digest": digest_lines(CITED)}


def test_a_span_past_the_end_of_the_file_is_changed(tmp_path):
    assert check_span(_repo(tmp_path), _span(lines=[40, 42], digest=""))["status"] == "changed"


def test_the_run_reports_every_span_and_counts_them(tmp_path):
    from mipiti_verify.runner import Runner

    root = _repo(tmp_path, ["# moved"] + CODE)
    runner = Runner.__new__(Runner)
    runner.client = MagicMock()
    runner.client.get_cited_spans.return_value = {"spans": [
        _span(), _span(span_id="sp-2", path="src/gone.py")]}
    runner.client.report_cited_spans.return_value = {"unconfirmed": ["Q2"]}
    out = runner._report_cited_spans("m1", root, {"commit_sha": "abc"})
    sent = runner.client.report_cited_spans.call_args
    assert sent.args[0] == "m1" and sent.kwargs["commit"] == "abc"
    assert [r["status"] for r in sent.args[1]] == ["moved", "missing"]
    assert out == {"checked": 2, "unchanged": 0, "moved": 1, "changed": 0, "missing": 1,
                   "unconfirmed": ["Q2"]}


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
