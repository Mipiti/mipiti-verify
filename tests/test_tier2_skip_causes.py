"""A tier-2 `skipped` says why, and the CLI words and exits on the cause.

`skipped` covers two different things: no judge ran (no provider named, or
its package missing), which is a configuration to fix; and a judge that ran
and did not decide (its judgments split, or every one declined), an answer
about the evidence that is kept and reused while the evidence is unchanged.
Reporting every skip as "no provider configured", and failing a GitHub run on
it, told a correctly configured run it was misconfigured whenever an
undecided verdict was reused.
"""

from __future__ import annotations

from unittest.mock import MagicMock, patch

from click.testing import CliRunner

from mipiti_verify.cli import _github_output, _text_output, _tier2_skip_causes, main
from mipiti_verify.runner import SKIP_NO_PROVIDER, SKIP_UNDECIDED, Runner


class _Seq:
    def __init__(self, seq):
        self._seq = list(seq)
        self.calls = 0

    def evaluate(self, *, assertion_type, assertion_params, source_code,
                 subject_kind="repository_file"):
        v = self._seq[self.calls % len(self._seq)]
        self.calls += 1
        return v


_A = {"id": "asrt_x", "type": "function_exists",
      "params": {"file": "svc.py", "name": "_guard"}, "repo": "acme/widgets"}


def _runner(tmp_path, provider="anthropic"):
    (tmp_path / "svc.py").write_text(
        "import os\n\n\ndef _guard():\n    return check()\n", encoding="utf-8")
    return Runner(client=MagicMock(), project_root=str(tmp_path),
                  tier2_provider=provider, repo="acme/widgets", tier2_consistency_n=3)


def _verify(runner, provider, assertion=None):
    with patch("mipiti_verify.tier2.get_provider", return_value=provider):
        return runner._verify_tier2(dict(assertion or _A))


class TestRunnerCauses:
    def test_no_provider_is_its_own_cause(self, tmp_path):
        res = _runner(tmp_path, provider=None)._verify_tier2(dict(_A))
        assert res["status"] == "skipped"
        assert res["skip_reason"] == SKIP_NO_PROVIDER

    def test_a_split_is_undecided(self, tmp_path):
        p = _Seq([(True, "YES"), (True, "YES"), (False, "NO\nREASON: QUALITY\nx")])
        res = _verify(_runner(tmp_path), p)
        assert res["status"] == "skipped"
        assert res["skip_reason"] == SKIP_UNDECIDED

    def test_every_judgment_declining_is_undecided(self, tmp_path):
        p = _Seq([(False, "NO\nREASON: NOT_FOUND\n")] * 3)
        res = _verify(_runner(tmp_path), p)
        assert res["status"] == "skipped"
        assert res["skip_reason"] == SKIP_UNDECIDED

    def test_a_reused_undecided_verdict_says_so(self, tmp_path):
        r = _runner(tmp_path)
        h = _verify(r, _Seq([(True, "YES")] * 3))["tier2_evidence_hash"]
        a = dict(_A, tier2_cached={"evidence_hash": h, "status": "skipped",
                                   "reasoning": "BORDERLINE", "consistency_n": 3})
        p = _Seq([(True, "YES")])
        res = _verify(r, p, a)
        assert p.calls == 0
        assert res["status"] == "skipped"
        assert res["skip_reason"] == SKIP_UNDECIDED
        assert "undecided" in res["details"]
        assert "--rejudge asrt_x" in res["details"]

    def test_a_reused_decisive_verdict_carries_no_cause(self, tmp_path):
        r = _runner(tmp_path)
        h = _verify(r, _Seq([(True, "YES")] * 3))["tier2_evidence_hash"]
        a = dict(_A, tier2_cached={"evidence_hash": h, "status": "pass",
                                   "reasoning": "prior", "consistency_n": 3})
        res = _verify(r, _Seq([(False, "NO")]), a)
        assert res["status"] == "pass"
        assert "skip_reason" not in res

    def test_the_report_counts_each_cause(self, tmp_path):
        (tmp_path / "svc.py").write_text("def _guard():\n    return 1\n", encoding="utf-8")
        client = MagicMock()
        client.get_pending.side_effect = [
            {"model_id": "m1", "controls": {}},
            {"model_id": "m1", "controls": {"CTRL-01": [
                dict(_A, id="asrt_1"), dict(_A, id="asrt_2")]}},
        ]
        client.submit_results.return_value = {"run_id": "run_1"}
        report = Runner(client=client, project_root=str(tmp_path), repo="acme/widgets",
                        tier2_provider=None, reverify=False).run("m1")
        assert report["tier2_skip"] == 2
        assert report["tier2_skip_no_provider"] == 2
        assert report["tier2_undecided"] == 0

    def test_the_cause_is_not_submitted(self, tmp_path):
        """The platform reads the status; the cause is the report's alone."""
        from mipiti_verify.runner import _result_row
        row = _result_row("asrt_1", "function_exists", 2,
                          {"status": "skipped", "details": "d", "skip_reason": SKIP_UNDECIDED})
        assert "skip_reason" not in row


def _report(**counts):
    base = {"model_id": "abcdef12" * 4, "tier1_pass": 1, "tier1_fail": 0, "tier1_skip": 0,
            "tier2_pass": 0, "tier2_fail": 0, "tier2_skip": 0, "details": []}
    base.update(counts)
    return base


def _out(fn, rpt, **kw):
    runner = CliRunner()
    with runner.isolation() as streams:
        fn(rpt, **kw)
    return streams[0].getvalue().decode()


class TestCliWording:
    def test_undecided_is_not_called_a_missing_provider(self):
        rpt = _report(tier2_skip=2, tier2_skip_no_provider=0, tier2_undecided=2)
        gh = _out(_github_output, rpt)
        assert "no provider configured" not in gh
        assert "::warning title=[abcdef12] Tier 2 Undecided::2 tier-2 verdict(s) undecided" in gh
        assert "::error" not in gh
        text = _out(_text_output, rpt, verbose=False)
        assert "no provider configured" not in text
        assert "undecided" in text

    def test_no_provider_keeps_its_error(self):
        rpt = _report(tier2_skip=1, tier2_skip_no_provider=1, tier2_undecided=0)
        gh = _out(_github_output, rpt)
        assert "::error title=[abcdef12] Tier 2 Skipped::1 tier2 assertions skipped" in gh
        assert "no provider configured" in gh

    def test_a_report_without_causes_reads_as_before(self):
        assert _tier2_skip_causes(_report(tier2_skip=3)) == (3, 0, 0)

    def test_a_skip_of_no_known_cause_is_reported_apart(self):
        assert _tier2_skip_causes(_report(
            tier2_skip=3, tier2_skip_no_provider=1, tier2_undecided=1)) == (1, 1, 1)


class TestCliExit:
    def _run(self, report):
        with patch("mipiti_verify.cli.MipitiClient"), \
             patch("mipiti_verify.cli.Runner") as MockRunner:
            mock_runner = MagicMock()
            mock_runner.run.return_value = report
            MockRunner.return_value = mock_runner
            return CliRunner().invoke(
                main, ["run", "m1", "--api-key", "k", "--output", "github"])

    def test_undecided_alone_does_not_fail_a_github_run(self):
        res = self._run(_report(tier2_skip=2, tier2_skip_no_provider=0, tier2_undecided=2))
        assert res.exit_code == 0, res.output

    def test_no_provider_still_fails_a_github_run(self):
        res = self._run(_report(tier2_skip=1, tier2_skip_no_provider=1, tier2_undecided=0))
        assert res.exit_code == 1

    def test_a_skip_of_no_known_cause_still_fails_a_github_run(self):
        res = self._run(_report(tier2_skip=2, tier2_skip_no_provider=0, tier2_undecided=1))
        assert res.exit_code == 1

    def test_a_report_without_causes_fails_as_before(self):
        res = self._run(_report(tier2_skip=1))
        assert res.exit_code == 1
