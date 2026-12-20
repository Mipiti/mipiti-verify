"""The action runs no test.

Its step holds the Mipiti API key, the tier-2 provider key and any signing
key, so attest-dependence and attest-reach, which run tests, run elsewhere
through the CLI. A workflow that still sets dependence-pairs or reach-pairs
fails the step, before anything runs, rather than having the input ignored.
"""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
ACTION = (ROOT / "action.yml").read_text(encoding="utf-8")
ENTRYPOINT = ROOT / "entrypoint.sh"


def _declared_inputs() -> set[str]:
    inputs = ACTION.split("\ninputs:\n", 1)[1].split("\noutputs:\n", 1)[0]
    return set(re.findall(r"^  ([a-z0-9-]+):$", inputs, flags=re.MULTILINE))


def _action_env() -> dict[str, str]:
    env_block = ACTION.split("\n  env:\n", 1)[1]
    return dict(re.findall(r"^    ([A-Z0-9_]+): \$\{\{ inputs\.([a-z0-9-]+) \}\}$",
                           env_block, flags=re.MULTILINE))


def _run(tmp_path: Path, **inputs: str) -> tuple[subprocess.CompletedProcess, Path]:
    stub_dir = tmp_path / "bin"
    stub_dir.mkdir()
    calls = tmp_path / "calls"
    stub = stub_dir / "mipiti-verify"
    stub.write_text(f'#!/bin/sh\necho "$*" >> "{calls}"\n', encoding="utf-8")
    stub.chmod(0o755)
    project = tmp_path / "project"
    project.mkdir()
    env = {"PATH": f"{stub_dir}{os.pathsep}{os.environ['PATH']}"}
    # Every input the action passes, as the runner passes an unset one: empty.
    env.update({name: "" for name in _action_env()})
    env.update({"INPUT_PROJECT_ROOT": str(project), "INPUT_ALL": "true"})
    env.update(inputs)
    result = subprocess.run(["bash", str(ENTRYPOINT)], env=env, capture_output=True,
                            text=True, check=False, cwd=project)
    return result, calls


@pytest.mark.parametrize("variable", ["INPUT_DEPENDENCE_PAIRS", "INPUT_REACH_PAIRS"])
def test_a_test_running_input_fails_the_step_before_anything_runs(tmp_path, variable):
    result, calls = _run(
        tmp_path, **{variable: "tests/test_auth.py::test_token_required=app/auth.py::require_token",
                     "MIPITI_API_KEY": "mv_not_a_key"})
    assert result.returncode == 1, result.stdout + result.stderr
    assert "::error title=Tests run in their own job::" in result.stdout
    assert "Dependence and reach in a job of their own" in result.stdout
    assert not calls.exists(), calls.read_text()


def test_without_them_the_step_verifies(tmp_path):
    result, calls = _run(tmp_path)
    assert result.returncode == 0, result.stdout + result.stderr
    assert calls.read_text().splitlines() == [
        f"run --all --project-root {tmp_path / 'project'} --output github"]


def test_the_refusing_inputs_stay_declared_and_passed():
    # An undeclared input is ignored with a warning; declared, it reaches the
    # refusal, so a workflow that sets one cannot lose its evidence silently.
    assert {"dependence-pairs", "reach-pairs"} <= _declared_inputs()
    env = _action_env()
    assert env["INPUT_DEPENDENCE_PAIRS"] == "dependence-pairs"
    assert env["INPUT_REACH_PAIRS"] == "reach-pairs"


def test_the_action_declares_no_input_that_only_configured_a_test_run():
    gone = {"runner", "run-cmd", "coverage-cmd", "coverage-file", "suite-cmd",
            "suite-junit", "strategy", "build-cmd"}
    assert not gone & _declared_inputs()
    script = ENTRYPOINT.read_text(encoding="utf-8")
    assert "attest-dependence\"" not in script and "attest-reach\"" not in script


def test_every_input_the_entrypoint_reads_is_passed_by_the_action():
    script = ENTRYPOINT.read_text(encoding="utf-8")
    read = set(re.findall(r"\$\{?(INPUT_[A-Z0-9_]+)", script))
    assert read <= set(_action_env()), read - set(_action_env())
