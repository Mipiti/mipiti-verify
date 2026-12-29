"""How much source a scope may hold is set where the check is run, and by
nothing else: a scope past the limit is refused, whatever the limit is."""

from __future__ import annotations

import json
import os

import pytest
from click.testing import CliRunner

from mipiti_verify.checkout import MAX_SOURCE, max_source
from mipiti_verify.cli import main
from mipiti_verify.verifiers import (
    SCOPE_LIMIT_ENV,
    SCOPE_LIMIT_MIB,
    SCOPE_MAX_FILE_SIZE,
    SCOPE_MAX_FILES,
    SCOPE_MAX_TOTAL_SIZE,
    resolve_scope_files,
    scope_limits,
)

MIB = 1024 * 1024
DEFAULTS = (SCOPE_MAX_FILES, SCOPE_MAX_FILE_SIZE, SCOPE_MAX_TOTAL_SIZE)


@pytest.fixture(autouse=True)
def _unset(monkeypatch):
    monkeypatch.delenv(SCOPE_LIMIT_ENV, raising=False)


@pytest.fixture
def project(tmp_path):
    """Three files that hold 1.5 MiB together, each calling the sink safely."""
    source = tmp_path / "src"
    source.mkdir()
    for i in range(3):
        (source / f"m{i}.py").write_text("run('x')\n" + "#" * (MIB // 2) + "\n", encoding="utf-8")
    return tmp_path


def _assertions(tmp_path, **more):
    path = tmp_path / "assertions.json"
    path.write_text(json.dumps([{
        "type": "sink_default_deny", "description": "run takes constants",
        "params": {"scope": ["src"], "sinks": [{"callee": "run", "positions": [0]}],
                   "safe_forms": ["literal"], **more}}]), encoding="utf-8")
    return path


def _check(project, *args, env=None, **more):
    return CliRunner().invoke(
        main, ["check", str(_assertions(project, **more)), "--project-root", str(project), "--verbose", *args],
        env=env)


def test_unset_or_empty_is_the_default(monkeypatch):
    assert scope_limits() == DEFAULTS
    monkeypatch.setenv(SCOPE_LIMIT_ENV, "")
    assert scope_limits() == DEFAULTS


def test_a_larger_limit_raises_every_bound_and_a_smaller_one_only_the_total(monkeypatch):
    monkeypatch.setenv(SCOPE_LIMIT_ENV, str(4 * SCOPE_LIMIT_MIB))
    assert scope_limits() == tuple(4 * n for n in DEFAULTS)
    monkeypatch.setenv(SCOPE_LIMIT_ENV, "1")
    assert scope_limits() == (SCOPE_MAX_FILES, SCOPE_MAX_FILE_SIZE, MIB)


@pytest.mark.parametrize("value", ["0", "-1", "1.5", "none", "32MiB", "²"])
def test_a_limit_that_is_no_number_of_mib_refuses_every_scope(project, monkeypatch, value):
    monkeypatch.setenv(SCOPE_LIMIT_ENV, value)
    with pytest.raises(ValueError, match=SCOPE_LIMIT_ENV):
        resolve_scope_files(project, ["src"])


def test_a_scope_past_the_limit_is_refused_whole_and_says_how_to_raise_it(project, monkeypatch):
    monkeypatch.setenv(SCOPE_LIMIT_ENV, "1")
    with pytest.raises(ValueError, match="--scope-limit-mib"):
        resolve_scope_files(project, ["src"])
    monkeypatch.setenv(SCOPE_LIMIT_ENV, "2")
    assert len(resolve_scope_files(project, ["src"])) == 3


def test_a_file_the_default_refuses_is_read_under_a_larger_limit(tmp_path, monkeypatch):
    (tmp_path / "one.py").write_text("#" * (SCOPE_MAX_FILE_SIZE + 1), encoding="utf-8")
    with pytest.raises(ValueError, match="too large to read"):
        resolve_scope_files(tmp_path, ["one.py"])
    monkeypatch.setenv(SCOPE_LIMIT_ENV, str(2 * SCOPE_LIMIT_MIB))
    assert len(resolve_scope_files(tmp_path, ["one.py"])) == 1


def test_the_command_takes_the_limit_from_its_option_or_its_environment(project):
    assert _check(project).exit_code == 0
    for refused in (_check(project, "--scope-limit-mib", "1"), _check(project, env={SCOPE_LIMIT_ENV: "1"})):
        assert refused.exit_code == 1
        assert "Scope names more than" in " ".join(refused.output.split())
    assert _check(project, "--scope-limit-mib", "2", env={SCOPE_LIMIT_ENV: "1"}).exit_code == 0
    assert SCOPE_LIMIT_ENV not in os.environ


def test_the_command_refuses_a_limit_that_is_no_number_of_mib(project):
    assert _check(project, "--scope-limit-mib", "0").exit_code == 2
    assert _check(project, env={SCOPE_LIMIT_ENV: "lots"}).exit_code == 2


def test_an_assertion_cannot_raise_the_limit(project):
    """What the server holds of an assertion is its parameters; none is read
    as the limit."""
    refused = _check(project, "--scope-limit-mib", "1",
                     scope_limit_mib=64, max_total_size=64 * MIB, limit=64)
    assert refused.exit_code == 1
    assert "Scope names more than" in " ".join(refused.output.split())


@pytest.mark.parametrize("mib", [1, SCOPE_LIMIT_MIB, 4 * SCOPE_LIMIT_MIB])
def test_a_scope_that_may_be_read_may_be_explained(monkeypatch, mib):
    monkeypatch.setenv(SCOPE_LIMIT_ENV, str(mib))
    assert max_source() >= max(MAX_SOURCE, scope_limits()[2])
