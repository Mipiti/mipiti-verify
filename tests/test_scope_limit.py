"""How much a scope may hold is set where the check is run, each bound on its
own, and by nothing else: a scope past one is refused, whatever it is."""

from __future__ import annotations

import json
import os

import pytest
from click.testing import CliRunner

from mipiti_verify.checkout import MAX_SOURCE, max_source
from mipiti_verify.cli import main
from mipiti_verify.verifiers import (
    LIMIT_FILE_SIZE,
    LIMIT_FILES,
    LIMIT_TOTAL_SIZE,
    SCOPE_LIMITS,
    SCOPE_MAX_FILE_SIZE,
    SCOPE_MAX_FILES,
    SCOPE_MAX_TOTAL_SIZE,
    resolve_scope_files,
)

MIB = 1024 * 1024
DEFAULTS = (SCOPE_MAX_FILES, SCOPE_MAX_FILE_SIZE, SCOPE_MAX_TOTAL_SIZE)
each_limit = pytest.mark.parametrize("limit", SCOPE_LIMITS, ids=lambda one: one.option)


@pytest.fixture(autouse=True)
def _unset(monkeypatch):
    for limit in SCOPE_LIMITS:
        monkeypatch.delenv(limit.env, raising=False)


@pytest.fixture
def project(tmp_path):
    """Three files, one past 1 MiB, that hold over 2 MiB together: past 1 of
    any bound and inside every default. Each calls the sink safely."""
    source = tmp_path / "src"
    source.mkdir()
    for i, size in enumerate((MIB // 2, MIB // 2, MIB + MIB // 8)):
        (source / f"m{i}.py").write_text("run('x')\n" + "#" * size + "\n", encoding="utf-8")
    return tmp_path


def _check(project, *args, env=None, **more):
    path = project / "assertions.json"
    path.write_text(json.dumps([{
        "type": "sink_default_deny", "description": "run takes constants",
        "params": {"scope": ["src"], "sinks": [{"callee": "run", "positions": [0]}],
                   "safe_forms": ["literal"], **more}}]), encoding="utf-8")
    return CliRunner().invoke(
        main, ["check", str(path), "--project-root", str(project), "--verbose", *args], env=env)


def _values():
    return tuple(limit.value() for limit in SCOPE_LIMITS)


def test_unset_or_empty_is_the_default(monkeypatch):
    assert _values() == DEFAULTS
    for limit in SCOPE_LIMITS:
        monkeypatch.setenv(limit.env, "")
    assert _values() == DEFAULTS


@each_limit
@pytest.mark.parametrize("given", [1, 7, 90000])
def test_setting_one_leaves_the_others(monkeypatch, limit, given):
    monkeypatch.setenv(limit.env, str(given))
    assert _values() == tuple(given * one.unit if one is limit else default
                              for one, default in zip(SCOPE_LIMITS, DEFAULTS))


@each_limit
@pytest.mark.parametrize("value", ["0", "-1", "1.5", "none", "32MiB", "²"])
def test_a_limit_that_is_no_whole_number_refuses_every_scope(project, monkeypatch, limit, value):
    monkeypatch.setenv(limit.env, value)
    with pytest.raises(ValueError, match=limit.env):
        resolve_scope_files(project, ["src"])


@each_limit
def test_a_scope_past_a_limit_is_refused_whole_and_says_which_to_raise(project, monkeypatch, limit):
    monkeypatch.setenv(limit.env, "1")
    with pytest.raises(ValueError) as refused:
        resolve_scope_files(project, ["src"])
    assert [one.option for one in SCOPE_LIMITS if one.option in str(refused.value)] == [limit.option]
    monkeypatch.setenv(limit.env, "3")
    assert len(resolve_scope_files(project, ["src"])) == 3


def test_a_file_the_default_refuses_is_read_under_a_larger_limit(tmp_path, monkeypatch):
    (tmp_path / "one.py").write_text("#" * (SCOPE_MAX_FILE_SIZE + 1), encoding="utf-8")
    monkeypatch.setenv(LIMIT_TOTAL_SIZE.env, "64")
    monkeypatch.setenv(LIMIT_FILES.env, "9000")
    with pytest.raises(ValueError, match="too large to read"):
        resolve_scope_files(tmp_path, ["one.py"])
    monkeypatch.setenv(LIMIT_FILE_SIZE.env, "3")
    assert len(resolve_scope_files(tmp_path, ["one.py"])) == 1


@each_limit
def test_the_command_takes_a_limit_from_its_option_or_its_environment(project, limit):
    assert _check(project).exit_code == 0
    for refused in (_check(project, limit.option, "1"), _check(project, env={limit.env: "1"})):
        assert refused.exit_code == 1
        assert limit.option in "".join(refused.output.split())
    assert _check(project, limit.option, "3", env={limit.env: "1"}).exit_code == 0
    assert limit.env not in os.environ


@each_limit
def test_the_command_refuses_a_limit_that_is_no_whole_number(project, limit):
    assert _check(project, limit.option, "0").exit_code == 2
    assert _check(project, env={limit.env: "lots"}).exit_code == 2


@each_limit
def test_run_check_and_verify_take_every_limit(limit):
    for command in ("run", "check", "verify"):
        assert limit.option in [name for p in main.commands[command].params for name in p.opts]


@each_limit
def test_an_assertion_cannot_raise_a_limit(project, limit):
    """What the server holds of an assertion is its parameters; none is read
    as a limit, by the option's name, the variable's or the reader's own."""
    named = {name: 9000 * MIB for name in (
        limit.env, limit.option.strip("-"), limit.option.strip("-").replace("-", "_"),
        "max_files", "max_size", "max_total_size")}
    refused = _check(project, limit.option, "1", **named)
    assert refused.exit_code == 1
    assert limit.option in "".join(refused.output.split())


@pytest.mark.parametrize("mib", [1, 32, 128])
def test_a_scope_that_may_be_read_may_be_explained(monkeypatch, mib):
    monkeypatch.setenv(LIMIT_TOTAL_SIZE.env, str(mib))
    assert max_source() >= max(MAX_SOURCE, LIMIT_TOTAL_SIZE.value())
