"""The job that runs a project's tests holds no Mipiti key: a real test, run by
the real commands, looks for one."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import pytest
from click.testing import CliRunner

from mipiti_verify import keyless
from mipiti_verify.cli import main

# A test that writes down every environment variable it was given.
SPY = ("import json, os\nfrom guard import check\n\n\ndef test_it():\n"
       "    with open('env.json', 'w') as fh:\n        json.dump(dict(os.environ), fh)\n"
       "    assert check()\n")
PAIR = "test_guard.py::test_it=guard.py::check"


@pytest.fixture
def project(tmp_path, monkeypatch):
    for name in (*keyless.KEYS, *keyless.OWN_KEYS):
        monkeypatch.delenv(name, raising=False)
    (tmp_path / "guard.py").write_text("def check():\n    return True\n")
    (tmp_path / "test_guard.py").write_text(SPY)
    return tmp_path


def _attest(project, command="attest-dependence", *more):
    return CliRunner().invoke(main, [
        command, "--project-root", str(project), "--commit", "a" * 40,
        "--runner", "pytest", *(more or ("--pair", PAIR))])


@pytest.mark.parametrize("command", ["attest-dependence", "attest-reach"])
@pytest.mark.parametrize("name", keyless.KEYS)
def test_no_test_runs_beside_a_key(project, monkeypatch, command, name):
    monkeypatch.setenv(name, "s3cret-value")
    got = _attest(project, command)
    assert got.exit_code == 1 and name in got.output and "fetch-pairs" in got.output
    assert "s3cret-value" not in got.output
    assert not (project / "env.json").exists()


def test_a_probe_is_not_compiled_beside_a_key(project, monkeypatch):
    monkeypatch.setenv("MIPITI_API_KEY", "k")
    (project / "probe.c").write_text("x")
    got = CliRunner().invoke(main, [
        "attest-construction", "--boundary-type", "T", "--probe", str(project / "probe.c"),
        "--build-cmd", f"{sys.executable} -c \"open('built','w')\"",
        "--project-root", str(project), "--commit", "a" * 40])
    assert got.exit_code == 1 and "MIPITI_API_KEY" in got.output
    assert not (project / "built").exists()


def test_a_test_is_not_handed_the_key_its_attestation_is_signed_with(project, monkeypatch):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    pem = ec.generate_private_key(ec.SECP256R1()).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()).decode()
    monkeypatch.setenv("MIPITI_ATTESTATION_KEY", pem)
    monkeypatch.setenv("PROJECT_SETTING", "kept")
    got = _attest(project)
    assert got.exit_code == 0 and "customer_key" in got.output, got.output
    seen = json.loads((project / "env.json").read_text())
    assert seen["PROJECT_SETTING"] == "kept"
    assert "PRIVATE KEY" not in json.dumps(seen)


def test_an_empty_variable_is_no_key(project, monkeypatch):
    monkeypatch.setenv("MIPITI_API_KEY", "")
    assert _attest(project).exit_code == 0


@pytest.mark.parametrize("text", [
    "", "[]", "{", '{"format": 2, "model_id": "m", "checks": []}',
    '{"format": 1, "model_id": "", "checks": []}', '{"format": 1, "model_id": "m"}',
    '{"format": 1, "model_id": "m", "checks": ["x"]}',
    '{"format": 1, "model_id": "m", "checks": [{"params": "x"}]}', "[" * 100_000])
def test_a_file_that_is_not_fetched_pairs_is_refused(project, text):
    (project / "pairs.json").write_text(text)
    got = _attest(project, "attest-dependence", "--pairs-from", str(project / "pairs.json"))
    assert got.exit_code == 1 and "Error:" in got.output and got.exception.code == 1
    assert not (project / "env.json").exists()


def test_the_file_holds_what_an_approval_covers_and_nothing_else(tmp_path):
    served = {"id": "a", "type": "test_attested", "params": {"test": "t", "mechanism": "m"},
              "description": "d", "approval": "v1", "tier1_details": "text", "created_by": "x"}
    payload = {"controls": {"C": [served, {"type": "test_attested", "params": {"test": "t"}},
                                  {"type": "file_exists", "params": {"mechanism": "m"}}]},
               "assumptions": {"A": [dict(served, id="b")]},
               "functional_tests": {"F": [dict(served, id="c")]}}
    checks = keyless.checks_of(payload)
    assert [c["id"] for c in checks] == ["a", "b", "c"]
    assert all(set(c) == set(keyless.FIELDS) for c in checks)
    path = tmp_path / "new" / "pairs.json"
    keyless.write_pairs(path, "m1", checks)
    assert keyless.read_pairs(path) == ("m1", checks)


def test_a_command_that_runs_tests_takes_a_file_and_no_key():
    for command in ("attest-dependence", "attest-reach"):
        said = CliRunner().invoke(main, [command, "--help"]).output
        assert "--pairs-from" in said
        assert "--from-model" not in said and "--api-key" not in said


def test_the_readme_puts_the_key_in_no_job_that_runs_tests():
    text = (Path(__file__).resolve().parent.parent / "README.md").read_text(encoding="utf-8")
    assert "--from-model" not in text
    section = text.split("#### Dependence and reach in a job of their own")[1].split("\n#### ")[0]
    jobs = section.split("```yaml")[1].split("```")[0].split("\n  test:")[1].split("\n  verify:")
    assert "--pairs-from" in jobs[0]
    # CI's key alone, which approves nothing, and not beside the project's own test run.
    assert re.findall(r"secrets\.(\w+)", jobs[0]) == ["MIPITI_CI_KEY"]
    assert "secrets." not in jobs[0].split("run: pytest")[0]
    assert "attest-dependence" in jobs[0].split("secrets.")[0].rpartition("\n      - ")[2]
