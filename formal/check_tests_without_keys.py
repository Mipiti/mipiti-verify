"""The commands that run a project's code are TestsWithoutKeys.tla's.

``TestsWithoutKeysProofs.tla`` proves the module's properties; this checker
ties the shipped command line to its four steps. In a real repository with a
real machine key and a real key of CI's, each command is run with every
combination of keys in its environment and every file of tests that may reach
it:

- ``fetch-pairs`` (``Fetch``) needs the API key, writes what the server named
  whatever that is, and starts no process of the project's;
- ``attest-dependence`` and ``attest-reach`` (``RunTests``) run exactly the
  approved tests of the file, and nothing where a Mipiti key is held or
  CI's, which opens the paths, is not;
- ``attest-construction`` (``Compile``) compiles nothing where one is held;
- what each of the three starts is handed no key (``Given``).

Every name in ``keyless.KEYS`` is tried alone, and every ``MIPITI_*`` secret
the package reads must be in one of its two lists. Then regressions, each of
which must be caught.

Run from the repository root: ``python formal/check_tests_without_keys.py``.
"""

from __future__ import annotations

import base64
import contextlib
import itertools
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest.mock import MagicMock, patch

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from click.testing import CliRunner  # noqa: E402

from mipiti_verify import cli, keyless, machine_keys, path_key  # noqa: E402
from mipiti_verify.approvals import Tie, approve, approver_line  # noqa: E402
from mipiti_verify.checkout import Checkout  # noqa: E402
from mipiti_verify.languages.adapters import _common  # noqa: E402

API, CI = "MIPITI_API_KEY", machine_keys.CI_ENV_KEY
MODELLED = {"api": API, "machine": machine_keys.MACHINE.env_key,
            "sign": "MIPITI_ATTESTATION_KEY", "ci": CI}
TESTS = ("t1", "t2", "t3")
APPROVED = ("t1", "t2")
SECRET = re.compile(r"MIPITI_[A-Z0-9_]*(?:KEY|PASSPHRASE|TOKEN|SECRET)\b")
#: Read by the package and secret from nobody.
PUBLIC = {"MIPITI_ATTESTATION_PUBLIC_KEY"}


_RUN = subprocess.run


def _subsets(names):
    return [c for n in range(len(names) + 1) for c in itertools.combinations(names, n)]


class World:
    """A repository whose approver approved ``APPROVED``, and the server's
    word for each test."""

    def __init__(self, root: Path) -> None:
        self.root = root
        (root / "app").mkdir()
        (root / "app/guard.py").write_text("def check():\n    return True\n")
        (root / "test_guard.py").write_text(
            "".join(f"def test_{t}():\n    pass\n" for t in TESTS))
        (root / "probe.py").write_text("x = (\n")
        (root / ".mipiti").mkdir()
        machine = base64.b64encode(os.urandom(64)).decode()
        held = {machine_keys.MACHINE.env_key: machine}
        opening = machine_keys.load_opening_key(held)
        ci, public = machine_keys.new_ci_key()
        #: Real where the package uses the key: a wrong one would be refused.
        self.secrets = {**held, CI: ci}
        listed = path_key.give(
            path_key.waiting(path_key.start("laptop", opening.public_key().public_bytes_raw()),
                             "ci", public), opening, ["ci"])
        (root / ".mipiti/path-key").write_text(path_key.rewritten("", listed))
        private = machine_keys.load_approval_key(held)
        (root / ".mipiti/approvers").write_text(
            approver_line("laptop", private.public_key().public_bytes_raw()) + "\n")
        subprocess.run(["git", "init", "-q", str(root)], check=True)
        keys = path_key.open_keys(listed, opening)
        self.served = {}
        for t in TESTS:
            params = keys.seal_params("test_attested", {
                "test": f"test_guard.py::test_{t}", "mechanism": "app/guard.py::check"})
            self.served[t] = {"id": t, "type": "test_attested", "params": params,
                              "description": ""}
            if t in APPROVED:
                self.served[t]["approval"] = approve(private, "m1", "test_attested", params, "",
                                                     Tie("CTRL-1", ""))
        self.started: list[dict] = []
        self.named: list[str] = []

    def _process(self, argv, **kw):
        """Stands in for every process of the project's a command starts."""
        if argv[0] == "git":
            return _RUN(argv, **kw)
        self.started.append(kw["env"])
        self.named += [t for t in TESTS if any(f"test_{t}" in str(a) for a in argv)]
        # coverage is installed; a test fails, a probe does not compile.
        code = 0 if "import coverage" in argv else 1
        return subprocess.CompletedProcess(argv, code, "SyntaxError", "")

    def invoke(self, env: dict, *args: str, payload=None):
        self.started, self.named = [], []
        client = MagicMock()
        client.get_all_assertions.return_value = payload
        clean = {k: v for k, v in os.environ.items()
                 if not k.startswith(("MIPITI_", "GITHUB_", "CI_", "ACTIONS_", "SIGSTORE_"))}
        # The machine running this checker lends the commands no key of its own.
        clean["XDG_CONFIG_HOME"] = str(self.root.parent / "none")
        with patch.dict(os.environ, {**clean, **env}, clear=True), \
                patch.object(machine_keys, "_keyring", lambda: None), \
                patch.object(_common.subprocess, "run", self._process), \
                patch.object(cli, "MipitiClient", return_value=client):
            return CliRunner().invoke(cli.main, [
                *args, "--project-root", str(self.root)])


def _env(world: World, names) -> dict:
    return {k: world.secrets.get(k, "secret") for k in (MODELLED.get(n, n) for n in names)}


def problems(world: World) -> list[str]:
    out: list[str] = []
    held_sets = _subsets(tuple(MODELLED)) + [(k, "ci") for k in sorted(FORBIDDEN)]
    pairs = world.root / "pairs.json"
    commit = ("--commit", "a" * 40)

    def expect(what: str, ok: bool) -> None:
        if not ok:
            out.append(what)

    for held in held_sets:
        env = _env(world, held)
        beside = any(MODELLED.get(n, n) in FORBIDDEN for n in held)
        for named in _subsets(TESTS):
            at = f"holding {held}, named {named}"
            served = [world.served[t] for t in named]
            # Fetch.
            if env.get(API):
                pairs.unlink(missing_ok=True)
                got = world.invoke(env, "fetch-pairs", "m1", "--repo", "a/b", "--output",
                                   str(pairs), payload={"controls": {"CTRL-1": served}})
                expect(f"fetch {at}: {got.output}", got.exit_code == 0 and not world.started)
                expect(f"fetch {at}: another file",
                       pairs.is_file() and keyless.read_pairs(pairs) == ("m1", served))
            # RunTests: signed by nobody, so the key it may hold is only read.
            keyless.write_pairs(pairs, "m1", served)
            for command in ("attest-dependence", "attest-reach"):
                with patch.object(cli, "_write_run_attestation",
                                  return_value=(pairs, "unsigned")):
                    world.invoke(env, command, "--runner", "pytest", "--pairs-from",
                                 str(pairs), *commit)
                want = set() if beside or CI not in env else set(named) & set(APPROVED)
                expect(f"{command} {at}: ran {sorted(set(world.named))}, want {sorted(want)}",
                       set(world.named) == want)
                expect(f"{command} {at}: started beside a key", not (beside and world.started))
                expect(f"{command} {at}: handed a key", not _handed(world))
        # Compile.
        with patch.object(cli, "_write_run_attestation", return_value=(pairs, "unsigned")), \
                patch("mipiti_verify.attestation.sign_statement",
                      return_value=("{}", "unsigned")):
            world.invoke(env, "attest-construction", "--boundary-type", "T", "--probe",
                         str(world.root / "probe.py"), "--build-cmd", "cc {file}", *commit)
        expect(f"construction holding {held}: started {len(world.started)}",
               bool(world.started) != beside)
        expect(f"construction holding {held}: handed a key", not _handed(world))
    return out


#: Taken here, before any regression replaces the package's.
FORBIDDEN = frozenset(keyless.KEYS)
SECRETS = FORBIDDEN | frozenset(keyless.OWN_KEYS)


def _handed(world: World) -> bool:
    return any(SECRETS & set(env) for env in world.started)


def unlisted() -> list[str]:
    """Secrets the package reads that neither list names."""
    read = {m for p in (ROOT / "src").rglob("*.py")
            for m in SECRET.findall(p.read_text(encoding="utf-8"))}
    return sorted(read - SECRETS - PUBLIC)


@contextlib.contextmanager
def _mutant(name: str):
    if name == "beside_keys":
        change = patch.object(keyless, "held_keys", lambda env: [])
    elif name == "api_key_only":
        change = patch.object(keyless, "KEYS", (API,))
    elif name == "all_handed":
        change = patch.object(_common, "child_env", dict)
    elif name == "own_key_handed":
        change = patch.object(keyless, "OWN_KEYS", ())
    else:  # file_trusted
        def admit(self, model_id, served):
            return {**served, "params": self.keys.open_params(served["type"],
                                                              served["params"])}, "", ""
        change = patch.object(Checkout, "admit", admit)
    with change:
        yield


MUTANTS = ("beside_keys", "api_key_only", "all_handed", "own_key_handed", "file_trusted")


def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        world = World(Path(tmp))
        found = problems(world) + [f"{n} is read and in neither list" for n in unlisted()]
        caught = 0
        for name in MUTANTS:
            with _mutant(name):
                if problems(world):
                    caught += 1
                else:
                    found.append(f"regression {name} was not caught")
    print(f"tests without keys: {caught}/{len(MUTANTS)} regressions caught, "
          f"{len(found)} problems")
    for p in found[:30]:
        print("  " + p)
    if not found:
        print("NO CODE RUNS BESIDE A KEY")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
