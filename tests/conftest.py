"""Shared test fixtures for mipiti-verify tests."""

from pathlib import Path

import pytest


@pytest.fixture
def project_root(tmp_path: Path) -> Path:
    """Create a temporary project root with common test files."""
    return tmp_path


@pytest.fixture
def python_file(project_root: Path) -> Path:
    """Create a sample Python file."""
    f = project_root / "app.py"
    f.write_text(
        '''import os
from hashlib import sha256

class AuthService:
    """Authentication service."""

    @require_auth
    def validate_input(self, data: str) -> bool:
        """Validate input data length."""
        try:
            if len(data) > 1000:
                raise ValueError("Input too long")
            return True
        except ValueError as e:
            return False

    def check_password(self, password: str) -> bool:
        """Check password strength."""
        return len(password) >= 8

def process_request(request):
    """Process an API request."""
    validate_input(request.body)
    return {"status": "ok"}
''',
        encoding="utf-8",
    )
    return f


@pytest.fixture
def js_file(project_root: Path) -> Path:
    """Create a sample JavaScript file."""
    f = project_root / "server.js"
    f.write_text(
        '''const express = require('express');
const helmet = require('helmet');

const app = express();
app.use(helmet());

function handleAuth(req, res) {
    try {
        const token = req.headers['authorization'];
        if (!token) {
            res.set('X-Frame-Options', 'DENY');
            return res.status(401).json({ error: 'Unauthorized' });
        }
    } catch(err) {
        return res.status(500).json({ error: 'Internal error' });
    }
}

module.exports = { handleAuth };
''',
        encoding="utf-8",
    )
    return f


@pytest.fixture
def config_json(project_root: Path) -> Path:
    """Create a sample JSON config."""
    f = project_root / "config.json"
    f.write_text(
        '{"database": {"host": "localhost", "port": 5432}, "debug": false, "secret_key": "changeme"}',
        encoding="utf-8",
    )
    return f


@pytest.fixture
def env_file(project_root: Path) -> Path:
    """Create a sample .env file."""
    f = project_root / ".env"
    f.write_text(
        "DATABASE_URL=postgres://localhost:5432/mydb\nSECRET_KEY=changeme\nDEBUG=false\n",
        encoding="utf-8",
    )
    return f


@pytest.fixture
def requirements_txt(project_root: Path) -> Path:
    """Create a sample requirements.txt."""
    f = project_root / "requirements.txt"
    f.write_text(
        "flask>=2.0\nrequests==2.31.0\npydantic>=2.0,<3.0\ncryptography\n",
        encoding="utf-8",
    )
    return f


@pytest.fixture
def package_json(project_root: Path) -> Path:
    """Create a sample package.json."""
    f = project_root / "package.json"
    f.write_text(
        '{"name": "myapp", "dependencies": {"express": "^4.18.0", "helmet": "^7.0.0"}, "devDependencies": {"jest": "^29.0.0"}}',
        encoding="utf-8",
    )
    return f


# A CI runner exports the commit and workload-identity variables the verifier
# reads to decide what it is verifying and who signed it. A fixture project
# built under tmp_path has its own commit, so a test that inherits the runner's
# environment verifies against the wrong one -- passing on a workstation, where
# the variables are absent, and failing only in CI. Clear them for every test;
# one that wants a variable sets it explicitly and still wins, because
# monkeypatch.setenv in the test body runs after this fixture.
_AMBIENT_CI_ENV = (
    # which CI this is, which decides the variables the commit is read from
    "GITHUB_ACTIONS", "GITLAB_CI",
    # commit under verification
    "GITHUB_SHA", "CI_COMMIT_SHA", "CIRCLE_SHA1", "BUILDKITE_COMMIT",
    # workload identity for keyless signing
    "GITHUB_WORKFLOW_REF", "CI_JOB_JWT_V2", "CI_PROJECT_URL", "SIGSTORE_ID_TOKEN",
    "CI_CONFIG_PATH", "CI_COMMIT_REF_NAME", "CI_SERVER_URL",
)


@pytest.fixture(autouse=True)
def _no_ambient_ci_env(monkeypatch):
    for var in _AMBIENT_CI_ENV:
        monkeypatch.delenv(var, raising=False)


# A served value is folded at the terminal's width, so a phrase a test looks for
# could be split wherever a temporary path happens to end. Every test has a wide
# terminal; one about folding sets the width it is about.
@pytest.fixture(autouse=True)
def _wide_terminal(monkeypatch):
    monkeypatch.setenv("COLUMNS", "1000")


# The command line refuses a classically signed artifact unless told
# otherwise, and most fixtures here are signed with ECDSA alone because they
# test something else. Every test runs as with --allow-classical; a test of
# the default removes the variable (`requires_post_quantum_by_default`). The
# switch a run sets is put back after each test, so no test reads another's.
@pytest.fixture(autouse=True)
def _classical_fixtures_allowed(monkeypatch):
    from mipiti_verify import post_quantum
    from mipiti_verify.cli import REQUIRE_PQ_ENVVAR
    monkeypatch.setenv(REQUIRE_PQ_ENVVAR, "0")
    monkeypatch.setitem(post_quantum.REQUIRE, "on", False)


# A run verifies only what a listed key approved, with its references
# encrypted. Most fixtures here serve plain assertions because they test
# something else: for them a repository's key is fixed and every assertion
# reads as approved, opened as it is served. A test of the real rule asks for
# `real_checkout`, which the fixture below leaves alone.
@pytest.fixture(autouse=True)
def _plain_fixtures_admitted(request, monkeypatch):
    if "real_checkout" in request.fixturenames:
        return
    from mipiti_verify.checkout import Checkout
    from mipiti_verify.code_refs import PathKey, PathKeys
    monkeypatch.setattr(Checkout, "keys", PathKeys((PathKey(bytes(range(64))),)))
    monkeypatch.setattr(Checkout, "admit", lambda self, model_id, served: (served, "", ""))


@pytest.fixture
def real_checkout():
    """The rule as a user's run applies it."""


@pytest.fixture
def requires_post_quantum_by_default(monkeypatch):
    """The command line as a user runs it: no variable, so the default holds."""
    from mipiti_verify.cli import REQUIRE_PQ_ENVVAR
    monkeypatch.delenv(REQUIRE_PQ_ENVVAR, raising=False)
