"""``formal/check_tests_without_keys.py`` runs under the ordinary test suite:
the commands that run a project's code are ``TestsWithoutKeys.tla``'s, and
every regression is caught."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_the_shipped_commands_are_the_module():
    result = subprocess.run(
        [sys.executable, str(ROOT / "formal" / "check_tests_without_keys.py")],
        cwd=ROOT, capture_output=True, text=True, timeout=600,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "5/5 regressions caught, 0 problems" in result.stdout, result.stdout
    assert "NO CODE RUNS BESIDE A KEY" in result.stdout
