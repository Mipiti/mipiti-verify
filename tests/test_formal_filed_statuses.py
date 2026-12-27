"""What an audit takes from the statuses a package files is
``formal/FiledStatuses.tla``: the shipped audit over every package of the
module, and the shipped runner over every run of it."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_the_shipped_audit_and_runner_are_the_module():
    result = subprocess.run(
        [sys.executable, str(ROOT / "formal" / "check_filed_statuses.py")],
        cwd=ROOT, capture_output=True, text=True, timeout=900,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "any package: 5683456 states" in result.stdout, result.stdout
    assert "15/15 regressions caught, 0 problems" in result.stdout, result.stdout
    assert "WHAT AN AUDIT PASSES WAS SIGNED" in result.stdout
