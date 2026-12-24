"""A machine's key is ``formal/OneMachineKey.tla``'s: the shipped commands
run in every state of the module."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_the_shipped_key_is_the_modules():
    result = subprocess.run(
        [sys.executable, str(ROOT / "formal" / "check_one_machine_key.py")],
        cwd=ROOT, capture_output=True, text=True, timeout=300,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "33 states, TLC's" in result.stdout, result.stdout
    assert "2/2 regressions caught, 0 problems" in result.stdout, result.stdout
    assert "A MACHINE KEEPS THE KEY ITS REPOSITORIES LIST" in result.stdout
