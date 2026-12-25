"""The committed path-key file is ``formal/PathKeyCopies.tla``'s: the shipped
functions walked over the module's states with real keys."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_the_shipped_file_is_the_module():
    result = subprocess.run(
        [sys.executable, str(ROOT / "formal" / "check_path_key_copies.py")],
        cwd=ROOT, capture_output=True, text=True, timeout=600,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "one machine and CI: 6752 states, TLC's" in result.stdout, result.stdout
    assert "9/9 regressions caught, 0 problems" in result.stdout, result.stdout
    assert "ONLY THOSE LISTED OPEN THE PATH KEY" in result.stdout
