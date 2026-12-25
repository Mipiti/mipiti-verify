"""A text that names a file is refused as ``formal/TextNames.tla`` says: the
shipped check over every state of the module and every short text."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_the_shipped_check_is_the_modules():
    result = subprocess.run(
        [sys.executable, str(ROOT / "formal" / "check_text_names.py")],
        cwd=ROOT, capture_output=True, text=True, timeout=600,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "25851 states, TLC's" in result.stdout, result.stdout
    assert "13/13 regressions caught, 0 problems" in result.stdout, result.stdout
    assert "NO TEXT THAT NAMES A FILE IS SENT" in result.stdout
