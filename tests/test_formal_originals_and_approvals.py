"""``formal/check_originals_and_approvals.py`` runs under the ordinary test
suite: every state of ``OriginalsAndApprovals.tla`` through the shipped code,
and every regression caught."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_the_shipped_code_is_the_module():
    result = subprocess.run(
        [sys.executable, str(ROOT / "formal" / "check_originals_and_approvals.py")],
        cwd=ROOT, capture_output=True, text=True, timeout=600,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "54/54 regressions caught, 0 problems" in result.stdout, result.stdout
    assert ("READING, GIVING ACCESS, APPROVALS, FILING, REUSE, REPORTS, WHAT IS SHOWN AND "
            "CERTIFICATES ARE THE MODULE" in result.stdout)
