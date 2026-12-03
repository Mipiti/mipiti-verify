"""The tests run against this checkout's source.

An installed copy of the package (from PyPI, or another checkout) would
otherwise come first on the path, and every test would pass or fail against
code that is not the change under test.
"""

from pathlib import Path

import mipiti_verify


def test_the_package_under_test_is_this_checkouts_source():
    here = (Path(__file__).resolve().parents[1] / "src" / "mipiti_verify").resolve()
    imported = Path(mipiti_verify.__file__).resolve().parent
    assert imported == here, (
        f"the tests imported mipiti_verify from {imported}, not this checkout's {here}")
