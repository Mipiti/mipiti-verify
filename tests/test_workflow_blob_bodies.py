"""The release workflows write files to the repository through the git blobs
API. A file's encoded content travels as a JSON body (``--input``), never as
a ``-f`` argument: the kernel bounds one argument's length, and the README,
encoded, is past it."""

from __future__ import annotations

import re
from pathlib import Path

WORKFLOWS = Path(__file__).resolve().parents[1] / ".github" / "workflows"


def test_no_workflow_passes_file_content_as_an_argument():
    inline = []
    for wf in sorted(WORKFLOWS.glob("*.yml")):
        for n, line in enumerate(wf.read_text(encoding="utf-8").splitlines(), 1):
            if re.search(r'-[fF] "?content=', line):
                inline.append(f"{wf.name}:{n}: {line.strip()}")
    assert inline == [], "send blob content with --input:\n" + "\n".join(inline)


def test_the_blob_writers_send_a_json_body():
    for name in ("update-readme-pin.yml", "update-action-image.yml"):
        text = (WORKFLOWS / name).read_text(encoding="utf-8")
        assert '/git/blobs" --input "$RUNNER_TEMP/blob.json"' in text, name
