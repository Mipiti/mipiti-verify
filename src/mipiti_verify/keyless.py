"""The job that runs the project's own code holds no Mipiti key.

A test, a build script, or anything either loads can read the environment of
the process that started it and, on most runners, of that process's parent.
So the commands that run them refuse to start where a key is held
(:func:`held_keys`), and what they start is not handed the two they may hold
(:func:`child_env`): an attestation's signing key, and CI's key to the path
key, which can approve nothing and opens only the names of files that code
can list for itself.

The tests a model names are fetched where the key is, by a command that runs
nothing, into a file (:func:`write_pairs`). The file holds each check as the
server served it, its references encrypted and its approval beside it, so the
job that reads it (:func:`read_pairs`) checks the approvals itself and trusts
neither the server nor whoever carried the file.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Mapping

#: Keys no command that runs the project's code may be started beside.
KEYS = ("MIPITI_API_KEY", "MIPITI_MACHINE_KEY", "MIPITI_SEEN_AGENT_KEY", "MIPITI_SEEN_KEY",
        "MIPITI_CUSTOMER_SIGNING_KEY", "MIPITI_CUSTOMER_SIGNING_KEY_PASSPHRASE",
        "MIPITI_WORKSPACE_SIGNING_KEY", "MIPITI_WORKSPACE_PQ_SIGNING_KEY")
#: Keys such a command may use itself, and hands to nothing it starts.
OWN_KEYS = ("MIPITI_ATTESTATION_KEY", "MIPITI_ATTESTATION_KEY_PASSPHRASE", "MIPITI_CI_KEY")

PAIRS_FILE = ".mipiti/test-pairs.json"
FORMAT = 1
#: What an approval covers, the approval, and a name to report it by.
FIELDS = ("id", "type", "params", "description", "approval")
MAX_BYTES = 32 * 1024 * 1024


class PairsError(ValueError):
    """A file of fetched pairs that cannot be read."""


def held_keys(env: Mapping[str, str]) -> list[str]:
    """The keys in ``env`` that code run from here could read."""
    return [name for name in KEYS if env.get(name)]


def child_env(env: Mapping[str, str]) -> dict[str, str]:
    """``env`` as a command started from here is given it."""
    return {k: v for k, v in env.items() if k not in KEYS and k not in OWN_KEYS}


def checks_of(payload: Mapping[str, Any]) -> list[dict[str, Any]]:
    """The served checks that name a test and a mechanism, as served."""
    found: list[dict[str, Any]] = []
    for block in ("controls", "assumptions"):
        held = payload.get(block)
        for served in (held.values() if isinstance(held, dict) else ()):
            for a in served or []:
                if (isinstance(a, dict) and a.get("type") == "test_attested"
                        and (a.get("params") or {}).get("mechanism")):
                    found.append({k: a[k] for k in FIELDS if k in a})
    return found


def write_pairs(path: Path, model_id: str, checks: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"format": FORMAT, "model_id": model_id, "checks": checks},
                               indent=1, sort_keys=True) + "\n", encoding="utf-8")


def read_pairs(path: Path) -> tuple[str, list[dict[str, Any]]]:
    """``(the model, its checks)``: nothing of them is trusted yet."""
    try:
        if path.stat().st_size > MAX_BYTES:
            raise PairsError(f"{path} is larger than {MAX_BYTES} bytes")
        held = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError) as e:
        if isinstance(e, PairsError):
            raise
        raise PairsError(f"{path} cannot be read as fetched pairs: {e}") from e
    if not isinstance(held, dict) or held.get("format") != FORMAT:
        raise PairsError(f"{path} is not in a form this version reads: fetch it again with "
                         "'mipiti-verify fetch-pairs'")
    model_id, checks = held.get("model_id"), held.get("checks")
    if (not isinstance(model_id, str) or not model_id or not isinstance(checks, list)
            or not all(isinstance(c, dict) and isinstance(c.get("params") or {}, dict)
                       for c in checks)):
        raise PairsError(f"{path} names no model, or holds something other than checks")
    return model_id, checks


__all__ = ["FIELDS", "FORMAT", "KEYS", "OWN_KEYS", "PAIRS_FILE", "PairsError", "checks_of",
           "child_env", "held_keys", "read_pairs", "write_pairs"]
