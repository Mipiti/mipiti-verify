"""Where a private key's PEM comes from: a file, or the PEM text itself.

Every private-key option (``--workspace-signing-key``, ``--customer-key``,
``--workspace-pq-signing-key``, ``--signing-key``), its environment variable
and its action input take either the path of a PEM file or the PEM text, so a
CI secret is passed as it is held, with no step writing it to disk first. The
text is told apart by its armour: PEM text begins ``-----BEGIN``, which no
path does. The text is read in memory and written nowhere, and an error names
it as given inline, never quoting it.
"""

from __future__ import annotations

from pathlib import Path

PEM_ARMOUR = "-----BEGIN"


def is_inline_pem(spec: str | Path) -> bool:
    """Whether ``spec`` is PEM text rather than a path."""
    return isinstance(spec, str) and spec.lstrip().startswith(PEM_ARMOUR)


def read_private_key_pem(spec: str | Path, what: str) -> tuple[bytes, str]:
    """The PEM bytes ``spec`` gives, and how an error names their source.

    ``what`` names the key (``"Workspace signing key"``). PEM text is used as
    given; anything else is a path, read here. An unreadable path raises
    ``ValueError`` with a message suitable for the CLI.
    """
    if is_inline_pem(spec):
        return str(spec).strip().encode("utf-8") + b"\n", f"{what} given inline"
    path = Path(spec)
    try:
        data = path.read_bytes()
    except OSError as e:
        raise ValueError(f"Cannot read {what[0].lower()}{what[1:]} at {path}: {e}") from e
    return data, f"{what} at {path}"
