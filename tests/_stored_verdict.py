"""A stored tier-2 verdict as the server serves it back: the answer, under the
fingerprint this repository's CI made of it."""

from __future__ import annotations

from mipiti_verify.code_refs import KEY_BYTES, PathKey, PathKeys
from mipiti_verify.runner import _verdict_digest

KEYS = PathKeys((PathKey(b"k" * KEY_BYTES),))


def stored(evidence_hash, *, status="pass", reasoning="prior", n=3, assertion_id="asrt_x",
           keys=KEYS):
    digest = _verdict_digest(evidence_hash, assertion_id, status, n, reasoning, None)
    return {"evidence_hash": keys.fingerprint(digest), "status": status,
            "reasoning": reasoning, "consistency_n": n}


def keyed(runner):
    """``runner``, in a repository whose path key is :data:`KEYS`."""
    runner.checkout.__dict__["keys"] = KEYS
    return runner
