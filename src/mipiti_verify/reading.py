"""Reading the originals a run encrypted, checked before anything is shown.

The server serves a sealed run: its ciphertexts, its locked keys and the run's
signature. Nothing of it is taken on the server's word. The rows are read out
of the signed statement itself; the statement has to be signed by the CI of
the repository and commit the seal names, or by a key the reader pins; each
row names its ciphertext and commits to the run's key. Only then is anything
decrypted, and the text shown only where the signature found inside, held to
the same rule, is over that text for that result. What does not match is
reported as altered, never as text.
"""

from __future__ import annotations

import base64
import gzip
import html
import io
import json
import secrets
from collections.abc import Callable
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from . import originals
from .originals import (
    OriginalsError,
    check_text,
    open_run_key,
    open_signature,
    open_text,
    predicate_hash,
    result_key,
    shared_keys,
    signature_key,
)
from .seen_locations import _repo_of
from .sigstore_signer import PREDICATE_TYPE

#: The most a signed statement's rows may unpack to.
MAX_ROWS_BYTES = 64 * 1024 * 1024


def _object(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _result(row: Any) -> tuple[str, int] | None:
    """Which result a row or a served original is of, or None where it names
    none."""
    aid, tier = _object(row).get("assertion_id"), _object(row).get("tier")
    return (aid, tier) if isinstance(aid, str) and type(tier) is int else None


def as_served(sealed: Any) -> dict[str, Any]:
    """A sealed run as the server sent it, each part an object or a list of
    objects as it should be, and empty where it is not: what is missing is
    refused where it is needed, and one run the server garbled stops no
    other."""
    held = _object(sealed)
    lists = {k: [e for e in held[k] if isinstance(e, dict)] if isinstance(held.get(k), list)
             else [] for k in ("originals", "locks")}
    return {**held, "context": _object(held.get("context")), "run": _object(held.get("run")),
            "locks": lists["locks"], "originals": [o for o in lists["originals"] if _result(o)]}


def _readable(rows: Any) -> list[dict[str, Any]]:
    """The signed rows; one naming an original of no result is refused."""
    if not isinstance(rows, list):
        raise OriginalsError("altered: the signed run cannot be read")
    held = [r for r in rows if isinstance(r, dict)]
    if any(isinstance(r.get("original"), dict) and _result(r) is None for r in held):
        raise OriginalsError("altered: the signed run cannot be read")
    return held


def _rows(statement: dict[str, Any], ctx: dict[str, Any]) -> list[dict[str, Any]]:
    """The result rows a verification statement signs, for the seal's own
    model."""
    predicate = _object(statement.get("predicate"))
    if statement.get("predicateType") != PREDICATE_TYPE:
        raise OriginalsError("altered: the signature is not over a verification run")
    if predicate.get("model_id") != ctx.get("model_id"):
        raise OriginalsError("altered: the signature is over another model's run")
    commit = str(_object(predicate.get("pipeline")).get("commit_sha") or "")
    if commit != str(ctx.get("commit") or ""):
        raise OriginalsError("altered: the signature is over a run of another commit")
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(
                base64.b64decode(predicate["compressed_payload"]))) as fh:
            raw = fh.read(MAX_ROWS_BYTES + 1)
        if len(raw) > MAX_ROWS_BYTES:
            raise OriginalsError("the signed run is too large to read")
        return _readable(json.loads(raw)["results"])
    except OriginalsError:
        raise
    except Exception as e:
        raise OriginalsError("altered: the signed run cannot be read") from e


def _sigstore_statement(bundle_json: str, ctx: dict[str, Any], repo: str,
                        verifier: Any) -> dict[str, Any]:
    from sigstore.models import Bundle  # noqa: PLC0415
    from sigstore.verify import policy  # noqa: PLC0415

    from .seen_locations import (  # noqa: PLC0415
        _OID_SOURCE_REPO_DIGEST,
        _OID_SOURCE_REPO_URI,
        _extension,
    )

    try:
        bundle = Bundle.from_json(bundle_json)
        if verifier is None:
            from sigstore.verify import Verifier  # noqa: PLC0415

            verifier = Verifier.production()
        _, payload = verifier.verify_dsse(bundle, policy.UnsafeNoOp())
        statement = json.loads(payload)
    except Exception as e:
        raise OriginalsError(f"altered: the run's signature does not verify: {e}") from e
    if not isinstance(statement, dict):
        raise OriginalsError("altered: the signature is over no statement")
    cert = bundle.signing_certificate
    signer = _repo_of(_extension(cert, _OID_SOURCE_REPO_URI))
    if signer != _repo_of(repo):
        raise OriginalsError(f"altered: the run was signed by {signer or 'no repository'}, "
                             f"not by {_repo_of(repo)}")
    if _extension(cert, _OID_SOURCE_REPO_DIGEST).lower() != str(ctx.get("commit")).lower():
        raise OriginalsError("altered: the run was signed at another commit")
    return statement


def signed_rows(run: dict[str, Any], ctx: dict[str, Any], *, repo: str, pinned: str = "",
                verifier: Any = None) -> list[dict[str, Any]]:
    """The rows of the run a seal belongs to, out of what was signed.
    ``repo`` is the repository as the reader knows it, host and all
    (``github.com/acme/app``): the seal's own word for it comes from the
    server, which could sign as a repository of the same name elsewhere.
    ``pinned`` is the fingerprint of the key a run without a CI identity is
    signed with, which the reader has from somewhere other than the server."""
    if _repo_of(repo).partition("/")[2] != str(ctx.get("repo") or "").lower():
        raise OriginalsError(f"the run is of {ctx.get('repo') or 'no repository'}, not of "
                             f"{_repo_of(repo)}")
    if run.get("sigstore_bundle"):
        return _rows(_sigstore_statement(str(run["sigstore_bundle"]), ctx, repo, verifier), ctx)
    if not (run.get("dsse_bundle") or run.get("signature")):
        raise OriginalsError("the run is unsigned: the server could have written it")
    if not pinned:
        raise OriginalsError("the run is signed with a key of your own: name its public key "
                             "with --trusted-key")
    if run.get("dsse_bundle"):
        from .customer_dsse_verifier import (  # noqa: PLC0415
            CustomerDsseVerificationError,
            verify_customer_dsse_bundle,
        )

        try:
            # The key the reader pins is enough to read by, as a CI identity
            # is: `audit` is what holds a run to a post-quantum signature.
            got = verify_customer_dsse_bundle(
                str(run["dsse_bundle"]), content_hash=str(run.get("content_hash") or ""),
                expected_fingerprint=pinned, require_post_quantum=False)
        except CustomerDsseVerificationError as e:
            raise OriginalsError(f"altered: {e}") from e
        return _rows(got.statement, ctx)
    return _workspace_rows(run, pinned)


def _workspace_rows(run: dict[str, Any], pinned: str) -> list[dict[str, Any]]:
    """A workspace key signs the hash of the rows' canonical text."""
    import hashlib  # noqa: PLC0415

    from cryptography.hazmat.primitives import serialization  # noqa: PLC0415

    from .customer_dsse_verifier import key_fingerprint  # noqa: PLC0415
    from .ecdsa_curves import ecdsa_for  # noqa: PLC0415

    text, pem = str(run.get("results_canonical") or ""), str(run.get("public_key_pem") or "")
    signed = "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()
    try:
        if key_fingerprint(pem) != pinned:
            raise OriginalsError("altered: the run was signed with a key other than the one "
                                 "you named")
        key = serialization.load_pem_public_key(pem.encode("utf-8"))
        key.verify(base64.b64decode(str(run["signature"])), signed.encode("utf-8"),
                   ecdsa_for(key))
        return _readable(json.loads(text))
    except OriginalsError:
        raise
    except Exception as e:
        raise OriginalsError("altered: the run's signature does not verify") from e


def inner_statement(bundle_json: str, ctx: dict[str, Any], *, repo: str, pinned: str = "",
                    verifier: Any = None) -> dict[str, Any]:
    """The statement of a seal's originals, out of the inner signature: signed
    by the CI of the reader's own repository at the seal's commit, or by the
    key the reader pins."""
    try:
        bundle = json.loads(bundle_json)
        own = bundle.get("kind") == "customer-dsse"
    except (ValueError, AttributeError, RecursionError) as e:
        raise OriginalsError("altered: the inner signature cannot be read") from e
    if not own:
        return _sigstore_statement(bundle_json, ctx, repo, verifier)
    if not pinned:
        raise OriginalsError("the explanations are signed with a key of your own: name its "
                             "public key with --trusted-key")
    from .customer_dsse_verifier import (  # noqa: PLC0415
        CustomerDsseVerificationError,
        verify_customer_dsse_bundle,
    )

    try:
        predicate = json.loads(base64.b64decode(bundle["payload"]))["predicate"]
        return verify_customer_dsse_bundle(
            bundle_json, content_hash=predicate_hash(predicate), expected_fingerprint=pinned,
            predicate_type=originals.PREDICATE_TYPE, require_post_quantum=False).statement
    except CustomerDsseVerificationError as e:
        raise OriginalsError(f"altered: the inner signature: {e}") from e
    except (ValueError, KeyError, TypeError, RecursionError) as e:
        raise OriginalsError("altered: the inner signature cannot be read") from e


@dataclass
class Opened:
    """One result as a reader is shown it."""

    assertion_id: str
    tier: int
    commit: str
    sent: dict[str, Any] = field(default_factory=dict)
    original: dict[str, Any] | None = None
    problem: str = ""


def run_key_of(sealed: dict[str, Any], rows: list[dict[str, Any]], private: Any) -> bytes:
    """The seal's run key, checked against the commitment its signed rows
    name: what a reader may lock to someone else."""
    ctx = sealed["context"]
    named = next((r["original"] for r in rows if isinstance(r.get("original"), dict)
                  and r["original"].get("seal") == ctx.get("seal")), None)
    if named is None:
        raise OriginalsError("altered: no signed result names this seal")
    return open_run_key(sealed.get("locks") or [], private, ctx, named.get("commitment"))


def open_sealed_run(sealed: dict[str, Any], private: Any, *, repo: str, pinned: str = "",
                    verifier: Any = None) -> list[Opened]:
    """Every result of one sealed run, opened with ``private``; a failure is
    told beside the result it concerns."""
    sealed = as_served(sealed)
    ctx = sealed["context"]
    held = {(o["assertion_id"], o["tier"]): o.get("ciphertext") for o in sealed["originals"]}
    commit = str(ctx.get("commit") or "")
    try:
        rows = signed_rows(sealed["run"], ctx, repo=repo, pinned=pinned, verifier=verifier)
    except OriginalsError as e:
        # A run that cannot be read is told even where it holds no original
        # that names its result.
        return [Opened(aid, tier, commit, problem=str(e))
                for aid, tier in sorted(held) or [("", 0)]]
    run_key: bytes | None = None
    shared: list[tuple[dict[tuple[str, int], bytes], bytes]] = []
    try:
        run_key, why = run_key_of(sealed, rows, private), ""
    except OriginalsError as e:
        why = str(e)
        try:
            shared = shared_keys(sealed["locks"], private, ctx)
            why = "this result was not shared with this key"
        except OriginalsError as e2:
            why = why if "nothing of this run" in str(e2) else str(e2)

    def keys_for(aid: str, tier: int) -> list[tuple[bytes, bytes]]:
        """The keys this reader may open a result with, each beside the one
        its signature opens with."""
        if run_key:
            return [(result_key(run_key, ctx, aid, tier), signature_key(run_key, ctx))]
        return [(held[(aid, tier)], signs) for held, signs in shared if (aid, tier) in held]

    # One signature for the seal, verified once: every row names the same.
    inner: dict[str, Any] | OriginalsError | None = None

    def opened(row: dict[str, Any], ciphertext: Any) -> dict[str, Any]:
        nonlocal inner
        aid, tier = row["assertion_id"], row["tier"]
        problem = OriginalsError(why)
        for key, signs in keys_for(aid, tier):
            try:
                text = open_text(key, ctx, row, ciphertext)
                if inner is None:
                    signature = open_signature(signs, ctx, row, sealed.get("signature"))
                    try:
                        inner = inner_statement(signature, ctx, repo=repo, pinned=pinned,
                                                verifier=verifier)
                    except OriginalsError as e:
                        inner = e
                if isinstance(inner, OriginalsError):
                    raise inner
                check_text(inner, ctx, aid, tier, text)
                return text.original
            except OriginalsError as e:
                problem = e
        raise problem

    out = []
    for row in rows:
        named = row.get("original")
        if not isinstance(named, dict) or named.get("seal") != ctx.get("seal"):
            continue
        aid, tier = row["assertion_id"], row["tier"]
        got = Opened(aid, tier, commit, sent=row)
        out.append(got)
        ciphertext = held.pop((aid, tier), None)
        try:
            if ciphertext is None:
                raise OriginalsError("the server did not serve this original")
            got.original = opened(row, ciphertext)
        except OriginalsError as e:
            got.problem = str(e)
    out += [Opened(aid, tier, commit, problem="altered: no signed result names this original")
            for aid, tier in sorted(held)]
    return out


# --- the page on the reader's own machine ----------------------------------------

_STYLE = """body{font:15px/1.5 system-ui,sans-serif;max-width:60rem;margin:2rem auto;padding:0 1rem;
color:#1a1a1a;background:#fff}pre{white-space:pre-wrap;background:#f5f5f5;padding:.8rem;
border-radius:6px}h2{font-size:1rem;margin-top:2rem}.bad{color:#a40000}
@media(prefers-color-scheme:dark){body{color:#e8e8e8;background:#161616}pre{background:#242424}
.bad{color:#ff8a80}}"""


def page(model_id: str, results: list[Opened]) -> str:
    """The whole page: no script, nothing loaded from anywhere."""
    e = html.escape
    parts = [f"<!doctype html><html lang=en><meta charset=utf-8><title>{e(model_id)}</title>"
             f"<style>{_STYLE}</style><h1>Original explanations of {e(model_id)}</h1>"
             "<p>Opened on this machine. An explanation is shown only where it matches its "
             "run's signature.</p>"]
    if not results:
        parts.append("<p>No original is held for this model.</p>")
    for r in results:
        verdict = f": {e(str(r.sent.get('result')))}" if r.sent.get("result") else ""
        parts.append(f"<h2>{e(r.assertion_id)}{verdict} "
                     f"<small>at {e(r.commit[:12])}</small></h2>")
        if r.original is None:
            parts.append(f"<p class=bad>{e(r.problem)}</p>")
            continue
        params = r.original.get("params")
        if params:
            parts.append(f"<pre>{e(json.dumps(params, indent=1, ensure_ascii=False))}</pre>")
        for name in ("reasoning", "details"):
            if r.original.get(name):
                parts.append(f"<pre>{e(str(r.original[name]))}</pre>")
    return "".join(parts)


def serve(body: str, announce: Callable[[str], None]) -> None:
    """Serve ``body`` once a reader's browser asks for it with the address's
    own token, on the loopback interface alone, and stop after it was read.
    Another page open in the browser cannot name the token, and a name that
    resolves here is refused by its Host."""
    token = secrets.token_urlsafe(32)
    done = {"read": False}

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            port = self.server.server_address[1]
            asked = parse_qs(urlparse(self.path).query).get("t", [""])[0]
            ok = self.headers.get("Host") == f"127.0.0.1:{port}" \
                and secrets.compare_digest(asked.encode(), token.encode()) and not done["read"]
            data = (body if ok else "Not found").encode("utf-8")
            self.send_response(200 if ok else 404)
            for name, value in (
                    ("Content-Type", "text/html; charset=utf-8"),
                    ("Content-Length", str(len(data))), ("Cache-Control", "no-store"),
                    ("Referrer-Policy", "no-referrer"), ("X-Content-Type-Options", "nosniff"),
                    ("Content-Security-Policy",
                     "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'")):
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(data)
            done["read"] = done["read"] or ok

        def log_message(self, *args: Any) -> None:
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        # Waits in short turns: the page is read on another thread.
        server.timeout = 0.5
        announce(f"http://127.0.0.1:{server.server_address[1]}/?t={token}")
        while not done["read"]:
            server.handle_request()


def pinned_fingerprint(path: str) -> str:
    """The fingerprint of a public key file the reader names."""
    from .customer_dsse_verifier import key_fingerprint  # noqa: PLC0415

    return key_fingerprint(Path(path).read_text(encoding="utf-8")) if path else ""


__all__ = ["Opened", "as_served", "inner_statement", "open_sealed_run", "page",
           "pinned_fingerprint", "run_key_of", "serve", "signed_rows"]
