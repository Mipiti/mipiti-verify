"""Synchronous HTTP client for the Mipiti verification API."""

from __future__ import annotations

import os
import re
from collections.abc import Iterator
from importlib import metadata
from typing import Any
from urllib.parse import quote, unquote

import httpx

DEFAULT_BASE_URL = "https://api.mipiti.io"

#: Names the package and version a request comes from, so the platform can
#: tell one too old for it which to install.
CLIENT_HEADER = "X-Mipiti-Client"


#: What the server serves assertions under: each maps what they are evidence
#: for (a control, an assumption, a functional test) to its assertions.
GROUPS = ("controls", "assumptions", "functional_tests")


def by_subject(payload: Any) -> dict[str, list[Any]]:
    """The assertions ``payload`` serves, of every group, by what they are
    evidence for."""
    found: dict[str, list[Any]] = {}
    for group in GROUPS:
        held = payload.get(group) if isinstance(payload, dict) else None
        for subject, assertions in (held.items() if isinstance(held, dict) else ()):
            if isinstance(assertions, list):
                found.setdefault(subject, []).extend(assertions)
    return found


def _client_name() -> str:
    try:
        return f"mipiti-verify/{metadata.version('mipiti-verify')}"
    except metadata.PackageNotFoundError:  # run from a source tree
        return "mipiti-verify/0"

# How much of the response body to surface in the diagnostic message on
# HTTP errors. Trimmed because some endpoints return verbose validation
# detail (e.g. FastAPI's 422 with per-field errors) and we don't want to
# spam CI logs, but enough to identify the root cause.
_ERROR_BODY_PREVIEW_CHARS = 2000


def _raise_for_status_with_body(resp: httpx.Response) -> None:
    """Drop-in replacement for ``resp.raise_for_status()`` that surfaces
    the response body in the raised exception.

    Stock httpx prints only the status line + URL on error, which makes
    diagnosing 4xx/5xx from the API painful — a 422 from FastAPI carries
    the failing field path and message in the body, but the default error
    swallows it. This helper preserves the same exception type
    (``httpx.HTTPStatusError``) so callers that catch it still work, but
    enriches the message with up to ``_ERROR_BODY_PREVIEW_CHARS`` of
    response content.
    """
    if not resp.is_error:
        return
    try:
        body = resp.text or "(empty body)"
    except Exception as e:
        body = f"(could not read body: {e})"
    if len(body) > _ERROR_BODY_PREVIEW_CHARS:
        body = body[:_ERROR_BODY_PREVIEW_CHARS] + " …(truncated)"
    raise httpx.HTTPStatusError(
        f"HTTP {resp.status_code} {resp.reason_phrase} for {resp.request.url}\n"
        f"Response body: {body}",
        request=resp.request,
        response=resp,
    )


class UnsafePath(ValueError):
    """A request path with a dot segment: an id that would move the request
    to another endpoint."""


def is_dot_segment(seg: str) -> bool:
    """Whether a path segment is a dot segment in any form a URL resolver
    reads as one: ``.`` or ``..``, with either dot written ``%2e`` (either
    case), and with any tab or newline deleted, as the WHATWG URL standard
    reads it (httpx does neither, but a proxy on the way may)."""
    read = seg.replace("\t", "").replace("\n", "").replace("\r", "")
    return read.lower().replace("%2e", ".") in (".", "..")


def _seg(value: Any) -> str:
    """``value`` as exactly one path segment: percent-encoded so nothing in it
    acts as structure (``/``, ``\\``, ``?``, ``#``, ``%``, controls), and
    refused when empty or a dot segment, which no encoding stops a resolver
    reading. Every id a request path carries goes through here
    (``tests/test_path_guard.py`` fails a path that interpolates anything
    else)."""
    text = str(value)
    if not text or is_dot_segment(text):
        raise UnsafePath(f"refused {text!r} as a path segment")
    return quote(text, safe="")


class _GuardedClient(httpx.Client):
    """An ``httpx.Client`` that sends a request only to the path it was
    written for. Ids reach paths encoded (``_seg``); this is the backstop for
    any path. httpx builds the request, resolving the path as it will send
    it, and the request is refused unless that path is the path as written
    (both read with percent-encoding undone): whatever httpx would drop or
    climb is caught without a list of the forms it reads as dots. The dot
    forms httpx leaves alone (``is_dot_segment``) are refused too, since a
    proxy on the way may resolve them."""

    def build_request(self, method, url, *args, **kwargs):
        text = str(url)
        absolute = re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", text) is not None
        written = text.split("#", 1)[0].split("?", 1)[0]
        if absolute:
            written = re.sub(r"^[a-zA-Z][a-zA-Z0-9+.-]*://[^/]*", "", written)
        if any(is_dot_segment(seg) for seg in written.split("/")):
            raise UnsafePath(f"refused a request path with a dot segment: {written!r}")
        request = super().build_request(method, url, *args, **kwargs)
        sent = request.url.raw_path.decode("ascii").split("?", 1)[0]
        if not absolute:
            written = self.base_url.raw_path.decode("ascii").rstrip("/") + written
        if unquote(sent) != unquote(written):
            raise UnsafePath(f"refused a request path the resolver moves: {written!r} "
                             f"would be sent as {sent!r}")
        return request


class MipitiClient:
    """Sync httpx client for pulling pending assertions and submitting results."""

    def __init__(
        self,
        api_key: str | None = None,
        base_url: str | None = None,
    ) -> None:
        self.api_key = api_key or os.environ.get("MIPITI_API_KEY", "")
        self.base_url = (
            base_url or os.environ.get("MIPITI_BASE_URL", DEFAULT_BASE_URL)
        ).rstrip("/")
        if not self.api_key:
            raise ValueError(
                "MIPITI_API_KEY is required. Set it as an environment variable "
                "or pass api_key= to MipitiClient."
            )
        self.key_scope = "verifier" if self.api_key.startswith("mv_") else "developer"
        from ._tls import tls_context
        self._client = _GuardedClient(
            base_url=self.base_url,
            headers={"X-API-Key": self.api_key, CLIENT_HEADER: _client_name()},
            timeout=httpx.Timeout(connect=10.0, read=120.0, write=10.0, pool=10.0),
            verify=tls_context(),
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> MipitiClient:
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    # ------------------------------------------------------------------
    # Pending assertions (CI pull)
    # ------------------------------------------------------------------

    def get_pending(
        self, model_id: str, tier: int = 1, stale_after: int = 24, repo: str = "",
    ) -> dict[str, Any]:
        """GET /api/models/{id}/verification/pending?tier={t}&repo={r}

        Returns ``{"model_id": ..., "tier": ..., <group>: {id: [assertions]}}``, the groups
        :data:`GROUPS` (:func:`by_subject`).
        """
        params: dict[str, Any] = {"tier": tier, "stale_after": stale_after}
        if repo:
            params["repo"] = repo
        resp = self._client.get(
            f"/api/models/{_seg(model_id)}/verification/pending",
            params=params,
        )
        _raise_for_status_with_body(resp)
        return resp.json()

    # ------------------------------------------------------------------
    # All assertions (for --reverify mode)
    # ------------------------------------------------------------------

    def get_all_assertions(self, model_id: str, repo: str = "") -> dict[str, Any]:
        """GET /api/models/{id}/verification/assertions?repo={r}

        Returns ``{"model_id": ..., <group>: {id: [assertions]}}``, the groups
        :data:`GROUPS` (:func:`by_subject`).
        """
        params: dict[str, Any] = {}
        if repo:
            params["repo"] = repo
        resp = self._client.get(
            f"/api/models/{_seg(model_id)}/verification/assertions",
            params=params,
        )
        _raise_for_status_with_body(resp)
        return resp.json()

    # ------------------------------------------------------------------
    # Submit results
    # ------------------------------------------------------------------

    def submit_results(
        self,
        model_id: str,
        pipeline: dict[str, Any],
        results: list[dict[str, Any]],
        bundle: str = "",
        signed_hash: str = "",
        content_hash: str = "",
        dsse_bundle: str = "",
        pq_algorithm: str = "",
        pq_signature: str = "",
        pq_key_fingerprint: str = "",
        originals: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """POST /api/models/{id}/verification/results

        CI-side attestation is carried by `bundle` — a Sigstore bundle (JSON-
        serialised, bundle_v0.3) minted locally from the runner's OIDC token.
        The raw token never leaves the runner; the backend verifies the bundle
        against the Sigstore transparency log.

        CI without OIDC supplies `dsse_bundle`: the same statement as a
        self-contained DSSE attestation (standard DSSE / in-toto) signed
        offline with the ECDSA P-256 key the workspace registered. The backend
        verifies it against that key and stores it opaquely in the audit
        envelope; no network at sign or verify time.

        ``signed_hash`` and ``pq_*`` go with `bundle` alone: the run's results
        hash and the workspace's ML-DSA-87 companion signature over it,
        required by a workspace that registered one. A `dsse_bundle` carries
        the companion's signature itself.

        ``originals`` are the unfiltered explanations, encrypted for the
        readers the repository lists; the server holds no key to them. Each
        result names its own by commitment.
        """
        body: dict[str, Any] = {
            "pipeline": pipeline,
            "results": results,
            "content_hash": content_hash,
        }
        if originals:
            body["originals"] = originals
        if bundle:
            body["bundle"] = bundle
        if signed_hash:
            body["signed_hash"] = signed_hash
        if dsse_bundle:
            body["dsse_bundle"] = dsse_bundle
        if pq_signature:
            body["pq_algorithm"] = pq_algorithm
            body["pq_signature"] = pq_signature
            body["pq_key_fingerprint"] = pq_key_fingerprint

        resp = self._client.post(
            f"/api/models/{_seg(model_id)}/verification/results",
            json=body,
        )
        _raise_for_status_with_body(resp)
        return resp.json()

    # ------------------------------------------------------------------
    # Model listing (for --all mode)
    # ------------------------------------------------------------------

    def list_models(self) -> list[dict[str, Any]]:
        """GET /api/models — list models accessible by this API key's workspace."""
        resp = self._client.get("/api/models")
        _raise_for_status_with_body(resp)
        return resp.json()

    # ------------------------------------------------------------------
    # Model / controls info (for context)
    # ------------------------------------------------------------------

    def get_model(self, model_id: str) -> dict[str, Any]:
        """GET /api/models/{id} — full model with controls."""
        resp = self._client.get(f"/api/models/{_seg(model_id)}")
        _raise_for_status_with_body(resp)
        return resp.json()

    def get_controls(self, model_id: str, component_id: str = "") -> dict[str, Any]:
        """GET /api/models/{id}/controls — returns controls response dict."""
        params: dict[str, str] = {}
        if component_id:
            params["component_id"] = component_id
        resp = self._client.get(f"/api/models/{_seg(model_id)}/controls", params=params)
        _raise_for_status_with_body(resp)
        return resp.json()

    def get_verification_report(self, model_id: str) -> dict[str, Any]:
        """GET /api/models/{id}/verification/report"""
        resp = self._client.get(f"/api/models/{_seg(model_id)}/verification/report")
        _raise_for_status_with_body(resp)
        return resp.json()

    def get_cited_spans(self, model_id: str) -> dict[str, Any] | None:
        """GET /api/models/{id}/behavioural-model/cited-spans: the code spans the
        model's answers cite. ``None`` where the model has no behavioural
        model, or the server offers no such read (404)."""
        resp = self._client.get(f"/api/models/{_seg(model_id)}/behavioural-model/cited-spans")
        if resp.status_code == 404:
            return None
        _raise_for_status_with_body(resp)
        return resp.json()

    def get_seen(self, model_id: str, repo: str, path_tokens: list[str] | None = None,
                 key_fingerprint: str = "", chunker_version: int = 0) -> dict[str, Any] | None:
        """GET /api/models/{id}/seen: the model's components, baselines and
        key fingerprints for ``repo``, and the marks held for the path
        tokens named under the key and chunker version given. ``None`` where
        the server offers no such read (404)."""
        params: dict[str, Any] = {"repo": repo}
        if path_tokens:
            params["paths"] = ",".join(path_tokens)
            params["key"] = key_fingerprint
            params["chunker"] = chunker_version
        resp = self._client.get(f"/api/models/{_seg(model_id)}/seen", params=params)
        if resp.status_code == 404:
            return None
        _raise_for_status_with_body(resp)
        return resp.json()

    def get_seen_report(self, model_id: str, repo: str, ref: str) -> dict[str, Any] | None:
        """GET /api/models/{id}/seen/report: a ref's latest report as CI sent
        it, its signature bundle, and the units marked since. ``None`` where
        the ref has none standing."""
        resp = self._client.get(f"/api/models/{_seg(model_id)}/seen/report",
                                params={"repo": repo, "ref": ref})
        if resp.status_code == 404:
            return None
        _raise_for_status_with_body(resp)
        return resp.json()

    def report_seen(self, model_id: str, body: dict[str, Any]) -> dict[str, Any]:
        """POST /api/models/{id}/seen/report: a run's report of what the
        model has not seen at its commit."""
        resp = self._client.post(f"/api/models/{_seg(model_id)}/seen/report", json=body)
        _raise_for_status_with_body(resp)
        return resp.json()

    def report_cited_spans(self, model_id: str, body: dict[str, Any]) -> dict[str, Any]:
        """POST /api/models/{id}/behavioural-model/cited-spans/report: what this
        checkout holds at each cited span (``commit``, ``spans``), with the
        run's signature where it has one."""
        resp = self._client.post(
            f"/api/models/{_seg(model_id)}/behavioural-model/cited-spans/report", json=body)
        _raise_for_status_with_body(resp)
        return resp.json()

    # ------------------------------------------------------------------
    # References to code, and the encrypted explanations
    # ------------------------------------------------------------------

    def get_code_references(self, model_id: str, repo: str) -> list[dict[str, Any]]:
        """GET /api/models/{id}/code-references: everything the model holds
        that names a place in ``repo``, each with the ``etag`` a change of it
        names."""
        out: list[dict[str, Any]] = []
        cursor = ""
        while True:
            resp = self._client.get(
                f"/api/models/{_seg(model_id)}/code-references",
                params={"repo": repo, **({"cursor": cursor} if cursor else {})})
            _raise_for_status_with_body(resp)
            page = resp.json()
            out += page.get("items") or []
            cursor = str(page.get("next") or "")
            if not cursor:
                return out

    def protect_references(self, model_id: str, repo: str,
                           changes: list[dict[str, Any]]) -> dict[str, Any]:
        """POST /api/models/{id}/code-references: each ``{ref, etag, ...}``
        replaced with its encrypted form, all or none; 409 where one changed
        since it was read."""
        resp = self._client.post(f"/api/models/{_seg(model_id)}/code-references",
                                 json={"repo": repo, "changes": changes})
        _raise_for_status_with_body(resp)
        return resp.json()

    def sealed_runs(self, model_id: str, repo: str, assertions: list[str] | None = None,
                    bodies: bool = True) -> Iterator[dict[str, Any]]:
        """GET /api/models/{id}/originals: the runs holding encrypted
        originals, newest first, a page at a time: each its context, its
        locked keys, the run's signature and, with ``bodies``, the
        ciphertexts."""
        cursor = ""
        while True:
            params: dict[str, Any] = {"repo": repo, "bodies": "true" if bodies else "false"}
            if assertions:
                params["assertion_ids"] = ",".join(assertions)
            if cursor:
                params["cursor"] = cursor
            resp = self._client.get(f"/api/models/{_seg(model_id)}/originals", params=params)
            _raise_for_status_with_body(resp)
            page = resp.json()
            yield from page.get("runs") or []
            cursor = str(page.get("next") or "")
            if not cursor:
                return

    def add_lock(self, model_id: str, seal: str, lock: dict[str, Any]) -> dict[str, Any]:
        """POST /api/models/{id}/originals/locks: one run's key, locked to
        one more reader."""
        resp = self._client.post(f"/api/models/{_seg(model_id)}/originals/locks",
                                 json={"seal": seal, "lock": lock})
        _raise_for_status_with_body(resp)
        return resp.json()

    def remove_locks(self, model_id: str, key_id: str,
                     even_if_unreadable: bool = False) -> dict[str, Any]:
        """DELETE /api/models/{id}/originals/locks/{key_id}: every key of the
        model's runs locked to one reader, but the last of a run."""
        resp = self._client.delete(
            f"/api/models/{_seg(model_id)}/originals/locks/{_seg(key_id)}",
            params={"even_if_unreadable": "true" if even_if_unreadable else "false"})
        _raise_for_status_with_body(resp)
        return resp.json()
