"""CLI entry point for mipiti-verify."""

from __future__ import annotations

import contextlib
import json
import logging
import os
import sys
import time

import click
from rich.console import Console
from rich.table import Table

from .client import MipitiClient, by_subject
from .ecdsa_curves import ecdsa_for
from .privacy_cli import COMMANDS as PRIVACY_COMMANDS
from .privacy_cli import plain, say, show
from .runner import Runner, BINDING_OTHER_REPO, BINDING_UNBOUND, model_binding, repo_slug
from .verifiers import LIMIT_FILE_SIZE, LIMIT_FILES, LIMIT_TOTAL_SIZE

# Force unbuffered output so CI and MCP tool runners see progress in real-time.
# Python buffers stdout/stderr when not connected to a TTY (CI, pipes, subprocesses).
os.environ.setdefault("PYTHONUNBUFFERED", "1")


class _PrivateKeyParam(click.ParamType):
    """A private key option's value: the PEM text itself, or the path of an
    existing PEM file (:mod:`.key_material`). The text is never echoed in an
    error."""

    name = "pem-or-path"

    def convert(self, value, param, ctx):
        from .key_material import is_inline_pem

        if value is None or is_inline_pem(value):
            return value
        return click.Path(exists=True, dir_okay=False).convert(value, param, ctx)


PRIVATE_KEY = _PrivateKeyParam()


def _scope_limit_option(limit, text: str):
    """The option that sets one bound on a scope (``verifiers.ScopeLimit``)."""

    def hold(ctx, param, value):
        """Hold the bound for this command alone, where the checks read it."""
        if value is None:
            return
        before = os.environ.get(limit.env)
        os.environ[limit.env] = str(value)

        def restore() -> None:
            if before is None:
                os.environ.pop(limit.env, None)
            else:
                os.environ[limit.env] = before

        ctx.call_on_close(restore)

    return click.option(
        limit.option, type=click.IntRange(min=1), envvar=limit.env, default=None,
        expose_value=False, callback=hold,
        help=f"{text} (default {limit.default}). A scope past it is refused, never read in part.")


def scope_limit_options(command):
    """The three bounds on a scope, each set on its own."""
    for option in (
        _scope_limit_option(LIMIT_FILES, "The most files one assertion's scope may hold"),
        _scope_limit_option(LIMIT_FILE_SIZE, "The largest file a scope may hold, in MiB"),
        _scope_limit_option(
            LIMIT_TOTAL_SIZE, "The most source one assertion's scope may hold in all, in MiB; a run "
                              "holds about 40 times the size of the Python it reads"),
    ):
        command = option(command)
    return command


# SAN-prefix → OIDC-issuer registry. Maps the auditor-pinned SAN to
# the issuer the auditor implicitly trusts when they pin that SAN
# (e.g. pinning `https://github.com/Customer/...` means the auditor
# trusts only GitHub Actions OIDC for that workflow). Defense-in-depth
# on top of Fulcio's own issuer↔SAN-prefix policy: if Fulcio policy
# ever drifts to accept a non-GitHub OIDC token for a github.com SAN,
# this registry catches the divergence at the auditor.
#
# We deliberately do NOT read the bundle's own OIDC-issuer cert
# extension to derive the expected issuer. The bundle's own claim
# about its issuer is exactly what `policy.Identity()` is supposed
# to verify — using it as the expected value would let a forged
# bundle declare any issuer it likes and pass the pin trivially.
#
# Self-hosted issuers (GitHub Enterprise Server, self-managed GitLab)
# don't appear here — auditors using those must pass --expected-issuer
# explicitly, the same way they pass an explicit --expected-ci-identity
# for those environments.
_KNOWN_ISSUER_BY_SAN_PREFIX = {
    "https://github.com/": "https://token.actions.githubusercontent.com",
    "https://gitlab.com/": "https://gitlab.com",
}


def _infer_issuer(expected_ci_identity: str | None) -> str | None:
    """Infer the OIDC issuer from the auditor-pinned SAN.

    Returns the issuer URL when the SAN matches a known prefix
    (github.com, gitlab.com), None otherwise. Auditors with
    self-hosted issuers must pass --expected-issuer explicitly.
    """
    if not expected_ci_identity:
        return None
    for prefix, issuer in _KNOWN_ISSUER_BY_SAN_PREFIX.items():
        if expected_ci_identity.startswith(prefix):
            return issuer
    return None


def _derive_ci_identity_from_env() -> str | None:
    """Derive a Fulcio SAN from CI env vars when running inside a known
    CI provider. Returns None if no recognized env present.

    GitHub Actions:
        SAN = ${GITHUB_SERVER_URL}/${GITHUB_WORKFLOW_REF}
        e.g. https://github.com/owner/repo/.github/workflows/verify.yml@refs/heads/main
        (GITHUB_WORKFLOW_REF format already includes the repo + path + @ref)

    GitLab CI:
        SAN = ${CI_PROJECT_URL}//${CI_CONFIG_PATH}@${CI_COMMIT_REF_NAME}
        e.g. https://gitlab.com/group/project//.gitlab-ci.yml@main
    """
    gh_server = os.environ.get("GITHUB_SERVER_URL", "")
    gh_workflow_ref = os.environ.get("GITHUB_WORKFLOW_REF", "")
    if gh_server and gh_workflow_ref:
        return f"{gh_server}/{gh_workflow_ref}"
    gl_url = os.environ.get("CI_PROJECT_URL", "")
    gl_path = os.environ.get("CI_CONFIG_PATH", "")
    gl_ref = os.environ.get("CI_COMMIT_REF_NAME", "")
    if gl_url and gl_path and gl_ref:
        return f"{gl_url}//{gl_path}@{gl_ref}"
    return None

console = Console()


# Remediation hints attached to failure lines. The audience is an
# auditor who received the report but did not produce it — every hint
# therefore phrases the action as a request to the report issuer, not
# as something the reader can do to their own infrastructure. Each
# hint is one sentence, printed visually subordinate (dim, indented)
# to the failure line it annotates.
_HINT_DOC_SIGNATURE_INVALID = (
    "Re-download the report from the issuer; if this persists the "
    "copy chain is compromised."
)
_HINT_RUN_TAMPER = (
    "Treat this run as untrusted; ask the report issuer to re-run "
    "verification in CI and re-export."
)
_KEY_NOT_PINNED = (
    "this run is signed with the customer's own key, and neither "
    "--expected-workspace-key nor --expected-customer-key was supplied: the "
    "key a package names proves nothing by itself."
)
_HINT_KEY_NOT_PINNED = (
    "Get the key's fingerprint from its owner, not from this report, and "
    "audit again with --expected-workspace-key."
)
_HINT_UNVERIFIABLE_SERIALIZATION = (
    "Ask the report issuer to re-run verification in CI; a fresh run "
    "is verifiable by construction. The document signature above "
    "still proves the report itself is untampered."
)
_HINT_UNRESOLVED_KEY = (
    "Ask the report issuer to re-run verification in CI (runs are "
    "then signed under the issuer's current key)."
)
_HINT_NO_SIGSTORE = (
    "Ask the issuer to enable OIDC attestation in the CI job, or use "
    "the offline DSSE attestation path."
)
_HINT_NOT_SHOWN = (
    "Have the project's CI run verification again, signing its results, and "
    "ask for a new report."
)
_HINT_BUNDLE_UNBOUND = (
    "Ask the report issuer to re-export the report from a current "
    "build so each run entry carries its bundle binding."
)


def _remediation_hint(text: str, indent: str = "      ") -> None:
    """Print a one-line remediation hint below a failure line.

    Rendered dim and indented so it reads as subordinate detail under
    the failure it annotates, never as a failure line itself.
    """
    console.print(f"{indent}[dim]Remediation: {text}[/dim]")


def _signature_failure(exc: BaseException) -> str:
    """Why a signature check failed, in words: the cryptography library's
    InvalidSignature carries no message of its own, so its reason is worded
    here."""
    import binascii

    from cryptography.exceptions import InvalidSignature

    if isinstance(exc, InvalidSignature):
        return "the signature does not match the signed content"
    if isinstance(exc, (binascii.Error, ValueError)):
        return "the signature is not well-formed"
    text = str(exc).strip()
    return text or "the signature could not be checked"


def _capture_stderr(call):
    """Run ``call()`` with ``sys.stderr`` redirected to an in-memory
    buffer.

    Returns ``(result, captured_stderr_text)``. Used to relocate
    sigstore-python's library-level warnings into the structured
    verifier output where they can be framed alongside the line that
    explains why the warning fired in the first place.

    Captures Python-level writes (``sys.stderr``) only — adequate
    for sigstore-python, whose ``UnsafeNoOp`` warning goes through
    ``print(..., file=sys.stderr)``. Direct file-descriptor-level
    writes to fd 2 are not captured; if a future sigstore-python
    release routes the warning through stdlib ``logging`` configured
    with a stderr handler, those still hit ``sys.stderr`` and are
    captured here. C-extensions writing to raw fd 2 are out of scope.
    """
    import io

    buf = io.StringIO()
    with contextlib.redirect_stderr(buf):
        result = call()
    return result, buf.getvalue()


class _NoOpPolicyNoticeFilter(logging.Filter):
    """Drop sigstore-python's no-op-policy notice, and only that notice.

    When no identity is pinned, the verifier deliberately runs the
    library's no-op identity policy and prints its own SKIPPED block
    describing exactly what was and wasn't checked (the cryptographic
    chain IS verified; only the SAN/issuer match is skipped). The
    library's blanket "unsafe (no-op) verification policy used! no
    verification performed!" notice contradicts that explanation, so it
    is filtered out around the verification call. Every other record
    the library logs passes through unchanged.
    """

    def filter(self, record: logging.LogRecord) -> bool:
        return "unsafe (no-op) verification policy" not in record.getMessage()


@contextlib.contextmanager
def _suppress_noop_policy_notice():
    """Suppress the sigstore no-op-policy notice around a verify call.

    sigstore-python emits the notice from its policy module's logger at
    verification time (``UnsafeNoOp.verify``). The filter is installed
    on that specific logger for the duration of the call only — this is
    a targeted removal of one misleading message, not a blanket stderr
    or logging silence.
    """
    logger = logging.getLogger("sigstore.verify.policy")
    filt = _NoOpPolicyNoticeFilter()
    logger.addFilter(filt)
    try:
        yield
    finally:
        logger.removeFilter(filt)


class _AuditRender:
    """Output-mode coordinator for the ``audit`` command.

    Two modes:

    - **summary** (default): a verdict-first workpaper summary. The
      compact cryptographic evidence blocks (provenance, content
      integrity, manifest) are captured while verification runs and
      replayed after the summary sections; per-assertion and per-CO
      enumerations are replaced by counts, with detail auto-expanded
      only for elements that fail or degrade.
    - **full** (``--full``): the exhaustive evidence listing, printed
      in verification order. Capture calls are no-ops in this mode.

    Verification logic and exit codes are identical in both modes —
    only rendering differs.

    ``abort_flush`` is the safety net: if the command exits while a
    capture is open (any abort path), every captured byte is flushed to
    the real output so failure evidence is never lost.
    """

    def __init__(self, full: bool) -> None:
        self.full = full
        self.caveats: list[tuple[str, str | None]] = []
        self._saved: list[str] = []
        self._capturing = False

    @property
    def summary(self) -> bool:
        return not self.full

    def caveat(self, message: str, hint: str | None = None) -> None:
        self.caveats.append((message, hint))

    def capture_begin(self) -> None:
        if self.full:
            return
        console.begin_capture()
        self._capturing = True

    def capture_keep(self) -> None:
        """End the current capture segment and save it for replay."""
        if not self._capturing:
            return
        self._capturing = False
        self._saved.append(console.end_capture())

    def capture_discard(self) -> None:
        """End the current capture segment and drop it (the summary
        renders its own condensed form from structured data)."""
        if not self._capturing:
            return
        self._capturing = False
        console.end_capture()

    def take_saved(self) -> str:
        text = "".join(self._saved)
        self._saved = []
        return text

    def abort_flush(self) -> None:
        if self._capturing:
            self._capturing = False
            self._saved.append(console.end_capture())
        text = self.take_saved()
        if text:
            console.file.write(text)


def _windows_symlink_privilege_remediation(exc: BaseException) -> str | None:
    """If `exc` (or any cause in its chain) is a Windows symlink-
    privilege failure raised during TUF refresh, return a structured
    remediation message naming the three sanctioned ways an auditor
    can grant the privilege. Return None when the error is anything
    else.

    python-tuf's `Updater._update_root_symlink` calls `os.symlink`
    unconditionally to maintain a current-root pointer, and Windows
    requires `SeCreateSymbolicLinkPrivilege` (which standard user
    accounts lack) to create symlinks. The underlying OSError carries
    `winerror=1314`. The error is wrapped in `TUFError("Failed to
    refresh TUF metadata")` by the time it reaches the audit, so the
    surface error message is opaque without translation.
    """
    cur: BaseException | None = exc
    seen: set[int] = set()
    while cur is not None and id(cur) not in seen:
        seen.add(id(cur))
        winerror = getattr(cur, "winerror", None)
        if winerror == 1314:
            return (
                "Sigstore TUF refresh requires symbolic-link "
                "creation, which is a privileged operation on "
                "Windows by default (the underlying TUF client uses "
                "os.symlink to maintain a current-root pointer; "
                "WinError 1314 — A required privilege is not held by "
                "the client). Choose one:\n"
                "\n"
                "  (1) One-time setting (recommended for individual "
                "auditors): enable Developer Mode under "
                "Settings -> Privacy & Security -> For developers -> "
                "Developer Mode. This grants symlink privilege to "
                "your normal user account; no admin terminal needed "
                "for subsequent runs.\n"
                "\n"
                "  (2) Per-run elevation: re-run from an "
                "Administrator terminal (Start -> cmd -> Run as "
                "administrator).\n"
                "\n"
                "  (3) Offline-friendly (recommended for "
                "corporate-locked-down machines and CI): pre-fetch a "
                "Sigstore trust-config snapshot once on a privileged "
                "machine and pass --sigstore-trust-config <path> to "
                "skip live TUF refresh entirely."
            )
        cur = cur.__cause__ or cur.__context__
    return None


def _call_with_tuf_retry(fn):
    """Call `fn()` with up to 3 attempts (2s/4s backoff) on transient
    TUF refresh failures. Public Sigstore TUF mirrors occasionally
    return 5xx; a single hiccup shouldn't fail an audit. Non-transient
    errors propagate immediately.
    """
    backoffs = [2, 4]
    for attempt in range(3):
        try:
            return fn()
        except Exception as e:
            msg = str(e).lower()
            transient = (
                "tuf" in msg
                or "refresh" in msg
                or "metadata" in msg
            )
            if not transient or attempt == len(backoffs):
                raise
            time.sleep(backoffs[attempt])


def _build_sigstore_verifier(
    sigstore_trust_config_path: str | None,
    sigstore_tuf_url: str | None,
):
    """Construct a Sigstore Verifier honoring trust-root resolution
    options. The live-TUF path retries via `_call_with_tuf_retry`;
    pinned-config and custom-TUF paths are deterministic (filesystem
    read or single-shot fetch) and don't retry.

    sigstore-python 4.x's `Verifier` constructor takes
    ``trusted_root=`` as a keyword argument; the trusted root is
    obtained by constructing a ``ClientTrustConfig`` (via
    ``from_json`` for a pinned config, ``from_tuf`` for a custom TUF
    URL, or ``ClientTrustConfig.production`` for the default Sigstore
    trust root) and reading its ``trusted_root`` attribute. The
    live-TUF default path goes through ``Verifier.production`` so the
    public-Sigstore retry behavior is unchanged.
    """
    from sigstore.models import ClientTrustConfig
    from sigstore.verify import Verifier

    if sigstore_trust_config_path:
        with open(sigstore_trust_config_path, "r") as f:
            tc = ClientTrustConfig.from_json(f.read())
        return Verifier(trusted_root=tc.trusted_root)

    if sigstore_tuf_url:
        tc = ClientTrustConfig.from_tuf(sigstore_tuf_url, offline=False)
        return Verifier(trusted_root=tc.trusted_root)

    return _call_with_tuf_retry(Verifier.production)


@click.group()
@click.version_option(package_name="mipiti-verify")
def main() -> None:
    """Turnkey CI verification for Mipiti threat model assertions."""


for _command in PRIVACY_COMMANDS:
    main.add_command(_command)


@main.command(name="attest-tests")
@click.option("--junit", "junit_path", required=True,
              type=click.Path(exists=True, dir_okay=False),
              help="JUnit XML report produced by the test run")
@click.option("--project-root", type=click.Path(exists=True), default=".",
              help="Project root directory")
@click.option("--commit", default="", help="Commit the run covers (default: CI env or .git/HEAD)")
@click.option("--env", "env_keys", multiple=True, envvar="MIPITI_ATTESTATION_ENV",
              help="Environment key whose value this run should record, e.g. --env FEATURE_AUTH. "
                   "Repeatable. Lets an assertion require that the run ran with a control switched on. "
                   "Credential-looking names are refused.")
@click.option("--coverage", "coverage_path", default=None,
              type=click.Path(exists=True, dir_okay=False),
              help=("coverage.py JSON export with contexts (from "
                    "'coverage json --show-contexts' after a run with "
                    "'--cov-context=test'); records, per test, the files and "
                    "lines it reached"))
@click.option("--pattern", default="", help="Selector the run used, recorded for the reader")
@click.option("--invocation", default="", help="Command the run executed, recorded for the reader")
@click.option("--signing-key", "key_path", envvar="MIPITI_ATTESTATION_KEY",
              default="", type=click.Path(dir_okay=False),
              help="ECDSA P-256 private key (PEM: the file's path, or the PEM text itself) for CI with no workload identity. Ignored where a CI identity is available, which signs keylessly.")
@click.option("--key-passphrase", envvar="MIPITI_ATTESTATION_KEY_PASSPHRASE",
              default="", help="Passphrase for an encrypted signing key.")
@click.option("--sigstore-tuf-url", default=None, help="Custom Sigstore TUF root URL")
@click.option("--sigstore-trust-config", default=None,
              type=click.Path(exists=True, dir_okay=False),
              help="Pre-downloaded Sigstore ClientTrustConfig JSON, for air-gapped CI")
def attest_tests(junit_path: str, project_root: str, commit: str,
                 env_keys: tuple, coverage_path: str | None, pattern: str,
                 invocation: str, key_path: str,
                 key_passphrase: str, sigstore_tuf_url: str,
                 sigstore_trust_config: str) -> None:
    """Record that this CI job's tests ran, as a signed statement.

    Reads a report the test run already produced. It does not run tests; the
    workflow step that does is yours, and this command never invokes one.

    Each recorded test carries the path and a hash of its definition as found
    in the checkout, so the attestation is bound to the test as written. With
    --coverage it also carries the files and lines the test reached.

    Write this into the job that runs the tests, after them:

        pytest --junitxml=report.xml
        mipiti-verify attest-tests --junit report.xml
    """
    import re as _re
    from pathlib import Path as _Path

    from .attestation import (
        AttestationError, attestation_dir, build_statement, collect_environment,
        head_commit, locate_test_definitions, merge_coverage, parse_junit,
        sign_statement,
    )
    from .runner import _auto_detect_oidc

    root = _Path(project_root)
    try:
        summary = parse_junit(_Path(junit_path))
    except AttestationError as e:
        click.echo(f"Error: {e}", err=True)
        raise SystemExit(1)

    locate_test_definitions(root, summary["tests"])
    if coverage_path:
        # Any format the coverage readers know (coverage.py JSON, LCOV,
        # Cobertura, JaCoCo) or a directory of one report per test.
        try:
            merge_coverage(summary, _Path(coverage_path), root)
        except AttestationError as e:
            click.echo(f"Error: {e}", err=True)
            raise SystemExit(1)

    resolved_commit = commit.strip() or head_commit(root)
    if not resolved_commit:
        click.echo(
            "Error: could not determine the commit this run covers. Pass "
            "--commit explicitly.", err=True)
        raise SystemExit(1)

    # A key may arrive space- or comma-separated from a single CI input as
    # well as from repeated --env flags.
    nominated = [k for chunk in env_keys for k in chunk.replace(",", " ").split()]
    try:
        environment = collect_environment(nominated)
    except AttestationError as e:
        click.echo(f"Error: {e}", err=True)
        raise SystemExit(1)

    statement = build_statement(
        commit=resolved_commit,
        summary=summary,
        invocation=invocation.split() if invocation else [],
        selected_pattern=pattern,
        environment=environment,
    )
    # Same identity ladder the verification run uses: a CI workload identity
    # first, an explicit key where none exists, unsigned only when neither is
    # available.
    attestation, provenance = sign_statement(
        statement,
        identity_token=_auto_detect_oidc("sigstore"),
        key_path=key_path,
        key_passphrase=key_passphrase,
        tuf_url=sigstore_tuf_url,
        trust_config_path=sigstore_trust_config,
    )

    out_dir = attestation_dir(root)
    out_dir.mkdir(parents=True, exist_ok=True)
    # Keyed on the report as well as the commit: several suites in one run
    # share a commit, and keying on the commit alone let each overwrite the
    # last, leaving every earlier suite's assertions failing as though the
    # test were missing.
    slug = _re.sub(r"[^A-Za-z0-9._-]", "-", _Path(junit_path).stem)[:48] or "tests"
    out_path = out_dir / f"tests-{resolved_commit[:12]}-{slug}.json"
    out_path.write_text(attestation, encoding="utf-8")

    totals = statement["predicate"]["totals"]
    located = sum(1 for t in summary["tests"] if t.get("definition_sha256"))
    click.echo(
        f"Attested {totals['total']} test(s) at {resolved_commit[:12]} "
        f"({totals['passed']} passed, {totals['failed']} failed, "
        f"{totals['skipped']} skipped; {located} definition(s) located"
        f"{'; coverage recorded' if coverage_path else ''}) -> {out_path}"
    )
    click.echo(f"Signing identity: {provenance}")
    if provenance == "unsigned":
        click.echo(
            "Note: no CI workload identity and no --signing-key, so this is "
            "recorded as self-declared evidence.", err=True)


def _attest_run_options(command):
    """Options ``attest-dependence`` and ``attest-reach`` share: how pairs
    are named, which runner executes them, the two clocks, and signing."""
    options = [
        click.option("--pair", "pair_specs", multiple=True,
                     help=("A test and the mechanism it should depend on, as "
                           "<test>=<file>::<symbol> (repeatable). The test is named "
                           "the way the runner selects it: a pytest node id, "
                           "'file::name' for jest/vitest/mocha, 'TestName' or "
                           "'pkg::TestName' for go, 'Class::method' for JVM and "
                           ".NET runners, or whatever --run-cmd's {test} takes. The "
                           "symbol is a function, 'Class.method' or 'kind:name' "
                           "(module:, task:, always:, property:, assert:, "
                           "architecture:, process:, ...).")),
        click.option("--pairs-from", "pairs_file", default=None,
                     type=click.Path(exists=True, dir_okay=False),
                     help=("Take the pairs a model names from the file 'fetch-pairs' wrote "
                           "in a job of its own. Only those approved by a key in "
                           ".mipiti/approvers are run.")),
        click.option("--project-root", type=click.Path(exists=True), default=".",
                     help="Checkout the tests run in (default: .)"),
        click.option("--commit", default="", help="Commit the run covers (default: CI env or .git/HEAD)"),
        click.option("--runner", "runner_name", default="", envvar="MIPITI_RUNNER",
                     help=("Runner adapter: pytest, jest, vitest, mocha, go, cargo, maven, "
                           "gradle, dotnet, rspec, phpunit or command. Default: detected "
                           "from the project's files (go.mod, Cargo.toml, package.json, "
                           "pom.xml, ...).")),
        click.option("--run-cmd", default="", envvar="MIPITI_RUN_CMD",
                     help=("Command that runs one test, with {test} substituted, for the "
                           "'command' runner (simulators, Makefiles): exit 0 is passed, 1 "
                           "failed, anything else error. Selects the command runner.")),
        click.option("--coverage-cmd", default="", envvar="MIPITI_COVERAGE_CMD",
                     help=("Command that runs one test under coverage ({test} substituted), "
                           "for the command runner; defaults to --run-cmd.")),
        click.option("--coverage-file", default="", envvar="MIPITI_COVERAGE_FILE",
                     help=("Report the coverage command writes, relative to the project "
                           "root (LCOV, Cobertura, JaCoCo or coverage.py JSON), for the "
                           "command runner.")),
        click.option("--strategy", type=click.Choice(["mutation", "hook"], case_sensitive=False),
                     default="mutation", show_default=True, envvar="MIPITI_STRATEGY",
                     help=("How a compiled mechanism is disabled. 'mutation' rewrites its "
                           "body and recompiles per mechanism. 'hook' builds once with the "
                           "customer's tripwires compiled in (go: -tags mipiti_hooks; cargo: "
                           "--features mipiti_hooks; command: --build-cmd) and names the "
                           "mechanism in MIPITI_DISABLE_MECHANISM per run; dependence is "
                           "credited only with the location proof and after a passing "
                           "control run. Refused for runtime-disabling runners (pytest, "
                           "jest, vitest, mocha).")),
        click.option("--build-cmd", default="", envvar="MIPITI_BUILD_CMD",
                     help=("For the command runner under --strategy hook: the build with the "
                           "hooks compiled in (e.g. 'make build CFLAGS=-DMIPITI_HOOKS', "
                           "'make sim-build DEFINES=+define+MIPITI_HOOKS'), run once.")),
        click.option("--timeout", default=300, type=int, show_default=True,
                     help="Seconds allowed per pair"),
        click.option("--total-timeout", default=1800, type=int, show_default=True,
                     envvar="MIPITI_DEPENDENCE_TOTAL_TIMEOUT",
                     help=("Seconds allowed for the whole run. Pairs that would start "
                           "after the budget is spent are recorded as not run "
                           "(status error, with a reason), never as an outcome")),
        click.option("--signing-key", "key_path", envvar="MIPITI_ATTESTATION_KEY",
                     default="", help="ECDSA P-256 private key (PEM: the file's path, or the PEM text itself) for CI without a workload identity"),
        click.option("--key-passphrase", envvar="MIPITI_ATTESTATION_KEY_PASSPHRASE",
                     default="", help="Passphrase for --signing-key"),
        click.option("--sigstore-tuf-url", default=None, help="Custom Sigstore TUF root URL"),
        click.option("--sigstore-trust-config", default=None,
                     type=click.Path(exists=True, dir_okay=False),
                     help="Pre-downloaded Sigstore ClientTrustConfig JSON"),
    ]
    for option in reversed(options):
        command = option(command)
    return command


def _refuse_beside_keys() -> None:
    """Stop before any of the project's code runs where it could read a key."""
    import os

    from .keyless import held_keys

    held = held_keys(os.environ)
    if held:
        click.echo(
            f"Error: {', '.join(held)} set in this step. This command runs your project's "
            "code, which could read it. Run it in a job that holds none: 'mipiti-verify "
            "fetch-pairs' fetches the pairs a model names in a job of its own (README: "
            "'Dependence and reach in a job of their own').", err=True)
        raise SystemExit(1)


def _approved(checks: list, model_id: str, root) -> list:
    """The fetched checks a listed key approved, their references opened: a
    test the file names is run only where the customer's side approved
    exactly it. The others are told and named to no runner."""
    from .approvals import ApprovalError
    from .checkout import Checkout
    from .code_refs import RefError

    checkout = Checkout(root)
    out: list = []
    try:
        for a in checks:
            opened, _why, words = checkout.admit(model_id, a)
            if opened is None:
                click.echo(f"{a.get('id', '')}: {words}", err=True)
            else:
                out.append(opened)
    except (ApprovalError, RefError) as e:
        click.echo(f"Error: {e}", err=True)
        raise SystemExit(1)
    return out


def _collect_pairs(pair_specs: tuple, pairs_file, root) -> tuple[list, str]:
    """``(the pairs to run, the model a file of them names)``."""
    from pathlib import Path as _Path

    from .attestation import AttestationError
    from .dependence import pairs_from_assertions, parse_pair
    from .keyless import PairsError, read_pairs

    pairs: list[tuple[str, str]] = []
    model_id = ""
    try:
        for spec in pair_specs:
            pairs.append(parse_pair(spec))
        if pairs_file:
            model_id, checks = read_pairs(_Path(pairs_file))
            approved = _approved(checks, model_id, root)
            for pair in pairs_from_assertions({"controls": {"": approved}}):
                if pair not in pairs:
                    pairs.append(pair)
    except (AttestationError, PairsError) as e:
        click.echo(f"Error: {e}", err=True)
        raise SystemExit(1)

    if not pairs:
        click.echo(
            "Error: nothing to run. Pass --pair <test>=<file>::<symbol> or "
            "--pairs-from <file>, as 'mipiti-verify fetch-pairs' wrote it (approved "
            "test_attested assertions that name a mechanism).", err=True)
        raise SystemExit(1)
    return pairs, model_id


@main.command(name="fetch-pairs")
@click.argument("model_id")
@click.option("--output", "output", default="", type=click.Path(dir_okay=False),
              help="File to write (default: .mipiti/test-pairs.json below --project-root)")
@click.option("--api-key", envvar="MIPITI_API_KEY", default=None, help="Mipiti API key")
@click.option("--base-url", envvar="MIPITI_BASE_URL", default=None, help="API base URL")
@click.option("--repo", default="", help="Repository scope (default: auto-detected)")
@click.option("--project-root", type=click.Path(exists=True), default=".",
              help="Checkout (default: .)")
def fetch_pairs(model_id: str, output: str, api_key: str | None, base_url: str | None,
                repo: str, project_root: str) -> None:
    """Fetch the tests a model names, for a job that holds no key to run.

    Writes every test_attested assertion of MODEL_ID that names a mechanism
    to a file, as the server holds it: its paths encrypted, its approval
    beside it. Runs nothing. The job that runs your tests, which holds no
    Mipiti key, reads the file and checks each approval itself:

        mipiti-verify attest-dependence --pairs-from .mipiti/test-pairs.json
    """
    from pathlib import Path as _Path

    from .keyless import PAIRS_FILE, checks_of, write_pairs
    from .runner import _auto_detect_repo

    root = _Path(project_root)
    try:
        client = MipitiClient(api_key=api_key, base_url=base_url)
    except ValueError as e:
        click.echo(f"Error: {e}", err=True)
        raise SystemExit(1)
    try:
        payload = client.get_all_assertions(model_id, repo=repo or _auto_detect_repo(root))
    except Exception as e:  # noqa: BLE001
        click.echo(f"Error: could not fetch assertions for {model_id}: {e}", err=True)
        raise SystemExit(1)
    finally:
        client.close()
    path = _Path(output) if output else root / PAIRS_FILE
    checks = checks_of(payload)
    write_pairs(path, model_id, checks)
    click.echo(f"Fetched {len(checks)} test(s) that name a mechanism -> {path}")


def _resolve_adapter(root, pairs, runner_name, run_cmd, coverage_cmd, coverage_file, build_cmd=""):
    from .dependence import adapter_for
    from .languages.adapters import AdapterError

    try:
        return adapter_for(
            root, pairs, runner_name=runner_name, run_cmd=run_cmd,
            coverage_cmd=coverage_cmd, coverage_file=coverage_file, build_cmd=build_cmd)
    except AdapterError as e:
        click.echo(f"Error: {e}", err=True)
        raise SystemExit(1)


def _resolved_commit(commit: str, root) -> str:
    from .attestation import head_commit

    resolved = commit.strip() or head_commit(root)
    if not resolved:
        click.echo(
            "Error: could not determine the commit this run covers. Pass "
            "--commit explicitly.", err=True)
        raise SystemExit(1)
    return resolved


def _write_run_attestation(root, statement, *, suffix: str, model_id, key_path,
                           key_passphrase, sigstore_tuf_url, sigstore_trust_config):
    import re as _re

    from .attestation import attestation_dir, sign_statement
    from .runner import _auto_detect_oidc

    attestation, provenance = sign_statement(
        statement,
        identity_token=_auto_detect_oidc("sigstore"),
        key_path=key_path,
        key_passphrase=key_passphrase,
        tuf_url=sigstore_tuf_url,
        trust_config_path=sigstore_trust_config,
    )
    out_dir = attestation_dir(root)
    out_dir.mkdir(parents=True, exist_ok=True)
    slug = _re.sub(r"[^A-Za-z0-9._-]", "-", model_id or "pairs")[:48]
    commit = statement["predicate"]["commit"]
    out_path = out_dir / f"tests-{commit[:12]}-{slug}-{suffix}.json"
    out_path.write_text(attestation, encoding="utf-8")
    return out_path, provenance


def _echo_provenance(provenance: str) -> None:
    click.echo(f"Signing identity: {provenance}")
    if provenance == "unsigned":
        click.echo(
            "Note: no CI workload identity and no --signing-key, so this is "
            "recorded as self-declared evidence.", err=True)


@main.command(name="attest-dependence")
@_attest_run_options
@click.option("--suite-cmd", default="", envvar="MIPITI_SUITE_CMD",
              help=("Suite mode: a command that runs the whole suite and writes a JUnit "
                    "report, for harnesses that cannot select one test (simulators, "
                    "Makefiles). Run once per distinct mechanism with that mechanism "
                    "disabled; each nominated test takes its outcome from the report. "
                    "Needs --suite-junit. Works with any --runner (the runner supplies "
                    "the disable strategy, the command runs the tests)."))
@click.option("--suite-junit", default="", envvar="MIPITI_SUITE_JUNIT",
              help="Suite mode: the JUnit report --suite-cmd writes, relative to the project root")
def attest_dependence(pair_specs: tuple, pairs_file: str | None, project_root: str,
                      commit: str, runner_name: str, run_cmd: str, coverage_cmd: str,
                      coverage_file: str, strategy: str, build_cmd: str, timeout: int,
                      total_timeout: int, key_path: str, key_passphrase: str,
                      sigstore_tuf_url: str, sigstore_trust_config: str, suite_cmd: str,
                      suite_junit: str) -> None:
    """Record whether each test fails once its mechanism is disabled.

    THIS COMMAND RUNS TESTS. It is opt-in and belongs in the job that already
    runs your tests, next to attest-tests; verification ('run') still executes
    nothing. Each pair is run once with the mechanism disabled, and the
    outcome is signed into a dependence attestation: a test that fails
    without the mechanism depends on it; one that still passes does not.

        mipiti-verify attest-dependence --pair tests/test_auth.py::test_token_required=app/auth.py::require_token

    The runner is detected from the project's files (--runner overrides it)
    and decides how the mechanism is disabled: a pytest plugin stubs a Python
    symbol at import time; jest, vitest and mocha load a setup file that mocks
    the module and replaces the export with a function that throws; every
    other language (Go, Rust, Java, Kotlin, C, C++, C#, Swift, Verilog,
    SystemVerilog, VHDL) has the definition's body replaced in the source by
    one that aborts, compile- or lint-checked first, and the file restored
    byte-for-byte afterwards. A mutated tree that does not compile, a file
    with uncommitted changes, or a mechanism that cannot be disabled records
    'error' with the reason, never an outcome. Simulators and custom harnesses
    use --run-cmd "make sim TEST={test}" (the command runner).

    The Python plugin imports the mechanism's module at pytest configuration
    time, before any test runs, so a module with import-time side effects
    (connections, threads, global state) runs them then. Nominate mechanisms
    that live in modules that are safe to import.

    Suite mode (--suite-cmd "<command>" --suite-junit <report>) is for a
    harness that runs everything at once: pairs are grouped by mechanism,
    each mechanism is disabled in turn (same gate, same restore), the suite
    command runs once and the JUnit report it wrote gives every nominated
    test its outcome. A test the report skipped or lacks records 'error'
    with the reason. --timeout then applies per suite run and
    --total-timeout across mechanisms.

    Two clocks bound the run: --timeout per pair and --total-timeout for the
    whole command. A pair that would start after the total budget is spent is
    recorded as not run, so the attestation still names every pair.
    """
    from pathlib import Path as _Path

    from .attestation import AttestationError, build_statement
    from .dependence import run_dependence, run_suite_dependence
    from .hook import STRATEGY_HOOK, run_hook_dependence

    if bool(suite_cmd.strip()) != bool(suite_junit.strip()):
        click.echo("Error: --suite-cmd and --suite-junit go together.", err=True)
        raise SystemExit(1)
    hooks = strategy.lower() == STRATEGY_HOOK
    if hooks and suite_cmd.strip():
        click.echo("Error: --strategy hook runs each test alone; it has no suite mode.", err=True)
        raise SystemExit(1)

    root = _Path(project_root)
    _refuse_beside_keys()
    pairs, model_id = _collect_pairs(pair_specs, pairs_file, root)
    resolved_commit = _resolved_commit(commit, root)
    adapter = _resolve_adapter(root, pairs, runner_name, run_cmd, coverage_cmd, coverage_file,
                               build_cmd)

    def _progress(test: str, mechanism: str, status: str) -> None:
        click.echo(f"  {test} without {mechanism}: {status}")

    predicate_extra: dict = {}
    try:
        if hooks:
            if not adapter.supports_hooks:
                click.echo(f"Error: {adapter.hook_refusal}.", err=True)
                raise SystemExit(1)
            click.echo(
                f"Building once with hooks on through the {adapter.name} runner, then a control "
                f"run and {len(pairs)} pair(s) (up to {timeout}s each, {total_timeout}s in all)...")
            summary = run_hook_dependence(
                root, pairs, adapter=adapter, timeout=timeout, total_timeout=total_timeout,
                progress=_progress)
            predicate_extra = {"strategy": summary.pop("strategy"),
                               "control_run": summary.pop("control_run")}
            control = predicate_extra["control_run"]
            if control is not None:
                click.echo(f"Control run: {control['status']} ({len(control['tests'])} test(s))")
        elif suite_cmd.strip():
            from .dependence import group_by_mechanism

            click.echo(
                f"Running the suite once per mechanism ({len(group_by_mechanism(pairs))} "
                f"mechanism(s), {len(pairs)} pair(s)) with the mechanism disabled through "
                f"the {adapter.name} runner (up to {timeout}s per run, {total_timeout}s in all)...")
            summary = run_suite_dependence(
                root, pairs, suite_cmd=suite_cmd, suite_junit=suite_junit, adapter=adapter,
                timeout=timeout, total_timeout=total_timeout, progress=_progress)
        else:
            click.echo(
                f"Running {len(pairs)} pair(s) with the mechanism disabled through the "
                f"{adapter.name} runner (up to {timeout}s each, {total_timeout}s in all)...")
            summary = run_dependence(
                root, pairs, timeout=timeout, total_timeout=total_timeout,
                progress=_progress, adapter=adapter)
    except AttestationError as e:
        click.echo(f"Error: {e}", err=True)
        raise SystemExit(1)
    not_run = int(summary.pop("not_run", 0) or 0)
    summary.pop("runner", None)
    click.echo(
        f"Ran {len(pairs) - not_run} of {len(pairs)} pair(s); {not_run} not "
        f"run (total budget of {total_timeout}s exhausted)."
        if not_run else f"Ran {len(pairs)} of {len(pairs)} pair(s)."
    )

    statement = build_statement(
        commit=resolved_commit,
        summary=summary,
        invocation=["mipiti-verify", "attest-dependence", "--runner", adapter.name]
        + (["--suite"] if suite_cmd.strip() else [])
        + (["--strategy", "hook"] if hooks else []),
        selected_pattern="",
        kind="dependence",
        predicate_extra=predicate_extra,
    )
    out_path, provenance = _write_run_attestation(
        root, statement, suffix="dependence", model_id=model_id, key_path=key_path,
        key_passphrase=key_passphrase, sigstore_tuf_url=sigstore_tuf_url,
        sigstore_trust_config=sigstore_trust_config)

    totals = summary["totals"]
    click.echo(
        f"Attested dependence for {totals['total']} pair(s) at "
        f"{resolved_commit[:12]} ({totals['failed']} depend on their "
        f"mechanism, {totals['passed']} do not, {totals['errors']} without an "
        f"outcome) -> {out_path}"
    )
    _echo_provenance(provenance)


@main.command(name="attest-reach")
@_attest_run_options
@click.option("--suite-cmd", default="", envvar="MIPITI_SUITE_CMD",
              help=("Suite mode: a command that runs the whole suite under coverage and "
                    "writes the report --coverage-file names, for harnesses that cannot "
                    "run one test alone. Run ONCE; every nominated test records what the "
                    "suite reached in its mechanism's file as suite_reached, with "
                    "reach_scope = \"suite\". Information only: per-test reach is "
                    "undefined for such a harness, so this never establishes the reach "
                    "fact. Needs --coverage-file."))
def attest_reach(pair_specs: tuple, pairs_file: str | None, project_root: str,
                 commit: str, runner_name: str, run_cmd: str, coverage_cmd: str,
                 coverage_file: str, strategy: str, build_cmd: str, timeout: int, total_timeout: int,
                 key_path: str, key_passphrase: str, sigstore_tuf_url: str,
                 sigstore_trust_config: str, suite_cmd: str) -> None:
    """Record which lines of its mechanism's file each test executes.

    THIS COMMAND RUNS TESTS. It is opt-in and belongs in the job that already
    runs your tests, next to attest-tests. Each nominated test is run alone
    under the language's coverage tool through the project's runner, and the
    lines it executed in the mechanism's file are signed into a reach
    attestation (predicate.kind = "reach") in the same per-test 'reached'
    shape attest-tests --coverage records. Running one test at a time is
    what makes it a fact about that test rather than about the suite.

        mipiti-verify attest-reach --pair tests/test_auth.py::test_token_required=app/auth.py::require_token

    Coverage tools per runner: coverage.py (pytest), the runner's LCOV
    reporter (jest, vitest; c8 or nyc for mocha), go test -coverprofile,
    cargo llvm-cov, JaCoCo (Maven/Gradle, when the plugin is configured),
    coverlet (dotnet test --collect), SimpleCov (rspec), Clover (phpunit),
    and for the command runner --coverage-cmd plus --coverage-file naming the
    report it writes (LCOV, Cobertura, JaCoCo or coverage.py JSON; Verilator
    coverage converts with 'verilator_coverage --write-info'). A run whose
    coverage tool is missing or produced no report records 'error' with the
    reason.

    The same two clocks as attest-dependence bound the run.

    Suite mode (--suite-cmd "<command>" --coverage-file <report>) is for a
    harness that cannot run one test alone. The command runs ONCE under
    coverage and every nominated test records what the suite reached in
    its mechanism's file as suite_reached, with reach_scope = "suite".
    Per-test reach is undefined for such a harness, so the record is
    information: it never establishes the reach fact, which stays unknown.
    """
    from pathlib import Path as _Path

    from .attestation import AttestationError, build_statement, locate_test_definitions
    from .reach import KIND_REACH, REACH_SCOPE_SUITE, REACH_SCOPE_TEST, run_reach, run_suite_reach

    suite = bool(suite_cmd.strip())
    if suite and not coverage_file.strip():
        click.echo("Error: --suite-cmd needs --coverage-file (the report the suite writes).", err=True)
        raise SystemExit(1)

    root = _Path(project_root)
    _refuse_beside_keys()
    pairs, model_id = _collect_pairs(pair_specs, pairs_file, root)
    resolved_commit = _resolved_commit(commit, root)
    adapter = _resolve_adapter(root, pairs, runner_name, run_cmd, coverage_cmd, coverage_file,
                               build_cmd)
    hooks = strategy.lower() == "hook"
    if hooks and not adapter.supports_hooks:
        click.echo(f"Error: {adapter.hook_refusal}.", err=True)
        raise SystemExit(1)

    def _progress(test: str, mechanism: str, status: str) -> None:
        click.echo(f"  {test} for {mechanism}: {status}")

    try:
        if suite:
            click.echo(
                f"Running the suite once under coverage for {len(pairs)} pair(s) "
                f"(up to {timeout}s); recording suite-level reach, which does not "
                f"establish per-test reach...")
            summary = run_suite_reach(
                root, pairs, suite_cmd=suite_cmd, coverage_file=coverage_file,
                adapter=adapter, timeout=timeout, progress=_progress)
        elif hooks:
            from .hook import run_hook_reach

            click.echo(
                f"Building once with hooks on through the {adapter.name} runner, then "
                f"{len(pairs)} test(s) alone under coverage (up to {timeout}s each, "
                f"{total_timeout}s in all)...")
            summary = run_hook_reach(
                root, pairs, adapter=adapter, timeout=timeout, total_timeout=total_timeout,
                progress=_progress)
        else:
            click.echo(
                f"Running {len(pairs)} test(s) alone under coverage through the "
                f"{adapter.name} runner (up to {timeout}s each, {total_timeout}s in all)...")
            summary = run_reach(
                root, pairs, adapter=adapter, timeout=timeout, total_timeout=total_timeout,
                progress=_progress)
    except AttestationError as e:
        click.echo(f"Error: {e}", err=True)
        raise SystemExit(1)
    not_run = int(summary.pop("not_run", 0) or 0)
    summary.pop("runner", None)
    locate_test_definitions(root, summary["tests"])
    if not suite:
        click.echo(
            f"Ran {len(pairs) - not_run} of {len(pairs)} test(s); {not_run} not "
            f"run (total budget of {total_timeout}s exhausted)."
            if not_run else f"Ran {len(pairs)} of {len(pairs)} test(s)."
        )

    statement = build_statement(
        commit=resolved_commit,
        summary=summary,
        invocation=["mipiti-verify", "attest-reach", "--runner", adapter.name]
        + (["--suite"] if suite else [])
        + (["--strategy", "hook"] if hooks else []),
        selected_pattern="",
        kind=KIND_REACH,
        reach_scope=REACH_SCOPE_SUITE if suite else REACH_SCOPE_TEST,
        predicate_extra={"strategy": summary.pop("strategy")} if summary.get("strategy") else None,
    )
    out_path, provenance = _write_run_attestation(
        root, statement, suffix="reach", model_id=model_id, key_path=key_path,
        key_passphrase=key_passphrase, sigstore_tuf_url=sigstore_tuf_url,
        sigstore_trust_config=sigstore_trust_config)

    totals = summary["totals"]
    if suite:
        touched = sum(1 for t in summary["tests"] if t.get("suite_reached"))
        click.echo(
            f"Attested suite-level reach for {totals['total']} pair(s) at "
            f"{resolved_commit[:12]} (the suite reached the mechanism's file for "
            f"{touched}, {totals['errors']} without a coverage run); per-test reach "
            f"stays unknown -> {out_path}"
        )
    else:
        reached = sum(1 for t in summary["tests"] if t.get("reached"))
        click.echo(
            f"Attested reach for {totals['total']} test(s) at {resolved_commit[:12]} "
            f"({reached} reached their mechanism's file, {totals['errors']} without "
            f"a coverage run) -> {out_path}"
        )
    _echo_provenance(provenance)


def _signing_options(command):
    """The signing ladder every attest command shares."""
    options = [
        click.option("--project-root", type=click.Path(exists=True), default=".",
                     help="Project root directory"),
        click.option("--commit", default="",
                     help="Commit the statement covers (default: CI env or .git/HEAD)"),
        click.option("--signing-key", "key_path", envvar="MIPITI_ATTESTATION_KEY",
                     default="", type=click.Path(dir_okay=False),
                     help=("ECDSA P-256 private key (PEM: the file's path, or the PEM text "
                           "itself) for CI with no workload identity. "
                           "Ignored where a CI identity is available, which signs keylessly.")),
        click.option("--key-passphrase", envvar="MIPITI_ATTESTATION_KEY_PASSPHRASE",
                     default="", help="Passphrase for an encrypted signing key."),
        click.option("--sigstore-tuf-url", default=None, help="Custom Sigstore TUF root URL"),
        click.option("--sigstore-trust-config", default=None,
                     type=click.Path(exists=True, dir_okay=False),
                     help="Pre-downloaded Sigstore ClientTrustConfig JSON, for air-gapped CI"),
    ]
    for option in reversed(options):
        command = option(command)
    return command


@main.command(name="attest-construction")
@click.option("--boundary-type", required=True,
              help="The type whose construction the probes test, as the assertion names it")
@click.option("--probe", "probe_paths", multiple=True, required=True,
              type=click.Path(exists=True, dir_okay=False),
              help=("A source file that builds the boundary type from something that is "
                    "not a literal, and MUST NOT compile. Repeatable."))
@click.option("--language", default="",
              help="Language of the probes (default: from each probe's extension)")
@click.option("--build-cmd", default="", envvar="MIPITI_BUILD_CMD",
              help=("Command that compiles one probe, for a toolchain the built-in "
                    "checks cannot drive. '{file}' is replaced by the probe's path; a "
                    "non-zero exit is the refusal this command records."))
@_signing_options
def attest_construction(boundary_type: str, probe_paths: tuple, language: str,
                        build_cmd: str, project_root: str, commit: str, key_path: str,
                        key_passphrase: str, sigstore_tuf_url: str,
                        sigstore_trust_config: str) -> None:
    """Record that a boundary type refuses to be built from a non-literal.

    A typed_boundary witness tracks construction BY NAME: it accepts a value
    built by a call to a declared constructor. What it cannot see is whether
    some other expression could produce the same type. Your own toolchain can
    settle that, and only your toolchain can: write a probe that builds the
    type from a variable, and let the compiler refuse it.

        mipiti-verify attest-construction --boundary-type SafeSql \
            --probe probes/safe_sql_from_variable.rs

    Each probe is compiled where it sits, with the same check that gates a
    source mutation. A probe the toolchain REFUSES is the outcome this
    command records; a probe that compiles means the type does not constrain
    what reaches it, and the command exits non-zero without writing a
    statement. The probe is compiled, never run; compiling can run the
    project's own build scripts, so this belongs in a job that holds no
    Mipiti key, and is refused beside one.
    """
    import shlex
    from pathlib import Path as _Path

    from .attestation import build_statement
    from .languages.adapters._common import run_command, tail
    from .languages.adapters.checks import (
        CHECK_TIMEOUT,
        TOOLCHAIN_REJECTED,
        compile_check,
        rejected_by_toolchain,
    )
    from .languages.definitions import language_of

    _refuse_beside_keys()
    root = _Path(project_root).resolve()
    resolved_commit = _resolved_commit(commit, root)

    def _check(probe_language: str, rel: str) -> str:
        """Empty when the probe COMPILED; otherwise why the toolchain
        refused it (which is the outcome this command is looking for)."""
        if not build_cmd.strip():
            return compile_check(probe_language, root, rel)
        argv = shlex.split(build_cmd.replace("{file}", rel))
        code, out, err, note = run_command(argv, cwd=root, timeout=CHECK_TIMEOUT)
        if note:
            return f"{argv[0] if argv else build_cmd}: {note}"
        if code == 0:
            return ""
        return f"{TOOLCHAIN_REJECTED}{build_cmd} failed: {tail(err or out)}"

    entries: list = []
    refused = compiled = 0
    for probe in probe_paths:
        path = _Path(probe).resolve()
        try:
            rel = path.relative_to(root).as_posix()
        except ValueError:
            click.echo(f"Error: probe {probe} is outside the project root.", err=True)
            raise SystemExit(1)
        probe_language = language.strip() or language_of(rel)
        reason = _check(probe_language, rel)
        # An empty reason means the tree COMPILED, which is the failure here.
        # Anything else is recorded as a refusal ONLY when the toolchain
        # itself rejected the tree. A missing tool, a project file the check
        # could not find, a timeout and a tool that would not start are all
        # the absence of an answer, and an absent answer is never written
        # into a signed statement as a proof.
        status = ("failed" if not reason
                  else "passed" if rejected_by_toolchain(reason)
                  else "error")
        refused += status == "passed"
        compiled += status == "failed"
        entries.append({
            "name": rel,
            "file": rel,
            "classname": boundary_type,
            "language": probe_language,
            "status": status,
            "reason": reason,
        })
        click.echo(f"  {rel}: " + {
            "passed": "refused by the toolchain",
            "failed": "COMPILED -- the type accepts it",
            "error": f"no answer ({reason})",
        }[status])

    errors = len(entries) - refused - compiled
    summary = {
        "totals": {"total": len(entries), "passed": refused, "failed": compiled,
                   "errors": errors, "skipped": 0},
        "tests": entries,
    }
    if compiled or not refused:
        click.echo(
            f"Error: {compiled} probe(s) compiled and {errors} produced no answer; "
            f"nothing is attested. A construction statement records only probes the "
            f"toolchain refused.", err=True)
        raise SystemExit(1)

    statement = build_statement(
        commit=resolved_commit,
        summary=summary,
        invocation=["mipiti-verify", "attest-construction", "--boundary-type", boundary_type],
        selected_pattern="",
        kind="construction",
        predicate_extra={"boundary_type": boundary_type},
    )
    out_path, provenance = _write_run_attestation(
        root, statement, suffix="construction", model_id=boundary_type, key_path=key_path,
        key_passphrase=key_passphrase, sigstore_tuf_url=sigstore_tuf_url,
        sigstore_trust_config=sigstore_trust_config)
    click.echo(
        f"Attested construction of {boundary_type} at {resolved_commit[:12]}: "
        f"{refused} probe(s) the toolchain refused -> {out_path}")
    _echo_provenance(provenance)


@main.command(name="attest-allowlist-review")
@click.option("--allowlist", "allowlist_path", required=True,
              type=click.Path(exists=True, dir_okay=False),
              help=("JSON array of the reviewed exceptions, each "
                    "{file, site, callee, reason, reviewed_by} -- the same "
                    "entries the assertion carries."))
@_signing_options
def attest_allowlist_review(allowlist_path: str, project_root: str, commit: str,
                            key_path: str, key_passphrase: str, sigstore_tuf_url: str,
                            sigstore_trust_config: str) -> None:
    """Record who stands behind a sound witness's reviewed exceptions.

    A sound witness passes over an allowlisted site because a reviewer said
    so, and the reason travels inside the evidence hash, so editing it
    reopens the review. What the repository content cannot carry is WHO
    reviewed it, signed. This command records that: the entries as reviewed,
    at this commit, under the same signing identity as every other statement.

        mipiti-verify attest-allowlist-review --allowlist allowlist.json

    Every entry must name a file, a site, a callee, a reason and a reviewer;
    an entry missing any of them is refused, since an exception with no
    stated reason is not a review.
    """
    import json as _json
    from pathlib import Path as _Path

    from .attestation import build_statement
    from .code_refs import SITE

    root = _Path(project_root).resolve()
    resolved_commit = _resolved_commit(commit, root)
    try:
        raw = _json.loads(_Path(allowlist_path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        click.echo(f"Error: could not read the allowlist: {e}", err=True)
        raise SystemExit(1)
    if not isinstance(raw, list) or not raw:
        click.echo("Error: the allowlist must be a non-empty JSON array of entries.", err=True)
        raise SystemExit(1)

    entries: list = []
    for i, item in enumerate(raw):
        if not isinstance(item, dict):
            click.echo(f"Error: allowlist[{i}] is not an object.", err=True)
            raise SystemExit(1)
        file_ = str(item.get("file") or "").strip().replace("\\", "/")
        callee = str(item.get("callee") or "").strip()
        reason = str(item.get("reason") or "").strip()
        reviewer = str(item.get("reviewed_by") or "").strip()
        site = str(item.get("site") or "").strip()
        if not (file_ and callee and reason and reviewer and SITE.fullmatch(site)):
            click.echo(
                f"Error: allowlist[{i}] must name file, site (what 'mipiti-verify sites' prints "
                f"for the call, not a line number), callee, reason and reviewed_by.", err=True)
            raise SystemExit(1)
        entries.append({
            "name": f"{file_} {callee} {site}",
            "file": file_, "site": site, "callee": callee,
            "reason": reason, "reviewed_by": reviewer, "status": "passed",
        })

    summary = {
        "totals": {"total": len(entries), "passed": len(entries), "failed": 0,
                   "errors": 0, "skipped": 0},
        "tests": entries,
    }
    statement = build_statement(
        commit=resolved_commit,
        summary=summary,
        invocation=["mipiti-verify", "attest-allowlist-review"],
        selected_pattern="",
        kind="allowlist-review",
    )
    out_path, provenance = _write_run_attestation(
        root, statement, suffix="allowlist-review", model_id="allowlist", key_path=key_path,
        key_passphrase=key_passphrase, sigstore_tuf_url=sigstore_tuf_url,
        sigstore_trust_config=sigstore_trust_config)
    reviewers = sorted({e["reviewed_by"] for e in entries})
    click.echo(
        f"Attested {len(entries)} reviewed exception(s) at {resolved_commit[:12]} "
        f"by {', '.join(reviewers)} -> {out_path}")
    _echo_provenance(provenance)


@main.command()
@click.argument("model_id", required=False, default=None)
@click.option("--all", "run_all", is_flag=True, help="Verify all models in the API key's workspace")
@click.option("--api-key", envvar="MIPITI_API_KEY", help="Mipiti API key")
@click.option("--base-url", envvar="MIPITI_BASE_URL", default=None, help="API base URL")
@click.option("--project-root", type=click.Path(exists=True), default=".", help="Project root directory")
@click.option(
    "--tier2-provider",
    type=click.Choice(["openai", "anthropic", "ollama"], case_sensitive=False),
    default=None,
    help="AI provider for Tier 2 semantic verification",
)
@click.option("--tier2-model", default=None, help="Model name (default per provider: gpt-6-luna for openai, claude-sonnet-5-5 for anthropic, llama3.1 for ollama)")
@click.option("--tier2-api-key", default=None, help="Provider API key (or OPENAI_API_KEY / ANTHROPIC_API_KEY)")
@click.option("--ollama-url", default="http://localhost:11434", help="Ollama endpoint URL")
@click.option("--oidc-token", default=None, help="OIDC token used locally to mint a Sigstore bundle (auto-detected from GitHub Actions / GitLab CI)")
@click.option("--sigstore-tuf-url", default=None, help="Custom Sigstore TUF root URL for private deployments (default: public sigstore.dev)")
@click.option("--sigstore-trust-config", "sigstore_trust_config_path", default=None, type=click.Path(exists=True, dir_okay=False), help="Path to a pre-downloaded Sigstore ClientTrustConfig JSON (no outbound TUF fetch)")
@click.option(
    "--workspace-signing-key",
    "workspace_signing_key_path",
    default=None,
    type=PRIVATE_KEY,
    envvar="MIPITI_WORKSPACE_SIGNING_KEY",
    help=(
        "The workspace's PEM ECDSA P-256 private key, which signs the run's "
        "statement (its model, pipeline, assertions and results) offline: "
        "the file's path, or the PEM text itself (a CI secret as held). "
        "Used when no OIDC token is available (Jenkins, Buildkite, "
        "self-managed GitLab without ID tokens), or when "
        "--signing-prefer=workspace. The matching public key must be "
        "registered on the Mipiti workspace."
    ),
)
@click.option(
    "--customer-key",
    "customer_key_path",
    default=None,
    type=PRIVATE_KEY,
    envvar="MIPITI_CUSTOMER_SIGNING_KEY",
    help=(
        "PEM ECDSA P-256 private key for customer-keyed offline DSSE "
        "attestation: the file's path, or the PEM text itself. For air-gapped / non-Sigstore CI (Jenkins, "
        "self-managed or older GitLab, Buildkite/CircleCI without OIDC, "
        "regulated networks) that cannot reach Sigstore at sign time. "
        "Produces a self-contained, customer-controlled, "
        "offline-verifiable attestation in the standard DSSE / in-toto "
        "format — no Fulcio, no Rekor, no network. When supplied this "
        "path is preferred over Sigstore. The matching public key must "
        "be registered on the Mipiti workspace, and the auditor pins "
        "its fingerprint out-of-band via --expected-customer-key. "
        "Reads MIPITI_CUSTOMER_SIGNING_KEY when omitted."
    ),
)
@click.option(
    "--customer-key-passphrase",
    "customer_key_passphrase",
    default=None,
    envvar="MIPITI_CUSTOMER_SIGNING_KEY_PASSPHRASE",
    help=(
        "Passphrase for an encrypted --customer-key PEM. Reads "
        "MIPITI_CUSTOMER_SIGNING_KEY_PASSPHRASE when omitted. Omit for "
        "an unencrypted key."
    ),
)
@click.option(
    "--workspace-pq-signing-key",
    "workspace_pq_signing_key_path",
    default=None,
    # A path, PEM text or an awskms: URI, so not a click.Path: a path that
    # cannot be read is refused when the signer loads it.
    type=str,
    envvar="MIPITI_WORKSPACE_PQ_SIGNING_KEY",
    help=(
        "The workspace's post-quantum companion: a PEM ML-DSA-87 private key "
        "(the file's path, or the PEM text itself), or a key held in a key service so CI holds no key "
        "material: awskms:<key ARN> (AWS KMS, mipiti-verify[aws]), "
        "gcpkms:<key version name> (Google Cloud KMS, mipiti-verify[gcp]), or "
        "vault-transit:<mount>/<key> (Vault Enterprise or OpenBao transit, "
        "VAULT_ADDR with VAULT_TOKEN or VAULT_ROLE). "
        "Every attested submission then also carries an ML-DSA-87 signature "
        "by it: over the same bytes as the signature of a workspace key "
        "(--workspace-signing-key) or customer key (--customer-key), "
        "and over the run's results hash for a keyless (Sigstore) run. "
        "Required for every run by a workspace that registered the matching "
        "public key. Never used alone: with no workspace key, customer key "
        "or OIDC token the run is refused. Generate one with "
        "`openssl genpkey -algorithm ML-DSA-87`."
    ),
)
@click.option(
    "--signing-prefer",
    default="sigstore",
    type=click.Choice(["sigstore", "workspace"], case_sensitive=False),
    help=(
        "When both an OIDC token and a workspace key are available, prefer "
        "this signer. Default: sigstore (publicly verifiable transparency "
        "log). Use 'workspace' to force the ECDSA path (e.g. for policy "
        "or testing)."
    ),
)
@click.option(
    "--require-attestation",
    is_flag=True,
    default=False,
    envvar="MIPITI_REQUIRE_ATTESTATION",
    help=(
        "Fail the run when no attestation is produced. Default behaviour "
        "is to log a warning and submit unsigned when both Sigstore "
        "(OIDC token) and workspace-ECDSA (key file) signing are "
        "unavailable or fail; that's appropriate for operator-friendly "
        "defaults but is not what a security-sensitive CI gate wants. "
        "With this flag, the runner exits non-zero rather than submitting "
        "a result the audit-tool side cannot pin to a signing identity. "
        "Reads MIPITI_REQUIRE_ATTESTATION env var when omitted."
    ),
)
@click.option(
    "--output",
    "output_format",
    type=click.Choice(["text", "json", "github"], case_sensitive=False),
    default="text",
    help="Output format",
)
@click.option("--dry-run", is_flag=True, help="Run verifiers but don't submit results")
@click.option("--reverify/--no-reverify", default=True, help="Re-verify all assertions, not just pending (default: on)")
@click.option("--verbose", is_flag=True, help="Show per-assertion detail")
@click.option("--repo", default="", help="Repository name (e.g. org/repo). Auto-detected from GITHUB_REPOSITORY, CI_PROJECT_PATH, or git remote.")
@click.option("--changed-files", "changed_files_path", default=None, help="File with changed paths (one per line, e.g. git diff --name-only). Only assertions referencing these files are verified. Use '-' for stdin.")
@click.option("--test-file-pattern", "test_file_pattern", default=None, envvar="MIPITI_TEST_FILE_PATTERN",
              help=("Regular expression marking additional repository-relative paths as test files, "
                    "on top of the built-in layout heuristic (tests/, test/, __tests__/, test_*, "
                    "*_test.*, *.spec.*). Test-backed assertions are never skipped under "
                    "--changed-files; use this for tests that live outside the conventional "
                    "layouts, e.g. '^specs/'."))
@click.option("--concurrency", default=1, type=int, help="Max concurrent Tier 2 LLM calls (default: 1, sequential). Tune based on your API rate limits.")
@scope_limit_options
@click.option("--tier2-consistency-n", default=None, type=int, help="Tier-2 self-consistency: number of judgments per fresh evidence; a PASS requires all N to agree (default 3, or MIPITI_TIER2_CONSISTENCY_N).")
@click.option(
    "--rejudge", "rejudge", multiple=True, metavar="ASSERTION_ID",
    help=(
        "Judge this assertion again even though a stored verdict matches its "
        "evidence. Repeatable. Use it when a verdict was reached on judgments "
        "that disagreed and you want another reading without editing the "
        "evidence. There is deliberately no form that names every assertion: "
        "one in a CI configuration would re-judge the whole suite on every "
        "run, and a verdict settled by repetition is not settled by evidence."))
@click.option("--component", "component_id", default=None, help="Verify only the assertions of this component's controls. It chooses which are verified; their paths are taken from --project-root all the same.")
def run(
    model_id: str | None,
    run_all: bool,
    api_key: str | None,
    base_url: str | None,
    project_root: str,
    tier2_provider: str | None,
    tier2_model: str | None,
    tier2_api_key: str | None,
    ollama_url: str,
    oidc_token: str | None,
    sigstore_tuf_url: str | None,
    sigstore_trust_config_path: str | None,
    workspace_signing_key_path: str | None,
    customer_key_path: str | None,
    customer_key_passphrase: str | None,
    signing_prefer: str,
    require_attestation: bool,
    output_format: str,
    dry_run: bool,
    reverify: bool,
    verbose: bool,
    repo: str,
    changed_files_path: str | None,
    test_file_pattern: str | None,
    concurrency: int,
    tier2_consistency_n: int | None,
    rejudge: tuple,
    component_id: str | None,
    workspace_pq_signing_key_path: str | None = None,
) -> None:
    """Run verification against pending assertions for MODEL_ID.

    Use --all to verify all models in the workspace associated with the API key.
    Use --no-reverify to only verify pending assertions.
    """
    if not model_id and not run_all:
        console.print("[red]Error:[/red] Provide MODEL_ID or use --all")
        sys.exit(1)

    try:
        client = MipitiClient(api_key=api_key, base_url=base_url)
    except ValueError as e:
        console.print(f"[red]Error:[/red] {e}")
        sys.exit(1)

    # Resolve model IDs to verify (and map id -> title for output
    # attribution; assertion ids are not globally unique across
    # models in a workspace so flat GitHub Actions annotations
    # need a `[<title> <id8>]` prefix to be readable).
    model_titles: dict[str, str] = {}
    if run_all:
        try:
            models = client.list_models()
        except Exception as e:
            console.print(f"[red]Error:[/red] Failed to list models: {e}")
            client.close()
            sys.exit(1)
        model_ids = [m["id"] for m in models]
        model_titles = {m["id"]: (m.get("title") or "") for m in models}
        if not model_ids:
            console.print("[yellow]No models found in workspace.[/yellow]")
            client.close()
            return
        console.print(f"Verifying {len(model_ids)} model(s)...")
    else:
        model_ids = [model_id]
        try:
            single_model = client.get_model(model_id)
            model_titles[model_id] = single_model.get("title") or ""
        except Exception:
            # Title is purely cosmetic for annotations — if fetch
            # fails (offline test fixtures, transient API error)
            # fall back to id-only prefix rather than blocking
            # verification.
            model_titles[model_id] = ""

    # Parse changed files list
    changed_files: set[str] | None = None
    if changed_files_path is not None:
        if changed_files_path == "-":
            lines = sys.stdin.read().splitlines()
        else:
            with open(changed_files_path, encoding="utf-8") as f:
                lines = f.read().splitlines()
        changed_files = {line.strip().replace("\\", "/") for line in lines if line.strip()}
        if verbose:
            console.print(f"Changed files filter: {len(changed_files)} file(s)")

    try:
        runner = Runner(
            client=client,
            project_root=project_root,
            tier2_provider=tier2_provider,
            tier2_model=tier2_model,
            tier2_api_key=tier2_api_key,
            ollama_url=ollama_url,
            oidc_token=oidc_token,
            sigstore_tuf_url=sigstore_tuf_url,
            sigstore_trust_config_path=sigstore_trust_config_path,
            workspace_signing_key_path=workspace_signing_key_path,
            customer_key_path=customer_key_path,
            customer_key_passphrase=customer_key_passphrase,
            signing_prefer=signing_prefer,
            workspace_pq_signing_key_path=workspace_pq_signing_key_path,
            require_attestation=require_attestation,
            dry_run=dry_run,
            reverify=reverify,
            verbose=verbose,
            repo=repo,
            changed_files=changed_files,
            test_file_pattern=test_file_pattern,
            concurrency=concurrency,
            tier2_consistency_n=tier2_consistency_n,
            rejudge=frozenset(rejudge or ()),
            component_id=component_id,
        )
    except ValueError as e:
        console.print(f"[red]Error:[/red] {e}")
        client.close()
        sys.exit(1)

    has_failures = False
    all_reports: list[dict] = []

    from .runner import AttestationRequiredError

    for mid in model_ids:
        title = model_titles.get(mid, "")
        if run_all:
            header = f"{title} ({mid})" if title else mid
            console.print(f"\n[bold]--- {header} ---[/bold]")
        # Which repository the model says it describes. A model naming
        # another repository is skipped outright; one naming this
        # repository has every coverage gap reported even with no evidence
        # yet; one naming none is judged by whether any evidence is bound
        # here (see runner.model_binding).
        provenance_repo = ""
        this_repo = runner.repo if isinstance(getattr(runner, "repo", ""), str) else ""
        if run_all:
            try:
                _model = client.get_model(mid)
                _prov = _model.get("description_provenance") if isinstance(_model, dict) else None
                _url = _prov.get("repo_url") if isinstance(_prov, dict) else ""
                provenance_repo = _url if isinstance(_url, str) else ""
            except Exception:
                provenance_repo = ""
        if run_all and model_binding(provenance_repo, this_repo, 1) == BINDING_OTHER_REPO:
            note = (f"describes {repo_slug(provenance_repo)}, not this repository "
                    f"({repo_slug(this_repo) or 'unknown'}); skipped")
            console.print(f"  [dim]{note}[/dim]")
            if output_format == "github":
                click.echo(f"::notice title={_model_prefix(mid, title)} Skipped::{note}")
            continue
        try:
            report = runner.run(mid)
        except AttestationRequiredError as e:
            console.print(
                f"[red]Attestation required:[/red] {e}"
            )
            has_failures = True
            continue
        except Exception as e:
            console.print(f"[red]Error:[/red] {e}")
            has_failures = True
            continue

        report["model_id"] = mid
        _bound = report.get("repo_bound_assertions", 0)
        if run_all and model_binding(provenance_repo, this_repo, int(_bound) if isinstance(_bound, int) else 0) == BINDING_UNBOUND:
            # No evidence bound here and no claim that this repository
            # implements the model: its coverage gaps are not a finding
            # about this repository. One line says so; the per-control
            # warnings are withheld.
            gaps = int(report.get("suff_insufficient", 0) or 0)
            report["suff_details"] = []
            report["suff_insufficient"] = 0
            report["unbound_note"] = (
                f"no evidence bound to {repo_slug(this_repo) or 'this repository'}; "
                f"{gaps} control(s) have coverage gaps that are not reported here. Bind assertions "
                f"with repo={repo_slug(this_repo) or '<owner/name>'}, or set the model's provenance "
                f"to this repository, and every gap is reported."
            )
        all_reports.append(report)

        if (
            report.get("tier1_fail", 0) > 0
            or report.get("tier2_fail", 0) > 0
            or report.get("suff_insufficient", 0) > 0
            or (output_format == "github" and _tier2_unjudged(report) > 0)
        ):
            has_failures = True

        if not run_all:
            # Single model — output immediately
            if output_format == "json":
                click.echo(json.dumps(report, indent=2))
            elif output_format == "github":
                _github_output(report, model_title=title)
            else:
                _text_output(report, verbose, model_title=title)

    client.close()

    if run_all:
        if output_format == "json":
            click.echo(json.dumps(all_reports, indent=2))
        elif output_format == "github":
            for report in all_reports:
                _github_output(
                    report,
                    model_title=model_titles.get(report.get("model_id", ""), ""),
                )
        else:
            for report in all_reports:
                _text_output(
                    report,
                    verbose,
                    model_title=model_titles.get(report.get("model_id", ""), ""),
                )
            # Summary
            total = len(all_reports)
            failed = sum(
                1 for r in all_reports
                if r.get("tier1_fail", 0) > 0 or r.get("tier2_fail", 0) > 0 or r.get("suff_insufficient", 0) > 0
            )
            console.print(f"\n[bold]Summary:[/bold] {total} model(s) verified, "
                          f"[green]{total - failed} passed[/green], "
                          f"[red]{failed} failed[/red]")

    if has_failures:
        sys.exit(1)


@main.command()
@click.argument("assertions_file", type=click.Path(exists=True))
@click.option("--project-root", type=click.Path(exists=True), default=".", help="Project root directory")
@click.option(
    "--output",
    "output_format",
    type=click.Choice(["text", "json", "github"], case_sensitive=False),
    default="text",
    help="Output format",
)
@click.option("--verbose", is_flag=True, help="Show per-assertion detail")
@scope_limit_options
def check(
    assertions_file: str,
    project_root: str,
    output_format: str,
    verbose: bool,
) -> None:
    """Verify assertions locally from a JSON file (no API key needed).

    ASSERTIONS_FILE is a JSON file containing an array of assertion objects,
    each with "type", "params", and "description" fields. Only Tier 1
    (mechanical) verification is performed.

    Example file:

    \b
    [
      {"type": "function_exists", "params": {"file": "app/auth.py", "name": "verify_token"}, "description": "Auth token verification exists"},
      {"type": "pattern_matches", "params": {"file": "nginx.conf", "pattern": "Strict-Transport-Security"}, "description": "HSTS header configured"}
    ]
    """
    from pathlib import Path

    from .verifiers import get_verifier

    try:
        with open(assertions_file, encoding="utf-8") as f:
            assertions = json.load(f)
    except (json.JSONDecodeError, OSError) as e:
        console.print(f"[red]Error:[/red] Failed to read assertions file: {e}")
        sys.exit(1)

    if not isinstance(assertions, list):
        console.print("[red]Error:[/red] Assertions file must contain a JSON array")
        sys.exit(1)

    root = Path(project_root).resolve()
    results: list[dict] = []
    passed_count = 0
    failed_count = 0
    skipped_count = 0

    for i, assertion in enumerate(assertions):
        a_type = assertion.get("type", "")
        params = assertion.get("params", {})
        desc = assertion.get("description", f"assertion[{i}]")
        a_id = assertion.get("id", f"local_{i:03d}")

        verifier = get_verifier(a_type)
        if verifier is None:
            results.append({"id": a_id, "type": a_type, "description": desc, "passed": False, "details": f"No verifier for type '{a_type}'"})
            skipped_count += 1
            continue

        try:
            result = verifier.verify(params, root)
            results.append({"id": a_id, "type": a_type, "description": desc, "passed": result.passed, "details": result.details})
            if result.passed:
                passed_count += 1
            else:
                failed_count += 1
        except Exception as e:
            results.append({"id": a_id, "type": a_type, "description": desc, "passed": False, "details": f"Verifier error: {e}"})
            failed_count += 1

    report = {"passed": passed_count, "failed": failed_count, "skipped": skipped_count, "total": len(assertions), "results": results}

    if output_format == "json":
        click.echo(json.dumps(report, indent=2))
    elif output_format == "github":
        for r in results:
            if not r["passed"]:
                click.echo(f"::error title=Check Failed::{r['id']} ({r['type']}): {r['details']}")
        if failed_count:
            click.echo(f"::error title=Check Summary::{failed_count} failures out of {len(assertions)} assertions")
        else:
            click.echo(f"::notice title=Check Passed::{passed_count} assertions verified locally")
    else:
        console.print(f"\n[bold]Local Check Results[/bold]\n")
        console.print(f"  [green]{passed_count} pass[/green]  [red]{failed_count} fail[/red]  [yellow]{skipped_count} skip[/yellow]")
        if verbose or failed_count:
            console.print()
            for r in results:
                color = "green" if r["passed"] else "red"
                console.print(f"  [{color}]{r['id']}[/{color}] ({r['type']}): {r['details']}")
                if verbose:
                    console.print(f"    {r['description']}")
        console.print()

    if failed_count > 0:
        sys.exit(1)


@main.command()
@click.argument("assertion_type")
@click.option("--param", "-p", multiple=True, help="Assertion parameter as key=value (repeatable)")
@click.option("--project-root", type=click.Path(exists=True), default=".", help="Project root directory")
@click.option(
    "--output",
    "output_format",
    type=click.Choice(["text", "json"], case_sensitive=False),
    default="text",
    help="Output format",
)
@scope_limit_options
def verify(
    assertion_type: str,
    param: tuple[str, ...],
    project_root: str,
    output_format: str,
) -> None:
    """Verify a single assertion locally (no API key needed).

    Run a Tier 1 mechanical check against the local codebase.

    \b
    Examples:
      mipiti-verify verify function_exists -p file=app/auth.py -p name=verify_token
      mipiti-verify verify pattern_matches -p file=nginx.conf -p pattern="Strict-Transport-Security"
      mipiti-verify verify dependency_exists -p manifest=requirements.txt -p package=bcrypt
      mipiti-verify verify import_present -p file=app/main.py -p module=fastapi
    """
    from pathlib import Path

    from .verifiers import get_verifier

    verifier = get_verifier(assertion_type)
    if verifier is None:
        if output_format == "json":
            click.echo(json.dumps({"passed": False, "type": assertion_type, "details": f"No verifier for type '{assertion_type}'"}))
        else:
            console.print(f"[red]FAIL[/red] No verifier for type '{assertion_type}'")
        sys.exit(1)

    params: dict[str, str] = {}
    for p in param:
        if "=" not in p:
            console.print(f"[red]Error:[/red] Invalid param '{p}' — use key=value format")
            sys.exit(1)
        key, value = p.split("=", 1)
        params[key] = value

    root = Path(project_root).resolve()
    try:
        result = verifier.verify(params, root)
    except Exception as e:
        if output_format == "json":
            click.echo(json.dumps({"passed": False, "type": assertion_type, "params": params, "details": f"Verifier error: {e}"}))
        else:
            console.print(f"[red]FAIL[/red] ({assertion_type}) Verifier error: {e}")
        sys.exit(1)

    if output_format == "json":
        click.echo(json.dumps({"passed": result.passed, "type": assertion_type, "params": params, "details": result.details}))
    else:
        color = "green" if result.passed else "red"
        label = "PASS" if result.passed else "FAIL"
        console.print(f"[{color}]{label}[/{color}] ({assertion_type}) {result.details}")

    if not result.passed:
        sys.exit(1)


@main.command()
@click.argument("assertion_file", type=click.Path(exists=True, dir_okay=False))
@click.option("--project-root", type=click.Path(exists=True), default=".", help="Project root directory")
@scope_limit_options
def sites(assertion_file: str, project_root: str) -> None:
    """List the sites that fail a sound witness, as exceptions to review.

    ASSERTION_FILE is a JSON file holding one sink_default_deny or
    typed_boundary assertion, with its paths written out. Prints a JSON array
    of allowlist entries, one for each site its check flags that no entry
    excepts, and on standard error where each stands and why it is flagged.
    Runs here alone: no API key is needed and nothing is sent.

    An entry comes without a reason and a reviewer, and is refused until it
    has both. Its ``site`` is the digest of the function the call stands in
    and the call's place in it: it stays right wherever that function moves,
    and names nothing once the function is changed, when the call is to be
    reviewed again.

    Run it again with the reviewed entries in the assertion: where one excepts
    a call that hands on its function's parameter, that function's callers are
    judged in its place, and those flagged are listed then.
    """
    from pathlib import Path

    from .verifiers.sound import SCOPE_TYPES, open_sites, run_engine

    try:
        held = json.loads(Path(assertion_file).read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise click.ClickException(f"could not read the assertion: {e}")
    if isinstance(held, list) and len(held) == 1:
        held = held[0]
    if not isinstance(held, dict) or held.get("type") not in SCOPE_TYPES or not isinstance(held.get("params"), dict):
        raise click.ClickException(f"the file must hold one assertion of type {' or '.join(sorted(SCOPE_TYPES))}")
    report = run_engine(held["params"], Path(project_root).resolve(), held["type"])
    if not report.files:
        raise click.ClickException("; ".join(report.problems))
    found = open_sites(report)
    for entry, line, why in found:
        click.echo(f"{entry['file']}:{line} {entry['callee']}: {why}", err=True)
    if report.facts["stale_allowlist"]:
        click.echo(f"{report.facts['stale_allowlist']} entry(ies) of the allowlist match no site as the code "
                   "stands; take them out.", err=True)
    click.echo(json.dumps([entry for entry, _line, _why in found], indent=2, ensure_ascii=False))


@main.command()
@click.argument("spans", nargs=-1, required=True)
@click.option("--project-root", type=click.Path(exists=True), default=".", help="Project root directory")
def cite(spans: tuple[str, ...], project_root: str) -> None:
    """Cite code by its digest, computed here (no API key needed).

    Each SPAN is <path>:<N> or <path>:<N-M>, the path from the root of the
    repository, whichever of its directories this is run in. Prints a JSON
    array of citations, each the path, the lines and their digest encrypted
    with the repository's path key (.mipiti/path-key), the form an answer's
    ``cites`` takes. The code itself never leaves this machine: the digest is
    SHA-256 of the lines, each with its trailing whitespace stripped, joined
    by line breaks, the same digest ``run`` checks on every CI run. A file
    the file-access rule refuses (a secret-bearing file, one the VCS reports
    ignored or untracked, a link out of the tree) is never hashed: the
    command fails naming the rule.

    \b
    Example:
      mipiti-verify cite src/auth.py:40-44 src/policy.py:12
    """
    from pathlib import Path

    from .checkout import Checkout
    from .cited_spans import CiteRefused, cite as cite_span
    from .code_refs import RefError

    checkout = Checkout(Path(project_root))
    out = []
    for spec in spans:
        try:
            out.append(checkout.keys.seal_cite(cite_span(checkout.root, spec)))
        except (CiteRefused, RefError) as e:
            click.echo(f"Error: {e}", err=True)
            sys.exit(1)
    click.echo(json.dumps(out))


@main.group(name="parsers")
def parsers_group() -> None:
    """The parsers that read languages other than Python.

    They are files this release names by hash. ``install`` puts them on this
    machine, once per release; every other command only reads them from
    there, checking each file's hash, and never fetches one. The GitHub
    Action and the published container image already hold them.
    """


@parsers_group.command(name="install")
@click.option("--dir", "directory", type=click.Path(file_okay=False), default=None,
              help="Where to put them (default: MIPITI_PARSERS_DIR, else the user's cache directory). "
                   "Set MIPITI_PARSERS_DIR to the same directory for the runs that read them.")
@click.option("--archive", type=click.Path(exists=True, dir_okay=False), default=None,
              help="Install from this copy of the pinned archive instead of fetching it.")
def parsers_install(directory: str | None, archive: str | None) -> None:
    """Install this platform's parsers, each checked by hash."""
    from pathlib import Path

    from .languages import parsers

    try:
        placed = parsers.install(Path(directory) if directory else None,
                                 Path(archive) if archive else None)
    except parsers.InstallError as e:
        click.echo(f"Error: {e}", err=True)
        sys.exit(1)
    click.echo(f"{len(parsers.languages())} parsers installed in {placed}")


@parsers_group.command(name="check")
def parsers_check() -> None:
    """Load every parser from its installed file; fail if one does not load."""
    from .languages import parsers

    found = parsers.check()
    for language, problem in found.items():
        click.echo(f"{language}: {problem or 'ok'}")
    if not found:
        click.echo(f"Error: this release pins no parsers for {parsers.platform_name()}", err=True)
    if not found or any(found.values()):
        sys.exit(1)


def _seen_label(component: str) -> str:
    """A component as the seen check prints it: ``*`` is the whole
    repository (no component names it), ``""`` the files that exclude others
    (the exclusion file and git's attributes files)."""
    return {"*": "(repository)", "": "(exclusion files)"}.get(component, component)


@main.command()
@click.argument("model_id", required=False)
@click.option("--project-root", type=click.Path(exists=True), default=".", help="Project root directory")
@click.option("--key", "key_spec", envvar="MIPITI_SEEN_KEY", default=None,
              help="CI's token key: its secret, or awskms:/gcpkms:/vault-transit: naming a MAC "
                   "key (default MIPITI_SEEN_KEY)")
@click.option("--report", "send", is_flag=True, help="Submit the report to the platform")
@click.option("--open", "open_report", is_flag=True,
              help="For a coding agent: list what a ref's latest CI report left unseen, its "
                   "locations opened with this machine's agent key")
@click.option("--ref", default=None,
              help="With --open: the ref whose report to open (default this checkout's branch)")
@click.option("--allow-unsigned", is_flag=True,
              help="With --open: open a report CI did not sign (you answer for what it lists)")
@click.option("--new-agent-key", "agent_name", default=None, metavar="NAME",
              help="Print this machine's line for .mipiti/seen-agents, its key made and kept in "
                   "the keychain (or an owner-only file) where it has none")
@click.option("--all", "every_model", is_flag=True,
              help="Every model of the workspace with a component in this repository")
@click.option("--fail", is_flag=True, help="Exit 1 where anything is left for a review")
@click.option("--fail-tier", type=click.Choice(["low", "medium", "high", "critical"]),
              default=None,
              help="Exit 1 only where what is left is in a component whose objectives stand "
                   "at this tier or above (implies --fail)")
@click.option("--new-key", is_flag=True, help="Print a fresh secret for MIPITI_SEEN_KEY and exit")
@click.option("--output", "output_format", type=click.Choice(["text", "json"]), default="text")
@click.option("--api-key", envvar="MIPITI_API_KEY", help="Mipiti API key")
@click.option("--base-url", envvar="MIPITI_BASE_URL", default=None, help="API base URL")
def seen(model_id: str | None, project_root: str, key_spec: str | None, send: bool,
         open_report: bool, ref: str | None, allow_unsigned: bool, agent_name: str | None,
         every_model: bool, fail: bool, fail_tier: str | None, new_key: bool,
         output_format: str, api_key: str | None, base_url: str | None) -> None:
    """List the code MODEL_ID's model has not seen.

    In CI: compares HEAD with every baseline of the model that is an
    ancestor of it, and lists per component the files and line ranges no
    baseline holds and no reconcile marked. Nothing about the code leaves
    the checkout but tokens under CI's own key (MIPITI_SEEN_KEY, a CI
    secret) and the locations sealed to the agents .mipiti/seen-agents
    lists; without a key only the commit and counts are sent. With --all,
    every model of the workspace with a component naming this repository is
    checked; a model naming none is checked only when named.

    For a coding agent, --open lists what the latest CI report on a ref left
    unseen, as files and line ranges at the report's commit with the tokens
    to reconcile them by, opened with this machine's agent key. It needs no
    token key and sends nothing.

    \b
    Examples:
      mipiti-verify seen --new-key
      mipiti-verify seen MODEL_ID --report
      mipiti-verify seen --all --report
      mipiti-verify seen --new-agent-key alice-laptop
      mipiti-verify seen MODEL_ID --open --output json
    """
    from pathlib import Path

    from .seen import load_key, new_secret
    from .seen_check import SeenError, components_of, opened_state, repo_identity
    from .seen_locations import LocationsError, agent_line

    if new_key:
        click.echo(new_secret())
        return
    if agent_name is not None:
        try:
            line, where = agent_line(agent_name)
        except LocationsError as e:
            click.echo(f"Error: {e}", err=True)
            sys.exit(1)
        if where:
            click.echo(f"Kept this machine's key in {where}.", err=True)
        click.echo("Add this line to .mipiti/seen-agents and commit it:", err=True)
        click.echo(line)
        return
    root = Path(project_root).resolve()
    if open_report:
        if not model_id or every_model:
            click.echo("Error: --open needs MODEL_ID", err=True)
            sys.exit(2)
        sys.exit(_seen_open(root, model_id, ref, allow_unsigned, output_format,
                            api_key, base_url))
    if bool(model_id) == every_model:
        click.echo("Error: name MODEL_ID or pass --all", err=True)
        sys.exit(2)
    try:
        key = load_key(key_spec or "")
    except ValueError as e:
        click.echo(f"Error: {e}", err=True)
        sys.exit(1)
    try:
        client = MipitiClient(api_key=api_key, base_url=base_url)
    except ValueError as e:
        click.echo(f"Error: {e}", err=True)
        sys.exit(1)
    failed = False
    try:
        repo = repo_identity(root)
        if every_model:
            targets = []
            for m in client.list_models():
                state = client.get_seen(str(m["id"]), repo)
                if state is not None and not components_of(state, repo)[1]:
                    targets.append((str(m["id"]), opened_state(state, root, repo)))
            if not targets:
                console.print(f"No model of the workspace has a component in {repo}.")
        else:
            state = client.get_seen(model_id, repo)
            if state is None:
                click.echo("This server does not track the code a model has seen.", err=True)
                return
            targets = [(model_id, opened_state(state, root, repo))]
        for mid, state in targets:
            if every_model and output_format != "json":
                console.print(f"[bold]{mid}[/bold]")
            left = _seen_one(client, root, mid, repo, state, key, send=send,
                             output_format=output_format)
            failed |= _seen_fails(left, state.get("tiers") or {}, fail_tier)
    except SeenError as e:
        click.echo(f"Error: {e}", err=True)
        sys.exit(1)
    finally:
        client.close()
    if (fail or fail_tier) and failed:
        sys.exit(1)


def _seen_open(root, model_id: str, ref: str | None, allow_unsigned: bool, output_format: str,
               api_key: str | None, base_url: str | None) -> int:
    """What the latest report on ``ref`` left unseen and nobody has marked
    since, opened with this machine's agent key: the exit status."""
    from .seen_check import SeenError, _git, repo_identity
    from .seen_locations import LocationsError, associated_data, load_agent_key, open_sealed
    from .seen_locations import as_reported, signature_problem, unit_order

    try:
        repo = repo_identity(root)
        if not ref:
            ref = _git(root, "symbolic-ref", "-q", "HEAD", check=False).decode().strip()
            if not ref:
                click.echo("Error: HEAD is on no branch: pass --ref", err=True)
                return 2
        private = load_agent_key()
        client = MipitiClient(api_key=api_key, base_url=base_url)
    except (SeenError, LocationsError, ValueError) as e:
        click.echo(f"Error: {e}", err=True)
        return 1
    try:
        got = client.get_seen_report(model_id, repo, ref)
    finally:
        client.close()
    if not got:
        click.echo(f"No report stands on {ref} for {repo}: CI has not reported on it, or "
                   "this server does not track the code a model has seen.", err=True)
        return 1
    try:
        body, signature, marked = as_reported(got, model_id=model_id, repo=repo, ref=ref)
    except LocationsError as e:
        click.echo(f"Error: {e}", err=True)
        return 1
    problem = signature_problem(signature, body)
    if problem and not allow_unsigned:
        click.echo(f"Error: {problem}. The platform could have written this report; open it "
                   "only with --allow-unsigned, answering yourself for what it lists.",
                   err=True)
        return 1
    locations = body.get("locations")
    if not locations:
        click.echo("Error: the report's locations were sealed to no agent: add this "
                   "machine's line to .mipiti/seen-agents and let CI report again.", err=True)
        return 1
    unseen = body.get("unseen") or {}
    order = unit_order(unseen)
    try:
        where = open_sealed(locations, private, associated_data(
            model_id=model_id, repo=str(body.get("repo", "")), ref=str(body.get("ref", "")),
            commit=str(body.get("commit", "")),
            chunker_version=int(body.get("chunker_version") or 0),
            key_fingerprint=str(body.get("key_fingerprint", "")), unit_tokens=order),
            len(order))
    except LocationsError as e:
        click.echo(f"Error: {e}", err=True)
        return 1
    listed = [(comp, u) for comp in sorted(unseen) for u in unseen[comp]]
    units = []
    for (comp, u), (path, lines) in zip(listed, where):
        token = str(u.get("unit_token", ""))
        if token in marked:
            continue
        units.append({"component_id": comp, "path": path, "lines": lines,
                      "kind": u.get("kind", ""), "path_token": u.get("path_token", ""),
                      "unit_token": token})
    if output_format == "json":
        click.echo(json.dumps({"repo": body.get("repo"), "ref": ref,
                               "commit": body.get("commit"), "signed": not problem,
                               "key_fingerprint": body.get("key_fingerprint"),
                               "chunker_version": body.get("chunker_version"),
                               "units": units}))
        return 0
    if problem:
        say(f"Not CI's report ({plain(problem)}): opened as you asked.")
    say(f"{plain(ref)}: read each range at the report's commit (git show <commit>:<path>).")
    show("commit", body.get("commit"))
    if not units:
        say("Nothing left unmarked.")
    for u in units:
        show(_seen_label(u["component_id"]), f"{u['path']}:{u['lines']} ({u['kind']})", "  ")
    return 0


def _seen_one(client: MipitiClient, root, model_id: str, repo: str, state: dict, key, *,
              send: bool, output_format: str) -> set[str]:
    """One model's seen check: computed, reported where ``send``, and shown.
    The components holding something left for a review: unseen code by its
    component, and ``""`` (the model as a whole) for no baseline, an excluded
    file the model points at, units past the caps, or changes a run without
    a key cannot place."""
    from .provenance import resolve_provenance
    from .runner import _auto_detect_oidc
    from .seen import CHUNKER_VERSION
    from .seen_check import check, report_body
    from .sigstore_signer import sign_seen_report

    def marks_for(tokens: list[str]) -> dict[str, list[str]]:
        got = client.get_seen(model_id, repo, tokens, key.fingerprint if key else "",
                              CHUNKER_VERSION) or {}
        return got.get("marks") or {}

    result = check(root, state, key, marks_for=marks_for)
    body = report_body(result, key, ref=resolve_provenance().branch, model_id=model_id)
    if send:
        body["provenance"] = resolve_provenance().to_pipeline_dict()
        token = _auto_detect_oidc("sigstore")
        if token:
            try:
                bundle, content_hash = sign_seen_report(token, model_id=model_id, body=body)
                body["sigstore_bundle"], body["content_hash"] = bundle, content_hash
            except Exception as e:
                console.print(f"[yellow]Signing the report failed ({e}): sent unsigned, "
                              "so it advances no baseline.[/yellow]")
        client.report_seen(model_id, body)
    unseen = sum(len(v) for v in (body.get("unseen") or {}).values())
    if output_format == "json":
        shown = dict(body)
        # Paths are shown here, in CI's own log, for the reader.
        shown["items"] = [{"component": i.component, "path": i.path, "lines": i.unit.lines,
                           "kind": i.kind} for i in result.items]
        click.echo(json.dumps(shown))
    else:
        if result.no_baseline:
            console.print("[yellow]No baseline of this model is an ancestor of HEAD:[/yellow] "
                          "declare one, or reconcile the model to a commit.")
        elif key is None:
            console.print("[yellow]No seen key:[/yellow] only counts are reported. Set "
                          "MIPITI_SEEN_KEY (generate one with --new-key).")
            for comp, n in sorted(result.changed_files.items()):
                console.print(f"  {_seen_label(comp)}: {n} file(s) changed since the baseline")
        elif not result.items:
            console.print("[green]Nothing unseen.[/green]")
        elif not result.agents:
            console.print("[yellow]No agent is listed in .mipiti/seen-agents:[/yellow] the "
                          "report carries no locations an agent can open.")
        else:
            by: dict[str, list] = {}
            for item in result.items:
                by.setdefault(_seen_label(item.component), []).append(item)
            for comp, items in sorted(by.items()):
                console.print(f"[yellow]{comp}[/yellow]: {len(items)} unseen")
                for item in items:
                    console.print(f"  {item.path}:{item.unit.lines} ({item.kind})")
        for rel, rule in result.refused:
            console.print(f"[yellow]refused[/yellow] {rel}: {rule}")
        for rel in result.conflicts:
            console.print(f"[red]excluded but a model points at it:[/red] {rel}")
    # Without a key the run cannot tell which changed code is unseen: a
    # change is left for a review until a keyed run or a reconcile says not.
    unkeyed_changes = key is None and any(result.changed_files.values())
    open_components = {i.component for i in result.items}
    if (body.get("unseen_over_caps") or result.no_baseline or result.conflicts
            or unkeyed_changes):
        # Not placed in one component: at the model's highest tier.
        open_components.add("")
    return open_components


#: The tiers a model's objectives are rated at, lowest first.
SEEN_TIERS = ("low", "medium", "high", "critical")


def _seen_fails(open_components: set[str], tiers: dict, fail_tier: str | None) -> bool:
    """Whether what a model's check left open fails the run: anything, or
    with ``fail_tier`` code in a component at that tier or above. A tier the
    platform did not serve is taken as the highest."""
    if not open_components:
        return False
    if fail_tier is None:
        return True
    floor = SEEN_TIERS.index(fail_tier)
    return any(SEEN_TIERS.index(t) >= floor if (t := str(tiers.get(c) or "")) in SEEN_TIERS
               else True for c in open_components)


@main.command(name="list")
@click.argument("model_id")
@click.option("--api-key", envvar="MIPITI_API_KEY", help="Mipiti API key")
@click.option("--base-url", envvar="MIPITI_BASE_URL", default=None, help="API base URL")
@click.option("--repo", default="", help="Repository scope (default: auto-detected)")
def list_pending(model_id: str, api_key: str | None, base_url: str | None, repo: str) -> None:
    """Show what MODEL_ID has pending for this repository, by what it is
    evidence for."""
    from pathlib import Path

    from .runner import _auto_detect_repo

    repo = repo or _auto_detect_repo(Path("."))
    try:
        client = MipitiClient(api_key=api_key, base_url=base_url)
    except ValueError as e:
        console.print(f"[red]Error:[/red] {e}")
        sys.exit(1)

    try:
        t1 = client.get_pending(model_id, tier=1, repo=repo)
        t2 = client.get_pending(model_id, tier=2, repo=repo)
    except Exception as e:
        console.print(f"[red]Error:[/red] {e}")
        sys.exit(1)
    finally:
        client.close()

    table = Table(title=f"Pending Assertions for {model_id}")
    table.add_column("Evidence for")
    table.add_column("Tier 1", justify="right")
    table.add_column("Tier 2", justify="right")

    first, second = by_subject(t1), by_subject(t2)
    for subject in sorted(set(first) | set(second)):
        table.add_row(subject, str(len(first.get(subject, []))), str(len(second.get(subject, []))))

    console.print(table)


@main.command()
@click.argument("model_id")
@click.option("--api-key", envvar="MIPITI_API_KEY", help="Mipiti API key")
@click.option("--base-url", envvar="MIPITI_BASE_URL", default=None, help="API base URL")
def report(model_id: str, api_key: str | None, base_url: str | None) -> None:
    """Show verification report for MODEL_ID."""
    try:
        client = MipitiClient(api_key=api_key, base_url=base_url)
    except ValueError as e:
        console.print(f"[red]Error:[/red] {e}")
        sys.exit(1)

    try:
        data = client.get_verification_report(model_id)
    except Exception as e:
        console.print(f"[red]Error:[/red] {e}")
        sys.exit(1)
    finally:
        client.close()

    console.print(f"\n[bold]Verification Report — {model_id}[/bold]\n")

    t1 = data.get("tier1", {})
    t2 = data.get("tier2", {})
    console.print(f"  Tier 1: [green]{t1.get('pass', 0)} pass[/green]  "
                  f"[red]{t1.get('fail', 0)} fail[/red]  "
                  f"[yellow]{t1.get('pending', 0)} pending[/yellow]")
    console.print(f"  Tier 2: [green]{t2.get('pass', 0)} pass[/green]  "
                  f"[red]{t2.get('fail', 0)} fail[/red]  "
                  f"[yellow]{t2.get('pending', 0)} pending[/yellow]")

    console.print(f"\n  Controls: [green]{data.get('controls_fully_verified', 0)} verified[/green]  "
                  f"[yellow]{data.get('controls_partially_verified', 0)} partial[/yellow]  "
                  f"[red]{data.get('controls_unverified', 0)} unverified[/red]")

    drift = data.get("drift_items", [])
    if drift:
        console.print(f"\n  [red]Drift detected: {len(drift)} assertion(s) regressed[/red]")

    suff = data.get("sufficiency")
    if suff:
        console.print(f"\n  Sufficiency: [green]{suff.get('sufficient', 0)} sufficient[/green]  "
                      f"[red]{suff.get('insufficient', 0)} insufficient[/red]  "
                      f"[yellow]{suff.get('pending', 0)} pending[/yellow]  "
                      f"({suff.get('total_marked', 0)} marked complete)")

    coherence = data.get("coherence_warnings", 0)
    if coherence:
        console.print(f"\n  [yellow]Coherence warnings: {coherence} assertion(s) flagged as incoherent[/yellow]")

    console.print()


def _model_prefix(model_id: str | None, model_title: str | None) -> str:
    """Return a `[<title> <id8>]` annotation prefix for a model.

    `<id8>` is the first 8 hex chars of the model UUID; when the id is
    missing, falls back to `[<title>]`; when both are missing returns
    an empty string. Assertion ids (`asrt_NNN`) are not globally unique
    across models in a workspace, so flat GitHub Actions annotations
    need this attribution to be readable when multiple models run in
    one CI step.
    """
    mid = (model_id or "").strip()
    title = (model_title or "").strip()
    id8 = mid[:8] if mid else ""
    if title and id8:
        return f"[{title} {id8}]"
    if title:
        return f"[{title}]"
    if id8:
        return f"[{id8}]"
    return ""


def _tier2_skip_causes(report: dict) -> tuple[int, int, int]:
    """The run's tier-2 skips as (no judge ran, judge undecided, other).

    A report that does not break its skips down by cause counts every skip
    as no judge having run, which is what a skip meant before the causes
    were reported."""
    total = int(report.get("tier2_skip", 0) or 0)
    if "tier2_skip_no_provider" not in report and "tier2_undecided" not in report:
        return total, 0, 0
    no_provider = int(report.get("tier2_skip_no_provider", 0) or 0)
    undecided = int(report.get("tier2_undecided", 0) or 0)
    return no_provider, undecided, max(0, total - no_provider - undecided)


def _tier2_unjudged(report: dict) -> int:
    """Tier-2 skips that are not an answer about the evidence: no judge ran,
    or the cause is unknown. An undecided verdict is an answer (the judge ran
    and did not affirm), credits nothing, and is reported apart."""
    no_provider, _undecided, other = _tier2_skip_causes(report)
    return no_provider + other


_NO_PROVIDER_NOTE = ("no provider configured. Controls cannot reach verified status "
                     "without tier 2.")


def _undecided_note(count: int) -> str:
    return (f"{count} tier-2 verdict(s) undecided: the judge ran and did not decide "
            f"(its judgments split, or each declined), so these credit nothing. "
            f"An undecided verdict is "
            f"kept while the evidence is unchanged; --rejudge <assertion id> asks "
            f"again.")


def _text_output(report: dict, verbose: bool, model_title: str | None = None) -> None:
    """Pretty-print verification results."""
    prefix = _model_prefix(report.get("model_id"), model_title)
    prefix_space = f"{prefix} " if prefix else ""
    console.print(f"\n[bold]{prefix_space}Verification Results[/bold]\n")
    console.print(f"  Tier 1: [green]{report.get('tier1_pass', 0)} pass[/green]  "
                  f"[red]{report.get('tier1_fail', 0)} fail[/red]  "
                  f"[yellow]{report.get('tier1_skip', 0)} skip[/yellow]")
    console.print(f"  Tier 2: [green]{report.get('tier2_pass', 0)} pass[/green]  "
                  f"[red]{report.get('tier2_fail', 0)} fail[/red]  "
                  f"[yellow]{report.get('tier2_skip', 0)} skip[/yellow]")
    if report.get("unbound_note"):
        console.print(f"  [dim]{report['unbound_note']}[/dim]")

    suff_total = report.get("suff_sufficient", 0) + report.get("suff_insufficient", 0) + report.get("suff_skip", 0)
    if suff_total > 0:
        console.print(f"  Sufficiency: [green]{report.get('suff_sufficient', 0)} sufficient[/green]  "
                      f"[red]{report.get('suff_insufficient', 0)} insufficient[/red]  "
                      f"[yellow]{report.get('suff_skip', 0)} skip[/yellow]")
        # Show per-control gap details for insufficient controls
        for sd in report.get("suff_details", []):
            if sd.get("result") == "insufficient":
                details = sd.get("details", "").strip()
                if details:
                    console.print(f"    [red]{sd['control_id']}[/red]: [blue]{details}[/blue]")

    no_provider, undecided, other = _tier2_skip_causes(report)
    if no_provider:
        console.print(f"\n  [yellow]{no_provider} tier2 skipped — {_NO_PROVIDER_NOTE}[/yellow]")
    if undecided:
        console.print(f"\n  [yellow]{_undecided_note(undecided)}[/yellow]")
    if other:
        console.print(f"\n  [yellow]{other} tier2 skipped; see each assertion's details.[/yellow]")

    if report.get("dry_run"):
        console.print("\n  [yellow]Dry run — results not submitted[/yellow]")
    elif report.get("developer_key"):
        console.print("\n  [yellow]Developer key — results not submitted. Use a verifier key (mv_) for CI.[/yellow]")
    else:
        def _runs(tier: int) -> str:
            # Every run of the tier: one per submission, several where the
            # tier's results were too large for one attestation.
            ids = report.get(f"tier{tier}_run_ids") or (
                [report[f"tier{tier}_run_id"]] if report.get(f"tier{tier}_run_id") else [])
            return ",".join(ids) if ids else "n/a"
        console.print(f"\n  Submitted: tier1 run={_runs(1)}  tier2 run={_runs(2)}")

    if verbose:
        prefix_v = f"{prefix} " if prefix else ""
        for detail in report.get("details", []):
            status_color = "green" if detail["passed"] else "red"
            console.print(f"  {prefix_v}[{status_color}]{detail['assertion_id']}[/{status_color}] "
                          f"({detail['type']}) tier={detail['tier']}: {detail['details']}")
    console.print()


def _github_output(report: dict, model_title: str | None = None) -> None:
    """Print GitHub Actions annotations with per-assertion detail.

    Every annotation's `title=` field and group header is prefixed
    with `[<title> <id8>]` so the GitHub UI Annotations panel (which
    flattens annotations across the whole CI step) keeps per-model
    attribution when multiple models are verified in one run.
    """
    prefix = _model_prefix(report.get("model_id"), model_title)
    pfx = f"{prefix} " if prefix else ""

    details = report.get("details", [])
    # Group by tier for clear output
    for tier in (1, 2):
        tier_details = [d for d in details if d.get("tier") == tier]
        if not tier_details:
            continue
        click.echo(f"::group::{pfx}Tier {tier} — assertion verification")
        passed = [d for d in tier_details if d["passed"]]
        skipped = [d for d in tier_details if d.get("skipped")]
        failed = [d for d in tier_details if not d["passed"] and not d.get("skipped")]
        for d in passed:
            click.echo(f"  \u2713 {pfx}{d['assertion_id']} ({d['type']}) tier{tier}: {d['details']}")
        for d in skipped:
            click.echo(f"::warning title={pfx}Tier {tier} Skipped::{d['assertion_id']} "
                       f"({d['type']}): {d['details']}")
        for d in failed:
            click.echo(f"::error title={pfx}Tier {tier} Failed::{d['assertion_id']} "
                       f"({d['type']}): {d['details']}")
        click.echo("::endgroup::")

    # Write content hash to GITHUB_OUTPUT for attestation steps. Best-effort:
    # the output file is owned by the runner uid and may be unwritable from a
    # non-root container — never let that crash verification (it would abort
    # the run after the results were already computed and printed).
    content_hash = report.get("content_hash", "")
    if content_hash:
        gh_output = os.environ.get("GITHUB_OUTPUT", "")
        if gh_output:
            try:
                with open(gh_output, "a") as f:
                    f.write(f"content_hash={content_hash}\n")
            except OSError as e:
                click.echo(
                    f"::warning::Could not write content_hash to GITHUB_OUTPUT "
                    f"({e}); downstream attestation steps won't receive it."
                )

    t1f = report.get("tier1_fail", 0)
    t2f = report.get("tier2_fail", 0)
    no_provider, undecided, other = _tier2_skip_causes(report)
    if t1f or t2f:
        click.echo(f"::error title={pfx}Verification Summary::{t1f} tier1 failures, {t2f} tier2 failures")
    else:
        total = report.get("tier1_pass", 0) + report.get("tier2_pass", 0)
        msg = f"{total} assertions verified"
        if no_provider:
            click.echo(f"::error title={pfx}Tier 2 Skipped::{no_provider} tier2 assertions "
                       f"skipped — {_NO_PROVIDER_NOTE}")
        if other:
            click.echo(f"::error title={pfx}Tier 2 Skipped::{other} tier2 assertions "
                       f"skipped; see each assertion's details.")
        if undecided:
            click.echo(f"::warning title={pfx}Tier 2 Undecided::{_undecided_note(undecided)}")
        click.echo(f"::notice title={pfx}Verification Passed::{msg}")

    if report.get("unbound_note"):
        click.echo(f"::notice title={pfx}Not bound to this repository::{report['unbound_note']}")

    # Sufficiency gaps — separate section after verification results
    suff_details = report.get("suff_details", [])
    insufficient = [sd for sd in suff_details if sd.get("result") == "insufficient"]
    if insufficient:
        click.echo(f"::group::{pfx}Sufficiency — coverage gaps ({len(insufficient)} controls)")
        for sd in insufficient:
            details = sd.get("details", "").strip()
            if details:
                ctrl_id = sd["control_id"]
                for line in details.split("\n"):
                    line = line.strip()
                    if line:
                        click.echo(f"::warning title={pfx}Insufficient Coverage::{ctrl_id}: {line}")
        click.echo("::endgroup::")


#: The environment variable ``--require-post-quantum/--allow-classical`` reads
#: when neither is given ("0" allows a classically signed artifact).
REQUIRE_PQ_ENVVAR = "MIPITI_REQUIRE_POST_QUANTUM"


def _set_require_post_quantum(value: bool) -> None:
    """``--require-post-quantum`` (the default) or ``--allow-classical``:
    whether every post-quantum check this run makes refuses a classically
    signed artifact (``post_quantum.REQUIRE``)."""
    from . import post_quantum
    post_quantum.REQUIRE["on"] = bool(value)


#: Each JWKS fetched in this run, by URL: the ECDSA keys are resolved from it,
#: and the post-quantum companions are read from the same document, so a
#: report's two signatures are checked against one key set.
_JWKS_DOCS: dict = {}


def _pq_trust_from_jwks(key_url: str):
    """The post-quantum half of the JWKS this run already fetched from
    ``key_url`` (the default URL when empty), or None where none was."""
    from .post_quantum import TrustedKeys

    url = key_url or "https://api.mipiti.io/.well-known/jwks"
    jwks = _JWKS_DOCS.get(url)
    return TrustedKeys.from_jwks(jwks, f"the JWKS at {url}") if jwks is not None else None


def _print_pq(result, indent: str = "  ") -> bool:
    """Report a post-quantum check; True when it fails the artifact."""
    from . import post_quantum as PQ

    label = f"{indent}Post-quantum:    "
    if result.status == PQ.CLASSICAL:
        console.print(f"{label}[yellow]CLASSICAL[/yellow] ({result.detail})")
        return False
    if result.status == PQ.UNCHECKED:
        console.print(f"{label}[yellow]NOT CHECKED[/yellow] ({result.detail})")
        return False
    if result.status == PQ.DUAL:
        where = result.key_source
        if not result.pinned:
            where += ", named by nothing the ECDSA signature covers"
        console.print(f"{label}[green]VALID[/green] (ML-DSA-87, key {result.kid[:16]}… "
                      f"from {where})")
        return False
    console.print(f"{label}[red]FAILED: {result.detail}[/red]")
    _remediation_hint(_HINT_DOC_SIGNATURE_INVALID, indent=indent)
    return True


def _resolve_pubkey_from_jwks(fingerprint: str, key_url: str):
    """Fetch the JWKS at `key_url`, find the JWK whose `kid` matches
    `fingerprint`, and reconstruct an EC public key.

    Defaults to the production Mipiti JWKS endpoint when key_url is
    empty, mirroring the pre-existing HTML auditor behaviour.

    Returns (public_key, fingerprint, key_url_used). Raises SystemExit
    on any failure (network error, JWK not present) so the caller can
    use this from the audit command directly.
    """
    import base64
    if not key_url:
        key_url = "https://api.mipiti.io/.well-known/jwks"
        console.print(f"  Using default JWKS: {key_url}")
    jwks = _JWKS_DOCS.get(key_url)
    if jwks is None:
        try:
            import httpx
            from ._tls import tls_context
            resp = httpx.get(key_url, timeout=10, verify=tls_context())
            resp.raise_for_status()
            jwks = resp.json()
        except httpx.HTTPError as e:
            console.print(f"  [red]Failed to fetch JWKS: {e}[/red]")
            raise SystemExit(1)
        if isinstance(jwks, dict):
            _JWKS_DOCS[key_url] = jwks

    jwk = None
    for k in jwks.get("keys", []):
        if k.get("kid") == fingerprint:
            jwk = k
            break
    if jwk is None:
        console.print(f"  [red]Key {fingerprint[:16]}... not found in JWKS[/red]")
        raise SystemExit(1)

    from .ecdsa_curves import ec_public_key
    try:
        return ec_public_key(jwk), fingerprint, key_url
    except ValueError as e:
        console.print(f"  [red]Key {fingerprint[:16]}... in the JWKS is not usable: {e}[/red]")
        raise SystemExit(1)


def _resolve_pubkey_from_anchor(
    anchor_url: str,
    expected_san: str,
    expected_issuer: str | None,
    sigstore_tuf_url: str | None = None,
    sigstore_trust_config_path: str | None = None,
):
    """Resolve a public key by validating a Sigstore Rekor anchor bundle.

    Anchor flow (alternative to JWKS for vendor-survivability):
      1. Fetch the bundle from `anchor_url`.
      2. Validate against the public Sigstore trust root: Fulcio cert
         chain, Rekor inclusion proof, DSSE signature.
      3. Pin the bundle's SAN to `expected_san` (out-of-band-known
         Mipiti workflow identity). Fail-closed without a SAN pin.
      4. Extract the manifest payload (canonical JSON: kid, kty, crv,
         x, y, alg, use, anchored_at, anchored_by_workflow).
      5. Recover the EC public key from the manifest's `x`/`y`.

    Returns (public_key, manifest_kid, anchor_url). Raises SystemExit
    on any failure (network, structural, signature-invalid, SAN
    mismatch).

    The recovered public key is independently verifiable years after
    the original report was issued, with no dependency on Mipiti's
    JWKS endpoint or any Mipiti-controlled infrastructure.
    """
    import base64
    import json

    if not expected_san:
        # The fail-closed precedent matches `--expected-issuer` alone:
        # an unpinned anchor would let an attacker substitute any
        # validly-signed Sigstore bundle (e.g., from their own GitHub
        # repo) and have the verifier accept it as Mipiti's. Refuse
        # to proceed.
        console.print(
            "[red]Error:[/red] --rekor-anchor requires --expected-anchor-identity. "
            "An anchor without a pinned SAN provides no defense — any validly-"
            "signed Sigstore bundle would be accepted regardless of who signed it. "
            "Pin the canonical Mipiti workflow SAN, e.g. "
            "'https://github.com/Mipiti/mipiti/.github/workflows/anchor-signing-key.yml@refs/heads/main'."
        )
        raise SystemExit(2)

    console.print(f"  Anchor URL: {anchor_url}")
    try:
        import httpx
        from ._tls import tls_context
        resp = httpx.get(anchor_url, timeout=15, verify=tls_context())
        resp.raise_for_status()
        bundle_bytes = resp.content
    except httpx.HTTPError as e:
        console.print(f"  [red]Failed to fetch anchor bundle: {e}[/red]")
        raise SystemExit(1)

    # Sigstore bundle parsing + verification reuses the same code path
    # the JSON-audit dispatch uses for assertion-submission bundles.
    # The payload is bytes (the canonical JSON manifest); we recover
    # them from the verified DSSE envelope before parsing as JSON.
    try:
        from sigstore.models import Bundle, ClientTrustConfig
        from sigstore.verify import Verifier
        from sigstore.verify.policy import Identity
    except ImportError as e:
        console.print(f"  [red]sigstore-python not installed: {e}[/red]")
        raise SystemExit(1)

    try:
        bundle = Bundle.from_json(bundle_bytes.decode("utf-8"))
    except Exception as e:
        console.print(f"  [red]Anchor bundle is not a valid Sigstore bundle: {e}[/red]")
        raise SystemExit(1)

    try:
        verifier = _build_sigstore_verifier(
            sigstore_trust_config_path, sigstore_tuf_url
        )
    except Exception as e:
        console.print(f"  [red]Failed to initialize Sigstore verifier: {e}[/red]")
        raise SystemExit(1)

    # Pin the SAN. Issuer optional; required only for self-hosted
    # OIDC providers per the same precedent in the JSON-audit path.
    issuer = expected_issuer or _infer_issuer(expected_san)
    if not issuer:
        console.print(
            "[red]Error:[/red] could not infer issuer from "
            f"--expected-anchor-identity={expected_san!r}. Pass "
            "--expected-anchor-issuer explicitly for self-hosted OIDC."
        )
        raise SystemExit(2)
    policy = Identity(identity=expected_san, issuer=issuer)

    # Verify the bundle's signature + cert chain + Rekor inclusion
    # proof against the chosen trust root, AND that the cert SAN
    # matches the auditor's pin. `verify_dsse` returns the (type,
    # payload_bytes) tuple; payload_bytes is the canonical manifest
    # we control on the producer side.
    try:
        type_, payload_bytes = verifier.verify_dsse(bundle, policy)
    except Exception as e:
        console.print(f"  [red]Anchor signature INVALID: {e}[/red]")
        raise SystemExit(1)

    try:
        manifest = json.loads(payload_bytes)
    except json.JSONDecodeError as e:
        console.print(f"  [red]Anchor manifest is not valid JSON: {e}[/red]")
        raise SystemExit(1)
    if not isinstance(manifest, dict):
        console.print("  [red]Anchor manifest is not a JSON object.[/red]")
        raise SystemExit(1)

    required = ("kid", "kty", "crv", "x", "y")
    missing = [k for k in required if k not in manifest]
    if missing:
        console.print(f"  [red]Anchor manifest missing fields: {missing}[/red]")
        raise SystemExit(1)
    from .ecdsa_curves import ec_public_key
    try:
        pub_key = ec_public_key(manifest)
    except ValueError as e:
        console.print(f"  [red]Anchor manifest's key is not usable: {e}[/red]")
        raise SystemExit(1)
    # Kept for its post-quantum companion (`_pq_trust_from_anchors`).
    _ANCHOR_MANIFESTS[manifest["kid"]] = manifest

    console.print(
        f"  Anchor verified: SAN matches {expected_san}, manifest kid={manifest['kid'][:16]}..."
    )
    return pub_key, manifest["kid"], anchor_url


#: Every anchor manifest verified in this run (against the anchoring
#: identity), by kid: the post-quantum companions and keys are read from them.
_ANCHOR_MANIFESTS: dict = {}


def _verify_anchor_bundle_bytes(
    bundle_bytes: bytes,
    expected_san: str,
    expected_issuer: str | None,
    sigstore_tuf_url: str | None = None,
    sigstore_trust_config_path: str | None = None,
):
    """Validate a Sigstore bundle (raw bytes) against the public Sigstore
    trust root and the auditor's SAN pin, then extract the (kid, pubkey)
    pair from the signed manifest.

    Shared helper between URL-based anchor resolution
    (`_resolve_pubkey_from_anchor`) and snapshot-based resolution
    (`_resolve_pubkey_from_rekor_snapshot`). Returns
    (public_key, manifest_kid). Raises ValueError on any failure so
    the caller can decide whether to fail the whole audit (URL path)
    or skip this entry and try the next (snapshot path iterating
    over multiple bundles).
    """
    import base64

    manifest = _verified_anchor_manifest(
        bundle_bytes, expected_san, expected_issuer,
        sigstore_tuf_url, sigstore_trust_config_path)
    required = ("kid", "kty", "crv", "x", "y")
    missing = [k for k in required if k not in manifest]
    if missing:
        raise ValueError(f"manifest missing fields: {missing}")
    from .ecdsa_curves import ec_public_key
    return ec_public_key(manifest), manifest["kid"]


def _verified_anchor_manifest(
    bundle_bytes: bytes,
    expected_san: str,
    expected_issuer: str | None,
    sigstore_tuf_url: str | None = None,
    sigstore_trust_config_path: str | None = None,
) -> dict:
    """An anchor bundle's manifest, once the bundle verifies against the
    Sigstore trust root and the auditor's SAN pin: of an ECDSA key or of an
    ML-DSA key (``kty`` ``AKP``). Kept in :data:`_ANCHOR_MANIFESTS`. Raises
    ValueError on any failure."""
    import json

    if not expected_san:
        raise ValueError("anchor SAN pin is required (fail-closed precedent)")

    try:
        from sigstore.models import Bundle, ClientTrustConfig
        from sigstore.verify import Verifier
        from sigstore.verify.policy import Identity
    except ImportError as e:
        raise ValueError(f"sigstore-python not installed: {e}")

    try:
        bundle = Bundle.from_json(bundle_bytes.decode("utf-8"))
    except Exception as e:
        raise ValueError(f"not a valid Sigstore bundle: {e}")

    try:
        verifier = _build_sigstore_verifier(
            sigstore_trust_config_path, sigstore_tuf_url
        )
    except Exception as e:
        raise ValueError(f"failed to initialize Sigstore verifier: {e}")

    issuer = expected_issuer or _infer_issuer(expected_san)
    if not issuer:
        raise ValueError(
            f"could not infer issuer from SAN={expected_san!r}; pass "
            "--expected-anchor-issuer explicitly for self-hosted OIDC"
        )
    policy = Identity(identity=expected_san, issuer=issuer)

    try:
        _, payload_bytes = verifier.verify_dsse(bundle, policy)
    except Exception as e:
        raise ValueError(f"signature INVALID: {e}")

    try:
        manifest = json.loads(payload_bytes)
    except json.JSONDecodeError as e:
        raise ValueError(f"manifest not valid JSON: {e}")
    if not isinstance(manifest, dict):
        raise ValueError("manifest is not a JSON object")
    if isinstance(manifest.get("kid"), str):
        _ANCHOR_MANIFESTS[manifest["kid"]] = manifest
    return manifest


def _pq_trust_from_anchors(ecdsa_kid: str, *, snapshot_dir: str | None = None,
                           anchor_url: str | None = None, expected_san: str = "",
                           expected_issuer: str | None = None,
                           sigstore_tuf_url: str | None = None,
                           sigstore_trust_config_path: str | None = None):
    """The post-quantum half of the anchors trusted, for ``ecdsa_kid``: its
    anchor's ``pq_companion`` and that companion's own anchor, from the
    snapshot directory, or from ``anchor_url`` with the companion's kid in
    place of the ECDSA key's. An anchor that cannot be read or verified is
    skipped; a companion named and not found leaves its key unresolved, so
    the check fails rather than accepting the artifact without it."""
    import glob
    import os.path

    from .post_quantum import TrustedKeys

    companion = (_ANCHOR_MANIFESTS.get(ecdsa_kid) or {}).get("pq_companion")
    if isinstance(companion, str) and companion and companion not in _ANCHOR_MANIFESTS:
        sources = []
        if snapshot_dir:
            sources = sorted(glob.glob(os.path.join(snapshot_dir, "*.sigstore")))
        elif anchor_url and ecdsa_kid in anchor_url:
            sources = [anchor_url.replace(ecdsa_kid, companion)]
        for source in sources:
            try:
                if os.path.isfile(source):
                    with open(source, "rb") as fh:
                        data = fh.read()
                else:
                    import httpx

                    from ._tls import tls_context
                    resp = httpx.get(source, timeout=15, verify=tls_context())
                    resp.raise_for_status()
                    data = resp.content
                _verified_anchor_manifest(data, expected_san, expected_issuer,
                                          sigstore_tuf_url, sigstore_trust_config_path)
            except Exception:  # noqa: BLE001 -- an unreadable anchor names nothing
                continue
            if companion in _ANCHOR_MANIFESTS:
                break
    return TrustedKeys.from_anchor_manifests(list(_ANCHOR_MANIFESTS.values()),
                                             "the signing-key anchors")


def _resolve_pubkey_from_rekor_snapshot(
    snapshot_dir: str,
    expected_san: str,
    expected_issuer: str | None,
    target_kid: str,
    sigstore_tuf_url: str | None = None,
    sigstore_trust_config_path: str | None = None,
):
    """Resolve the report's signing key from a directory of pre-saved
    Sigstore anchor bundles — fully offline / air-gapped.

    The auditor captures matching anchor bundles at report-receipt
    time (e.g., via cosign / sigstore CLI / a one-time fetch from a
    public mirror) and passes the directory at audit time. Combined
    with `--sigstore-trust-config <tuf.json>`, the entire verification
    chain is offline-replayable years later with no live Mipiti or
    Rekor access required.

    Iterates `<snapshot_dir>/*.sigstore`, validates each bundle
    against the public Sigstore trust root + SAN pin (skipping
    individual invalid entries), returns the first whose manifest's
    `kid` matches `target_kid`. Raises SystemExit(1) if no match.

    Returns (public_key, manifest_kid, snapshot_dir).
    """
    if not expected_san:
        console.print(
            "[red]Error:[/red] --rekor-entry-snapshot requires "
            "--expected-anchor-identity. An anchor without a pinned "
            "SAN provides no defense — any validly-signed Sigstore "
            "bundle in the snapshot dir would be accepted regardless "
            "of who signed it."
        )
        raise SystemExit(2)

    import os.path
    import glob

    if not os.path.isdir(snapshot_dir):
        console.print(
            f"[red]Error:[/red] --rekor-entry-snapshot {snapshot_dir!r} is "
            "not a directory."
        )
        raise SystemExit(1)

    bundle_paths = sorted(glob.glob(os.path.join(snapshot_dir, "*.sigstore")))
    if not bundle_paths:
        console.print(
            f"[red]Error:[/red] no *.sigstore bundle files in {snapshot_dir!r}. "
            "Auditors capture matching anchor bundles at report-receipt time "
            "(e.g., via the sigstore CLI or cosign) and pass the directory."
        )
        raise SystemExit(1)

    console.print(f"  Snapshot dir: {snapshot_dir} ({len(bundle_paths)} bundle(s))")
    console.print(f"  Target kid:   {target_kid[:16]}...")

    skipped = 0
    for path in bundle_paths:
        try:
            with open(path, "rb") as f:
                bundle_bytes = f.read()
        except OSError as e:
            console.print(f"  [yellow]skipping {path}: {e}[/yellow]")
            skipped += 1
            continue
        try:
            pub_key, manifest_kid = _verify_anchor_bundle_bytes(
                bundle_bytes,
                expected_san=expected_san,
                expected_issuer=expected_issuer,
                sigstore_tuf_url=sigstore_tuf_url,
                sigstore_trust_config_path=sigstore_trust_config_path,
            )
        except ValueError as e:
            # Skip individual bad entries — the snapshot might have
            # bundles for unrelated reports / kids / past key rotations.
            console.print(f"  [dim]{os.path.basename(path)}: {e}[/dim]")
            skipped += 1
            continue
        if manifest_kid == target_kid:
            console.print(
                f"  Snapshot match: {os.path.basename(path)}, "
                f"SAN={expected_san}, kid={manifest_kid[:16]}..."
            )
            return pub_key, manifest_kid, snapshot_dir

    console.print(
        f"  [red]No bundle in {snapshot_dir!r} matches kid {target_kid[:16]}... "
        f"({len(bundle_paths)} candidate(s), {skipped} skipped).[/red]"
    )
    raise SystemExit(1)


def _audit_html_report(
    content: str,
    key_url: str,
    pre_resolved=None,
    snapshot_resolver=None,
    pq_trust=None,
) -> None:
    """Verify a signed HTML report.

    `pre_resolved`, when given, is a (public_key, kid) tuple from
    `_resolve_pubkey_from_anchor` — the auditor opted into the
    Rekor-anchor trust path. We confirm the report's embedded
    fingerprint matches the anchor manifest's `kid` (defends against
    a valid anchor for a different key being substituted), then use
    the anchor-resolved public key. JWKS is bypassed entirely.

    `snapshot_resolver`, when given, is a callable
    `(target_kid: str) -> (public_key, kid)` that resolves the public
    key by searching a directory of pre-saved Sigstore bundles for
    one whose manifest matches the report's fingerprint. Used for
    fully offline / air-gapped review. Takes precedence over
    `pre_resolved` and JWKS lookup; cannot be combined with the
    URL-based anchor path (mutually exclusive at the audit() entry).

    `pq_trust` is the post-quantum half of the key set trusted
    (`post_quantum.TrustedKeys`): the anchors' when they were used, else
    the JWKS the ECDSA key was resolved from. The report's ML-DSA-87
    signature is required wherever it pairs the signing key with a
    companion (`post_quantum.check`).
    """
    import base64
    import hashlib
    import re

    console.print("\n[bold]Signed Report Verification[/bold]")
    console.print("=" * 40)

    # Anchor on `\n<!--` (the producer-appended separator) so
    # `content[:sig_match.start()]` excludes the `\n` that's outside
    # the signed bytes.
    sig_match = re.search(
        r"\n<!-- mipiti-report-signature:([a-f0-9]+):([A-Za-z0-9+/=]+) -->\s*$",
        content,
    )
    if not sig_match:
        console.print("  [red]No signature found in report[/red]")
        console.print("  This report was not signed by a Mipiti instance.")
        raise SystemExit(1)

    fingerprint = sig_match.group(1)
    sig_b64 = sig_match.group(2)
    console.print(f"  Key fingerprint: {fingerprint}")

    signed_content = content[:sig_match.start()]
    content_hash = hashlib.sha256(signed_content.encode("utf-8")).digest()

    console.print("\n[bold]Document Signature (ECDSA)[/bold]")
    if snapshot_resolver is not None:
        pub_key, anchor_kid, _ = snapshot_resolver(fingerprint)
        # snapshot_resolver picked the entry that already matches
        # `fingerprint`; the consistency check below is a defense
        # against a buggy resolver returning the wrong tuple.
        if anchor_kid != fingerprint:
            console.print(
                f"  [red]Snapshot resolver returned kid {anchor_kid[:16]}... "
                f"but report fingerprint is {fingerprint[:16]}.[/red]"
            )
            raise SystemExit(1)
    elif pre_resolved is not None:
        pub_key, anchor_kid = pre_resolved
        if anchor_kid != fingerprint:
            console.print(
                f"  [red]Anchor manifest kid {anchor_kid[:16]}... does not "
                f"match report fingerprint {fingerprint[:16]}...[/red]"
            )
            console.print(
                "  The supplied anchor binds a different signing key than the "
                "one that signed this report. Refusing to verify."
            )
            raise SystemExit(1)
    else:
        pub_key, _, _ = _resolve_pubkey_from_jwks(fingerprint, key_url)
        if pq_trust is None:
            pq_trust = _pq_trust_from_jwks(key_url)

    from .ecdsa_curves import ecdsa_for
    try:
        sig = base64.b64decode(sig_b64)
        pub_key.verify(sig, content_hash, ecdsa_for(pub_key))
        console.print("  Signature:       [green]VALID[/green]")
        console.print("  Document has not been modified since the platform generated it.")
    except Exception as e:
        console.print(f"  Signature:       [red]INVALID: {_signature_failure(e)}[/red]")
        _remediation_hint(_HINT_DOC_SIGNATURE_INVALID, indent="  ")
        raise SystemExit(1)

    # The ML-DSA-87 signature, in a comment the ECDSA signature covers, over
    # every byte before it.
    from . import post_quantum as PQ
    if callable(pq_trust):
        pq_trust = pq_trust(fingerprint)
    pq_match = re.search(
        r"\n<!-- mipiti-report-signature-post-quantum:([A-Za-z0-9-]+):([a-f0-9]+):"
        r"([A-Za-z0-9+/=]+) -->$",
        signed_content,
    )
    if pq_match:
        pq = PQ.check(signed_content[:pq_match.start()].encode("utf-8"),
                      ecdsa_kid=fingerprint, signature_b64=pq_match.group(3),
                      kid=pq_match.group(2), algorithm=pq_match.group(1), trusted=pq_trust)
    else:
        pq = PQ.check(signed_content.encode("utf-8"), ecdsa_kid=fingerprint, trusted=pq_trust)
    if _print_pq(pq):
        raise SystemExit(1)

    console.print("\n[green bold]Report integrity verified.[/green bold]\n")


# Byte-range PDF signing scheme: the producer (backend exporter) appends
# `\n%MIPITI_PDFSIG_v1{<1024-byte payload>}MIPITI_PDFSIG_END\n` after the
# PDF's %%EOF. Payload = `<fingerprint>:<base64_sig>` space-padded to a
# fixed length. The signature covers the bytes outside the payload —
# i.e., the original PDF plus the start/end markers themselves.
_PDF_SIG_START = b"\n%MIPITI_PDFSIG_v1{"
_PDF_SIG_END = b"}MIPITI_PDFSIG_END\n"
_PDF_SIG_PAYLOAD_LEN = 1024
# The ML-DSA-87 signature over every byte before it, laid immediately before
# the ECDSA block, which covers it.
_PDF_PQ_START = b"\n%MIPITI_PQSIG_v1{"
_PDF_PQ_END = b"}MIPITI_PQSIG_END\n"

# Audit envelope embedded in PDFs that need to support identity-pinning
# flags. Producer gzips + base64-encodes the JSON audit envelope (the
# same shape `mipiti-verify audit archive.json` consumes) and writes
# it between these markers BEFORE the signature block — so the byte-
# range signature naturally covers the envelope bytes.
_PDF_AUDIT_START = b"\n%MIPITI_AUDIT_v1{"
_PDF_AUDIT_END = b"}MIPITI_AUDIT_END\n"


def _extract_pdf_audit_envelope(pdf_bytes: bytes):
    """Extract the embedded audit envelope from a signed PDF.

    Returns the parsed envelope dict, or None if no envelope is
    present (legacy PDFs signed before the envelope was embedded, or
    PDFs whose embedding got stripped by re-saving).

    On structural defect (malformed base64, malformed gzip, malformed
    JSON, JSON not a dict) prints a clean error and raises SystemExit
    rather than letting the caller proceed with a half-parsed pin —
    the auditor's CI sees a non-zero exit, not a Python traceback.
    """
    import base64, gzip, json

    start_idx = pdf_bytes.find(_PDF_AUDIT_START)
    if start_idx < 0:
        return None
    payload_start = start_idx + len(_PDF_AUDIT_START)
    end_idx = pdf_bytes.find(_PDF_AUDIT_END, payload_start)
    if end_idx < 0:
        console.print("  [red]Audit envelope start marker found but no end marker — refusing to proceed.[/red]")
        raise SystemExit(1)

    encoded = pdf_bytes[payload_start:end_idx]
    try:
        compressed = base64.b64decode(encoded, validate=True)
        raw = gzip.decompress(compressed)
        envelope = json.loads(raw)
    except Exception as e:
        console.print(f"  [red]Failed to decode audit envelope: {e}[/red]")
        raise SystemExit(1)

    if not isinstance(envelope, dict):
        console.print("  [red]Audit envelope is not a JSON object — refusing to proceed.[/red]")
        raise SystemExit(1)
    return envelope


def _audit_pdf_report(
    pdf_bytes: bytes,
    key_url: str,
    pre_resolved=None,
    snapshot_resolver=None,
    pq_trust=None,
):
    """Verify a signed PDF report (byte-range scheme).

    Trust model is the same as `_audit_html_report`: extract the embedded
    fingerprint, recover the public key (JWKS by default, or via the
    Rekor-anchor `pre_resolved` tuple when the auditor opted into
    URL-based independent-of-JWKS verification, or via the
    `snapshot_resolver` callable for offline directory-based resolution),
    recompute SHA-256 over the bytes outside the payload, ECDSA-verify.

    Returns the resolved (public_key, fingerprint) tuple so callers that
    fall through to JSON-envelope verification can reuse the same trust
    anchor for downstream signature checks (e.g. bundle_bind_signature)
    without a second JWKS round-trip or a second user-supplied key.
    """
    import base64
    import hashlib

    console.print("\n[bold]Signed PDF Report Verification[/bold]")
    console.print("=" * 40)

    start_idx = pdf_bytes.find(_PDF_SIG_START)
    if start_idx < 0:
        console.print("  [red]No signature block found in PDF[/red]")
        console.print("  This PDF was not signed by a Mipiti instance, or the")
        console.print("  signature was stripped (e.g., re-saved through a")
        console.print("  different PDF tool, or printed-to-PDF rather than")
        console.print("  exported from Mipiti directly).")
        raise SystemExit(1)
    payload_start = start_idx + len(_PDF_SIG_START)
    end_idx = pdf_bytes.find(_PDF_SIG_END, payload_start)
    if end_idx < 0 or (end_idx - payload_start) != _PDF_SIG_PAYLOAD_LEN:
        console.print("  [red]Malformed signature block in PDF[/red]")
        console.print(f"  Expected {_PDF_SIG_PAYLOAD_LEN} payload bytes, found "
                      f"{end_idx - payload_start if end_idx >= 0 else 'no terminator'}.")
        raise SystemExit(1)

    try:
        payload = pdf_bytes[payload_start:end_idx].rstrip(b" ").decode("ascii")
    except UnicodeDecodeError:
        console.print("  [red]Signature payload contains non-ASCII bytes[/red]")
        raise SystemExit(1)
    fingerprint, sep, sig_b64 = payload.partition(":")
    if not sep or not fingerprint or not sig_b64:
        console.print("  [red]Signature payload has unexpected shape[/red]")
        console.print("  Expected `<fingerprint>:<base64_sig>` inside markers.")
        raise SystemExit(1)
    console.print(f"  Key fingerprint: {fingerprint}")

    covered = pdf_bytes[:payload_start] + pdf_bytes[end_idx:]
    content_hash = hashlib.sha256(covered).digest()

    console.print("\n[bold]Document Signature (ECDSA)[/bold]")
    if snapshot_resolver is not None:
        pub_key, anchor_kid, _ = snapshot_resolver(fingerprint)
        if anchor_kid != fingerprint:
            console.print(
                f"  [red]Snapshot resolver returned kid {anchor_kid[:16]}... "
                f"but PDF fingerprint is {fingerprint[:16]}.[/red]"
            )
            raise SystemExit(1)
    elif pre_resolved is not None:
        pub_key, anchor_kid = pre_resolved
        if anchor_kid != fingerprint:
            console.print(
                f"  [red]Anchor manifest kid {anchor_kid[:16]}... does not "
                f"match PDF fingerprint {fingerprint[:16]}...[/red]"
            )
            console.print(
                "  The supplied anchor binds a different signing key than the "
                "one that signed this PDF. Refusing to verify."
            )
            raise SystemExit(1)
    else:
        pub_key, _, _ = _resolve_pubkey_from_jwks(fingerprint, key_url)
        if pq_trust is None:
            pq_trust = _pq_trust_from_jwks(key_url)

    from .ecdsa_curves import ecdsa_for
    try:
        sig = base64.b64decode(sig_b64)
        pub_key.verify(sig, content_hash, ecdsa_for(pub_key))
        console.print("  Signature:       [green]VALID[/green]")
        console.print("  PDF has not been modified since the platform generated it.")
    except Exception as e:
        console.print(f"  Signature:       [red]INVALID: {_signature_failure(e)}[/red]")
        _remediation_hint(_HINT_DOC_SIGNATURE_INVALID, indent="  ")
        raise SystemExit(1)

    # The ML-DSA-87 block, inside what the ECDSA signature covers, signs every
    # byte before it: `<algorithm>:<fingerprint>:<base64 signature>`.
    from . import post_quantum as PQ
    if callable(pq_trust):
        pq_trust = pq_trust(fingerprint)
    pq_start = pdf_bytes.rfind(_PDF_PQ_START, 0, start_idx)
    pq_end = pdf_bytes.find(_PDF_PQ_END, pq_start) if pq_start >= 0 else -1
    if pq_start >= 0 and pq_end >= 0 and pq_end + len(_PDF_PQ_END) == start_idx:
        try:
            algorithm, pq_kid, pq_sig = pdf_bytes[
                pq_start + len(_PDF_PQ_START):pq_end].decode("ascii").split(":", 2)
        except (UnicodeDecodeError, ValueError):
            console.print("  Post-quantum:    [red]FAILED: the ML-DSA-87 block is "
                          "malformed[/red]")
            raise SystemExit(1)
        pq = PQ.check(pdf_bytes[:pq_start], ecdsa_kid=fingerprint, signature_b64=pq_sig,
                      kid=pq_kid, algorithm=algorithm, trusted=pq_trust)
    else:
        pq = PQ.check(pdf_bytes[:start_idx], ecdsa_kid=fingerprint, trusted=pq_trust)
    if _print_pq(pq):
        raise SystemExit(1)

    console.print("\n[green bold]Report integrity verified.[/green bold]\n")
    return pub_key, fingerprint


# ---------------------------------------------------------------------------
# Composition rendering (recursive-tree effective view)
# ---------------------------------------------------------------------------


def _composition_entity_table(eff_entities: dict) -> Table:
    """Build the own-vs-inherited effective-entities table."""
    entity_table = Table(
        show_header=True, header_style="bold", box=None, pad_edge=False
    )
    entity_table.add_column("Kind")
    entity_table.add_column("Own", justify="right")
    entity_table.add_column("Inherited", justify="right")
    entity_table.add_column("Total", justify="right")
    kinds = (
        "trust_boundaries", "assets", "attackers",
        "components", "attack_paths", "assumptions",
    )
    for kind in kinds:
        entries = eff_entities.get(kind, [])
        if not isinstance(entries, list):
            entries = []
        own = sum(
            1 for e in entries
            if isinstance(e, dict) and e.get("origin") == "own"
        )
        inherited = sum(
            1 for e in entries
            if isinstance(e, dict) and e.get("origin") != "own"
        )
        total = len(entries)
        entity_table.add_row(
            kind, str(own),
            f"[cyan]{inherited}[/cyan]" if inherited else "0",
            str(total),
        )
    return entity_table


def _render_composition_summary(comp: dict) -> None:
    """Render the condensed composition view for the summary output.

    Entity table plus single-line aggregates only — the per-CO
    contributing-control enumeration and the inheritance-binding rows
    are available via ``--full``. An unavailable composition section is
    reported through the caveats list by the caller, so this renders
    nothing in that case.
    """
    if comp.get("available") is False:
        return

    console.print()
    console.print("[bold]Composition (recursive-tree effective view)[/bold]")

    tree = comp.get("tree") if isinstance(comp.get("tree"), dict) else {}
    parent_id = tree.get("parent_id")
    depth = tree.get("depth", 0)
    if not parent_id and depth == 0:
        console.print("  [dim]Flat model (no parent)[/dim]")
    else:
        console.print(
            f"  Tree position: parent {parent_id or '<none>'}, depth {depth}"
        )

    eff_entities_raw = comp.get("effective_entities")
    eff_entities = eff_entities_raw if isinstance(eff_entities_raw, dict) else {}
    if eff_entities:
        console.print("\n  [bold]Effective entities[/bold] (own vs inherited)")
        console.print(_composition_entity_table(eff_entities))

    eff_cos_raw = comp.get("effective_control_objectives")
    eff_cos = eff_cos_raw if isinstance(eff_cos_raw, list) else []
    if eff_cos:
        own_cos = sum(
            1 for co in eff_cos
            if isinstance(co, dict) and co.get("origin") == "own"
        )
        cross_cos = sum(
            1 for co in eff_cos
            if isinstance(co, dict) and co.get("origin") == "cross"
        )
        inh_cos = sum(
            1 for co in eff_cos
            if isinstance(co, dict) and co.get("origin") == "inherited"
        )
        console.print(
            f"\n  [bold]Effective control objectives[/bold]: "
            f"{len(eff_cos)} total — {own_cos} own, "
            f"[cyan]{cross_cos} cross[/cyan], [cyan]{inh_cos} inherited[/cyan]"
        )

    cov_raw = comp.get("effective_coverage")
    coverage = cov_raw if isinstance(cov_raw, list) else []
    if coverage:
        covered = sum(
            1 for c in coverage if isinstance(c, dict) and c.get("is_covered")
        )
        console.print(
            f"  [bold]Effective coverage[/bold]: "
            f"{covered}/{len(coverage)} CO(s) covered"
        )

    bindings_raw = comp.get("inheritance_bindings")
    bindings = bindings_raw if isinstance(bindings_raw, list) else []
    if bindings:
        console.print(
            f"  Inheritance bindings: {len(bindings)} cross-model credit "
            f"link(s) [dim](--full enumerates each binding)[/dim]"
        )


def _render_composition(comp: dict) -> bool:
    """Render the audit-pack ``composition`` section.

    Emitted by post-#835 backends with ``TREE_COMPOSITION_ENABLED`` on for
    the source workspace. Captures the model's *effective view* at pack
    generation time: tree position, own + inherited entities, effective
    control objectives with origin classification, effective coverage
    with provenance + contributing-control attribution, and the explicit
    inheritance-binding rows that prove each cross-model credit chain.

    The composition data lives under its own ``composition`` namespace and
    does NOT contribute to ``content_integrity.results_hash`` (which
    binds only ``verification_run.results``). It IS however covered by
    the outer Sigstore bundle / content_integrity envelope when the pack
    was signed — any post-signing tamper of these fields invalidates the
    enclosing signature.

    Returns True if a rendering-level failure should bubble up to the
    overall audit verdict (currently never — composition data is
    informational at the auditor surface; the backend's
    ``available: false`` shape is a warning, not a hard fail).
    """
    console.print()
    console.print("[bold]Composition (recursive-tree effective view)[/bold]")

    if comp.get("available") is False:
        # Backend signalled that composition compute failed at pack
        # generation. Render as a single warning — the rest of the pack
        # (controls, assertions, sufficiency) is still trustworthy; only
        # the composition view is unavailable.
        err = comp.get("error", "composition_compute_failed")
        console.print(
            f"  [yellow]Composition unavailable: {err}[/yellow]"
        )
        console.print(
            "  [dim]The rest of the audit pack (controls, assertions, "
            "sufficiency) is unaffected. Composition is an additive view; "
            "its absence does not invalidate other sections.[/dim]"
        )
        return False

    # Tree summary -----------------------------------------------------
    tree = comp.get("tree") if isinstance(comp.get("tree"), dict) else {}
    parent_id = tree.get("parent_id")
    ancestors = tree.get("ancestor_chain") if isinstance(tree.get("ancestor_chain"), list) else []
    depth = tree.get("depth", 0)
    console.print("\n  [bold]Tree position[/bold]")
    if not parent_id and depth == 0:
        console.print("    [dim]Flat model (no parent)[/dim]")
    else:
        console.print(f"    Parent:          {parent_id or '[dim]<none>[/dim]'}")
        if ancestors:
            console.print(f"    Ancestor chain:  {' -> '.join(ancestors)}")
        console.print(f"    Depth:           {depth}")

    # Entities ---------------------------------------------------------
    eff_entities_raw = comp.get("effective_entities")
    eff_entities = eff_entities_raw if isinstance(eff_entities_raw, dict) else {}
    if eff_entities:
        console.print("\n  [bold]Effective entities[/bold] (own vs inherited)")
        console.print(_composition_entity_table(eff_entities))

    # Effective control objectives ------------------------------------
    eff_cos_raw = comp.get("effective_control_objectives")
    eff_cos = eff_cos_raw if isinstance(eff_cos_raw, list) else []
    if eff_cos:
        own_cos = sum(1 for co in eff_cos if isinstance(co, dict) and co.get("origin") == "own")
        cross_cos = sum(1 for co in eff_cos if isinstance(co, dict) and co.get("origin") == "cross")
        inh_cos = sum(1 for co in eff_cos if isinstance(co, dict) and co.get("origin") == "inherited")
        console.print(
            f"\n  [bold]Effective control objectives[/bold]: "
            f"{len(eff_cos)} total — {own_cos} own, "
            f"[cyan]{cross_cos} cross[/cyan], [cyan]{inh_cos} inherited[/cyan]"
        )

    # Coverage with per-CO provenance ---------------------------------
    cov_raw = comp.get("effective_coverage")
    coverage = cov_raw if isinstance(cov_raw, list) else []
    if coverage:
        covered = sum(1 for c in coverage if isinstance(c, dict) and c.get("is_covered"))
        console.print(
            f"\n  [bold]Effective coverage[/bold]: "
            f"{covered}/{len(coverage)} CO(s) covered"
        )
        for cov in coverage:
            if not isinstance(cov, dict):
                continue
            co_qid = cov.get("co_qid", "<unknown>")
            is_covered = bool(cov.get("is_covered"))
            own_credit = bool(cov.get("own_credit"))
            inh_credit = bool(cov.get("inherited_credit"))
            status = "[green]COVERED[/green]" if is_covered else "[yellow]UNCOVERED[/yellow]"
            credit_parts = []
            if own_credit:
                credit_parts.append("own")
            if inh_credit:
                credit_parts.append("[cyan]inherited[/cyan]")
            credit = (
                " via " + ", ".join(credit_parts) if credit_parts else ""
            )
            console.print(f"\n    [bold]{co_qid}[/bold]  {status}{credit}")
            contribs_raw = cov.get("contributing_controls")
            contribs = contribs_raw if isinstance(contribs_raw, list) else []
            if not contribs:
                console.print("      [dim](no contributing controls)[/dim]")
                continue
            for c in contribs:
                if not isinstance(c, dict):
                    continue
                ctrl_id = c.get("control_id", "<unknown>")
                owner = c.get("owner_model_id", "<unknown>")
                origin = c.get("origin", "own")
                verified = bool(c.get("is_verified"))
                mg = c.get("mitigation_group")
                # Inherited credit is the audit-grade signal —
                # render with a distinct color and an explicit badge so
                # the auditor sees cross-model attribution at a glance.
                if origin == "inherited":
                    origin_badge = "[cyan]\\[inherited][/cyan]"
                    ctrl_disp = f"[cyan]{ctrl_id}[/cyan]"
                else:
                    origin_badge = "[dim]\\[own][/dim]"
                    ctrl_disp = ctrl_id
                verified_mark = "[green]verified[/green]" if verified else "[yellow]unverified[/yellow]"
                mg_str = f" mg={mg}" if mg is not None else ""
                console.print(
                    f"      {origin_badge} {ctrl_disp}  "
                    f"owner={owner}  {verified_mark}{mg_str}"
                )

    # Inheritance bindings — load-bearing audit artifact ---------------
    bindings_raw = comp.get("inheritance_bindings")
    bindings = bindings_raw if isinstance(bindings_raw, list) else []
    if bindings:
        console.print(
            f"\n  [bold]Inheritance bindings[/bold] "
            f"({len(bindings)} cross-model credit link(s))"
        )
        console.print(
            "  [dim]Each row is an auditable claim that a parent model's "
            "control covers a child CO. Cite these to prove cross-model "
            "credit chains.[/dim]"
        )
        bind_table = Table(show_header=True, header_style="bold", box=None, pad_edge=False)
        bind_table.add_column("Child model")
        bind_table.add_column("Child ver", justify="right")
        bind_table.add_column("CO qid")
        bind_table.add_column("Parent model")
        bind_table.add_column("Parent ver", justify="right")
        bind_table.add_column("Control")
        bind_table.add_column("Verified")
        for b in bindings:
            if not isinstance(b, dict):
                continue
            verified = bool(b.get("is_verified"))
            verified_cell = (
                "[green]yes[/green]" if verified else "[yellow]no[/yellow]"
            )
            bind_table.add_row(
                str(b.get("child_model_id", "")),
                str(b.get("child_model_version", "")),
                str(b.get("co_qid", "")),
                str(b.get("parent_model_id", "")),
                str(b.get("parent_version", "")),
                str(b.get("control_id", "")),
                verified_cell,
            )
        console.print(bind_table)

    # Dangling override linkages ---------------------------------------
    # Inherited assumption overrides whose linked-CO ids don't resolve
    # onto the effective CO surface. The evaluator silently drops these;
    # surfaced here as a single aggregate so the auditor sees them
    # without per-row noise.
    dangling = comp.get("dangling_override_linkages")
    if isinstance(dangling, int) and dangling > 0:
        console.print(
            f"\n  [yellow]Warning: {dangling} dangling override "
            f"linkage(s)[/yellow] — inherited assumption overrides whose "
            "linked CO ids do not resolve to an effective CO. The "
            "evaluator silently dropped these; review the ancestor "
            "models for CO renames or deletions that broke the link."
        )

    return False


def _render_findings(pkg: dict) -> bool:
    """Render the signed findings section of the audit pack.

    The pack carries the FULL dispositioned finding set — open, remediated, and
    dismissed — so the auditor sees not only the live gaps but the decisions
    that disposed of the others: who dismissed or remediated each one, and why.
    Because the set is signed, it cannot be sanitised by dismissing or
    remediating a finding immediately before export.

    Additive and backward-compatible: older packs carry no findings section, so
    this renders nothing. Informational at the auditor surface — returns False
    (never fails the audit). A finding is a disclosure; accepting one is the
    operator's recorded decision to inspect, not a verifier-side failure.
    """
    findings = pkg.get("findings")
    if not isinstance(findings, list) or not findings:
        return False

    def _bucket(status: str) -> str:
        s = (status or "").lower()
        if s == "dismissed":
            return "dismissed"
        if s in ("remediated", "verified"):
            return "resolved"
        return "open"

    def _sort_key(f: dict):
        return (f.get("control_id") or "", f.get("kind") or "", f.get("id") or "")

    valid = [f for f in findings if isinstance(f, dict)]
    open_f = sorted((f for f in valid if _bucket(f.get("status", "")) == "open"), key=_sort_key)
    resolved_f = sorted((f for f in valid if _bucket(f.get("status", "")) == "resolved"), key=_sort_key)
    dismissed_f = sorted((f for f in valid if _bucket(f.get("status", "")) == "dismissed"), key=_sort_key)

    console.print("\n[bold]Findings[/bold] (full disposition)")
    console.print(
        f"  [yellow]{len(open_f)} open[/yellow]  "
        f"[green]{len(resolved_f)} resolved[/green]  "
        f"[dim]{len(dismissed_f)} dismissed[/dim]  "
        f"({len(valid)} total)"
    )

    def _pretty_kind(k: str) -> str:
        # The kind is data from the package — display it generically, never
        # matched against a hardcoded list, so any kind (including ones added
        # after this build) renders.
        return (k or "finding").replace("_", " ").strip().title() or "Finding"

    def _row(f: dict) -> None:
        kind = _pretty_kind(f.get("kind", ""))
        ctrl = f.get("control_id") or ""
        sev = (f.get("severity") or "").upper()
        title = f.get("title") or ""
        ctrl_disp = f"{ctrl}  " if ctrl else ""
        sev_disp = f"[dim]{sev}[/dim]" if sev else ""
        console.print(f"    [bold]{kind}[/bold]  {ctrl_disp}{sev_disp}")
        if title:
            console.print(f"      {title}")

    if open_f:
        console.print("\n  [yellow]Open[/yellow]")
        for f in open_f:
            _row(f)
    if dismissed_f:
        console.print("\n  [dim]Dismissed (operator-accepted residual)[/dim]")
        for f in dismissed_f:
            _row(f)
            who = f.get("dismissed_by") or "?"
            why = f.get("dismissed_reason") or ""
            line = f"      [dim]dismissed by {who}"
            if why:
                line += f": {why}"
            console.print(line + "[/dim]")
    if resolved_f:
        console.print("\n  [green]Resolved[/green]")
        for f in resolved_f:
            _row(f)
            who = f.get("remediated_by") or ""
            if who:
                console.print(f"      [dim]remediated by {who}[/dim]")

    return False


_RECHECK_MARKUP = {
    "rechecked": "[green]RE-CHECKED[/green]",
    "failed": "[red]FAILED[/red]",
    "not_rechecked": "[yellow]NOT RE-CHECKED[/yellow]",
    "missing": "[yellow]MISSING[/yellow]",
}

_SOURCE_LABEL = {
    "judge": "judge",
    "static": "analysis",
    "model_check": "model check",
    "design": "design",
    "": "none",
}


def _render_behavioural(report, pkg: dict) -> None:
    """Render what each group decision rests on (``objective_judgements``):
    its source and how it reads, and for an analysis decision each
    certificate and proof with its re-check. The full listing; the summary
    output prints counts (``_behavioural_summary_lines``)."""
    from .behavioural import readings

    console.print("\n[bold]Group decisions (what each rests on)[/bold]")
    legend = readings(pkg)
    for d in report.decisions:
        source = _SOURCE_LABEL.get(d.source, d.source)
        disp = f" {d.disposition}" if d.disposition else ""
        console.print(f"  [bold]{d.co_id}[/bold] {d.subject}: {source}{disp}  "
                      f"[dim]{d.reading or 'no reading'}[/dim]")
        meaning = legend.get(d.reading, "")
        if meaning and d.source != "judge":
            console.print(f"      [dim]{meaning}[/dim]")
        if d.runs_limit:
            console.print(f"      [yellow]{d.runs_limit}[/yellow]")
        for r in d.rechecks:
            detail = f" — {r.detail}" if r.detail else ""
            console.print(f"      {r.kind} of {r.obligation_id or '?'}: "
                          f"{_RECHECK_MARKUP.get(r.status, r.status)}{detail}")
    for tool, why in sorted(report.tools_missing.items()):
        console.print(f"  [yellow]Not re-checked here: {why}[/yellow]")


def _render_strength(report) -> None:
    """Render each control's evidence strength (``clause_strength``), each
    clause recomputed from its edges, and every clause whose evidence no
    longer passes; a strength its own record does not give is marked."""
    console.print("\n[bold]Evidence strength (recomputed from each clause's evidence)[/bold]")
    for c in report.controls:
        mark = "[green]✓[/green]" if c.consistent else "[red]✗ not what its evidence gives[/red]"
        basis = "" if c.basis == "now" else " [dim](as judged)[/dim]"
        console.print(f"  [bold]{c.control_id}[/bold]: {c.served or 'unrecorded'}{basis} {mark}")
        for cl in c.clauses:
            notes = []
            if not cl.consistent:
                notes.append(f"[red]stated {cl.served}, its evidence gives {cl.recomputed}[/red]")
            if cl.no_longer_passing:
                notes.append(f"[yellow]no longer passing: {', '.join(cl.no_longer_passing)}[/yellow]")
            if notes:
                console.print(f"      {cl.clause}: {cl.recomputed} — " + "; ".join(notes))


def _strength_summary_lines(report) -> list[str]:
    """The summary output's account of evidence strength: how many controls'
    stated strength their evidence gives, and each that it does not."""
    bad = report.inconsistent
    lines = [f"  {len(report.controls) - len(bad)}/{len(report.controls)} control(s) "
             "state the strength their evidence gives"]
    for c in bad:
        lines.append(f"    [red]✗ {c.control_id}: stated {c.served or 'unrecorded'}, "
                     f"its evidence gives {c.recomputed or 'none'}[/red]")
    return lines


def _render_commitments(report) -> None:
    """Render what each declared control was checked against
    (``declared_commitments``): its declaration's clauses, who declared it,
    and the cross-check with each finding and whether a person dismissed it;
    every way the record disagrees with itself or its served status is marked."""
    console.print("\n[bold]Declared controls (what each was checked against)[/bold]")
    for c in report.controls:
        mark = "[green]✓[/green]" if c.consistent else "[red]✗[/red]"
        who = f" declared by {c.declared_by}" if c.declared_by else ""
        when = f" at {c.declared_at}" if c.declared_at else ""
        console.print(f"  [bold]{c.control_id}[/bold]: {c.served or 'unrecorded'}{who}{when} "
                      f"{mark}")
        for text in c.clauses:
            console.print(f"      • {text}")
        if not c.cross_check_completed:
            console.print("      [yellow]cross-check not completed[/yellow]")
        for f in c.findings:
            state = "[dim]dismissed[/dim]" if f.get("dismissed") else "[yellow]open[/yellow]"
            console.print(f"      cross-check finding ({state}): {f.get('text') or ''}")
        for problem in c.problems:
            console.print(f"      [red]{problem}[/red]")


def _commitments_summary_lines(report) -> list[str]:
    """The summary output's account of declared controls: how many, how many
    cross-check findings stand open, and each record that disagrees."""
    open_ = sum(len(c.open_findings) for c in report.controls)
    lines = [f"  {len(report.controls)} declared control(s); "
             + (f"[yellow]{open_} open cross-check finding(s)[/yellow]" if open_
                else "no open cross-check finding")]
    for c in report.inconsistent:
        for problem in c.problems:
            lines.append(f"    [red]✗ {c.control_id}: {problem}[/red]")
    return lines


def _standing_lines(report, pinned: bool) -> list[str]:
    """What the package files of each assertion, and what shows it."""
    from rich.markup import escape

    lines = [f"  {len(report.passing)}/{len(report.filed)} assertion(s) are filed as passing "
             "and shown by the signed run each status names"]
    if report.failing:
        lines.append(f"  [red]{len(report.failing)} filed as failed, undecided or not run: "
                     + escape(", ".join(sorted({f[0] for f in report.failing})[:10])) + "[/red]")
    if report.pending:
        lines.append(f"  [yellow]{len(report.pending)} filed with a tier still pending"
                     "[/yellow]")
    for colour, word, found in (("red", "Contradicted", report.contradicted),
                                ("red" if pinned else "yellow", "Not shown", report.not_shown)):
        for f in found[:_STANDING_SHOWN]:
            lines.append(f"  [{colour}]{word}: "
                         + escape(f.assertion_id + (f" under {f.subject}" if f.subject else "")
                                  + f": {f.problem}")
                         + f"[/{colour}]")
        if len(found) > _STANDING_SHOWN:
            lines.append(f"  [{colour}]{word}: {len(found) - _STANDING_SHOWN} more[/{colour}]")
    return lines


#: How many filings of each kind are named; the count says the rest.
_STANDING_SHOWN = 20


def _render_standing(report, *, pinned: bool) -> None:
    """Render the filed statuses held to the signed results
    (``evidence_ties.standing``)."""
    if not (report.filed or report.not_shown):
        return
    console.print("\n[bold]Filed statuses (held to the signed runs they name)[/bold]")
    for line in _standing_lines(report, pinned):
        console.print(line)
    if report.not_shown:
        _remediation_hint(_HINT_NOT_SHOWN)


def _ties_line(report) -> str:
    """How many assertions are filed as the customer's side approved them."""
    line = (f"  {len(report.confirmed)}/{report.total} assertion(s) are filed under what a "
            "verified run shows they were approved for, its text unchanged")
    if report.unseen:
        line += f"; for {len(report.unseen)} no verified run here signs an approval"
    return line


def _render_ties(report) -> None:
    """Render what each assertion was approved as evidence for
    (``evidence_ties``), beside where the package files it."""
    from rich.markup import escape

    console.print("\n[bold]Evidence as approved (what each check was approved for)[/bold]")
    console.print(_ties_line(report))
    for f in report.differing:
        console.print(f"  [yellow]{escape(f'{f.assertion_id}: {f.problem}')}[/yellow]")


def _behavioural_summary_lines(report) -> list[str]:
    """The summary output's account of the group decisions: how many each
    source decided, and how their certificates and proofs fared."""
    by_source: dict = {}
    for d in report.decisions:
        label = _SOURCE_LABEL.get(d.source, d.source)
        by_source[label] = by_source.get(label, 0) + 1
    lines = ["  Decisions: " + ", ".join(f"{n} by {s}" for s, n in sorted(by_source.items()))]
    for kind in ("certificate", "proof"):
        total = sum(1 for r in report.rechecks() if r.kind == kind)
        if not total:
            continue
        parts = [f"{report.count('rechecked', kind)} re-checked"]
        for status, word in (("failed", "failed"), ("not_rechecked", "not re-checked"),
                             ("missing", "missing")):
            n = report.count(status, kind)
            if n:
                colour = "red" if status == "failed" else "yellow"
                parts.append(f"[{colour}]{n} {word}[/{colour}]")
        lines.append(f"  {kind.capitalize()}s: {total} — " + ", ".join(parts))
    for d in report.decisions:
        for r in d.rechecks:
            if r.status == "failed":
                lines.append(f"    [red]✗ {d.co_id} {d.subject}: {r.kind} of "
                             f"{r.obligation_id or '?'} — {r.detail}[/red]")
    return lines


# Known top-level audit-pack sections a signed manifest may cover, for
# documentation and test fixtures. Verification does NOT depend on
# this list: section hashes are, by contract, SHA-256 over the
# canonical JSON of the section exactly as present in the package, so
# `_verify_audit_pack_manifest` recomputes generically for ANY section
# name the manifest enumerates — including names introduced after this
# verifier build. Sections the issuer chose not to emit are silently
# absent from `manifest.sections`; the verifier hashes only what the
# manifest enumerates.
_MANIFEST_SECTIONS: tuple[str, ...] = (
    "model",
    "control_objectives",
    "controls",
    "assumptions",
    "assertions_by_control",
    "assertions_by_assumption",
    "verification_run",
    "composition",
    "functional_tests",
    "node_assertions",
    "findings",
    "assertions_by_functional_test",
    "contributing_runs",
    "provenance_health",
    "clause_strength",
    "declared_commitments",
)


def _canonical_section_hash(value) -> str:
    """Compute ``sha256:<hex>`` of canonical-JSON of one pack section.

    Canonicalization matches the backend's ``_canonical_section_hash``
    in ``assertions_service.py``: ``json.dumps(value, sort_keys=True,
    separators=(",", ":"))``. The result is key-order invariant — a
    pack reserialised with a different key order produces the same
    canonical hash, so the manifest verifies after benign reordering.
    """
    import hashlib as _hashlib

    canonical = json.dumps(value, sort_keys=True, separators=(",", ":"))
    return f"sha256:{_hashlib.sha256(canonical.encode()).hexdigest()}"


def _verify_audit_pack_manifest(
    pkg: dict,
    ci: dict,
    key_url: str = "",
    platform_pubkey=None,
    pq_trust=None,
) -> tuple[bool, bool]:
    """Verify the signed audit-pack manifest (Option β).

    See ``docs/audit-pack-signing.md`` in the parent repo for the
    design rationale. Returns ``(present, verified)``:

    - ``present`` is True when ``content_integrity`` carries the
      manifest fields (``manifest``, ``manifest_hash``,
      ``manifest_signature``, ``manifest_key_fingerprint``). When False
      the caller falls back to the legacy ``signature``/``results_hash``
      path; older packs predate the manifest and that's expected.
    - ``verified`` is True only when every manifest check passed: the
      manifest content recomputes to ``manifest_hash``, the inline
      ECDSA verifies ``manifest_signature`` over ``manifest_hash`` using
      the resolved manifest signing key, and every per-section content
      hash matches its manifest entry. Any mismatch fails closed and
      names the section so the auditor knows precisely what's wrong.

    The manifest is signed by the ISSUER's platform key, which is not
    necessarily the key that signed the verification run — the run's
    ``public_key_pem`` may belong to a workspace key or be absent
    entirely (orphaned run key). The manifest signing key is resolved
    by ``manifest_key_fingerprint``, never by blind fallback to the
    run's key; ``key_url`` and ``platform_pubkey`` feed the resolution
    chain (see the step-2 comment below).

    Where the platform also signs with ML-DSA-87, the manifest names that
    key (``post_quantum``) and ``manifest_pq_signature`` signs the same
    ``manifest_hash``; both must verify (``post_quantum.check``, against
    ``pq_trust`` where the auditor holds a key set, else the package's own
    copy of the key the manifest names).

    The manifest signature is a *complement* to the legacy ``signature``
    — both are emitted by current backends during the
    backward-compat window. The legacy path covered only
    ``verification_run.results``; the manifest covers the whole pack
    body. Verifying the manifest is the stronger check, but failing
    it does not imply the legacy path is broken — they're independent.
    """
    manifest = ci.get("manifest")
    manifest_hash = ci.get("manifest_hash", "")
    manifest_sig = ci.get("manifest_signature", "")
    manifest_kfp = ci.get("manifest_key_fingerprint", "")

    if not (
        isinstance(manifest, dict)
        and isinstance(manifest_hash, str) and manifest_hash
        and isinstance(manifest_sig, str) and manifest_sig
        and isinstance(manifest_kfp, str) and manifest_kfp
    ):
        return (False, False)

    console.print("\n[bold]Audit-pack manifest (signed sections)[/bold]")

    # Step 1 — recompute the manifest's own canonical hash and confirm
    # the stored manifest_hash binds the manifest we'd hash. Any drift
    # between the recorded manifest object and manifest_hash means the
    # pack was tampered with between signing and audit; the signature
    # could still verify against a fabricated manifest_hash with
    # attacker-controlled section entries, so this step is load-bearing.
    import hashlib as _hashlib

    try:
        manifest_canonical = json.dumps(
            manifest, sort_keys=True, separators=(",", ":"),
        )
    except (TypeError, ValueError) as e:
        console.print(
            f"  Manifest:        [red]INVALID — manifest is not "
            f"canonicalisable JSON ({e})[/red]"
        )
        return (True, False)

    recomputed_manifest_hash = (
        f"sha256:{_hashlib.sha256(manifest_canonical.encode()).hexdigest()}"
    )
    console.print(f"  Manifest hash:   {manifest_hash}")
    console.print(f"  Recomputed:      {recomputed_manifest_hash}")
    if recomputed_manifest_hash != manifest_hash:
        console.print(
            "  Hash match:      [red]NO — manifest content does not match "
            "manifest_hash. The pack was tampered between signing and "
            "audit.[/red]"
        )
        return (True, False)
    console.print("  Hash match:      [green]YES[/green]")

    # Step 2 — resolve the manifest signing key and verify the ECDSA
    # signature over `manifest_hash` bytes. Every resolution source is
    # gated on the recomputed SHA-256 of the key's DER
    # SubjectPublicKeyInfo equalling `manifest_key_fingerprint` — the
    # fingerprint pin guards against a pack swapping in an
    # attacker-keyed PEM whose signature would trivially verify the
    # attacker's manifest_hash. Resolution order:
    #
    #   1. `manifest_public_key_pem` — the embedded manifest-signer
    #      key (offline-friendly). A fingerprint mismatch here is a
    #      hard fail: the pack embeds a key it CLAIMS signed the
    #      manifest, and the claim is false.
    #   2. The envelope's run-level `public_key_pem`, accepted only
    #      when its fingerprint matches `manifest_key_fingerprint`
    #      (envelopes where the same platform key signed both the run
    #      and the manifest). A non-matching or absent run key is NOT
    #      an error — the run may legitimately be signed by a
    #      different (workspace) key, or its key may be orphaned; the
    #      manifest's own key is resolved independently below.
    #   3. A platform key already resolved by the caller (an explicit
    #      --platform-pubkey pin, or the PDF document-signature key),
    #      again accepted only on fingerprint match.
    #   4. JWKS lookup by `manifest_key_fingerprint` — the same key
    #      resolution path the document signature uses.
    try:
        import base64 as _b64

        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
    except Exception as e:  # pragma: no cover — cryptography is a hard dep
        console.print(f"  Signature:       [red]FAILED — {e}[/red]")
        return (True, False)

    def _fingerprint_of(key) -> str:
        der = key.public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return _hashlib.sha256(der).hexdigest()

    pub_key = None
    key_source_desc = ""

    manifest_pub_pem = ci.get("manifest_public_key_pem", "")
    if not isinstance(manifest_pub_pem, str):
        manifest_pub_pem = ""
    if manifest_pub_pem:
        try:
            candidate = serialization.load_pem_public_key(
                manifest_pub_pem.encode()
            )
        except Exception as e:
            console.print(
                f"  Signature:       [red]FAILED — manifest_public_key_pem "
                f"is not a valid PEM ({e})[/red]"
            )
            return (True, False)
        computed_kfp = _fingerprint_of(candidate)
        if computed_kfp != manifest_kfp:
            console.print(
                f"  Key fingerprint: [red]MISMATCH[/red] "
                f"(manifest_key_fingerprint = {manifest_kfp!r}, recomputed "
                f"from embedded manifest_public_key_pem = {computed_kfp!r}). "
                "The pack's embedded manifest key is not the key that "
                "signed the manifest — possible forgery."
            )
            return (True, False)
        pub_key = candidate
        key_source_desc = "embedded manifest_public_key_pem"

    if pub_key is None:
        run_pub_pem = ci.get("public_key_pem", "")
        if isinstance(run_pub_pem, str) and run_pub_pem:
            try:
                candidate = serialization.load_pem_public_key(
                    run_pub_pem.encode()
                )
            except Exception:
                candidate = None
            if (
                candidate is not None
                and _fingerprint_of(candidate) == manifest_kfp
            ):
                pub_key = candidate
                key_source_desc = "envelope public_key_pem (fingerprint match)"

    if pub_key is None and platform_pubkey is not None:
        if _fingerprint_of(platform_pubkey) == manifest_kfp:
            pub_key = platform_pubkey
            key_source_desc = "resolved platform key (fingerprint match)"

    if pub_key is None:
        try:
            pub_key, _, _ = _resolve_pubkey_from_jwks(manifest_kfp, key_url)
            key_source_desc = "JWKS lookup by manifest_key_fingerprint"
        except (SystemExit, Exception):
            pub_key = None

    if pub_key is None:
        console.print(
            "  Signature:       [red]FAILED — could not resolve the "
            "manifest signing key. The pack embeds no "
            "manifest_public_key_pem, no in-scope key matches "
            "manifest_key_fingerprint, and the JWKS lookup did not "
            "resolve it. The manifest is signed by the issuer's platform "
            "key — never the verification run's key — so re-run with "
            "network access to the issuer's JWKS, pass --platform-pubkey "
            "with the issuer's signing public key, or ask the issuer for "
            "an export that embeds manifest_public_key_pem.[/red]"
        )
        return (True, False)

    console.print(f"  Key fingerprint: {manifest_kfp}")
    console.print(f"  Manifest key:    {key_source_desc}")

    try:
        sig_bytes = _b64.b64decode(manifest_sig)
        pub_key.verify(
            sig_bytes, manifest_hash.encode(), ecdsa_for(pub_key),
        )
    except Exception as e:
        console.print(
            f"  Signature:       [red]INVALID — manifest_signature does "
            f"not verify against manifest_hash ({e})[/red]"
        )
        return (True, False)
    console.print("  Signature:       [green]VALID[/green]")

    # The ML-DSA-87 signature over the same manifest_hash. The manifest the
    # ECDSA signature covers names its key (`post_quantum`), so a package
    # whose ML-DSA signature was stripped fails against its own manifest.
    from . import post_quantum as PQ

    def _text(name: str) -> str:
        value = ci.get(name, "")
        return value if isinstance(value, str) else ""

    if callable(pq_trust):
        pq_trust = pq_trust(manifest_kfp)
    if pq_trust is None:
        # The JWKS this run fetched, if it fetched one; never a fetch of its own.
        pq_trust = _pq_trust_from_jwks(key_url)
    pq = PQ.check(
        manifest_hash.encode(), ecdsa_kid=manifest_kfp,
        signature_b64=_text("manifest_pq_signature"),
        kid=_text("manifest_pq_key_fingerprint"),
        named=manifest.get("post_quantum") if "post_quantum" in manifest else None,
        trusted=pq_trust, embedded_key_b64=_text("manifest_pq_public_key"),
    )
    if _print_pq(pq):
        return (True, False)

    # Step 3 — for every section the manifest claims, recompute the
    # canonical hash of the matching pack key and compare. A mismatch
    # means the section was substituted post-signing; report which
    # section so the auditor can locate the tampering.
    #
    # Recomputation is fully generic: by contract, every section hash
    # is SHA-256 over the canonical JSON (sorted keys, compact
    # separators) of the section EXACTLY as present in the package, so
    # the verifier needs no section-specific knowledge — any section
    # name the manifest claims is recomputed the same way, including
    # sections introduced after this verifier build. A section named
    # in the manifest but absent from the package is a failure (the
    # signed manifest claims content the pack omits); package sections
    # the manifest doesn't enumerate stay unscored.
    sections = manifest.get("sections")
    if not isinstance(sections, dict):
        console.print(
            "  Sections:        [red]FAILED — manifest.sections is not "
            "an object[/red]"
        )
        return (True, False)

    section_failures: list[str] = []
    for name, claimed_hash in sections.items():
        if name not in pkg or pkg[name] is None:
            section_failures.append(
                f"section {name!r} is in manifest but missing from pack"
            )
            continue
        try:
            computed_section_hash = _canonical_section_hash(pkg[name])
        except (TypeError, ValueError) as e:
            section_failures.append(
                f"section {name!r}: not canonicalisable ({e})"
            )
            continue
        if computed_section_hash != claimed_hash:
            section_failures.append(
                f"section {name!r}: expected {claimed_hash}, "
                f"recomputed {computed_section_hash}"
            )

    if section_failures:
        for msg in section_failures:
            console.print(f"  [red]Section tamper: {msg}[/red]")
        return (True, False)

    console.print(
        f"  Sections:        [green]ALL {len(sections)} VERIFIED[/green]"
    )
    console.print(
        f"  [green]Manifest verified[/green] ({len(sections)} section(s) "
        "covered, signature valid)"
    )
    return (True, True)


# ---------------------------------------------------------------------------
# Run-level provenance (contributing runs)
# ---------------------------------------------------------------------------
#
# Verification state in a report is accumulated across (often partial)
# CI runs — each assertion's current status was earned by its most
# recent run. Envelopes that disclose run-level provenance carry two
# additive top-level keys:
#
#   `contributing_runs`  — one entry per status-determining run, each
#                          carrying the run's exact canonical results
#                          text (`results_canonical` — the EXACT bytes
#                          whose hash was signed), its own
#                          `content_integrity` block (hash + signature
#                          + key material), the assertion ids that run
#                          determines, and optionally a per-run
#                          Sigstore bundle (the canonical trust anchor
#                          for that run when present).
#   `provenance_health`  — a producer-side disclosure summarising how
#                          much of the report's verification state is
#                          covered by embedded, verifiable runs.
#
# Older envelopes lack both keys; the auditor then sees the latest-run
# evidence only and run-level provenance coverage is reported as
# unknown — never as a failure.

_RUN_STATUS_VERIFIED = "VERIFIED"
_RUN_STATUS_TAMPER = "TAMPER-MISMATCH"
_RUN_STATUS_UNPINNED = "KEY NOT PINNED"
_RUN_STATUS_UNRESOLVED = "UNRESOLVED KEY"
_RUN_STATUS_UNVERIFIABLE = "UNVERIFIABLE SERIALIZATION"
_RUN_STATUS_UNSIGNED = "UNSIGNED"

_RUN_STATUS_MARKUP = {
    _RUN_STATUS_VERIFIED: "[green]VERIFIED[/green]",
    _RUN_STATUS_TAMPER: "[red]TAMPER-MISMATCH[/red]",
    _RUN_STATUS_UNPINNED: "[red]KEY NOT PINNED[/red]",
    _RUN_STATUS_UNRESOLVED: "[yellow]UNRESOLVED KEY[/yellow]",
    _RUN_STATUS_UNVERIFIABLE: "[yellow]UNVERIFIABLE SERIALIZATION[/yellow]",
    _RUN_STATUS_UNSIGNED: "[yellow]UNSIGNED[/yellow]",
}


def _render_provenance_health(ph: dict) -> None:
    """Render the envelope's ``provenance_health`` disclosure panel.

    These are PRODUCER-side claims about run coverage; the per-run
    verification that follows is the auditor-side check. Rendered
    before the per-run detail so the auditor reads the issuer's own
    disclosure first, then the independent verification of it.
    """
    console.print("\n[bold]Provenance health (producer disclosure)[/bold]")

    def _count(key: str) -> str:
        val = ph.get(key)
        return str(val) if isinstance(val, int) else "?"

    def _line(label: str, key: str, warn_when_positive: bool = False) -> None:
        val = ph.get(key)
        if warn_when_positive and isinstance(val, int) and val > 0:
            console.print(f"  {label}[yellow]{val}[/yellow]")
        else:
            console.print(f"  {label}{_count(key)}")

    _line("Assertions verified:          ", "assertions_verified")
    _line("Assertions run-covered:       ", "assertions_run_covered")
    _line(
        "Assertions manifest-only:     ", "assertions_manifest_only",
        warn_when_positive=True,
    )
    _line("Runs embedded:                ", "runs_embedded")
    _line("Runs with Sigstore:           ", "runs_sigstore")
    _line(
        "Runs with orphaned key:       ", "runs_orphan_key",
        warn_when_positive=True,
    )
    _line(
        "Runs unverifiable serializat.:", "runs_unverifiable_serialization",
        warn_when_positive=True,
    )
    # Additive disclosure fields — the envelope may grow keys over
    # time; unknown keys are always tolerated, and the ones below are
    # displayed when present.
    verified_as_of = ph.get("verified_as_of")
    if isinstance(verified_as_of, str) and verified_as_of.strip():
        console.print(f"  Verified as of:               {verified_as_of}")
    if "attestations_near_expiry" in ph:
        _line(
            "Attestations near expiry:     ", "attestations_near_expiry",
            warn_when_positive=True,
        )
    if "attestations_expired" in ph:
        _line(
            "Attestations expired:         ", "attestations_expired",
            warn_when_positive=True,
        )
    warnings = ph.get("warnings")
    if isinstance(warnings, list):
        for w in warnings:
            if isinstance(w, str) and w.strip():
                console.print(f"  [yellow]Producer warning: {w}[/yellow]")
    console.print(
        "  [dim](Producer-side disclosure; the contributing-run "
        "verification below is the auditor-side check.)[/dim]"
    )


def _provenance_health_caveats(ph: dict) -> list[tuple[str, str | None]]:
    """Extract caveat entries from the producer's ``provenance_health``
    disclosure for the summary output's Caveats section.

    Returns ``(message, remediation_hint_or_None)`` tuples. The full
    output renders the whole panel instead (``_render_provenance_health``).
    """
    out: list[tuple[str, str | None]] = []
    warnings = ph.get("warnings")
    if isinstance(warnings, list):
        for w in warnings:
            if isinstance(w, str) and w.strip():
                out.append((f"Producer warning: {w}", None))
    near_expiry = ph.get("attestations_near_expiry")
    if isinstance(near_expiry, int) and near_expiry > 0:
        out.append((f"{near_expiry} attestation(s) near expiry.", None))
    expired = ph.get("attestations_expired")
    if isinstance(expired, int) and expired > 0:
        out.append((f"{expired} attestation(s) expired.", None))
    return out


def _print_assertion_summary_row(r: dict) -> None:
    """Print one assertion result row in the summary output.

    Same row shape as the full listing: icon, id, tier, PASS/FAIL,
    then the full reasoning for failures or the first sentence for
    passes. Pure rendering — verdict accounting happens elsewhere.
    """
    passed = r.get("result") == "pass"
    icon = "[green]✓[/green]" if passed else "[red]✗[/red]"
    tier = r.get("tier", "?")
    details_raw = r.get("details", "")
    details = details_raw if isinstance(details_raw, str) else ""
    reasoning_raw = r.get("reasoning", details)
    reasoning = reasoning_raw if isinstance(reasoning_raw, str) else ""
    aid = r.get("assertion_id", "<unknown>")
    console.print(
        f"    {icon} {aid}  Tier {tier} {'PASS' if passed else 'FAIL'}"
    )
    if reasoning:
        if not passed:
            for line in reasoning.split("\n"):
                console.print(f"      {line}")
        else:
            first_line = (
                reasoning.split(".")[0] + "."
                if "." in reasoning
                else reasoning[:100]
            )
            console.print(f"      {first_line}")


def _certificate_failure(cert, statement) -> str:
    """Why a keyless run's certificate does not name the repository whose CI
    signed it, at the commit its statement says it is of, or ``""``."""
    from .seen_locations import certificate_problem

    predicate = statement.get("predicate") if isinstance(statement, dict) else None
    pipeline = predicate.get("pipeline") if isinstance(predicate, dict) else None
    commit = pipeline.get("commit_sha") if isinstance(pipeline, dict) else None
    return certificate_problem(cert, commit=str(commit or ""))


def _verify_run_sigstore_bundle(
    bundle_json: str,
    bundle_bind_hash: str,
    expected_ci_identity: str | None,
    expected_issuer: str | None,
    sigstore_tuf_url: str | None,
    sigstore_trust_config_path: str | None,
    signed: list | None = None,
) -> tuple[bool, str]:
    """Verify one contributing run's Sigstore bundle. The predicate of one
    that verifies is added to ``signed``.

    Same trust chain as the package-level bundle path: Fulcio cert
    chain, Rekor inclusion proof, DSSE signature, plus the auditor's
    SAN pin when one is configured (UnsafeNoOp otherwise, matching the
    package-level precedent).

    Binding uses the run entry's ``content_integrity.bundle_bind_hash``
    — the same explicit value the top-level bundle-bind check compares
    against the bundle's in-toto Subject digest, with no
    canonicalisation or rehashing on either side. This is a DIFFERENT
    hash domain from ``results_hash``: ``results_hash`` binds the run's
    frozen ``results_canonical`` bytes (checked separately by the
    caller), while the bundle's Subject digest was minted over the
    bundle-bind value at signing time. Comparing the Subject digest
    against ``results_hash`` would mismatch on every well-formed
    bundle.

    Returns ``(ok, detail)``; ``detail`` carries the failure reason
    when ``ok`` is False. A missing ``bundle_bind_hash`` is a caller
    error — the caller reports an unbindable bundle instead of calling
    this function.
    """
    if not bundle_bind_hash:
        return (False, "no bundle_bind_hash supplied for binding")
    try:
        from sigstore.models import Bundle
        from sigstore.verify import policy

        bundle = Bundle.from_json(bundle_json)
        verifier = _build_sigstore_verifier(
            sigstore_trust_config_path, sigstore_tuf_url,
        )
        resolved_issuer = expected_issuer or _infer_issuer(expected_ci_identity)
        if expected_ci_identity and not resolved_issuer:
            return (
                False,
                "cannot infer OIDC issuer from the pinned SAN — pin "
                "--expected-issuer explicitly",
            )

        def _build_policy():
            if expected_ci_identity and resolved_issuer:
                return policy.Identity(
                    identity=expected_ci_identity, issuer=resolved_issuer,
                )
            return policy.UnsafeNoOp()

        sig_policy, _ = _capture_stderr(_build_policy)
        with _suppress_noop_policy_notice():
            payload_type, payload_bytes = verifier.verify_dsse(
                bundle, sig_policy
            )
        if payload_type != "application/vnd.in-toto+json":
            return (
                False,
                f"unexpected DSSE payload type: {payload_type!r}",
            )
        statement = json.loads(payload_bytes)
        problem = _certificate_failure(bundle.signing_certificate, statement)
        if problem:
            return (False, problem)
        expected_digest = (
            bundle_bind_hash[len("sha256:"):]
            if bundle_bind_hash.startswith("sha256:")
            else bundle_bind_hash
        )
        subjects = statement.get("subject", []) or []
        if not any(
            isinstance(s, dict)
            and s.get("digest", {}).get("sha256") == expected_digest
            for s in subjects
        ):
            return (
                False,
                "bundle Subject digest does not match this run's "
                "bundle_bind_hash — the bundle was signed over a different "
                "value than the run entry claims",
            )
        if signed is not None:
            signed.append(statement.get("predicate"))
        return (True, "")
    except Exception as e:
        return (False, str(e))


def _read_pq_public_key(path: str) -> bytes:
    """An ML-DSA-87 public key from a file: PEM (SubjectPublicKeyInfo), raw
    bytes, or the raw key in base64 or base64url (as the JWKS publishes
    it). Raises ValueError when it is none of these."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import mldsa

    from .post_quantum import _b64

    with open(path, "rb") as fh:
        data = fh.read()
    if data.lstrip().startswith(b"-----BEGIN"):
        key = serialization.load_pem_public_key(data)
        if not isinstance(key, mldsa.MLDSA87PublicKey):
            raise ValueError("the PEM key is not an ML-DSA-87 key")
        return key.public_bytes_raw()
    candidates = [data]
    try:
        candidates.append(_b64(data.decode("ascii")))
    except (UnicodeDecodeError, ValueError):
        pass
    for raw in candidates:
        try:
            return mldsa.MLDSA87PublicKey.from_public_bytes(raw).public_bytes_raw()
        except ValueError:
            continue
    raise ValueError("not an ML-DSA-87 public key (PEM, raw, or base64)")


def _fingerprint_of_key(public_key) -> str:
    """The hex SHA-256 of an EC public key's DER SubjectPublicKeyInfo: the
    fingerprint the platform names its ECDSA keys by."""
    import hashlib as _hashlib

    from cryptography.hazmat.primitives import serialization

    return _hashlib.sha256(public_key.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo)).hexdigest()


def _run_pq_failure(ci: dict, signed_hash: str, ecdsa_kid: str, key_url: str,
                    field: str = "signature", pq_trust=None) -> str:
    """Why the platform's ML-DSA-87 signature over a run's ``signed_hash``
    (its ``post_quantum`` block's ``field``) fails, or ``""`` where it
    verifies or nothing requires one. Checked against ``pq_trust`` (a key
    set, or a function of the ECDSA kid giving one), else the JWKS this run
    fetched, where it fetched one, else the run's own copy of the key."""
    from . import post_quantum as PQ

    if callable(pq_trust):
        pq_trust = pq_trust(ecdsa_kid)
    if pq_trust is None:
        pq_trust = _pq_trust_from_jwks(key_url)

    block = ci.get("post_quantum")
    block = block if isinstance(block, dict) else {}

    def _text(name: str) -> str:
        value = block.get(name, "")
        return value if isinstance(value, str) else ""

    result = PQ.check(signed_hash.encode("utf-8"), ecdsa_kid=ecdsa_kid,
                      signature_b64=_text(field), kid=_text("key_fingerprint"),
                      algorithm=_text("algorithm"), trusted=pq_trust,
                      embedded_key_b64=_text("public_key"))
    return f"post-quantum signature: {result.detail}" if result.failed else ""


def _workspace_pq_pin_failure(ci: dict, results_hash: str, pin: str) -> str:
    """Why a run row fails the auditor's pin of the workspace's ML-DSA-87
    companion (``--expected-workspace-pq-key``), or ``""``.

    A workspace with a companion has every run signed by it, so every row
    must carry the companion's signature: one signed with the workspace's key
    in its bundle (``dsse_bundle``), over the bundle's PAE, and any other
    (keyless, notarized by the platform alone) in its
    ``workspace_post_quantum`` block, over the row's results hash; the
    latest row and every contributing one alike. The key is the pinned one:
    its copy in the row must hash to the pin, and a row with no signature,
    one by another key or one that does not verify fails. Nothing here reads
    which workspace the package says the row belongs to: the signature by
    the pinned key is what makes it the workspace's
    (``formal/AuditPostQuantum.tla``, ``PinEveryRow``)."""
    from . import post_quantum as PQ

    if not pin:
        return ""
    ci = ci if isinstance(ci, dict) else {}
    if ci.get("key_source") == "customer_dsse":
        bundle, message = _dsse_pq_fields(ci.get("dsse_bundle"))
        if message is None:
            return ("workspace post-quantum pin: the customer DSSE row carries no "
                    "bundle for the companion's signature to cover")
        fields = {"signature": bundle.get("pq_signature"),
                  "key_fingerprint": bundle.get("pq_key_fingerprint"),
                  "algorithm": bundle.get("pq_algorithm"),
                  "public_key": bundle.get("pq_public_key")}
    else:
        fields = ci.get("workspace_post_quantum")
        fields = fields if isinstance(fields, dict) else {}
        if not isinstance(results_hash, str) or not results_hash:
            return ("workspace post-quantum pin: the row has no results hash for the "
                    "companion's signature to cover")
        message = results_hash.encode("utf-8")

    def _text(field: str) -> str:
        value = fields.get(field, "")
        return value if isinstance(value, str) else ""

    trusted = PQ.TrustedKeys(source="--expected-workspace-pq-key", companions={"row": pin})
    result = PQ._check(message, ecdsa_kid="row",
                       signature_b64=_text("signature"), kid=_text("key_fingerprint"),
                       algorithm=_text("algorithm"), trusted=trusted,
                       embedded_key_b64=_text("public_key"))
    return (f"workspace post-quantum pin: {result.detail}"
            if result.status != PQ.DUAL else "")


#: Why a run whose signature is over its results' hash alone proves nothing.
_ROWS_ONLY_SIGNATURE = (
    "signed with a workspace key over its results alone, which names neither the model nor "
    "the pipeline: run verification again with a current mipiti-verify."
)


def _pinned_key_fingerprint(customer_key_path: str | None, workspace_key: str | None) -> str:
    """The one key the auditor pins for runs signed with the customer's own:
    the fingerprint of ``--expected-customer-key``'s file, or
    ``--expected-workspace-key`` as given. Both name the workspace's
    registered key, so two that differ are a usage error."""
    from pathlib import Path

    from .customer_dsse_verifier import key_fingerprint

    given = (workspace_key or "").strip().lower().removeprefix("sha256:")
    if not customer_key_path:
        return given
    try:
        held = key_fingerprint(Path(customer_key_path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        console.print(f"[red]Error:[/red] --expected-customer-key could not be read ({e}).")
        raise SystemExit(2) from e
    if given and given != held:
        console.print(
            "[red]Error:[/red] --expected-customer-key and --expected-workspace-key name "
            f"different keys ({held} and {given}). A workspace registers one key: pin it once.")
        raise SystemExit(2)
    return held


def _contributing_dsse_failure(rci: dict, bundle_raw: str, results_hash: str,
                               key_pin: str, workspace_pq_pin: str,
                               signed: list | None = None) -> str:
    """Why a contributing customer DSSE run fails, or ``""``, its predicate
    then added to ``signed``: its bundle
    verified as the latest run's is (``verify_customer_dsse_bundle``)
    against the auditor-pinned customer key, the Statement bound to the
    run's ``bundle_bind_hash`` (else its results hash), its ML-DSA-87
    companion paired with the workspace pin where there is one. A run
    with no bundle, or audited with no key pinned (``key_pin``), fails
    closed: the bundle's own key proves nothing (``_KEY_NOT_PINNED``)."""
    from .customer_dsse_verifier import (
        CustomerDsseVerificationError,
        verify_customer_dsse_bundle,
    )

    if not bundle_raw:
        return "customer DSSE run carries no dsse_bundle: nothing to verify."
    if not key_pin:
        return _KEY_NOT_PINNED
    bind_hash = rci.get("bundle_bind_hash", "")
    if not isinstance(bind_hash, str) or not bind_hash:
        bind_hash = results_hash
    try:
        verified = verify_customer_dsse_bundle(
            bundle_raw, content_hash=bind_hash, expected_fingerprint=key_pin,
            expected_pq_fingerprint=workspace_pq_pin or "")
    except CustomerDsseVerificationError as e:
        return f"customer DSSE bundle failed to verify ({e})."
    if signed is not None:
        signed.append(verified.predicate)
    return ""


def _dsse_pq_fields(bundle_raw) -> tuple:
    """``(bundle, PAE)`` of a customer DSSE bundle as the row carries it,
    ``({}, None)`` where it carries none it can be read from: the message
    the bundle's ML-DSA-87 signature covers is its PAE, as for its ECDSA
    one."""
    import base64
    import json

    from .customer_dsse_signer import compute_pae

    if not isinstance(bundle_raw, str) or not bundle_raw:
        return {}, None
    try:
        bundle = json.loads(bundle_raw)
        payload = base64.b64decode(bundle["payload"], validate=True)
    except (ValueError, KeyError, TypeError):
        return {}, None
    if not isinstance(bundle, dict):
        return {}, None
    return bundle, compute_pae(payload)


def _verify_contributing_runs(
    runs: list,
    *,
    key_url: str,
    expected_ci_identity: str | None,
    expected_issuer: str | None,
    sigstore_tuf_url: str | None,
    sigstore_trust_config_path: str | None,
    pq_trust=None,
    workspace_pq_pin: str = "",
    key_pin: str = "",
    model_id: str = "",
    signed: list | None = None,
) -> dict:
    """Verify each ``contributing_runs`` entry independently.
    What the customer's side signed in each is added to ``signed``, as
    ``(run id, predicate)``; what the package files is held to it by
    ``evidence_ties.standing``. A run whose customer statement verifies is
    verified by it, with no signature of the platform's needed beside it.

    Where the customer's side signed the run, what the entry shows of it (its
    results, its pipeline, the assertions it is said to determine) is held to
    the signed statement for ``model_id``, and a difference fails the run.
    Where the auditor pinned an identity (``expected_ci_identity``,
    ``key_pin``), a run none of the pinned ones signed fails too.

    A customer DSSE run (``key_source`` ``customer_dsse``, or a
    ``dsse_bundle`` present) is verified as the latest run's is: its bundle
    against the auditor-pinned key (``--expected-customer-key`` or
    ``--expected-workspace-key``), its Statement bound to the run's hash, its
    ML-DSA-87 companion paired with the workspace pin where there is one.
    Without the pinned key, or without a bundle, the run fails closed.

    Per-run verification, in order:

    1. Hash: recompute SHA-256 over the EXACT ``results_canonical``
       string bytes (never re-serialize or parse-then-dump — the hash
       binds the issuer's canonical bytes, and any re-serialization
       would silently change them) and compare to
       ``content_integrity.results_hash``. A mismatch over PRESENT
       canonical text is the tamper-shaped failure.
    2. Signature: verify ``content_integrity.signature`` over the
       stored hash string bytes with the entry's key —
       ``public_key_pem`` when embedded, else a JWKS lookup by
       ``key_fingerprint``. An unresolvable key is reported as
       UNRESOLVED KEY (warning-grade), not tampering.
    3. Sigstore: when ``provenance.bundle`` is present it is the
       canonical trust anchor for the run; a bundle that fails to
       verify fails the run.

    ``content_integrity.unverifiable_serialization`` is the issuer's
    declaration that signed material exists but the signed bytes can
    no longer be re-derived (the serialization predates canonical
    freezing). That is a coverage limitation, NOT tampering — it is
    reported distinctly from a hash mismatch and never fails the
    verdict.

    Returns a summary dict: per-status counts and ``failed`` (True for
    tamper-shaped outcomes, and for a run of the customer's own key audited
    with no key pinned).
    """
    import hashlib as _hashlib

    console.print(f"\n[bold]Contributing runs ({len(runs)})[/bold]")
    console.print(
        "  [dim]Each assertion's filed status names the run it is of; each "
        "entry below is verified independently.[/dim]"
    )

    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    import base64 as _b64

    from .evidence_ties import rows as _signed_rows
    from .evidence_ties import shown_problem as _shown_problem

    counts = {
        _RUN_STATUS_VERIFIED: 0,
        _RUN_STATUS_TAMPER: 0,
        _RUN_STATUS_UNPINNED: 0,
        _RUN_STATUS_UNRESOLVED: 0,
        _RUN_STATUS_UNVERIFIABLE: 0,
        _RUN_STATUS_UNSIGNED: 0,
    }
    malformed = 0
    sigstore_verified_count = 0
    # One entry per well-formed run, mirroring the printed one-liner +
    # notes. The summary output mode re-renders runs from this list.
    display_rows: list[dict] = []

    for entry in runs:
        if not isinstance(entry, dict):
            malformed += 1
            console.print(
                "  [red]Malformed contributing_runs entry (not an object) "
                "— treating as failure.[/red]"
            )
            continue

        run_id = str(entry.get("run_id") or "<unknown>")
        short = run_id[:8]
        submitted = str(entry.get("submitted_at") or "n/a")
        pipeline_raw = entry.get("pipeline")
        pipeline = pipeline_raw if isinstance(pipeline_raw, dict) else {}
        provider = str(pipeline.get("provider") or "?")
        sha = str(pipeline.get("commit_sha") or "")
        aids_raw = entry.get("assertion_ids")
        aids = [
            a for a in (aids_raw if isinstance(aids_raw, list) else [])
            if isinstance(a, str) and a
        ]

        rci_raw = entry.get("content_integrity")
        rci = rci_raw if isinstance(rci_raw, dict) else {}
        results_canonical = entry.get("results_canonical")
        if not isinstance(results_canonical, str):
            results_canonical = None
        results_hash = rci.get("results_hash", "")
        if not isinstance(results_hash, str):
            results_hash = ""
        unverifiable_flag = bool(rci.get("unverifiable_serialization"))
        prov_raw = entry.get("provenance")
        prov = prov_raw if isinstance(prov_raw, dict) else {}
        bundle_json = prov.get("bundle", "")
        if not isinstance(bundle_json, str):
            bundle_json = ""

        notes: list[tuple[str, str]] = []  # (message, hint)
        tamper = False
        unpinned = False
        unresolved = False
        unverifiable = False
        hash_bound = False
        signature_ok = False
        sigstore_ok = False

        # 1. Hash over the EXACT canonical bytes.
        if results_canonical is not None and results_hash:
            recomputed = (
                "sha256:"
                + _hashlib.sha256(
                    results_canonical.encode("utf-8")
                ).hexdigest()
            )
            stored_norm = (
                results_hash
                if results_hash.startswith("sha256:")
                else f"sha256:{results_hash}"
            )
            if recomputed == stored_norm:
                hash_bound = True
            else:
                tamper = True
                notes.append((
                    f"results_canonical does not hash to results_hash "
                    f"(stored {results_hash}, recomputed {recomputed}) — "
                    "this run's results were modified after signing.",
                    _HINT_RUN_TAMPER,
                ))
        elif unverifiable_flag:
            unverifiable = True
            notes.append((
                "cannot re-derive the signed serialization for this run "
                "(predates canonical freezing); nothing is known to be "
                "modified.",
                _HINT_UNVERIFIABLE_SERIALIZATION,
            ))
        # The pinned workspace companion's signature over this run's results
        # hash, whatever signed the run.
        if workspace_pq_pin:
            pin_failure = _workspace_pq_pin_failure(rci, results_hash, workspace_pq_pin)
            if pin_failure:
                tamper = True
                notes.append((pin_failure, _HINT_RUN_TAMPER))

        # 2. Signature over the stored hash string bytes.
        signature_b64 = rci.get("signature", "")
        if not isinstance(signature_b64, str):
            signature_b64 = ""
        if rci.get("key_source") == "workspace":
            tamper = True
            notes.append((_ROWS_ONLY_SIGNATURE, _HINT_UNRESOLVED_KEY))
        if not tamper and signature_b64 and results_hash:
            key_source = rci.get("key_source", "")
            pub_pem = rci.get("public_key_pem", "")
            if not isinstance(pub_pem, str):
                pub_pem = ""
            fp = rci.get("key_fingerprint", "")
            if not isinstance(fp, str):
                fp = ""
            pub_key = None
            if pub_pem:
                try:
                    pub_key = serialization.load_pem_public_key(
                        pub_pem.encode()
                    )
                except Exception as e:
                    tamper = True
                    notes.append((
                        f"embedded public_key_pem is malformed ({e}).",
                        _HINT_RUN_TAMPER,
                    ))
            elif key_source in ("orphan", "unverifiable_orphan"):
                unresolved = True
                notes.append((
                    f"this run's signing key ({fp[:16]}…) is not in the "
                    "issuer's published key set; the signature cannot be "
                    "checked.",
                    _HINT_UNRESOLVED_KEY,
                ))
            elif fp:
                try:
                    pub_key, _, _ = _resolve_pubkey_from_jwks(fp, key_url)
                except (SystemExit, Exception):
                    pub_key = None
                if pub_key is None:
                    unresolved = True
                    notes.append((
                        f"key fingerprint {fp[:16]}… did not resolve via "
                        "JWKS; the signature cannot be checked.",
                        _HINT_UNRESOLVED_KEY,
                    ))
            else:
                unresolved = True
                notes.append((
                    "no key material (public_key_pem / key_fingerprint) "
                    "accompanies this run's signature.",
                    _HINT_UNRESOLVED_KEY,
                ))
            if pub_key is not None and not tamper:
                try:
                    sig_bytes = _b64.b64decode(signature_b64)
                    pub_key.verify(
                        sig_bytes,
                        results_hash.encode("utf-8"),
                        ecdsa_for(pub_key),
                    )
                    signature_ok = True
                except Exception as e:
                    tamper = True
                    notes.append((
                        f"signature INVALID over results_hash ({e}).",
                        _HINT_RUN_TAMPER,
                    ))
            if signature_ok:
                # The platform's ML-DSA-87 signature over the same hash,
                # required wherever the trusted key set pairs this run's
                # ECDSA key with a companion.
                pq_failure = _run_pq_failure(
                    rci, results_hash, _fingerprint_of_key(pub_key), key_url,
                    pq_trust=pq_trust)
                if pq_failure:
                    signature_ok = False
                    tamper = True
                    notes.append((pq_failure, _HINT_RUN_TAMPER))

        # 2b. A customer DSSE run: its bundle is its signature, verified as
        # the latest run's is, against the auditor-pinned customer key.
        dsse_raw = rci.get("dsse_bundle", "")
        if not isinstance(dsse_raw, str):
            dsse_raw = ""
        predicates: list = []
        dsse_ok = False
        if not tamper and (rci.get("key_source") == "customer_dsse" or dsse_raw):
            dsse_failure = _contributing_dsse_failure(
                rci, dsse_raw, results_hash, key_pin, workspace_pq_pin, predicates)
            if dsse_failure == _KEY_NOT_PINNED:
                unpinned = True
                notes.append((dsse_failure, _HINT_KEY_NOT_PINNED))
            elif dsse_failure:
                tamper = True
                notes.append((dsse_failure, _HINT_RUN_TAMPER))
            else:
                signature_ok = dsse_ok = True

        # 3. Sigstore bundle — canonical trust anchor when present.
        # Binding is against the run entry's bundle_bind_hash (the
        # value the bundle's Subject digest was minted over), NEVER
        # results_hash — those live in different hash domains and are
        # never equal by design. A bundle with no bundle_bind_hash to
        # bind against proves nothing about THIS run entry: report it
        # as unbindable (warning-grade, not tampering) and let the
        # hash + signature path carry the run's verification.
        bundle_unbound = False
        if bundle_json:
            run_bind_hash = rci.get("bundle_bind_hash", "")
            if not isinstance(run_bind_hash, str):
                run_bind_hash = ""
            if not run_bind_hash:
                bundle_unbound = True
                notes.append((
                    "Sigstore bundle present but not bindable to this run "
                    "entry (no content_integrity.bundle_bind_hash); the "
                    "bundle was not evaluated for this run.",
                    _HINT_BUNDLE_UNBOUND,
                ))
            else:
                ok, detail = _verify_run_sigstore_bundle(
                    bundle_json,
                    run_bind_hash,
                    expected_ci_identity,
                    expected_issuer,
                    sigstore_tuf_url,
                    sigstore_trust_config_path,
                    predicates,
                )
                if ok:
                    sigstore_ok = True
                    sigstore_verified_count += 1
                else:
                    tamper = True
                    notes.append((
                        f"Sigstore bundle failed to verify ({detail}).",
                        _HINT_RUN_TAMPER,
                    ))

        # 4. What the entry shows of the run is what the run signed. Its own
        # rows are read out of the statement where there is one.
        run_rows: list | None = None
        if results_canonical is not None:
            try:
                shown_rows = json.loads(results_canonical)
            except (json.JSONDecodeError, RecursionError):
                shown_rows = None
            run_rows = shown_rows if isinstance(shown_rows, list) else []
        for predicate in predicates:
            signed_rows = _signed_rows(predicate)[1]
            difference = _shown_problem(
                predicate, model_id=model_id, pipeline=pipeline_raw,
                results=signed_rows if run_rows is None else run_rows)
            if difference:
                tamper = True
                notes.append((f"what the package shows of this run is not what was signed: "
                              f"{difference}.", _HINT_RUN_TAMPER))
            else:
                run_rows = signed_rows
        own = {str(r.get("assertion_id")) for r in run_rows or [] if isinstance(r, dict)}
        if (hash_bound or predicates) and not set(aids) <= own:
            tamper = True
            notes.append(("the run is said to determine assertion(s) it holds no result for: "
                          + ", ".join(sorted(set(aids) - own)[:10]) + ".", _HINT_RUN_TAMPER))
        # 5. A pinned identity holds for every run, each signed by one of
        # them: a run the server alone vouches for could stand in for one
        # that failed.
        if (expected_ci_identity or key_pin) and not (
                dsse_ok or (sigstore_ok and expected_ci_identity)):
            if not tamper:
                notes.append(("no identity the auditor pinned signed this run.",
                              _HINT_RUN_TAMPER))
            tamper = True
        if not tamper and signed is not None:
            signed.extend((run_id, predicate) for predicate in predicates)

        # Status resolution (worst-first).
        if tamper:
            status = _RUN_STATUS_TAMPER
        elif unpinned:
            status = _RUN_STATUS_UNPINNED
        elif predicates and (dsse_ok or sigstore_ok):
            status = _RUN_STATUS_VERIFIED
        elif not rci and not bundle_json:
            status = _RUN_STATUS_UNSIGNED
            notes.append((
                "this run carries no content_integrity block and no "
                "Sigstore bundle (unsigned legacy run).",
                _HINT_UNRESOLVED_KEY,
            ))
        elif unresolved:
            status = _RUN_STATUS_UNRESOLVED
        elif unverifiable:
            status = _RUN_STATUS_UNVERIFIABLE
        elif (hash_bound and (signature_ok or sigstore_ok)) or (
            sigstore_ok and results_canonical is None
        ):
            status = _RUN_STATUS_VERIFIED
        elif hash_bound and not signature_b64:
            # Hash binds the canonical text but nothing signs the hash.
            status = _RUN_STATUS_UNSIGNED
            notes.append((
                "the run's canonical results match their hash but no "
                "signature or bundle covers the hash.",
                _HINT_UNRESOLVED_KEY,
            ))
        else:
            status = _RUN_STATUS_UNSIGNED
            notes.append((
                "this run carries insufficient material to verify "
                "(no canonical results text and no trust anchor).",
                _HINT_UNRESOLVED_KEY,
            ))
        counts[status] += 1

        if sigstore_ok:
            sigstore_str = "yes"
        elif bundle_unbound:
            sigstore_str = "unbound"
        elif bundle_json:
            sigstore_str = "failed"
        else:
            sigstore_str = "no"
        note_style = ("red" if status in (_RUN_STATUS_TAMPER, _RUN_STATUS_UNPINNED)
                      else "yellow")
        run_line = (
            f"  run {short}  {submitted}  {provider}"
            f"{('/' + sha[:12]) if sha else ''}  "
            f"{len(aids)} assertion(s)  "
            f"{_RUN_STATUS_MARKUP[status]}  sigstore: {sigstore_str}"
        )
        console.print(run_line)
        for message, hint in notes:
            console.print(f"      [{note_style}]{message}[/{note_style}]")
            _remediation_hint(hint)
        display_rows.append({
            "line": run_line,
            "status": status,
            "notes": [(m, h, note_style) for m, h in notes],
        })

    return {
        "total": len(runs),
        "counts": counts,
        "malformed": malformed,
        "display_rows": display_rows,
        "sigstore_verified": sigstore_verified_count,
        "failed": (counts[_RUN_STATUS_TAMPER] > 0 or counts[_RUN_STATUS_UNPINNED] > 0
                   or malformed > 0),
    }


@main.command()
@click.argument("package_file", type=click.Path(exists=True))
@click.option("--key-url", default="", help="JWKS URL for the Mipiti instance (e.g. https://api.mipiti.io/.well-known/jwks)")
@click.option(
    "--sigstore-tuf-url",
    default=None,
    help=(
        "Custom Sigstore TUF root URL — fetches trust metadata from this URL "
        "instead of the public Sigstore production at audit time. ONLINE: the "
        "audit reaches out to the URL on every invocation. For fully offline "
        "/ air-gapped verification, use --sigstore-trust-config with a "
        "pre-downloaded ClientTrustConfig JSON file. Mutually exclusive with "
        "--sigstore-trust-config (if both are supplied, --sigstore-trust-config "
        "wins). If your sigstore-python build doesn't expose the trust-config "
        "API, this flag fails loudly rather than silently falling back to "
        "public Sigstore."
    ),
)
@click.option(
    "--sigstore-trust-config",
    "sigstore_trust_config_path",
    default=None,
    type=click.Path(exists=True, dir_okay=False),
    help=(
        "Path to a pre-downloaded Sigstore ClientTrustConfig JSON file. Use "
        "this for fully offline / air-gapped verification — no outbound "
        "request to any Sigstore TUF host at audit time. Obtain the file "
        "out-of-band (e.g., snapshot the public TUF state into a file via the "
        "sigstore CLI), commit it to the audit-running repository, and pin it "
        "with this flag."
    ),
)
@click.option(
    "--expected-model-id",
    "expected_model_id",
    default=None,
    help=(
        "Pin the expected Mipiti model ID on the bundle's in-toto DSSE "
        "predicate. Defends against cross-model substitution: a real, "
        "cryptographically-valid audit package for a different model cannot "
        "be passed off as the auditor's intended model. The model ID is "
        "extracted from the bundle's signed predicate, not from the "
        "package's outer metadata (which is unsigned)."
    ),
)
@click.option(
    "--expected-commit-sha",
    "expected_commit_sha",
    default=None,
    help=(
        "Pin the expected source-code commit SHA on the bundle's in-toto "
        "DSSE predicate's pipeline.commit_sha. Defends against replay: a "
        "real, cryptographically-valid audit package from an older "
        "verification run (different commit) cannot be passed off as an "
        "audit of the release the auditor is certifying. The commit SHA "
        "lives in the bundle's signed predicate, so attackers cannot forge "
        "it without the customer's CI OIDC."
    ),
)
@click.option(
    "--expected-source-digest",
    "expected_source_digest",
    default=None,
    help=(
        "Pin the expected VCS-neutral source_digest (content hash of the "
        "verified files) on the bundle's signed predicate pipeline.source_digest. "
        "Like --expected-commit-sha but source-control-neutral and content-based: "
        "it pins the exact verified code rather than a revision label, so it works "
        "for any VCS and is invariant to rebases/branches. The digest lives in the "
        "signed predicate, so it cannot be forged without the customer's CI OIDC."
    ),
)
@click.option(
    "--expected-ci-identity",
    "expected_ci_identity",
    default=None,
    envvar="MIPITI_VERIFY_CI_IDENTITY",
    help=(
        "Pin the expected Fulcio Subject Alternative Name on every embedded "
        "Sigstore bundle in the audit package. Defends against the 'compromised "
        "Mipiti' scenario: a fabricated report containing a Sigstore bundle bound "
        "to an attacker-controlled Fulcio identity will fail verification because "
        "its SAN will not match the customer's known CI identity. "
        "Format: "
        "'https://<provider-host>/<org>/<repo>/.github/workflows/<file>.yml@<git-ref>' "
        "for GitHub Actions; analogous for GitLab CI. Worked example: "
        "'https://github.com/Customer/repo/.github/workflows/verify.yml@refs/heads/main'. "
        "Sourcing: the right value comes from the auditor's OUT-OF-BAND "
        "knowledge of the customer's release process (their security policy / "
        "release docs state which workflow signs official artefacts). Do NOT "
        "copy the SAN the bundle itself claims — pinning to a value the bundle "
        "self-attests provides no compromised-platform defense. "
        "Reads MIPITI_VERIFY_CI_IDENTITY env var when omitted — convenient for "
        "audit-running CI workflows that pin to a different generator workflow. "
        "See --ci-identity-from-env for auto-derivation in single-workflow setups."
    ),
)
@click.option(
    "--ci-identity-from-env",
    "ci_identity_from_env",
    is_flag=True,
    default=False,
    help=(
        "Auto-derive --expected-ci-identity from CI env vars when running in a "
        "known CI provider (GitHub Actions, GitLab CI). Use when the workflow "
        "running 'mipiti-verify audit' IS the same workflow that produced the "
        "report being audited (single-workflow defense check). For audit "
        "running in a different workflow than generation, set MIPITI_VERIFY_CI_IDENTITY "
        "explicitly to the generator workflow's SAN instead. Reusable workflow "
        "caveat: GITHUB_WORKFLOW_REF refers to the *caller's* workflow, while "
        "Fulcio binds the SAN to the workflow that actually executed — when "
        "auditing inside a reusable workflow stack, pin --expected-ci-identity "
        "explicitly to the SAN Fulcio actually issued for."
    ),
)
@click.option(
    "--expected-issuer",
    "expected_issuer",
    default=None,
    help=(
        "Pin the expected OIDC issuer on every embedded Sigstore bundle. "
        "Optional for github.com / gitlab.com SANs — derived from the "
        "auditor-pinned SAN prefix. Required for self-hosted issuers "
        "(GitHub Enterprise Server, self-managed GitLab) where the SAN "
        "prefix doesn't unambiguously identify the issuer. The issuer "
        "is NOT read from the bundle's own cert claim — that would let "
        "a forged bundle declare any issuer it likes. Examples: "
        "'https://token.actions.githubusercontent.com' for GitHub Actions, "
        "'https://gitlab.com' for GitLab.com, "
        "'https://gitlab.example.com' for self-managed GitLab."
    ),
)
@click.option(
    "--expected-workspace-key",
    "expected_workspace_key_fingerprint",
    default=None,
    help=(
        "Pin the workspace's registered ECDSA public key by its fingerprint: "
        "what --expected-customer-key pins by its file, and either is "
        "enough. Every run in the package must then be signed by that key "
        "(or by the --expected-ci-identity also pinned), so a report "
        "fabricated with another key, or with none, fails. "
        "The fingerprint is the SHA-256 hex of the DER SubjectPublicKeyInfo "
        "encoding of the workspace's registered public key (visible in the "
        "workspace settings UI)."
    ),
)
@click.option(
    "--expected-customer-key",
    "expected_customer_key_path",
    default=None,
    type=click.Path(exists=True, dir_okay=False),
    help=(
        "Path to the customer's PEM ECDSA P-256 public key, pinned "
        "out-of-band, for verifying runs signed with the customer's own key "
        "(--customer-key or --workspace-signing-key; key_source = "
        "customer_dsse). The verifier "
        "reconstructs the DSSE PAE from the embedded payload, checks "
        "the signature, and requires the SHA-256 fingerprint of this "
        "pinned key's DER SubjectPublicKeyInfo to equal the key that "
        "actually signed the bundle — the vendor-independence gate. A "
        "swapped or vendor-substituted key fails here. This or "
        "--expected-workspace-key is required when "
        "the package carries a customer_dsse envelope: without the pin "
        "the bundle's embedded PEM cannot be trusted and the audit "
        "fails closed."
    ),
)
@click.option(
    "--expected-workspace-pq-key",
    "expected_workspace_pq_fingerprint",
    default=None,
    help=(
        "Pin the fingerprint of the workspace's ML-DSA-87 companion (hex "
        "SHA-256 of the raw public key, shown in the workspace settings). "
        "Every run in the package must then carry a verifying ML-DSA-87 "
        "signature by this key over the run's results hash (over the PAE "
        "for a run signed with the customer's own key), whatever else signed it, keyless "
        "(Sigstore) runs included: a run without one fails. The signature "
        "is what ties a run to the pinned workspace; the package's own "
        "workspace fields are never read for it. Pin it for runs made after "
        "the companion was registered."
    ),
)
@click.option(
    "--platform-pubkey",
    "platform_pubkey_path",
    default=None,
    type=click.Path(exists=True, dir_okay=False),
    help=(
        "Path to a PEM-encoded platform ECDSA public key. Used to verify "
        "the envelope-level bundle_bind_signature (the platform's signature "
        "over each row's bundle-bind hash) when the envelope itself does "
        "not embed a public key — the case for rows whose key_source is "
        "Sigstore, where the embedded `public_key_pem` is intentionally "
        "empty because the row's trust anchor is the Sigstore bundle, not "
        "an envelope-resident PEM. PDF audits resolve this key automatically "
        "from the document signature; raw JSON audit archives need this "
        "flag (or an air-gap-friendly equivalent) for offline verification "
        "of bundle-bind. Mutually compatible with --rekor-anchor and "
        "--rekor-entry-snapshot-dir; explicit pin wins over both."
    ),
)
@click.option(
    "--platform-pq-pubkey",
    "platform_pq_pubkey_path",
    default=None,
    type=click.Path(exists=True, dir_okay=False),
    help=(
        "Path to the platform's ML-DSA-87 public key (PEM, raw, or base64 as "
        "the JWKS publishes it), held by the auditor: the post-quantum "
        "companion of the --platform-pubkey key. Every signature by that key "
        "is then required to carry an ML-DSA-87 signature by this one, with "
        "no JWKS or anchor consulted. Wins over the anchors and the JWKS."
    ),
)
@click.option(
    "--require-post-quantum/--allow-classical",
    default=True,
    show_default=True,
    envvar=REQUIRE_PQ_ENVVAR,
    expose_value=False,
    callback=lambda _ctx, _param, value: _set_require_post_quantum(value),
    help=(
        "By default every signature must carry a verifying ML-DSA-87 "
        "signature under a key the auditor's key set holds or pairs with the "
        "ECDSA key (the platform's key set, --platform-pq-pubkey, or "
        "--expected-workspace-pq-key for a workspace's runs), so an artifact "
        "signed before the platform held a post-quantum key is refused, and so "
        "is one whose ML-DSA-87 key only the artifact itself names: each is "
        "protected by ECDSA alone, which a break of ECDSA could forge. "
        "--allow-classical accepts such an artifact on its ECDSA signature "
        f"(also {REQUIRE_PQ_ENVVAR}=0)."
    ),
)
@click.option(
    "--rekor-anchor",
    "rekor_anchor_url",
    default=None,
    help=(
        "URL to a Sigstore-signed anchor bundle binding the platform's "
        "signing key to a known Mipiti CI workflow identity. When supplied, "
        "the verifier resolves the public key from the anchor manifest "
        "(after validating Fulcio cert chain + Rekor inclusion proof + DSSE "
        "signature against the public Sigstore trust root) instead of "
        "fetching it from the platform's JWKS endpoint. Defends against "
        "vendor-survivability: a 2026 report can still be verified in 2030 "
        "even if the originating Mipiti instance is offline. Requires "
        "--expected-anchor-identity (the canonical Mipiti workflow SAN, "
        "out-of-band-pinned by the auditor)."
    ),
)
@click.option(
    "--expected-anchor-identity",
    "expected_anchor_identity",
    default=None,
    help=(
        "Pin the SAN of the Sigstore-Fulcio identity that signed the "
        "anchor bundle. Required with --rekor-anchor. Example for SaaS: "
        "'https://github.com/Mipiti/mipiti/.github/workflows/anchor-signing-key.yml@refs/heads/main'. "
        "On-prem operators pin their own anchoring workflow's SAN. "
        "Without this pin the anchor is meaningless — any validly-signed "
        "Sigstore bundle would be accepted regardless of who signed it."
    ),
)
@click.option(
    "--expected-anchor-issuer",
    "expected_anchor_issuer",
    default=None,
    help=(
        "Pin the OIDC issuer of the anchor bundle's signing identity. "
        "Optional for github.com / gitlab.com SANs (derived from the SAN "
        "prefix, same as --expected-issuer). Required for self-hosted "
        "issuers where the SAN prefix doesn't unambiguously identify the "
        "issuer. Example: 'https://token.actions.githubusercontent.com'."
    ),
)
@click.option(
    "--rekor-entry-snapshot",
    "rekor_entry_snapshot_dir",
    default=None,
    type=click.Path(exists=True, file_okay=False, dir_okay=True),
    help=(
        "Directory of pre-saved Sigstore anchor bundles (`*.sigstore` "
        "files) — fully offline / air-gapped resolution path. The auditor "
        "captures matching anchor bundles at report-receipt time (e.g., "
        "via the sigstore CLI or by snapshotting from any public mirror) "
        "and passes the directory at audit time. Combined with "
        "`--sigstore-trust-config <tuf.json>`, the entire verification "
        "chain is offline-replayable indefinitely with no live Mipiti or "
        "Rekor access required. Requires --expected-anchor-identity for "
        "the SAN pin. Mutually exclusive with --rekor-anchor."
    ),
)
@click.option(
    "--require-verification",
    "require_verification",
    is_flag=True,
    default=False,
    help=(
        "Fail the audit if the report contains no CI verification evidence "
        "(model-only export). Default behaviour is to accept a valid model-only "
        "report with a clear MODEL ONLY verdict and exit 0, since some auditor "
        "workflows legitimately review the threat model itself before any code "
        "exists. Use this flag in CI gates that must reject pre-verification "
        "reports as not-yet-shippable."
    ),
)
@click.option(
    "--allow-orphan-results",
    "allow_orphan_results",
    is_flag=True,
    default=False,
    help=(
        "Override the fail-closed default for packages containing results "
        "whose assertion_id doesn't appear in either the controls or "
        "assumptions blocks. By default this is FAILED (the package is "
        "internally inconsistent: the cryptographic chain may be intact "
        "but at least one verdict floats free of any controlled or "
        "assumed property, so the audit cannot be trusted holistically). "
        "Use this flag when an auditor has manually reviewed the orphan "
        "list and determined the inconsistency is benign (e.g., a known "
        "data-migration race during the run). Same fail-closed default "
        "pattern as Sigstore bundle missing / signature INVALID."
    ),
)
@click.option(
    "--no-recheck",
    "no_recheck",
    is_flag=True,
    default=False,
    help=(
        "Do not run Apalache or tlapm on the certificates and proofs an "
        "analysis decision carries. Each is still checked to be bound to "
        "its own texts; it is reported NOT RE-CHECKED."
    ),
)
@click.option(
    "--require-recheck",
    "require_recheck",
    is_flag=True,
    default=False,
    help=(
        "Fail the audit when a decision that credits with no judge (an "
        "analysis decision that covers its objective, or an objective "
        "satisfied by design) rests on a certificate or proof this run did "
        "not re-check, or one the package does not carry. Without it such "
        "a decision is listed as a caveat. Re-checking needs the pinned "
        "Apalache (APALACHE_JAR, or apalache-mc on PATH, and java) and "
        "tlapm (TLAPM, or tlapm on PATH)."
    ),
)
@click.option(
    "--recheck-timeout",
    "recheck_timeout",
    default=600,
    type=int,
    show_default=True,
    help="Seconds allowed for each Apalache check and each tlapm run.",
)
@click.option(
    "--tools",
    "tools_mode",
    type=click.Choice(["local", "image", "auto"]),
    default="local",
    show_default=True,
    help=(
        "Where the checkers run: the pinned Apalache and tlapm installed "
        "here (local), the pinned tools image through Docker (image), or "
        "the installed tools where both are and the image otherwise (auto)."
    ),
)
@click.option(
    "--full",
    "full_output",
    is_flag=True,
    default=False,
    help=(
        "Print the exhaustive evidence listing in verification order: "
        "per-assertion result detail, the full composition/coverage "
        "enumeration with per-CO contributing controls, the "
        "inheritance-binding rows, and the producer's provenance-health "
        "panel. Without this flag the audit prints a verdict-first "
        "summary that shows counts and auto-expands detail only for "
        "elements that fail or degrade. Exit codes are identical in "
        "both modes; scripted consumers should gate on the exit code."
    ),
)
def audit(
    package_file: str,
    key_url: str,
    sigstore_tuf_url: str | None,
    sigstore_trust_config_path: str | None,
    expected_model_id: str | None,
    expected_commit_sha: str | None,
    expected_source_digest: str | None,
    expected_ci_identity: str | None,
    ci_identity_from_env: bool,
    expected_issuer: str | None,
    expected_workspace_key_fingerprint: str | None,
    expected_customer_key_path: str | None,
    platform_pubkey_path: str | None,
    platform_pq_pubkey_path: str | None,
    rekor_anchor_url: str | None,
    expected_anchor_identity: str | None,
    expected_anchor_issuer: str | None,
    rekor_entry_snapshot_dir: str | None,
    require_verification: bool,
    allow_orphan_results: bool,
    no_recheck: bool,
    require_recheck: bool,
    recheck_timeout: int,
    tools_mode: str,
    full_output: bool,
    expected_workspace_pq_fingerprint: str | None = None,
) -> None:
    """Verify an audit package, signed HTML report, or signed PDF report.

    For HTML reports: verifies the ECDSA document signature embedded as a
    trailing HTML comment, proving the report has not been modified since
    the platform generated it.

    For PDF reports: verifies the byte-range ECDSA signature appended after
    the PDF's %%EOF (the same fingerprint-keyed JWKS trust anchor as the
    HTML scheme — `mipiti-verify audit report.pdf`). PDF readers tolerate
    the trailing signature block; the rendered document is unchanged.

    For JSON audit packages: cryptographically verifies the Sigstore bundle
    (signature chain → Fulcio root; Rekor Merkle inclusion proof; SCT), the
    platform's ECDSA content-integrity signature, and lists all assertion
    results with reasoning. Verification is fully offline once the Sigstore
    trust root has been cached on the verifying host; use --sigstore-tuf-url
    to point at a pinned trust root for air-gapped review.

    Identity pinning (defense against compromised-platform forgery): pin the
    customer's expected upstream identity via --expected-ci-identity or
    --ci-identity-from-env (Sigstore submissions) and/or --expected-workspace-key
    or --expected-customer-key (runs signed with the customer's own key). With
    a pin, every run in the package, the latest and each contributing one,
    must be signed by an identity you pinned: a fabricated report bound to a
    different identity than the customer's CI fails verification regardless
    of how clean the platform's outer signature appears. The OIDC issuer is
    derived from the auditor-pinned SAN's prefix (github.com → GitHub Actions,
    gitlab.com → GitLab); self-hosted issuers require explicit
    --expected-issuer. Key pinning recomputes the fingerprint from the public
    key actually used for verification, so a forged package cannot pass the
    pin by attaching an attacker-held key while claiming the customer's
    fingerprint.

    What is shown is what was signed: the model, the pipeline and every
    result the package shows of a signed run are compared with the run's own
    signed statement, and a difference fails the audit. A certificate names a
    repository only where the CI service that vouched for it hosts that
    repository.

    Vendor-survivability (defense against loss-of-platform): pass
    --rekor-anchor and --expected-anchor-identity to resolve the
    platform's signing key independently of JWKS reachability. The
    verifier fetches the anchor bundle (a Sigstore-signed manifest
    binding the platform's public key to a known Mipiti CI identity,
    recorded in the public Rekor transparency log), validates it
    against the public Sigstore trust root, confirms the SAN matches
    the auditor's pin, and recovers the public key from the manifest.
    Useful when the originating Mipiti instance is offline / wound
    down — the chain remains verifiable for as long as Rekor remains
    publicly replicated.

    Air-gapped review: pass --rekor-entry-snapshot DIR pointing at a
    directory of pre-saved Sigstore anchor bundles (`*.sigstore`
    files) captured at report-receipt time. Combined with
    --sigstore-trust-config (a snapshotted TUF root), the entire
    verification chain is offline-replayable indefinitely with no
    live Mipiti or Rekor access required. Mutually exclusive with
    --rekor-anchor (URL-based one-shot vs directory-based search).

    Group decisions: a package that states how each mitigation group was
    decided lists each decision's source (a judge, the behavioural
    analysis, a model check) and re-checks what an analysis decision rests
    on: each certificate with Apalache, each proof with tlapm, from the
    texts the package carries. A certificate or proof that does not hold
    up fails the audit; one that could not be re-checked here is a caveat,
    or a failure under --require-recheck.

    Evidence strength and declared controls: each clause's stated strength
    is recomputed from the evidence the package carries for it, and each
    declared control's record (its declaration and the cross-check's
    findings) is re-checked against itself and the status its control was
    served. A record that disagrees fails the audit.
    """
    render = _AuditRender(full=full_output)
    try:
        _audit_impl(
            package_file=package_file,
            key_url=key_url,
            sigstore_tuf_url=sigstore_tuf_url,
            sigstore_trust_config_path=sigstore_trust_config_path,
            expected_model_id=expected_model_id,
            expected_commit_sha=expected_commit_sha,
            expected_source_digest=expected_source_digest,
            expected_ci_identity=expected_ci_identity,
            ci_identity_from_env=ci_identity_from_env,
            expected_issuer=expected_issuer,
            expected_workspace_key_fingerprint=expected_workspace_key_fingerprint,
            expected_customer_key_path=expected_customer_key_path,
            platform_pubkey_path=platform_pubkey_path,
            platform_pq_pubkey_path=platform_pq_pubkey_path,
            rekor_anchor_url=rekor_anchor_url,
            expected_anchor_identity=expected_anchor_identity,
            expected_anchor_issuer=expected_anchor_issuer,
            rekor_entry_snapshot_dir=rekor_entry_snapshot_dir,
            require_verification=require_verification,
            allow_orphan_results=allow_orphan_results,
            recheck=not no_recheck,
            require_recheck=require_recheck,
            recheck_timeout=recheck_timeout,
            tools_mode=tools_mode,
            render=render,
            expected_workspace_pq_fingerprint=expected_workspace_pq_fingerprint,
        )
    finally:
        # Any abort path (usage error, hard verification failure, an
        # unexpected exception) while a summary capture is open must
        # still surface every captured byte — failure evidence is never
        # lost to the capture buffer.
        render.abort_flush()


def _audit_impl(
    *,
    package_file: str,
    key_url: str,
    sigstore_tuf_url: str | None,
    sigstore_trust_config_path: str | None,
    expected_model_id: str | None,
    expected_commit_sha: str | None,
    expected_source_digest: str | None,
    expected_ci_identity: str | None,
    ci_identity_from_env: bool,
    expected_issuer: str | None,
    expected_workspace_key_fingerprint: str | None,
    expected_customer_key_path: str | None,
    platform_pubkey_path: str | None,
    rekor_anchor_url: str | None,
    expected_anchor_identity: str | None,
    expected_anchor_issuer: str | None,
    rekor_entry_snapshot_dir: str | None,
    require_verification: bool,
    allow_orphan_results: bool,
    render: _AuditRender,
    recheck: bool = True,
    require_recheck: bool = False,
    recheck_timeout: int = 600,
    tools_mode: str = "local",
    platform_pq_pubkey_path: str | None = None,
    expected_workspace_pq_fingerprint: str | None = None,
) -> None:
    """Audit-command implementation. See ``audit`` for the contract;
    ``render`` selects between the summary and full output modes."""
    # The key sets read are this audit's alone.
    _JWKS_DOCS.clear()
    _ANCHOR_MANIFESTS.clear()
    key_pin = _pinned_key_fingerprint(
        expected_customer_key_path, expected_workspace_key_fingerprint)
    # Resolve --ci-identity-from-env to an explicit SAN. Precedence:
    # explicit flag (or MIPITI_VERIFY_CI_IDENTITY env var) > auto-derive
    # flag > none. When both are set we surface a notice on divergence
    # so the auditor knows which value actually took effect.
    if ci_identity_from_env:
        derived = _derive_ci_identity_from_env()
        if not expected_ci_identity:
            if derived:
                expected_ci_identity = derived
                console.print(
                    f"[dim]--ci-identity-from-env: auto-derived {derived!r} from CI env[/dim]"
                )
            else:
                console.print(
                    "[red]Error:[/red] --ci-identity-from-env set but no recognized CI "
                    "env vars present (GITHUB_WORKFLOW_REF, CI_PROJECT_URL, …). Either "
                    "run inside GitHub Actions / GitLab CI, or pin --expected-ci-identity "
                    "explicitly."
                )
                raise SystemExit(2)
        elif derived and derived != expected_ci_identity:
            console.print(
                f"[yellow]Note: --ci-identity-from-env would auto-derive "
                f"{derived!r}, but explicit --expected-ci-identity / "
                f"MIPITI_VERIFY_CI_IDENTITY={expected_ci_identity!r} takes "
                f"precedence.[/yellow]"
            )

    # Validation: --expected-issuer alone is meaningless. policy.Identity
    # requires both identity (SAN) and issuer; without a SAN to bind to,
    # the issuer would be silently dropped (UnsafeNoOp chosen instead).
    # Treat as a usage error so auditors don't believe they're getting
    # issuer enforcement when they aren't.
    if expected_issuer and not expected_ci_identity:
        console.print(
            "[red]Error:[/red] --expected-issuer requires --expected-ci-identity "
            "(or --ci-identity-from-env / MIPITI_VERIFY_CI_IDENTITY). "
            "Pinning the issuer alone provides no SAN check; the issuer "
            "is silently unused without a SAN to bind to."
        )
        raise SystemExit(2)

    # Validation: --expected-model-id / --expected-commit-sha without
    # --expected-ci-identity is a usage error. The predicate fields
    # are signed by Fulcio, but Fulcio signs whatever predicate the
    # OIDC-token-holder supplies — an attacker minting a bundle under
    # their *own* CI's OIDC can craft any predicate values matching
    # the auditor's pins. Without a SAN pin constraining whose OIDC
    # was used, predicate pins do not provide compromised-platform
    # defense. The flag's documented purpose is compromised-platform
    # defense, so accepting this configuration silently would let
    # misconfiguration ship to production. Same precedent as
    # --expected-issuer alone (which has zero effect): fail closed.
    # --expected-customer-key or --expected-workspace-key satisfies the same
    # constraint for a run signed that way: the predicate is signed by the
    # customer's own key, and the fingerprint pin binds verification to
    # that exact key. Predicate pins are therefore meaningful (an
    # attacker cannot mint a predicate the customer's key didn't sign),
    # so this is the customer-DSSE analogue of a SAN pin.
    if (
        (expected_model_id or expected_commit_sha or expected_source_digest)
        and not expected_ci_identity
        and not key_pin
    ):
        console.print(
            "[red]Error:[/red] --expected-model-id / --expected-commit-sha "
            "require --expected-ci-identity (or --ci-identity-from-env / "
            "MIPITI_VERIFY_CI_IDENTITY), or --expected-customer-key / "
            "--expected-workspace-key for a run signed with the customer's "
            "own key. Without a pin constraining "
            "whose key produced the attestation, an attacker can craft any "
            "predicate values matching your pins — the predicate pins offer "
            "no compromised-platform defense on their own."
        )
        raise SystemExit(2)

    # Validation: --expected-anchor-identity / --expected-anchor-issuer
    # are meaningful only with --rekor-anchor or --rekor-entry-snapshot.
    # Without either, we'd be silently accepting (or refusing) pins the
    # auditor explicitly configured — clean usage error instead.
    if (expected_anchor_identity or expected_anchor_issuer) and not (
        rekor_anchor_url or rekor_entry_snapshot_dir
    ):
        console.print(
            "[red]Error:[/red] --expected-anchor-identity / "
            "--expected-anchor-issuer require --rekor-anchor or "
            "--rekor-entry-snapshot. Without an anchor URL or local "
            "snapshot directory to validate, these pins have nothing to "
            "apply to."
        )
        raise SystemExit(2)

    if rekor_anchor_url and rekor_entry_snapshot_dir:
        console.print(
            "[red]Error:[/red] --rekor-anchor and --rekor-entry-snapshot "
            "are mutually exclusive. The first fetches a single bundle "
            "from a URL; the second resolves from a local directory of "
            "pre-saved bundles."
        )
        raise SystemExit(2)

    # Resolve the anchor up-front for the URL path. The recovered
    # (pubkey, kid) tuple is threaded into _audit_html_report /
    # _audit_pdf_report so they bypass JWKS entirely. Anchor
    # resolution itself fails-closed on a missing SAN pin (per
    # `_resolve_pubkey_from_anchor`).
    anchor_pre_resolved = None
    if rekor_anchor_url:
        console.print("\n[bold]Resolving signing key via Rekor anchor (URL)[/bold]")
        console.print("=" * 40)
        pub_key, anchor_kid, _ = _resolve_pubkey_from_anchor(
            anchor_url=rekor_anchor_url,
            expected_san=expected_anchor_identity or "",
            expected_issuer=expected_anchor_issuer,
            sigstore_tuf_url=sigstore_tuf_url,
            sigstore_trust_config_path=sigstore_trust_config_path,
        )
        anchor_pre_resolved = (pub_key, anchor_kid)

    # The snapshot path resolves LAZILY because it needs the report's
    # fingerprint to pick the matching bundle from the directory.
    # Build a closure the audit functions call once they extract the
    # fingerprint from the artifact.
    snapshot_resolver = None
    if rekor_entry_snapshot_dir:
        console.print(
            "\n[bold]Snapshot mode: resolving via local Sigstore bundles[/bold]"
        )
        console.print("=" * 40)

        def _make_snapshot_resolver(dir_, san, issuer, tuf_url, tc_path):
            def _resolve(target_kid: str):
                return _resolve_pubkey_from_rekor_snapshot(
                    snapshot_dir=dir_,
                    expected_san=san,
                    expected_issuer=issuer,
                    target_kid=target_kid,
                    sigstore_tuf_url=tuf_url,
                    sigstore_trust_config_path=tc_path,
                )
            return _resolve

        snapshot_resolver = _make_snapshot_resolver(
            rekor_entry_snapshot_dir,
            expected_anchor_identity or "",
            expected_anchor_issuer,
            sigstore_tuf_url,
            sigstore_trust_config_path,
        )

    # Load the explicitly-pinned platform public key, if supplied.
    # Used for envelope-level bundle_bind_signature checks on rows whose
    # `public_key_pem` is empty (the Sigstore key-source case). The
    # PDF outer-signature path can resolve this key automatically; raw
    # JSON audit archives (no PDF wrapper) need this flag.
    explicit_platform_pubkey = None
    if platform_pubkey_path:
        from cryptography.hazmat.primitives import serialization as _pp_ser
        try:
            with open(platform_pubkey_path, "rb") as _pp_f:
                explicit_platform_pubkey = _pp_ser.load_pem_public_key(
                    _pp_f.read()
                )
        except Exception as _pp_err:
            console.print(
                f"[red]Error:[/red] --platform-pubkey at "
                f"{platform_pubkey_path!r} is not a valid PEM-encoded "
                f"public key: {_pp_err}"
            )
            raise SystemExit(2)

    # The post-quantum half of the key set the auditor trusts: an ML-DSA-87
    # key they hold (--platform-pq-pubkey, the companion of the
    # --platform-pubkey they hold beside it), else the anchors when anchors
    # resolve the ECDSA key, else the JWKS the ECDSA keys come from (read
    # where each check runs, from the document already fetched).
    pq_trust = None
    if platform_pq_pubkey_path:
        from .post_quantum import TrustedKeys
        try:
            pq_raw = _read_pq_public_key(platform_pq_pubkey_path)
        except ValueError as _pq_err:
            console.print(f"[red]Error:[/red] --platform-pq-pubkey: {_pq_err}")
            raise SystemExit(2)
        pq_trust = TrustedKeys.pinned(
            pq_raw,
            _fingerprint_of_key(explicit_platform_pubkey)
            if explicit_platform_pubkey is not None else "",
            "--platform-pq-pubkey")
    elif rekor_anchor_url or rekor_entry_snapshot_dir:
        def pq_trust(ecdsa_kid: str):
            return _pq_trust_from_anchors(
                ecdsa_kid, snapshot_dir=rekor_entry_snapshot_dir,
                anchor_url=rekor_anchor_url,
                expected_san=expected_anchor_identity or "",
                expected_issuer=expected_anchor_issuer,
                sigstore_tuf_url=sigstore_tuf_url,
                sigstore_trust_config_path=sigstore_trust_config_path)

    # The workspace's post-quantum companion, pinned out-of-band from the
    # customer (--expected-workspace-pq-key) is required of EVERY run row of
    # the package, whatever signed it (_workspace_pq_pin_failure): a row the
    # companion did not sign over the row's own results hash fails. What
    # binds a row to the pinned workspace is that signature itself, never
    # the package's unsigned workspace metadata: a row the companion signed
    # is the workspace's, and any other row fails the pin.

    import hashlib
    import base64

    # Bound the input size before reading. Real audit packages are a
    # few MB at most (DSSE bundle + assertion results); 64 MB is
    # generous headroom. Without a cap, a maliciously large file
    # (gigabytes) could OOM the auditor's CI runner — Click's
    # `type=click.Path(exists=True)` only validates that the file
    # exists, not its size.
    _MAX_PACKAGE_SIZE = 64 * 1024 * 1024
    try:
        package_size = os.path.getsize(package_file)
    except OSError as e:
        console.print(f"[red]Error:[/red] cannot stat {package_file!r}: {e}")
        raise SystemExit(1)
    if package_size > _MAX_PACKAGE_SIZE:
        console.print(
            f"[red]Error:[/red] audit package is too large "
            f"({package_size:,} bytes > {_MAX_PACKAGE_SIZE:,} byte limit). "
            "Real audit packages are a few MB at most; refusing to load a "
            "gigabyte-sized file to avoid memory exhaustion."
        )
        raise SystemExit(1)

    # PDFs are binary; sniff the magic before attempting a UTF-8 read.
    # The signed-PDF scheme appends a byte-range signature after %%EOF
    # which the verifier resolves the same way as the HTML scheme:
    # JWKS-keyed public-key lookup by fingerprint, ECDSA-P256 verify.
    # When the PDF additionally carries an audit envelope (Sigstore
    # bundles, customer-signed statements, content_integrity payload),
    # we ALSO dispatch through the JSON audit code path so identity-
    # pinning flags work end-to-end.
    # Tracks the platform pubkey resolved by the PDF outer-signature
    # path. When the PDF also carries an audit envelope, the bundle-bind
    # signature on sigstore-keyed rows is signed by the same platform
    # key — reusing what was already verified avoids re-resolving it
    # from JWKS (or losing it entirely for sigstore rows whose envelope
    # `public_key_pem` is empty by design). Stays None on non-PDF
    # inputs and on PDFs without an embedded envelope.
    pdf_resolved_pubkey = None
    pdf_resolved_fingerprint: str | None = None

    with open(package_file, "rb") as f:
        head = f.read(8)
    if head.startswith(b"%PDF-"):
        with open(package_file, "rb") as f:
            pdf_bytes = f.read()
        pdf_resolved_pubkey, pdf_resolved_fingerprint = _audit_pdf_report(
            pdf_bytes, key_url,
            pre_resolved=anchor_pre_resolved,
            snapshot_resolver=snapshot_resolver,
            pq_trust=pq_trust,
        )

        envelope = _extract_pdf_audit_envelope(pdf_bytes)
        pinning_requested = bool(
            expected_ci_identity
            or key_pin
            or expected_workspace_pq_fingerprint
            or expected_model_id
            or expected_commit_sha
            or expected_source_digest
        )
        # Detect "model only" reports — exports of a threat model where the
        # owner has not run mipiti-verify in CI yet. Two shapes reach the
        # auditor:
        #   1. Legacy / pre-envelope export: no _PDF_AUDIT_START marker at
        #      all → envelope is None.
        #   2. Modern export with explicit empty envelope: scope == "model_only"
        #      with no provenance / content_integrity blocks.
        # Both are valid PDFs (document signature passes) but neither carries
        # any evidence that the controls have been verified against code.
        # The auditor must be told that explicitly — otherwise "Report
        # integrity verified" reads as "the model has been verified", which
        # is the bug this branch fixes.
        is_model_only = (
            envelope is None
            or (isinstance(envelope, dict) and envelope.get("scope") == "model_only")
        )
        if is_model_only:
            if pinning_requested:
                console.print(
                    "[red]Error:[/red] identity-pinning flags "
                    "(--expected-ci-identity / --expected-customer-key / "
                    "--expected-workspace-key / --expected-workspace-pq-key / "
                    "--expected-model-id / --expected-commit-sha) require an "
                    "audit envelope with CI verification evidence. This PDF "
                    "is a model-only export (no CI runs yet) so pinning "
                    "would silently provide no defense. Either run "
                    "mipiti-verify in CI for this model and re-export, or "
                    "drop the pin flags if a model-only audit is acceptable."
                )
                raise SystemExit(2)
            console.print()
            console.print("[bold]Audit Scope[/bold]")
            console.print("=" * 40)
            console.print("  Audit envelope:    [yellow]NOT PRESENT[/yellow]" if envelope is None
                          else "  Audit envelope:    [yellow]MODEL ONLY[/yellow]")
            console.print("  PDF authenticity:  [green]VERIFIED[/green]   (the document was generated by Mipiti)")
            console.print("  CI verification:   [yellow]NONE[/yellow]       (no upstream evidence in this PDF)")
            if envelope is not None:
                reason = envelope.get("reason", "") if isinstance(envelope, dict) else ""
                if reason:
                    console.print(f"  Reason:            {reason}")
            console.print()
            console.print("[bold yellow]Verdict: MODEL ONLY[/bold yellow]")
            console.print(
                "  This report describes a threat model and planned controls. "
                "No control has\n"
                "  been verified against code in CI. The model owner must run "
                "mipiti-verify in\n"
                "  their CI pipeline and re-export the report to produce a "
                "fully-audited artefact."
            )
            console.print()
            if require_verification:
                console.print(
                    "[red]Failing per --require-verification:[/red] this CI gate "
                    "rejects model-only\nreports."
                )
                raise SystemExit(3)
            return
        # Envelope present with verification evidence — re-encode as JSON
        # and fall through to the JSON-audit code path. Setting `content`
        # to the JSON string naturally avoids the HTML branch (no
        # <!DOCTYPE / <html prefix) so we land at `pkg = json.loads(content)`
        # below.
        import json as _j
        content = _j.dumps(envelope)
        # Skip past the legacy file-read step; the rest of audit()
        # continues operating on `content`.
        # (No return here — fall through to JSON dispatch.)
    else:
        # Force UTF-8 — HTML reports and JSON audit packages are UTF-8
        # by construction; relying on the platform default (cp1252 on
        # Windows) crashes on any non-ASCII byte (e.g. a curly quote
        # or em-dash) with UnicodeDecodeError.
        with open(package_file, encoding="utf-8") as f:
            content = f.read()

    # Detect HTML report vs JSON audit package
    if content.strip().startswith("<!DOCTYPE") or content.strip().startswith("<html"):
        # Identity-pinning flags only apply to JSON audit packages —
        # HTML reports don't carry the upstream evidence (Sigstore
        # bundles, customer-signed statements) that those
        # flags pin against. Same fail-closed precedent as
        # `--expected-issuer` alone: the auditor explicitly asked for
        # an enforcement that the input format cannot deliver, so
        # silently proceeding with exit 0 would let a misconfigured
        # CI gate go green when the pin was effectively dropped.
        # Auditors who want to verify HTML report integrity should
        # invoke without pin flags; for compromised-platform defense
        # they must use a JSON audit package.
        if (
            expected_ci_identity
            or key_pin
            or expected_workspace_pq_fingerprint
            or expected_model_id
            or expected_commit_sha
            or expected_source_digest
        ):
            console.print(
                "[red]Error:[/red] identity-pinning flags "
                "(--expected-ci-identity / --expected-customer-key / "
                "--expected-workspace-key / --expected-workspace-pq-key / "
                "--expected-model-id / --expected-commit-sha) only apply to "
                "JSON audit packages. HTML reports do not carry the upstream "
                "evidence those flags pin against, so the configuration "
                "would silently provide no defense. Re-run with a JSON audit "
                "package, or remove the pin flags if you only need to verify "
                "HTML report integrity."
            )
            raise SystemExit(2)
        _audit_html_report(
            content, key_url,
            pre_resolved=anchor_pre_resolved,
            snapshot_resolver=snapshot_resolver,
            pq_trust=pq_trust,
        )
        return

    pkg = json.loads(content)

    # Defensive: a malformed audit package (top-level not a JSON object,
    # or required object fields with wrong types) shouldn't crash the
    # auditor's CI gate with a Python traceback. Treat structural
    # defects as failures with a clean error message — the security
    # outcome is the same as a clean rejection (auditor's CI sees a
    # non-zero exit), and the message is actionable.
    if not isinstance(pkg, dict):
        console.print(
            "[red]Error:[/red] audit package must be a JSON object at the "
            f"top level (got {type(pkg).__name__}). Refusing to verify a "
            "structurally-invalid package."
        )
        raise SystemExit(1)

    # Summary mode captures the cryptographic evidence blocks
    # (provenance, content integrity, manifest, key-source dispatch)
    # while verification runs and replays them verbatim after the
    # summary sections, so the verdict leads and the compact evidence
    # detail follows. Full mode prints in verification order.
    render.capture_begin()
    console.print("\n[bold]Audit Package Verification[/bold]")
    console.print("=" * 40)
    has_failure = False
    provenance_verified = False  # Bundle verify_artifact succeeded.
    content_verified = False  # content_integrity signature verify succeeded.
    # Sigstore-anchored rows intentionally skip the inline content_integrity
    # signature: the Sigstore bundle is the authoritative trust anchor for
    # those rows, so re-verifying the inline signature would be redundant.
    # Tracked separately from content_verified so the trust-contract summary
    # can report SKIPPED (intentional) instead of FAILED (signature present
    # but couldn't verify) — those are different states and conflating them
    # makes a clean Sigstore audit look broken.
    content_anchored_in_sigstore = False
    # The predicates the customer's side signed, of every run whose signature
    # verified here (``evidence_ties``).
    signed_predicates: list = []

    # --- Provenance ---
    console.print("\n[bold]Provenance (Sigstore)[/bold]")
    prov_raw = pkg.get("provenance")
    prov = prov_raw if isinstance(prov_raw, dict) else {}
    bundle_json = prov.get("bundle", "")
    if not isinstance(bundle_json, str):
        bundle_json = ""
    content_hash_str = ""
    ci_raw = pkg.get("content_integrity")
    ci = ci_raw if isinstance(ci_raw, dict) else {}
    content_hash_str = ci.get("results_hash", "") if isinstance(ci, dict) else ""
    if not isinstance(content_hash_str, str):
        content_hash_str = ""
    if bundle_json:
        try:
            from sigstore.models import Bundle, ClientTrustConfig
            from sigstore.verify import Verifier, policy

            bundle = Bundle.from_json(bundle_json)
            cert = bundle.signing_certificate

            # Cryptographic verification — fully offline when
            # --sigstore-trust-config is supplied (no outbound to any
            # Sigstore TUF host at audit time). Binds the bundle to
            # the content hash the platform signed in CI.
            if content_hash_str:
                # Trust-config resolution priority:
                #   1. --sigstore-trust-config (frozen JSON, offline).
                #   2. --sigstore-tuf-url (TUF URL, still online for
                #      metadata fetch).
                #   3. Default: public Sigstore production.
                # When the auditor supplies a custom trust root, use it
                # — never silently fall back to public Sigstore. The
                # whole point of the flag is to pin verification against
                # a specific trust root (air-gapped customer Sigstore,
                # frozen snapshot, etc.). Falling back would replace the
                # auditor's chosen security guarantee with the public
                # one without telling them.
                if sigstore_trust_config_path or sigstore_tuf_url:
                    # sigstore-python 4.x's `Verifier` constructor takes
                    # ``trusted_root=`` as a keyword argument; the trusted
                    # root is obtained by constructing a
                    # ``ClientTrustConfig`` (via ``from_json`` for a pinned
                    # config or ``from_tuf`` for a custom URL) and reading
                    # its ``trusted_root`` attribute. Mirrors
                    # ``_build_sigstore_verifier`` so both code paths
                    # construct verifiers identically.
                    if sigstore_trust_config_path:
                        from pathlib import Path
                        data = Path(sigstore_trust_config_path).read_text(
                            encoding="utf-8"
                        )
                        trust_config = ClientTrustConfig.from_json(data)
                    else:
                        trust_config = ClientTrustConfig.from_tuf(
                            sigstore_tuf_url, offline=False
                        )
                    verifier = Verifier(trusted_root=trust_config.trusted_root)
                else:
                    verifier = _call_with_tuf_retry(Verifier.production)
                # Identity policy: when the auditor pinned an expected
                # CI identity client-side, enforce it. Without the pin,
                # fall back to UnsafeNoOp — defends only against the
                # weaker threat model of "platform behaving honestly,
                # is the bundle internally consistent." With the pin,
                # also defends against "platform compromised, fabricated
                # bundle from attacker-controlled identity" — the
                # bundle's Fulcio SAN must match the auditor's known
                # CI identity, otherwise the platform's outer signature
                # cannot launder it.
                #
                # Issuer resolution: explicit --expected-issuer wins;
                # otherwise we map the auditor-pinned SAN's prefix to
                # the known OIDC issuer (github.com, gitlab.com). We
                # never read the bundle's own claim — that would let
                # the bundle self-attest its issuer and bypass the pin.
                # For self-hosted issuers the auditor must pin
                # --expected-issuer explicitly.
                resolved_issuer = expected_issuer or _infer_issuer(expected_ci_identity)
                if expected_ci_identity and not resolved_issuer:
                    console.print(
                        "  [red]Identity policy: cannot infer OIDC issuer from "
                        "the pinned SAN — pin --expected-issuer explicitly "
                        "(self-hosted GitHub Enterprise Server / self-managed "
                        "GitLab require this).[/red]"
                    )
                    has_failure = True
                else:
                    try:
                        # sigstore-python's `UnsafeNoOp` policy emits
                        # "unsafe (no-op) verification policy used! no
                        # verification performed!" — depending on the
                        # library version either to stderr at policy
                        # instantiation or via the policy module's
                        # logger at verify time. Both channels are
                        # covered: `_capture_stderr` around the
                        # constructor, `_suppress_noop_policy_notice`
                        # around the verify call. The message would
                        # otherwise contradict the SKIPPED block
                        # emitted below, which states precisely what
                        # was verified and what was no-op'd.
                        def _build_policy():
                            if expected_ci_identity and resolved_issuer:
                                return policy.Identity(
                                    identity=expected_ci_identity,
                                    issuer=resolved_issuer,
                                )
                            return policy.UnsafeNoOp()

                        sig_policy, _captured_unsafe_noop = _capture_stderr(
                            _build_policy
                        )
                        # Use verify_dsse instead of verify_artifact so
                        # we can extract the in-toto Statement and check
                        # the auditor's pins on its predicate fields
                        # (model_id, commit_sha). verify_dsse verifies
                        # the trust chain, signature, and Rekor inclusion;
                        # we manually verify the artifact-binding by
                        # comparing the Statement's Subject digest to
                        # the envelope's `bundle_bind_hash` field.
                        #
                        # Bundle-bind contract (envelope-observable):
                        #
                        # The envelope's content_integrity block carries
                        # `bundle_bind_hash` — the same hex digest the
                        # issuer minted into the bundle's in-toto Subject
                        # at signing time. The verifier compares the two
                        # values directly: no canonicalisation, no
                        # rehashing on either side. This is a deliberate
                        # break from the older Subject-vs-results_hash
                        # link, which conflated two distinct domains
                        # (bundle binding vs results-hash content
                        # integrity) and accidentally double-hashed the
                        # binding value, producing a guaranteed mismatch
                        # against any well-formed bundle.
                        #
                        # `bundle_bind_signature` (when populated) is an
                        # ECDSA signature over `bundle_bind_hash` produced
                        # by the platform key whose public material is
                        # already embedded in the envelope as
                        # `content_integrity.public_key_pem`. Verifying it
                        # gives the auditor tamper-evidence on the binding
                        # claim itself — flipping bundle_bind_hash without
                        # also forging the signature is detected here.
                        with _suppress_noop_policy_notice():
                            payload_type, payload_bytes = verifier.verify_dsse(
                                bundle, sig_policy
                            )
                        if payload_type != "application/vnd.in-toto+json":
                            raise ValueError(
                                f"unexpected DSSE payload type: {payload_type!r} "
                                "(expected 'application/vnd.in-toto+json')"
                            )
                        statement = json.loads(payload_bytes)
                        _named = _certificate_failure(cert, statement)
                        if _named:
                            raise ValueError(f"the run was {_named}")
                        bundle_bind_hash_raw = ci.get("bundle_bind_hash", "")
                        if not isinstance(bundle_bind_hash_raw, str):
                            bundle_bind_hash_raw = ""
                        bundle_bind_signature = ci.get(
                            "bundle_bind_signature", ""
                        )
                        if not isinstance(bundle_bind_signature, str):
                            bundle_bind_signature = ""
                        if not bundle_bind_hash_raw:
                            raise ValueError(
                                "Bundle present but no bundle_bind_hash in "
                                "content_integrity. The envelope contract "
                                "requires the issuer to populate this field "
                                "alongside any Sigstore bundle so the "
                                "verifier can bind the bundle to the "
                                "envelope without canonicalisation."
                            )
                        expected_subject_digest = (
                            bundle_bind_hash_raw[len("sha256:"):]
                            if bundle_bind_hash_raw.startswith("sha256:")
                            else bundle_bind_hash_raw
                        )
                        subjects = statement.get("subject", []) or []
                        if not any(
                            isinstance(s, dict)
                            and s.get("digest", {}).get("sha256")
                            == expected_subject_digest
                            for s in subjects
                        ):
                            raise ValueError(
                                "Bundle Subject digest does not match "
                                "content_integrity.bundle_bind_hash; the "
                                "bundle was signed over a different value "
                                "than the envelope claims."
                            )
                        # Platform tamper-detection on bundle_bind_hash.
                        # The bundle-bind signature is the platform's
                        # signature over the row's bundle-bind hash; it
                        # binds the bundle to the envelope so a swapped
                        # bundle plus a hand-edited bundle_bind_hash
                        # cannot pass verification. The signature is
                        # produced by the same platform key that signs
                        # the outer document signature on PDFs and HTML
                        # reports — i.e. the JWKS-published instance key.
                        #
                        # Fail-closed: an invalid or malformed signature
                        # is a fail, not a soft warning. A missing
                        # signature is permitted (see the comment block
                        # above) — only the issuer-side surface decides
                        # whether to populate it.
                        #
                        # Three-tier key resolution, in priority order:
                        #
                        #   1. --platform-pubkey explicit pin (offline,
                        #      auditor-controlled — wins over everything;
                        #      same precedence model as --rekor-anchor
                        #      vs JWKS for the outer signature).
                        #
                        #   2. The platform key already resolved by the
                        #      PDF outer-signature path. The outer sig
                        #      and the bundle-bind sig are produced by
                        #      the same key; reusing what we already
                        #      verified avoids a second JWKS round-trip
                        #      and is the only resolution path available
                        #      for rows whose envelope-embedded public
                        #      key is empty (e.g. Sigstore key source,
                        #      where the trust anchor is the bundle, not
                        #      an envelope-resident PEM).
                        #
                        #   3. The envelope's own `public_key_pem`,
                        #      retained for backward compatibility with
                        #      envelopes whose key source embeds a PEM
                        #      directly (workspace ECDSA / non-Sigstore
                        #      platform-keyed rows).
                        #
                        # If none of the three apply, the verifier fails
                        # loudly with a remediation pointer rather than
                        # silently skipping the check or accepting an
                        # unverified bundle binding.
                        if bundle_bind_signature:
                            from cryptography.hazmat.primitives import (
                                hashes as _bb_hashes,
                                serialization as _bb_serialization,
                            )
                            from cryptography.hazmat.primitives.asymmetric import (
                                ec as _bb_ec,
                            )
                            bb_pub = None
                            bb_pub_source = ""
                            if explicit_platform_pubkey is not None:
                                bb_pub = explicit_platform_pubkey
                                bb_pub_source = "--platform-pubkey"
                            elif pdf_resolved_pubkey is not None:
                                bb_pub = pdf_resolved_pubkey
                                bb_pub_source = (
                                    "PDF document signature "
                                    f"({pdf_resolved_fingerprint[:16]}...)"
                                    if pdf_resolved_fingerprint
                                    else "PDF document signature"
                                )
                            else:
                                pub_pem_for_bind = ci.get(
                                    "public_key_pem", ""
                                )
                                if pub_pem_for_bind:
                                    try:
                                        bb_pub = (
                                            _bb_serialization
                                            .load_pem_public_key(
                                                pub_pem_for_bind.encode()
                                            )
                                        )
                                        bb_pub_source = (
                                            "envelope public_key_pem"
                                        )
                                    except Exception as bb_load_err:
                                        raise ValueError(
                                            f"envelope public_key_pem is "
                                            f"present but malformed: "
                                            f"{bb_load_err}"
                                        )
                            if bb_pub is None:
                                raise ValueError(
                                    "bundle_bind_signature is present but "
                                    "no platform public key is in scope "
                                    "to verify it against. The envelope "
                                    "embeds no public_key_pem (expected "
                                    "for Sigstore key-source rows where "
                                    "the bundle is the trust anchor), no "
                                    "PDF outer-signature pubkey was "
                                    "resolved (raw JSON audit archive), "
                                    "and no --platform-pubkey was "
                                    "supplied. Pass --platform-pubkey "
                                    "<pem> with the instance's signing "
                                    "public key (the same key published "
                                    "at /.well-known/jwks) to verify the "
                                    "bundle binding offline, or run the "
                                    "audit against the signed PDF "
                                    "report instead so the verifier can "
                                    "reuse the document-signature key."
                                )
                            try:
                                bb_sig_bytes = base64.b64decode(
                                    bundle_bind_signature
                                )
                                bb_pub.verify(
                                    bb_sig_bytes,
                                    bundle_bind_hash_raw.encode("utf-8"),
                                    ecdsa_for(bb_pub),
                                )
                            except Exception as bb_err:
                                raise ValueError(
                                    f"bundle_bind_signature INVALID "
                                    f"(verified against {bb_pub_source}) "
                                    f"— {bb_err}"
                                )
                            bb_pq_failure = _run_pq_failure(
                                ci, bundle_bind_hash_raw, _fingerprint_of_key(bb_pub),
                                key_url, field="bundle_bind_signature",
                                pq_trust=pq_trust)
                            if bb_pq_failure:
                                raise ValueError(f"bundle binding's {bb_pq_failure}")
                        provenance_verified = True
                        signed_predicates.append(statement.get("predicate"))
                        console.print("  Bundle signature: [green]VERIFIED[/green]")
                        from .seen_locations import certified_repo
                        console.print(f"  Signed by CI of:  {certified_repo(cert)}")
                        console.print("  Rekor inclusion:  [green]VERIFIED[/green] (Merkle proof checked)")
                        if bundle_bind_signature:
                            console.print(
                                "  Bundle bind:      [green]VERIFIED[/green] "
                                "(explicit hash + platform signature)"
                            )
                        else:
                            console.print(
                                "  Bundle bind:      [green]VERIFIED[/green] "
                                "(explicit hash)"
                            )
                        if expected_ci_identity and resolved_issuer:
                            issuer_note = "" if expected_issuer else " (issuer derived from SAN prefix)"
                            console.print(
                                f"  Identity policy:  [green]MATCHED[/green] "
                                f"(SAN={expected_ci_identity!r}, issuer={resolved_issuer!r}){issuer_note}"
                            )
                        else:
                            # Cohesive SKIPPED block: explains what
                            # was checked vs. not, surfaces the
                            # bundle's claimed SAN for visibility
                            # (without inviting the auditor to copy
                            # it as a pin — that's a circular
                            # not-a-defense), and points at the
                            # remedy. sigstore-python's "unsafe
                            # (no-op) verification policy used!"
                            # warning was captured around verify_dsse
                            # so it doesn't print ahead of this
                            # section; if anything was captured,
                            # we acknowledge it inline so the auditor
                            # sees one coherent message instead of
                            # two contradictory ones.
                            console.print(
                                "  Identity policy:  [yellow]SKIPPED[/yellow] "
                                "(no --expected-ci-identity pinned)"
                            )
                            # Surface the bundle's claimed SAN. This
                            # is observational, not a defense — a
                            # forger sets it to whatever they want.
                            # The auditor compares this against their
                            # out-of-band knowledge of the customer's
                            # CI workflow and pins explicitly via
                            # --expected-ci-identity to enforce.
                            try:
                                from cryptography.x509 import (
                                    SubjectAlternativeName,
                                    UniformResourceIdentifier,
                                )
                                ext = cert.extensions.get_extension_for_class(
                                    SubjectAlternativeName
                                )
                                claimed_sans = ext.value.get_values_for_type(
                                    UniformResourceIdentifier
                                )
                            except Exception:
                                claimed_sans = []
                            if claimed_sans:
                                claimed_san_display = (
                                    claimed_sans[0]
                                    if len(claimed_sans) == 1
                                    else ", ".join(repr(s) for s in claimed_sans)
                                )
                                console.print(
                                    f"                    Bundle's claimed SAN: "
                                    f"{claimed_san_display}"
                                )
                            console.print(
                                "                    Cryptographic chain "
                                "(Fulcio root, Rekor inclusion, DSSE "
                                "signature) was verified above; only the "
                                "identity (SAN/issuer) match was no-op'd."
                            )
                            console.print(
                                "                    To enforce identity "
                                "pinning, re-run with "
                                "[bold]--expected-ci-identity '<expected-SAN>'[/bold] "
                                "(the SAN your CI workflow signs as, "
                                "from out-of-band knowledge — never blindly "
                                "copy the value above) or "
                                "[bold]--ci-identity-from-env[/bold] when "
                                "auditing inside CI."
                            )

                        # Extract predicate fields and check
                        # --expected-model-id / --expected-commit-sha pins.
                        # The predicate is part of the in-toto Statement
                        # signed inside the DSSE envelope, so its fields
                        # are cryptographically bound (an attacker cannot
                        # tamper without invalidating the bundle). We do
                        # NOT read these fields from the package's outer
                        # JSON metadata — those are unsigned and forgeable.
                        predicate = statement.get("predicate") or {}
                        if not isinstance(predicate, dict):
                            predicate = {}
                        bundle_model_id = predicate.get("model_id") or ""
                        pipeline_field = predicate.get("pipeline") or {}
                        if not isinstance(pipeline_field, dict):
                            pipeline_field = {}
                        bundle_commit_sha = pipeline_field.get("commit_sha") or ""
                        bundle_source_digest = (
                            pipeline_field.get("source_digest") or ""
                        )
                        if expected_model_id:
                            if bundle_model_id == expected_model_id:
                                console.print(
                                    f"  Model ID pin:    [green]MATCHED[/green] "
                                    f"(predicate.model_id = {bundle_model_id!r})"
                                )
                            else:
                                console.print(
                                    f"  Model ID pin:    [red]MISMATCH[/red] "
                                    f"(expected {expected_model_id!r}, "
                                    f"bundle predicate has {bundle_model_id!r}). "
                                    "The audit package is for a different model "
                                    "than the auditor pinned."
                                )
                                has_failure = True
                        if expected_commit_sha:
                            if bundle_commit_sha == expected_commit_sha:
                                console.print(
                                    f"  Commit SHA pin:  [green]MATCHED[/green] "
                                    f"(predicate.pipeline.commit_sha = "
                                    f"{bundle_commit_sha!r})"
                                )
                            else:
                                console.print(
                                    f"  Commit SHA pin:  [red]MISMATCH[/red] "
                                    f"(expected {expected_commit_sha!r}, "
                                    f"bundle predicate has {bundle_commit_sha!r}). "
                                    "The audit package binds to a different "
                                    "commit than the auditor pinned — possible "
                                    "replay of an older verification run."
                                )
                                has_failure = True
                        if expected_source_digest:
                            if bundle_source_digest == expected_source_digest:
                                console.print(
                                    f"  Source digest pin: [green]MATCHED[/green] "
                                    f"(predicate.pipeline.source_digest = "
                                    f"{bundle_source_digest!r})"
                                )
                            else:
                                console.print(
                                    f"  Source digest pin: [red]MISMATCH[/red] "
                                    f"(expected {expected_source_digest!r}, "
                                    f"bundle predicate has "
                                    f"{bundle_source_digest!r}). "
                                    "The audit package binds to different verified "
                                    "source than the auditor pinned — possible "
                                    "replay of an older verification run."
                                )
                                has_failure = True
                    except Exception as verr:
                        remediation = _windows_symlink_privilege_remediation(verr)
                        if remediation is not None:
                            console.print(
                                "  Bundle signature: [red]FAILED — "
                                "Sigstore trust-root refresh blocked "
                                "by Windows symlink privilege.[/red]"
                            )
                            console.print()
                            console.print(remediation)
                            console.print()
                        else:
                            console.print(f"  Bundle signature: [red]FAILED — {verr}[/red]")
                        has_failure = True
            else:
                console.print("  [yellow]No content_hash in package — cannot cryptographically verify[/yellow]")
                # Bundle is present but there is nothing for it to bind
                # to (no results_hash). The platform produces bundles
                # together with content_integrity.results_hash; a
                # bundle without the corresponding hash is a malformed
                # / tampered package shape. Fail unconditionally
                # (regardless of pins) — accepting the package as
                # VERIFIED on the signature beside it would emit
                # "VERIFIED — content intact" while a Sigstore bundle
                # the auditor sees in the package was effectively
                # ignored, which is misleading.
                console.print(
                    "  [red]The package contains a Sigstore bundle but no "
                    "content_integrity.results_hash for it to bind to. "
                    "Refusing to accept a structurally malformed package "
                    "where the bundle is present but cannot be verified.[/red]"
                )
                has_failure = True

            # Informational output only — the bundle has already
            # been cryptographically verified above (verify_dsse +
            # Subject digest binding + identity / predicate pins).
            # Each access is wrapped so a sigstore-python attribute
            # rename doesn't fail the audit verdict on what is
            # purely human-readable.
            # Fulcio-issued signing certificates identify the signer in
            # the SAN extension; the X.509 subject is empty by design.
            # Print whichever is populated and omit the line entirely
            # when neither is available — a literal "(none)" reads as a
            # defect when the identity actually lives in the SAN.
            try:
                cert_subject = cert.subject.rfc4514_string()
            except Exception:
                cert_subject = ""
            if cert_subject:
                console.print(f"  Certificate:      {cert_subject}")
            else:
                try:
                    from cryptography.x509 import (
                        SubjectAlternativeName,
                        UniformResourceIdentifier,
                    )
                    _san_ext = cert.extensions.get_extension_for_class(
                        SubjectAlternativeName
                    )
                    _san_uris = list(
                        _san_ext.value.get_values_for_type(
                            UniformResourceIdentifier
                        )
                    )
                    if _san_uris:
                        console.print(
                            "  Certificate SAN:  "
                            + ", ".join(str(u) for u in _san_uris)
                        )
                except Exception:
                    pass
            for label, attr in (
                ("Not before:      ", "not_valid_before_utc"),
                ("Not after:       ", "not_valid_after_utc"),
            ):
                try:
                    val = getattr(cert, attr).isoformat()
                    console.print(f"  {label}{val}")
                except Exception:
                    pass

            # Rekor entry UUID — derived from the bundle JSON
            # directly so we don't depend on sigstore-python's
            # introspection accessors (which were public protobuf
            # fields in 3.x but are hidden behind a private `_inner`
            # in 4.x). The bundle JSON path
            # `verificationMaterial.tlogEntries[0].canonicalizedBody`
            # is part of the documented sigstore-bundle/v0.3 spec.
            #
            # UUID derivation: SHA-256(0x00 || canonicalized_body)
            # per RFC 6962 leaf hashing — Rekor's Merkle-tree leaf
            # hash, which is the canonical retrieval key for the
            # public Rekor API (`rekor-cli get --uuid <UUID>` or
            # `GET https://rekor.sigstore.dev/api/v1/log/entries/<UUID>`).
            # log_index is a non-canonical secondary identifier;
            # UUID is what API consumers should pin against.
            #
            # The bundle's inclusion proof is already self-contained
            # (Merkle path + Rekor-signed checkpoint) and was
            # verified by verify_dsse — printing the UUID is for
            # auditors who want an out-of-band cross-check against
            # the public Rekor log without going through this tool.
            try:
                bundle_dict = json.loads(bundle_json)
                tlog_entries = (
                    bundle_dict.get("verificationMaterial", {})
                    .get("tlogEntries", [])
                )
                if tlog_entries:
                    canonical_b64 = tlog_entries[0].get("canonicalizedBody", "")
                    if canonical_b64:
                        body_bytes = base64.b64decode(canonical_b64)
                        leaf_hash = hashlib.sha256(b"\x00" + body_bytes).hexdigest()
                        console.print(f"  Rekor entry UUID: {leaf_hash}")
                        console.print(
                            f"  Independent lookup: rekor-cli get --uuid {leaf_hash}"
                        )
            except Exception:
                pass
        except Exception as e:
            remediation = _windows_symlink_privilege_remediation(e)
            if remediation is not None:
                console.print(
                    "  Bundle:           [red]INVALID — Sigstore "
                    "trust-root refresh blocked by Windows symlink "
                    "privilege.[/red]"
                )
                console.print()
                console.print(remediation)
                console.print()
            else:
                console.print(f"  Bundle:           [red]INVALID — {e}[/red]")
            has_failure = True
    else:
        console.print("  [yellow]No Sigstore provenance in package[/yellow]")
        _remediation_hint(_HINT_NO_SIGSTORE, indent="  ")
        # When the auditor pinned any bundle-binding property
        # (--expected-ci-identity / --expected-model-id /
        # --expected-commit-sha), the absence of a Sigstore bundle is
        # itself a failure: a compromised platform fabricating a
        # report could simply omit the upstream evidence to bypass
        # pinning. Silently passing on a package with no evidence
        # defeats the auditor's intent.
        # A customer-keyed offline DSSE envelope is independent upstream
        # evidence too: its customer-signed predicate carries model_id /
        # pipeline.commit_sha, cross-checked in the customer_dsse branch
        # below. So a package that carries a dsse_bundle is NOT
        # evidence-free — exempt it from the no-bundle pin gate (the
        # customer_dsse branch enforces the predicate pins itself).
        _ci_probe = pkg.get("content_integrity")
        _has_dsse = bool(
            isinstance(_ci_probe, dict)
            and isinstance(_ci_probe.get("dsse_bundle", ""), str)
            and _ci_probe.get("dsse_bundle", "")
        )
        if (
            expected_ci_identity or expected_model_id or expected_commit_sha
            or expected_source_digest
        ) and not _has_dsse:
            console.print(
                "  [red]A bundle-binding pin (--expected-ci-identity / "
                "--expected-model-id / --expected-commit-sha) was set but "
                "the package carries no Sigstore bundle. Pin enforcement is "
                "impossible without upstream evidence; a compromised "
                "platform could fabricate reports without bundles to bypass "
                "the pin.[/red]"
            )
            has_failure = True

    # --- Content Integrity ---
    console.print("\n[bold]Content Integrity (ECDSA)[/bold]")
    ci_raw = pkg.get("content_integrity")
    # Normalise to dict-or-None: a malformed package (e.g.,
    # "content_integrity": "string" or [...]) must not crash audit()
    # at `ci.get("signature")` below.
    ci = ci_raw if isinstance(ci_raw, dict) else None

    # --- Audit-pack manifest (Option β) ---
    # Current backends emit a signed manifest covering every top-level
    # pack section (`model`, `controls`, `assumptions`, `assertions_by_*`,
    # `verification_run`, `composition`, ...). When present, the manifest
    # is the authoritative integrity claim for the whole body — the
    # legacy `signature` over `results_hash` covered only
    # `verification_run.results` and is kept for one release window for
    # older verifiers. Absence of the manifest is the silent fallback to
    # the legacy path.
    manifest_present = False
    manifest_verified = False
    if ci is not None:
        manifest_present, manifest_verified = _verify_audit_pack_manifest(
            pkg, ci, key_url,
            platform_pubkey=(
                explicit_platform_pubkey
                if explicit_platform_pubkey is not None
                else pdf_resolved_pubkey
            ),
            pq_trust=pq_trust,
        )
        if manifest_present and not manifest_verified:
            has_failure = True
    if not manifest_present:
        console.print(
            "  [dim]No manifest fields in content_integrity — falling back "
            "to legacy signature path (pack predates audit-pack manifest "
            "signing).[/dim]"
        )

    # Canonical hash binding check — runs whenever the package claims
    # a results_hash, regardless of signature presence. The Sigstore
    # bundle (when present) binds to results_hash; if the package's
    # actual verification_run.results don't canonicalize to that hash,
    # the bundle is committing to a stale or forged claim and the
    # package is internally inconsistent. Without this top-level
    # check, a forged package with a real Sigstore bundle bound to
    # one hash and tampered results would slip through whenever
    # content_integrity carried no ECDSA signature.
    #
    # When the envelope embeds contributing runs, the legacy
    # results_hash + signature pair is deprecated and superseded: the
    # accumulated verification_run.results view is earned across
    # multiple runs, each carrying its own independently-verified hash
    # + signature, so a divergence on the legacy top-level pair is a
    # deprecation artefact, not tamper evidence. In that case the
    # legacy pair is rendered informationally (not scored) and tamper
    # conclusions come solely from the per-run checks below. Envelopes
    # without contributing runs keep the strict behavior — there the
    # legacy pair is the only content binding available.
    _runs_probe = pkg.get("contributing_runs")
    legacy_pair_superseded = isinstance(_runs_probe, list) and len(_runs_probe) > 0
    stored_hash = ""
    if ci and isinstance(ci, dict) and ci.get("results_hash"):
        try:
            results_for_hash = pkg["verification_run"]["results"]
            canonical = json.dumps(
                results_for_hash, sort_keys=True, separators=(",", ":")
            )
            computed_hash = (
                f"sha256:{hashlib.sha256(canonical.encode()).hexdigest()}"
            )
            stored_hash = ci["results_hash"]
            console.print(f"  Results hash:    {stored_hash}")
            console.print(f"  Recomputed hash: {computed_hash}")
            if computed_hash == stored_hash:
                console.print("  Hash match:      [green]YES[/green]")
            elif legacy_pair_superseded:
                console.print(
                    "  Hash match:      [yellow]NOT SCORED[/yellow] "
                    "(legacy pair, superseded by per-run verification "
                    "below; deprecated top-level binding diverges from "
                    "the accumulated results view)"
                )
            else:
                console.print(
                    "  Hash match:      [red]NO — results may have been "
                    "modified[/red]"
                )
                _remediation_hint(_HINT_RUN_TAMPER, indent="  ")
                has_failure = True
        except (KeyError, TypeError) as e:
            if legacy_pair_superseded:
                console.print(
                    f"  Hash check:      [yellow]NOT SCORED[/yellow] "
                    f"(legacy pair, superseded by per-run verification "
                    f"below; {e})"
                )
            else:
                console.print(f"  Hash check:      [red]FAILED — {e}[/red]")
                has_failure = True

    # The audit envelope may carry a `key_source` field declaring which
    # signing path produced this verification run. Three independently
    # verifiable paths are supported (see the Mipiti documentation page
    # "Evidence-driven Verification"); the verifier branches on this
    # discriminator so each path is checked appropriately:
    #
    #   "sigstore"            — Sigstore provenance: a Fulcio-issued
    #                           short-lived certificate plus a Rekor
    #                           transparency-log inclusion proof, both
    #                           verified above against Sigstore's
    #                           public trust root. This is the
    #                           canonical trust anchor for the row;
    #                           any redundant content_integrity
    #                           signature is not re-checked here.
    #   "platform"            — server-notarized via the issuer's
    #                           ECDSA key (P-256, P-384 or P-521). It is
    #                           published in the issuer's JWKS
    #                           endpoint (`/.well-known/jwks`), and
    #                           older retired keys remain published
    #                           there too so reports signed under
    #                           rotated keys still verify
    #                           indefinitely. The embedded
    #                           public_key_pem is the verifier input.
    #   "workspace"           : a signature by a customer-uploaded key over
    #                           the results alone. It names neither the
    #                           model nor the pipeline, so it proves
    #                           nothing of this report and is refused.
    #   "unverifiable_orphan" — the row's fingerprint does not appear
    #                           in the issuer's published key set
    #                           (JWKS / retired-keys history /
    #                           workspace-uploaded keys). The local
    #                           signature half cannot be checked, but
    #                           when the row carries Sigstore
    #                           provenance the report remains verified
    #                           via that path.
    #
    # Audit envelopes without a `key_source` field (older issuer
    # builds) fall through to the legacy fingerprint-blind PEM
    # verification — same behaviour as before this discriminator was
    # introduced, so older packages continue to verify unchanged.
    #   "customer_dsse"       : a run signed with the customer's own key,
    #                           the one the workspace registered. For CI
    #                           that issues no OIDC tokens, or is
    #                           air-gapped: the customer signs a standard
    #                           DSSE / in-toto Statement with their ECDSA
    #                           P-256 key offline (no Fulcio, no Rekor).
    #                           The bundle travels opaquely in
    #                           content_integrity.dsse_bundle. Trust
    #                           derives entirely from the auditor pinning
    #                           the customer's public-key fingerprint
    #                           out-of-band via --expected-customer-key
    #                           or --expected-workspace-key;
    #                           the embedded PEM and Mipiti's stored copy
    #                           are convenience only. Verified fully
    #                           offline here.
    key_source = ci.get("key_source", "") if ci else ""

    # Customer-keyed offline DSSE path. The customer-signed bundle is the
    # trust anchor for this row (not ci["signature"]); verification is the
    # contract's steps 1,2,4 plus the fingerprint pin (step 3), performed
    # fully offline. Handled before the generic signature dispatch so the
    # row's binding is the *customer-signed Statement*, never a DB row.
    dsse_bundle_raw = ci.get("dsse_bundle", "") if ci else ""
    if not isinstance(dsse_bundle_raw, str):
        dsse_bundle_raw = ""
    customer_dsse_handled = False
    dsse_verified = False
    if key_source == "customer_dsse" or dsse_bundle_raw:
        customer_dsse_handled = True
        console.print("\n[bold]Customer-keyed offline DSSE[/bold]")
        if not dsse_bundle_raw:
            console.print(
                "  [red]key_source is customer_dsse but the package carries "
                "no content_integrity.dsse_bundle — nothing to verify.[/red]"
            )
            has_failure = True
        elif not key_pin:
            # Fail loudly: the fingerprint pin IS the trust basis for
            # this path. Without a pinned key the bundle's
            # embedded PEM cannot be trusted, so we never silently accept
            # it — the audit fails closed.
            console.print(
                "  [red]A customer-keyed DSSE envelope is present but "
                "--expected-customer-key was not supplied. This path's "
                "trust derives entirely from the auditor pinning the "
                "customer's public-key fingerprint out-of-band; without "
                "the pin the embedded key cannot be trusted. Re-run with "
                "--expected-customer-key <customer-public-key.pem>, or "
                "--expected-workspace-key <its fingerprint>.[/red]"
            )
            has_failure = True
        else:
            try:
                from .customer_dsse_verifier import (
                    CustomerDsseVerificationError,
                    verify_customer_dsse_bundle,
                )

                # Step 4 binds the Statement subject digest to the
                # report's content hash. The issuer mints that value
                # into content_integrity.bundle_bind_hash (same envelope
                # field + same domain the Sigstore path uses for the
                # Subject-digest binding); fall back to results_hash /
                # the recovered stored_hash when bundle_bind_hash is
                # absent on older envelopes.
                bind_hash = ci.get("bundle_bind_hash", "")
                if not isinstance(bind_hash, str) or not bind_hash:
                    bind_hash = (
                        stored_hash or ci.get("results_hash", "") or ""
                    )

                result = verify_customer_dsse_bundle(
                    dsse_bundle_raw,
                    content_hash=bind_hash,
                    expected_fingerprint=key_pin,
                    expected_pq_fingerprint=expected_workspace_pq_fingerprint or "",
                )
                content_verified = True
                dsse_verified = True
                signed_predicates.append(result.predicate)
                console.print(
                    f"  Pinned key fp:   {key_pin}"
                )
                console.print(
                    "  DSSE signature:  [green]VALID[/green] "
                    "(ECDSA P-256/SHA-256 over the DSSE PAE, offline)"
                )
                _dsse_pq = result.post_quantum
                if _dsse_pq is not None and _dsse_pq.status == "dual":
                    console.print(
                        "  Post-quantum:    [green]VALID[/green] (ML-DSA-87 over the "
                        "same PAE, " + ("pinned)" if _dsse_pq.pinned else
                                        "by the bundle's own unpinned key)"))
                elif _dsse_pq is not None:
                    console.print(f"  Post-quantum:    [yellow]{_dsse_pq.status.upper()}"
                                  f"[/yellow] ({_dsse_pq.detail})")
                console.print(
                    f"  Identity pin:    [green]MATCHED[/green] "
                    f"(customer key = {key_pin!r})"
                )
                console.print(
                    "  Subject digest:  [green]BOUND[/green] "
                    "(Statement subject == report content hash)"
                )

                # Cross-check the auditor's predicate pins against the
                # customer-signed predicate, mirroring the Sigstore path.
                pred = result.predicate
                if expected_model_id:
                    claimed = pred.get("model_id", "")
                    if claimed == expected_model_id:
                        console.print(
                            f"  Model ID pin:    [green]MATCHED[/green] "
                            f"({expected_model_id!r})"
                        )
                    else:
                        console.print(
                            f"  Model ID pin:    [red]MISMATCH[/red] "
                            f"(expected {expected_model_id!r}, "
                            f"signed predicate carries {claimed!r})"
                        )
                        has_failure = True
                if expected_commit_sha:
                    claimed_sha = (
                        pred.get("pipeline", {}) or {}
                    ).get("commit_sha", "")
                    if claimed_sha == expected_commit_sha:
                        console.print(
                            f"  Commit SHA pin:  [green]MATCHED[/green] "
                            f"({expected_commit_sha!r})"
                        )
                    else:
                        console.print(
                            f"  Commit SHA pin:  [red]MISMATCH[/red] "
                            f"(expected {expected_commit_sha!r}, "
                            f"signed predicate carries {claimed_sha!r})"
                        )
                        has_failure = True
                if expected_source_digest:
                    claimed_source_digest = (
                        pred.get("pipeline", {}) or {}
                    ).get("source_digest", "")
                    if claimed_source_digest == expected_source_digest:
                        console.print(
                            f"  Source digest pin: [green]MATCHED[/green] "
                            f"({expected_source_digest!r})"
                        )
                    else:
                        console.print(
                            f"  Source digest pin: [red]MISMATCH[/red] "
                            f"(expected {expected_source_digest!r}, "
                            f"signed predicate carries {claimed_source_digest!r})"
                        )
                        has_failure = True
            except CustomerDsseVerificationError as e:
                console.print(
                    f"  Customer DSSE:   [red]INVALID — {e}[/red]"
                )
                has_failure = True
            except (OSError, ValueError) as e:
                console.print(
                    f"  Customer DSSE:   [red]FAILED — {e}[/red]"
                )
                has_failure = True

    if customer_dsse_handled:
        # The customer-signed bundle is authoritative for this row; the
        # generic ci["signature"] dispatch below is intentionally skipped.
        pass
    elif key_source == "workspace":
        console.print(f"  Signature:       [red]REFUSED[/red]: {_ROWS_ONLY_SIGNATURE}")
        has_failure = True
    elif ci and ci.get("signature"):
        try:
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import ec

            # stored_hash was set above by the canonical-hash check.
            # If results_hash was missing entirely, recover here so
            # the signature verify still has something to check
            # against — though that case implies a malformed package
            # (signature without a hash to sign over) and will fail
            # the verify call shortly after.
            if not stored_hash:
                stored_hash = ci.get("results_hash", "")

            # Verify signature
            pub_pem = ci.get("public_key_pem", "")
            if key_source == "sigstore":
                # The Sigstore bundle path above is authoritative for
                # this row; skip the redundant content_integrity verify
                # entirely. `provenance_verified` already reflects the
                # bundle's verdict.
                content_anchored_in_sigstore = True
                console.print(
                    "  Signature:       [cyan]SKIPPED[/cyan] "
                    "(Sigstore provenance is the trust anchor for this row)"
                )
            elif key_source == "unverifiable_orphan":
                # Key-source-aware paths take precedence over the
                # legacy fingerprint-blind PEM verification below. The
                # envelope's public_key_pem may still be populated on
                # an orphan row (e.g. when the platform attached its
                # own key for the bundle-bind signature), but its
                # presence is unrelated to the row's signing identity.
                # Branch handler is below.
                fp = ci.get("key_fingerprint", "")
                console.print(
                    f"  Signature:       [yellow]UNRESOLVED[/yellow] — "
                    f"issuer's published key set has no entry for this row's "
                    f"fingerprint ({fp[:16]}…). When Sigstore provenance is "
                    "present (above), that is the canonical trust anchor and "
                    "the report remains verified."
                )
                _remediation_hint(_HINT_UNRESOLVED_KEY, indent="  ")
            elif pub_pem:
                pub_key = serialization.load_pem_public_key(pub_pem.encode())
                sig = base64.b64decode(ci["signature"])
                pub_key.verify(sig, stored_hash.encode(), ecdsa_for(pub_key))
                content_verified = True
                # Recompute the fingerprint from the public key actually
                # used for verification, using the same canonical
                # algorithm the platform uses (SHA-256 of the DER
                # SubjectPublicKeyInfo encoding). Without this, the
                # package's `key_fingerprint` field is just metadata —
                # a forged package could attach an attacker-controlled
                # PEM (which signs anything the attacker wants) and
                # claim any fingerprint it likes.
                der_bytes = pub_key.public_bytes(
                    serialization.Encoding.DER,
                    serialization.PublicFormat.SubjectPublicKeyInfo,
                )
                computed_fp = hashlib.sha256(der_bytes).hexdigest()
                claimed_fp = ci.get("key_fingerprint", "")
                console.print(f"  Key fingerprint: {computed_fp}")
                console.print("  Signature:       [green]VALID[/green]")
                # The platform's ML-DSA-87 signature over the same hash.
                ci_pq_failure = _run_pq_failure(
                    ci, stored_hash, computed_fp, key_url, pq_trust=pq_trust)
                if ci_pq_failure:
                    content_verified = False
                    console.print(f"  Post-quantum:    [red]FAILED: {ci_pq_failure}[/red]")
                    has_failure = True
                if claimed_fp and claimed_fp != computed_fp:
                    console.print(
                        f"  Fingerprint:     [red]CLAIM MISMATCH[/red] "
                        f"(package claims {claimed_fp!r}, "
                        f"recomputed from public_key_pem is {computed_fp!r}). "
                        "The package's stated fingerprint does not match the "
                        "key actually used for verification — possible forgery."
                    )
                    has_failure = True
            else:
                console.print("  [yellow]No public key in package — cannot verify signature[/yellow]")
        except Exception as e:
            console.print(f"  Signature:       [red]INVALID: {_signature_failure(e)}[/red]")
            _remediation_hint(_HINT_RUN_TAMPER, indent="  ")
            has_failure = True
    else:
        console.print("  [yellow]No content integrity signature in package[/yellow]")

    # A pinned identity: the latest run is signed by one of those the auditor
    # pinned, whatever the platform says beside it. The platform's own
    # signature, or a key's PEM the package merely carries, is not one.
    if (expected_ci_identity or key_pin) and not (
            dsse_verified or (provenance_verified and expected_ci_identity)):
        console.print(
            "  Identity pin:    [red]NOT SATISFIED[/red] (the run is not signed by "
            + " or ".join(
                ([f"the CI identity {expected_ci_identity!r}"] if expected_ci_identity else [])
                + ([f"the key {key_pin!r}"] if key_pin else []))
            + "). Possible causes: the run was signed another way, which needs its own "
            "pin, was signed by the platform alone, or the report was forged.")
        has_failure = True
    elif not (expected_ci_identity or key_pin) and not provenance_verified:
        console.print(
            "  Identity pin:    [yellow]SKIPPED[/yellow] (no identity pinned: only the "
            "platform says whose run this is)")

    # What the package shows of the latest run is what the run signed. The
    # statement is the customer's; everything beside it is the platform's
    # copy, under the platform's own signatures.
    for _predicate in signed_predicates:
        from .evidence_ties import copies_problem, shown_problem

        _run_shown = pkg.get("verification_run")
        _run_shown = _run_shown if isinstance(_run_shown, dict) else {}
        _model_shown = pkg.get("model") if isinstance(pkg.get("model"), dict) else {}
        _difference = shown_problem(
            _predicate, model_id=_model_shown.get("id"), results=_run_shown.get("results"),
            pipeline=_run_shown.get("pipeline")) or copies_problem(
                pkg, _run_shown.get("results") or [])
        if _difference:
            console.print("  As signed:       [red]NO[/red] (what the package shows of the run "
                          f"is not what was signed: {_difference})")
            _remediation_hint(_HINT_RUN_TAMPER, indent="  ")
            has_failure = True
        else:
            console.print("  As signed:       [green]YES[/green] (model, pipeline and results)")

    # The workspace's post-quantum companion, pinned: the latest run, however
    # it was signed (a customer DSSE row over its bundle's PAE).
    if expected_workspace_pq_fingerprint:
        if not ci:
            console.print("  Workspace PQ pin: [red]FAILED: the package carries no run "
                          "for the pinned companion to have signed[/red]")
            has_failure = True
        else:
            _pin_failure = _workspace_pq_pin_failure(
                ci, stored_hash or ci.get("results_hash", ""),
                expected_workspace_pq_fingerprint)
            if _pin_failure:
                console.print(f"  Workspace PQ pin: [red]FAILED: {_pin_failure}[/red]")
                has_failure = True
            else:
                console.print("  Workspace PQ pin: [green]MATCHED[/green] (ML-DSA-87 by the "
                              "pinned companion over the run's "
                              + ("DSSE PAE)" if ci.get("key_source") == "customer_dsse"
                                 else "results hash)"))

    # End of the cryptographic evidence blocks — keep the captured
    # segment for replay after the summary. Everything from here to the
    # end of the composition section is enumeration detail: in summary
    # mode it is captured and discarded, and re-rendered as counts from
    # the structured data below.
    render.capture_keep()
    render.capture_begin()

    # --- Results ---
    # Normalise pkg sub-fields to their expected types so a forged
    # package with mismatched types (e.g. `"controls": []` instead of
    # an object, `"assertions_by_control": "string"`, `"sufficiency":
    # null`) doesn't crash the auditor's CI gate with AttributeError
    # mid-loop. Same hardening pattern applied to content_integrity
    # earlier; the security outcome is unchanged either way (exit
    # non-zero), but the message stays clean instead of being a Python
    # traceback.
    vr_raw = pkg.get("verification_run")
    vr = vr_raw if isinstance(vr_raw, dict) else {}
    results_raw = vr.get("results", [])
    results = results_raw if isinstance(results_raw, list) else []
    # Backend emits `controls` as a list of dicts (rich shape). Older
    # tooling sometimes saw a dict shape. Normalise both into a dict
    # keyed by control id so downstream lookups don't have to branch.
    controls_raw = pkg.get("controls", [])
    if isinstance(controls_raw, list):
        controls_map = {
            c.get("id"): c for c in controls_raw
            if isinstance(c, dict) and c.get("id")
        }
    elif isinstance(controls_raw, dict):
        controls_map = controls_raw
    else:
        controls_map = {}
    assumptions_raw = pkg.get("assumptions", [])
    if isinstance(assumptions_raw, list):
        assumptions_map = {
            a.get("id"): a for a in assumptions_raw
            if isinstance(a, dict) and a.get("id")
        }
    elif isinstance(assumptions_raw, dict):
        assumptions_map = assumptions_raw
    else:
        assumptions_map = {}
    # Flat lookup maps from the audit envelope. Fall back to walking
    # the rich nested lists when these are absent (older envelope
    # shapes that didn't include the flat maps).
    assertions_by_ctrl_raw = pkg.get("assertions_by_control")
    assertions_by_ctrl = assertions_by_ctrl_raw if isinstance(assertions_by_ctrl_raw, dict) else {}
    assertions_by_asm_raw = pkg.get("assertions_by_assumption")
    assertions_by_asm = assertions_by_asm_raw if isinstance(assertions_by_asm_raw, dict) else {}
    # A functional test's, and those about a node of the model's tree: no
    # result names its parent, so it is found here.
    functional_map = {
        str(f["id"]): f for section in ("functional_tests", "node_assertions")
        for f in (pkg[section] if isinstance(pkg.get(section), list) else [])
        if isinstance(f, dict) and f.get("id")
    }
    by_fn_raw = pkg.get("assertions_by_functional_test")
    assertions_by_fn = {
        **{fid: f.get("assertions") for fid, f in functional_map.items()},
        **(by_fn_raw if isinstance(by_fn_raw, dict) else {}),
    }
    sufficiency_raw = pkg.get("sufficiency")
    sufficiency_map = sufficiency_raw if isinstance(sufficiency_raw, dict) else {}

    def _aid_in(asserts) -> bool:
        # Tolerant of either list-of-dicts or list-of-strings.
        if not isinstance(asserts, list):
            return False
        return any(
            (isinstance(a, dict) and a.get("id") == aid)
            or (isinstance(a, str) and a == aid)
            for a in asserts
        )

    # Group results by parent identity (control or assumption).
    # Resolution order:
    #   1. Per-result denorm fields (control_id / assumption_id) when
    #      present in the envelope; primary path because it survives
    #      lookup-table staleness from soft-deletes / multi-version drift.
    #   2. Flat lookup maps (assertions_by_control / assertions_by_assumption).
    #   3. Rich nested lists (controls[].assertions, assumptions[].assertions).
    #   4. Truly orphaned — bucket separately so the auditor can flag
    #      it as a data-integrity issue rather than mis-grouping it.
    by_ctrl: dict = {}
    by_asm: dict = {}
    by_fn: dict = {}
    unmapped_results: list = []
    malformed_count = 0
    for r in results:
        if not isinstance(r, dict):
            malformed_count += 1
            continue
        aid = r.get("assertion_id")
        if not aid:
            malformed_count += 1
            continue
        ctrl_id = (r.get("control_id") or "").strip()
        as_id = (r.get("assumption_id") or "").strip()

        if not ctrl_id and not as_id:
            for cid, asserts in assertions_by_ctrl.items():
                if _aid_in(asserts):
                    ctrl_id = cid
                    break
            if not ctrl_id:
                for asid, asserts in assertions_by_asm.items():
                    if _aid_in(asserts):
                        as_id = asid
                        break

        if not ctrl_id and not as_id:
            for cid, c in controls_map.items():
                if _aid_in(c.get("assertions") if isinstance(c, dict) else None):
                    ctrl_id = cid
                    break
            if not ctrl_id:
                for asid, asm in assumptions_map.items():
                    if _aid_in(asm.get("assertions") if isinstance(asm, dict) else None):
                        as_id = asid
                        break

        ft_id = "" if ctrl_id or as_id else next(
            (fid for fid, asserts in assertions_by_fn.items() if _aid_in(asserts)), "")

        if ctrl_id:
            by_ctrl.setdefault(ctrl_id, []).append(r)
        elif as_id:
            by_asm.setdefault(as_id, []).append(r)
        elif ft_id:
            by_fn.setdefault(ft_id, []).append(r)
        else:
            unmapped_results.append(r)

    total_pass = sum(
        1 for r in results
        if isinstance(r, dict) and r.get("result") == "pass"
    )
    total_fail = sum(
        1 for r in results
        if not isinstance(r, dict) or r.get("result") != "pass"
    )
    if malformed_count:
        console.print(
            f"\n  [red]{malformed_count} malformed result entr"
            f"{'y' if malformed_count == 1 else 'ies'} (missing required "
            "fields). Treating as failure to avoid silent acceptance of "
            "structurally-invalid packages.[/red]"
        )
        has_failure = True

    # The controls evidence is filed under, whichever of them the latest run
    # reported on.
    evidenced = set(by_ctrl) | {
        cid for cid, asserts in assertions_by_ctrl.items() if asserts} | {
        cid for cid, c in controls_map.items()
        if isinstance(c, dict) and c.get("assertions") and not c.get("deleted")}
    ctrl_count = len(evidenced)
    asm_count = len(by_asm)
    suff_count = sum(
        1 for cid in evidenced
        if isinstance(sufficiency_map.get(cid), dict)
        and sufficiency_map[cid].get("status") == "sufficient"
    )
    insuff_count = sum(
        1 for cid in evidenced
        if isinstance(sufficiency_map.get(cid), dict)
        and sufficiency_map[cid].get("status") == "insufficient"
    )

    header_parts = [f"{len(results)} assertions"]
    if ctrl_count:
        header_parts.append(f"{ctrl_count} controls")
    if asm_count:
        header_parts.append(f"{asm_count} assumptions")
    console.print(f"\n[bold]Results ({', '.join(header_parts)})[/bold]")

    def _render_assertion_result(r: dict) -> None:
        nonlocal has_failure
        passed = r.get("result") == "pass"
        icon = "[green]✓[/green]" if passed else "[red]✗[/red]"
        tier = r.get("tier", "?")
        details_raw = r.get("details", "")
        details = details_raw if isinstance(details_raw, str) else ""
        reasoning_raw = r.get("reasoning", details)
        reasoning = reasoning_raw if isinstance(reasoning_raw, str) else ""
        aid_local = r.get("assertion_id", "<unknown>")
        console.print(f"    {icon} {aid_local}  Tier {tier} {'PASS' if passed else 'FAIL'}")
        if reasoning:
            if not passed:
                for line in reasoning.split("\n"):
                    console.print(f"      {line}")
                has_failure = True
            else:
                first_line = reasoning.split(".")[0] + "." if "." in reasoning else reasoning[:100]
                console.print(f"      {first_line}")

    if by_ctrl:
        if by_asm or unmapped_results:
            console.print("\n[bold]Controls[/bold]")
        for ctrl_id, ctrl_results in sorted(by_ctrl.items()):
            ctrl = controls_map.get(ctrl_id, {})
            ctrl = ctrl if isinstance(ctrl, dict) else {}
            desc = ctrl.get("description", "")
            deleted = bool(ctrl.get("deleted", False))
            marker = " [yellow](retired)[/yellow]" if deleted else ""
            console.print(f"\n  [bold]{ctrl_id}[/bold]{marker}  {desc}")
            for r in ctrl_results:
                _render_assertion_result(r)
            suff = sufficiency_map.get(ctrl_id, {})
            suff = suff if isinstance(suff, dict) else {}
            suff_status = suff.get("status", "pending")
            suff_details = suff.get("details", "")
            if suff_status == "sufficient":
                console.print(f"    Sufficiency: [green]SUFFICIENT[/green]")
            elif suff_status == "insufficient":
                console.print(f"    Sufficiency: [blue]INSUFFICIENT[/blue]")
                if suff_details:
                    console.print(f"      {suff_details}")
            else:
                console.print(f"    Sufficiency: [yellow]{suff_status}[/yellow]")

    if by_asm:
        console.print("\n[bold]Assumptions[/bold]")
        console.print(
            "  [dim](Sufficiency does not apply: assumptions are external "
            "trust statements, not implementations to accumulate evidence "
            "for. The verdict reports per-assertion pass/fail only.)[/dim]"
        )
        for as_id, as_results in sorted(by_asm.items()):
            asm = assumptions_map.get(as_id, {})
            asm = asm if isinstance(asm, dict) else {}
            desc = asm.get("description", "")
            deleted = bool(asm.get("deleted", False))
            status = asm.get("status", "")
            marker = " [yellow](retired)[/yellow]" if deleted else ""
            status_marker = f" [dim]({status})[/dim]" if status and status != "active" else ""
            console.print(f"\n  [bold]{as_id}[/bold]{marker}{status_marker}  {desc}")
            for r in as_results:
                _render_assertion_result(r)

    if by_fn:
        console.print("\n[bold]Functional tests and models[/bold]")
        for ft_id, ft_results in sorted(by_fn.items()):
            desc = functional_map.get(ft_id, {}).get("description", "")
            console.print(f"\n  [bold]{ft_id}[/bold]  {desc}")
            for r in ft_results:
                _render_assertion_result(r)

    if unmapped_results:
        console.print("\n[yellow bold]Unmapped results[/yellow bold]")
        console.print(
            "  These results reference assertions that don't appear in either\n"
            "  the controls or assumptions blocks of this package. Possible\n"
            "  causes: assertion hard-deleted after this run; run pulled from\n"
            "  a different model; envelope corrupted between sign and audit."
        )
        for r in unmapped_results:
            _render_assertion_result(r)
        # Cross-reference the envelope's explicit orphan list when
        # provided. When that list and our cross-reference agree we
        # don't need to escalate; when they disagree something is off
        # in either the envelope build or the CLI parse.
        backend_orphans = vr.get("orphan_result_assertion_ids")
        if isinstance(backend_orphans, list) and backend_orphans:
            console.print(
                f"  [dim]Backend marked {len(backend_orphans)} assertion id(s) "
                "as orphaned in this run.[/dim]"
            )

    # --- Findings (full dispositioned set) ---
    # Additive signed section: the open + remediated + dismissed findings, so
    # the auditor sees the live gaps and every disposition decision. Absent on
    # older packs (renders nothing). Informational — never fails the audit.
    _render_findings(pkg)

    # --- Group decisions (behavioural model) ---
    # Additive signed section: how each mitigation group was decided, and
    # for an analysis decision the certificates and proofs it rests on,
    # re-checked here from the texts the package carries. Absent on packages
    # without a behavioural model. A certificate or proof that does not hold
    # up fails the audit; one not re-checked here fails it only under
    # --require-recheck (else it is a caveat).
    behavioural_report = None
    if isinstance(pkg.get("objective_judgements"), dict):
        from .behavioural import check as _behavioural_check
        from .design_bundle import pinned_image as _pinned_image

        behavioural_report = _behavioural_check(
            pkg, run_tools=recheck, timeout=float(recheck_timeout),
            tools_mode=tools_mode, image=_pinned_image())
        _render_behavioural(behavioural_report, pkg)
        if behavioural_report.failed:
            has_failure = True
        if require_recheck and behavioural_report.unsettled():
            console.print(
                f"  [red]{len(behavioural_report.unsettled())} certificate(s) or "
                "proof(s) a decision credits on were not re-checked here, and "
                "--require-recheck is set.[/red]")
            has_failure = True

    # --- Evidence strength (clause_strength) ---
    # Additive signed section: each clause's strength beside its sufficiency,
    # with the edges it was composed over. Recomputed here from the edges; a
    # strength the package's own record does not give fails the audit.
    strength_report = None
    if isinstance(pkg.get("clause_strength"), dict):
        from .strength import check as _strength_check

        strength_report = _strength_check(pkg)
        _render_strength(strength_report)
        if strength_report.inconsistent:
            has_failure = True

    # --- Declared controls (declared_commitments) ---
    # Additive signed section: what each declared control was checked
    # against, its declaration and the cross-check's findings. Each clause's
    # and finding's id is recomputed from its words; a record that disagrees
    # with itself, or a control served sufficient with its cross-check
    # missing or a finding no person dismissed, fails the audit.
    commitments_report = None
    if isinstance(pkg.get("declared_commitments"), dict):
        from .commitments import check as _commitments_check

        commitments_report = _commitments_check(pkg)
        _render_commitments(commitments_report)
        if commitments_report.inconsistent:
            has_failure = True

    # --- Run-level provenance (contributing runs) ---
    # Additive envelope keys: `contributing_runs` (one entry per
    # status-determining run, each independently verifiable) and
    # `provenance_health` (the producer's own coverage disclosure).
    # Older envelopes carry neither — the audit degrades gracefully to
    # the latest-run evidence above, with run-level coverage reported
    # as unknown rather than failed.
    contributing_runs_raw = pkg.get("contributing_runs")
    provenance_health_raw = pkg.get("provenance_health")
    run_prov = None
    run_disclosure_present = isinstance(contributing_runs_raw, list) or isinstance(
        provenance_health_raw, dict
    )
    if isinstance(provenance_health_raw, dict):
        _render_provenance_health(provenance_health_raw)
    signed_runs: list = [(str(vr.get("id") or ""), p) for p in signed_predicates]
    if isinstance(contributing_runs_raw, list) and contributing_runs_raw:
        run_prov = _verify_contributing_runs(
            contributing_runs_raw,
            key_url=key_url,
            expected_ci_identity=expected_ci_identity,
            expected_issuer=expected_issuer,
            sigstore_tuf_url=sigstore_tuf_url,
            sigstore_trust_config_path=sigstore_trust_config_path,
            pq_trust=pq_trust,
            workspace_pq_pin=expected_workspace_pq_fingerprint or "",
            key_pin=key_pin,
            model_id=str((pkg.get("model") or {}).get("id") or "")
            if isinstance(pkg.get("model"), dict) else "",
            signed=signed_runs,
        )
        if run_prov["failed"]:
            has_failure = True
    elif isinstance(contributing_runs_raw, list):
        console.print(
            "\n[bold]Contributing runs (0)[/bold]"
        )
        console.print(
            "  [yellow]The report discloses run-level provenance but "
            "embeds no contributing runs.[/yellow]"
        )

    # --- What the package files, held to what was signed ---
    # Every status names the run it is of. One a signed result denies fails
    # the audit. A pass no signed result shows is the platform's word alone:
    # it fails under a pinned identity, and keeps the verdict partial without.
    from .evidence_ties import standing as _standing

    filed_report = _standing(pkg, signed_runs, reported=[
        r["assertion_id"] for rs in (*by_ctrl.values(), *by_asm.values()) for r in rs])
    _render_standing(filed_report, pinned=bool(expected_ci_identity or key_pin))
    if filed_report.contradicted or filed_report.failing or (
            filed_report.not_shown and (expected_ci_identity or key_pin)):
        has_failure = True

    # --- What the evidence was approved for ---
    # Each assertion as the package files it, against the approvals the
    # verified runs signed. A difference is a caveat, not a failure: a control
    # is merged or refined for good reasons, and the check still passed.
    from rich.markup import escape

    from .evidence_ties import check as _ties_check

    ties_report = _ties_check(pkg, [p for _run, p in signed_runs])
    if ties_report is not None:
        _render_ties(ties_report)

    # --- Composition (recursive-tree effective view) ---
    # Additive section emitted by post-#835 backends when
    # TREE_COMPOSITION_ENABLED is on for the source workspace. Absent on
    # older packs and packs from workspaces with the flag off — that's
    # the silent no-op path. Failure to compute on the backend side
    # produces {"available": false, "error": ...} which we render as a
    # single warning line rather than skipping the section entirely.
    comp_raw = pkg.get("composition")
    if isinstance(comp_raw, dict):
        if _render_composition(comp_raw):
            has_failure = True

    # End of the enumeration detail region.
    render.capture_discard()

    # Detect whether the legacy `signature` + `results_hash` fields were
    # populated. The manifest path is the strong, whole-body integrity
    # claim; the legacy fields are kept for one backward-compat release
    # window and will be removed in a follow-up.
    legacy_fields_present = bool(
        ci and isinstance(ci, dict)
        and ci.get("signature") and ci.get("results_hash")
    )

    # Orphans are a package-integrity failure, not a sufficiency or
    # cryptographic-chain issue. Default fail-closed (same precedent as
    # bundle signature INVALID and the --require-verification flag): a
    # single verdict floating free of any control or assumption means
    # the auditor can't verify CONSISTENCY of the package, and
    # consistency is a precondition for trusting any other check.
    # ``--allow-orphan-results`` lets an auditor who's manually
    # reviewed the orphans (e.g., known-benign data-migration race)
    # downgrade the verdict to PARTIALLY VERIFIED.
    if unmapped_results and not allow_orphan_results:
        has_failure = True

    # --- Trust contract summary ---
    def _print_trust_contract() -> None:
        console.print()
        console.print("[bold]Trust contract[/bold]")
        if provenance_verified:
            console.print(
                "  Cryptographic chain:    [green]VERIFIED[/green] "
                "(Sigstore bundle + Rekor inclusion + bundle-bind)"
            )
        elif bundle_json:
            console.print(
                "  Cryptographic chain:    [red]FAILED[/red] "
                "(bundle present but did not verify cleanly)"
            )
        else:
            console.print(
                "  Cryptographic chain:    [yellow]ABSENT[/yellow] "
                "(no Sigstore bundle in package)"
            )
        if manifest_verified:
            if legacy_fields_present:
                console.print(
                    "  Audit-pack manifest:    [green]VERIFIED[/green] "
                    "(whole-body coverage via signed section hashes; "
                    "legacy results_hash + signature ignored — deprecated)"
                )
            else:
                console.print(
                    "  Audit-pack manifest:    [green]VERIFIED[/green] "
                    "(whole-body coverage via signed section hashes)"
                )
        elif manifest_present:
            console.print(
                "  Audit-pack manifest:    [red]FAILED[/red] "
                "(manifest fields present but did not verify)"
            )
        else:
            console.print(
                "  Audit-pack manifest:    [yellow]ABSENT[/yellow] "
                "(pack predates manifest signing; legacy signature only)"
            )
            # Legacy-only verification path: the legacy `signature` over
            # `results_hash` covers only `verification_run.results`. Model
            # state, controls, assumptions, assertions, and composition are
            # NOT signature-bound by the legacy path. Issue an advisory so
            # the auditor knows the verification scope is narrower than the
            # manifest path's whole-body coverage, and the pack issuer
            # should update Mipiti to a release that emits the manifest.
            # Advisory only — does NOT change the verdict or exit code: the
            # legacy verification still produces a valid result for what it
            # covers. The summary mode carries the same advisory in its
            # Caveats section instead.
            if legacy_fields_present and render.full:
                console.print(
                    "  [yellow]WARNING[/yellow] [yellow]Legacy-only "
                    "signature path — verification scope is narrow.[/yellow]"
                )
                console.print(
                    "    [yellow]The legacy `signature` over `results_hash` "
                    "binds only `verification_run.results`.[/yellow]"
                )
                console.print(
                    "    [yellow]The model definition, controls, assumptions, "
                    "assertions, and composition[/yellow]"
                )
                console.print(
                    "    [yellow]section are NOT signature-bound by the "
                    "legacy path — tampering of those[/yellow]"
                )
                console.print(
                    "    [yellow]sections is not detected by legacy "
                    "verification alone.[/yellow]"
                )
                console.print(
                    "    [yellow]Action: ask the pack issuer (operator) to "
                    "update Mipiti to a release that[/yellow]"
                )
                console.print(
                    "    [yellow]emits the signed audit-pack manifest. The "
                    "legacy fields are deprecated and[/yellow]"
                )
                console.print(
                    "    [yellow]will be removed in a future "
                    "release.[/yellow]"
                )
        if content_verified:
            console.print(
                "  Content-integrity sig:  [green]VERIFIED[/green]"
            )
        elif content_anchored_in_sigstore:
            # Sigstore was the authoritative trust anchor for this row and
            # the inline content_integrity signature was intentionally not
            # checked. Reporting FAILED here would mis-describe the state:
            # the signature wasn't tried-and-broken, it was deliberately
            # skipped because the upstream Sigstore bundle covers the same
            # claim with a stronger transparency-log proof.
            console.print(
                "  Content-integrity sig:  [yellow]SKIPPED[/yellow] "
                "(Sigstore provenance is the trust anchor for this row)"
            )
        elif ci and ci.get("signature"):
            console.print(
                "  Content-integrity sig:  [red]FAILED[/red] "
                "(signature present but did not verify)"
            )
        elif provenance_verified:
            console.print(
                "  Content-integrity sig:  [yellow]SKIPPED[/yellow] "
                "(Sigstore provenance is the trust anchor for this row)"
            )
        else:
            console.print(
                "  Content-integrity sig:  [yellow]ABSENT[/yellow]"
            )
        # Run-level provenance summary. UNKNOWN (not a failure) for
        # envelopes that predate the contributing-runs disclosure — for
        # those reports the audit above reflects latest-run evidence only
        # and run-level provenance coverage is unknown.
        if run_prov is not None:
            _ver = run_prov["counts"][_RUN_STATUS_VERIFIED]
            _total = run_prov["total"]
            _tamper = run_prov["counts"][_RUN_STATUS_TAMPER]
            _unpinned = run_prov["counts"][_RUN_STATUS_UNPINNED]
            if run_prov["failed"]:
                console.print(
                    f"  Run-level provenance:   [red]FAILED[/red] "
                    f"({_ver}/{_total} run(s) verified, "
                    f"{_tamper} tamper-mismatch"
                    + (f", {_unpinned} key not pinned" if _unpinned else "") + ")"
                )
            elif _ver == _total and not (filed_report.not_shown
                                         or filed_report.contradicted):
                console.print(
                    f"  Run-level provenance:   [green]VERIFIED[/green] "
                    f"({_ver}/{_total} run(s), full assertion coverage)"
                )
            else:
                _ns = len(filed_report.not_shown)
                _ns_part = f", {_ns} assertion(s) not shown" if _ns else ""
                console.print(
                    f"  Run-level provenance:   [yellow]PARTIAL[/yellow] "
                    f"({_ver}/{_total} run(s) verified{_ns_part})"
                )
        elif run_disclosure_present:
            console.print(
                "  Run-level provenance:   [yellow]NONE[/yellow] "
                "(disclosed, but no contributing runs embedded)"
            )
        else:
            console.print(
                "  Run-level provenance:   [yellow]UNKNOWN[/yellow] "
                "(report predates run-level provenance disclosure; "
                "latest-run evidence only)"
            )
        if behavioural_report is not None and behavioural_report.rechecks():
            _all = len(behavioural_report.rechecks())
            _done = behavioural_report.count("rechecked")
            if behavioural_report.failed:
                state = "[red]FAILED[/red]"
            elif _done == _all:
                state = "[green]RE-CHECKED[/green]"
            else:
                state = "[yellow]PARTIAL[/yellow]"
            console.print(
                f"  Certificates & proofs:  {state} ({_done}/{_all} re-checked here)"
            )
        # Auditor pin enforcement.
        pin_lines = [
            ("Identity (SAN/issuer):  ", expected_ci_identity, "--expected-ci-identity"),
            ("Customer's own key:     ", key_pin, "--expected-customer-key"
             if expected_customer_key_path else "--expected-workspace-key"),
            ("Model ID:               ", expected_model_id, "--expected-model-id"),
            ("Commit SHA:             ", expected_commit_sha, "--expected-commit-sha"),
            ("Source digest:          ", expected_source_digest, "--expected-source-digest"),
        ]
        for label, pin_value, flag_name in pin_lines:
            if pin_value:
                # Pinned. Outcome (matched / mismatched / failed) is
                # already reported in the per-section output above; the
                # summary states only that the pin was active.
                console.print(
                    f"  {label}[green]ENFORCED[/green] "
                    f"({flag_name} = {pin_value!r})"
                )
            else:
                console.print(
                    f"  {label}[yellow]not enforced[/yellow] "
                    f"(supply {flag_name} to gate on this)"
                )

    # --- Verdict ---
    # Emit a verdict that accurately describes what was actually
    # verified. The counts are of the assertions the package files, never of
    # the latest run's rows, which may be a part of them. Control- and
    # assumption-bound ones are told apart: assumptions are external trust
    # statements, which sufficiency does not apply to.
    def _assertion_breakdown() -> str:
        parts = []
        for section, word in (("controls", "control"), ("assumptions", "assumption"),
                              ("functional_tests", "functional-test"),
                              ("node_assertions", "model")):
            total = sum(1 for f in filed_report.filed if f[1] == section)
            if total or (section == "controls" and not filed_report.filed):
                passing = sum(1 for f in filed_report.passing if f[1] == section)
                parts.append(f"{passing}/{total} {word} assertions pass")
        if unmapped_results:
            unmapped_pass = sum(1 for r in unmapped_results if r.get("result") == "pass")
            parts.append(f"{unmapped_pass}/{len(unmapped_results)} unmapped pass")
        if ctrl_count:
            parts.append(f"{suff_count}/{ctrl_count} controls sufficient")
        return ", ".join(parts)

    def _print_verdict() -> None:
        console.print()
        if has_failure or total_fail > 0:
            if unmapped_results and not allow_orphan_results and total_fail == 0:
                # Specific framing for the orphan-fail case so the auditor
                # immediately understands this is an integrity issue, not a
                # cryptographic-chain failure or assertion verdict failure.
                verified_parts = []
                if provenance_verified:
                    verified_parts.append("provenance authentic")
                if manifest_verified:
                    verified_parts.append("pack manifest authentic")
                if content_verified or content_anchored_in_sigstore:
                    verified_parts.append("content intact")
                chain_state = ", ".join(verified_parts) if verified_parts else "no cryptographic chain"
                console.print(
                    f"[red bold]Verdict: FAILED[/red bold] — package contains "
                    f"{len(unmapped_results)} unmappable result(s); refusing to "
                    f"certify an internally-inconsistent audit."
                )
                console.print(
                    f"  Cryptographic chain itself is INTACT ({chain_state})."
                )
                console.print(
                    "  Each unmappable result's assertion_id appears nowhere in "
                    "the controls or\n  assumptions blocks. Possible causes: "
                    "assertion hard-deleted after this run;\n  envelope tampered "
                    "post-signing; verification run attached to wrong model.\n"
                    "  To override after manual review of the orphan list above:\n"
                    "  [bold]mipiti-verify audit ... --allow-orphan-results[/bold]"
                )
            else:
                console.print(f"[red bold]Verdict: FAILED[/red bold] — {_assertion_breakdown()}")
        elif unmapped_results:
            # ``--allow-orphan-results`` was supplied. Render as PARTIALLY
            # VERIFIED with the orphan count so the verdict line still
            # reflects the package's known inconsistency — overriding the
            # fail-close shouldn't make the inconsistency invisible.
            verified_parts = []
            if provenance_verified:
                verified_parts.append("provenance authentic")
            if manifest_verified:
                verified_parts.append("pack manifest authentic")
            if content_verified or content_anchored_in_sigstore:
                verified_parts.append("content intact")
            prefix = ", ".join(verified_parts) + ", " if verified_parts else ""
            console.print(
                f"[blue bold]Verdict: PARTIALLY VERIFIED[/blue bold] — {prefix}"
                f"{_assertion_breakdown()} ({len(unmapped_results)} orphan, "
                f"--allow-orphan-results override active)"
            )
        elif not provenance_verified and not content_verified and not manifest_verified:
            # No cryptographic verification ran. Don't claim authenticity.
            console.print(
                f"[yellow bold]Verdict: UNVERIFIED[/yellow bold] — no Sigstore "
                f"provenance and no content_integrity signature were verified. "
                f"This package contains no cryptographic evidence of authenticity. "
                f"{_assertion_breakdown()}"
            )
        elif filed_report.not_shown or (ctrl_count > 0 and suff_count < ctrl_count):
            # A pass no signed run shows is the platform's word alone.
            # Any non-sufficient control (insufficient OR pending) demotes
            # the verdict to PARTIALLY VERIFIED. "Pending" means the
            # sufficiency evaluation hasn't completed yet (e.g. the
            # backend's LLM-collective check is queued); the proof is
            # incomplete, so claiming a flat VERIFIED would overstate.
            verified_parts = []
            if provenance_verified:
                verified_parts.append("provenance authentic")
            if manifest_verified:
                verified_parts.append("pack manifest authentic")
            if content_verified or content_anchored_in_sigstore:
                verified_parts.append("content intact")
            prefix = ", ".join(verified_parts) + ", " if verified_parts else ""
            # Build a precise breakdown of WHY the controls aren't sufficient
            # so the auditor can act.
            pending_count = ctrl_count - suff_count - insuff_count
            breakdown_parts = []
            if filed_report.not_shown:
                breakdown_parts.append(f"{len(filed_report.not_shown)} assertion(s) shown by "
                                       "no signed run")
            if insuff_count > 0:
                breakdown_parts.append(f"{insuff_count} insufficient")
            if pending_count > 0:
                breakdown_parts.append(f"{pending_count} pending")
            breakdown = " (" + ", ".join(breakdown_parts) + ")" if breakdown_parts else ""
            console.print(
                f"[blue bold]Verdict: PARTIALLY VERIFIED[/blue bold] — {prefix}"
                f"{_assertion_breakdown()}{breakdown}"
            )
        else:
            verified_parts = []
            if provenance_verified:
                verified_parts.append("provenance authentic")
            if manifest_verified:
                verified_parts.append("pack manifest authentic")
            if content_verified or content_anchored_in_sigstore:
                verified_parts.append("content intact")
            prefix = ", ".join(verified_parts) + ", " if verified_parts else ""
            console.print(
                f"[green bold]Verdict: VERIFIED[/green bold] — {prefix}"
                f"{_assertion_breakdown()}"
            )

    # --- Summary-mode sections ---
    # Each renders one block of the workpaper summary from the
    # structured state collected above. Detail auto-expands only for
    # elements that failed or degraded; everything else is a count.

    def _register_caveats() -> None:
        if not bundle_json:
            render.caveat(
                "No Sigstore provenance in package.", _HINT_NO_SIGSTORE
            )
        if legacy_fields_present and not manifest_present:
            render.caveat(
                "Legacy-only signature path — verification scope is "
                "narrow. The legacy `signature` over `results_hash` binds "
                "only `verification_run.results`; the model definition, "
                "controls, assumptions, assertions, and composition "
                "sections are NOT signature-bound by the legacy path.",
                "Ask the pack issuer (operator) to update Mipiti to a "
                "release that emits the signed audit-pack manifest; the "
                "legacy fields are deprecated.",
            )
        if isinstance(provenance_health_raw, dict):
            for message, hint in _provenance_health_caveats(
                provenance_health_raw
            ):
                render.caveat(message, hint)
        if filed_report.not_shown:
            render.caveat(
                f"{len(filed_report.not_shown)} assertion(s) are filed as passing, or with no "
                "status, and no signed run in the package shows it (see Filed statuses).",
                _HINT_NOT_SHOWN,
            )
        if filed_report.pending:
            render.caveat(f"{len(filed_report.pending)} assertion(s) are filed with a tier "
                          "still pending: the report claims nothing of it.")
        if run_prov is not None:
            # Notes attached to VERIFIED runs (e.g. an unbindable
            # bundle on a run that still verified via hash+signature)
            # are not shown under the run line in summary mode — they
            # surface here so nothing warning-grade is dropped.
            for row in run_prov["display_rows"]:
                if row["status"] == _RUN_STATUS_VERIFIED:
                    for message, hint, _style in row["notes"]:
                        render.caveat(message, hint)
        if ties_report is not None and ties_report.differing:
            render.caveat(
                f"{len(ties_report.differing)} assertion(s) are filed as evidence for "
                "something other than what the customer's side approved them for, or its "
                "text changed since: "
                + escape("; ".join(f"{f.assertion_id} {f.problem}"
                                   for f in ties_report.differing[:10]))
                + ("; …" if len(ties_report.differing) > 10 else ""),
                "Read each beside its control. 'mipiti-verify approve' lists them for the "
                "repository's approvers.",
            )
        if behavioural_report is not None:
            for tool, why in sorted(behavioural_report.tools_missing.items()):
                render.caveat(f"Certificates and proofs not re-checked here: {why}.")
            unsettled = behavioural_report.unsettled()
            if unsettled:
                missing = sum(1 for r in unsettled if r.status == "missing")
                render.caveat(
                    f"{len(unsettled)} certificate(s) or proof(s) a decision "
                    f"credits on were not re-checked here"
                    + (f" ({missing} not carried by the package)" if missing else "")
                    + ".",
                    "Re-run with the pinned Apalache and tlapm installed; pass "
                    "--require-recheck to make this a failure.",
                )
            for d in behavioural_report.decisions:
                if d.runs_limit and d.credits_alone:
                    render.caveat(f"{d.co_id} {d.subject}: {d.runs_limit}")
                    break
        if isinstance(comp_raw, dict):
            if comp_raw.get("available") is False:
                err = comp_raw.get("error", "composition_compute_failed")
                render.caveat(
                    f"Composition unavailable: {err} — the rest of the "
                    "audit pack (controls, assertions, sufficiency) is "
                    "unaffected; composition is an additive view."
                )
            dangling = comp_raw.get("dangling_override_linkages")
            if isinstance(dangling, int) and dangling > 0:
                render.caveat(
                    f"{dangling} dangling override linkage(s) — inherited "
                    "assumption overrides whose linked CO ids do not "
                    "resolve to an effective CO. Review the ancestor "
                    "models for CO renames or deletions that broke the "
                    "link."
                )

    def _print_runs_summary() -> None:
        if run_prov is None:
            if isinstance(contributing_runs_raw, list):
                # Disclosed run-level provenance with zero embedded runs.
                console.print("\n[bold]Contributing runs (0)[/bold]")
                console.print(
                    "  [yellow]The report discloses run-level provenance "
                    "but embeds no contributing runs.[/yellow]"
                )
            return
        console.print(
            f"\n[bold]Contributing runs ({run_prov['total']})[/bold]"
        )
        if run_prov["malformed"]:
            _m = run_prov["malformed"]
            console.print(
                f"  [red]{_m} malformed contributing_runs entr"
                f"{'y' if _m == 1 else 'ies'} (not an object) — treating "
                "as failure.[/red]"
            )
        for row in run_prov["display_rows"]:
            console.print(row["line"])
            if row["status"] != _RUN_STATUS_VERIFIED:
                for message, hint, style in row["notes"]:
                    console.print(f"      [{style}]{message}[/{style}]")
                    _remediation_hint(hint)

    def _print_disclosure_crosscheck() -> None:
        if run_prov is None:
            return
        console.print("\n[bold]Producer-disclosure cross-check[/bold]")
        ph = (
            provenance_health_raw
            if isinstance(provenance_health_raw, dict)
            else None
        )
        claimed_mo = ph.get("assertions_manifest_only") if ph else None
        computed = len({f.assertion_id for f in filed_report.not_shown}
                       - {f[0] for f in filed_report.failing})
        if not isinstance(claimed_mo, int):
            console.print(
                "  [yellow]No producer disclosure to cross-check "
                "(provenance_health absent or incomplete).[/yellow]"
            )
        elif claimed_mo == computed:
            console.print(
                f"  [green]AGREES[/green] — producer disclosed "
                f"{claimed_mo} assertion(s) without auditor-verifiable "
                f"run coverage; independent cross-reference finds "
                f"{computed}."
            )
        else:
            console.print(
                f"  [yellow]Producer disclosure disagreement: "
                f"provenance_health.assertions_manifest_only = "
                f"{claimed_mo}, but cross-referencing the embedded runs "
                f"the auditor could verify finds {computed} assertion(s) "
                f"without auditor-verifiable run coverage.[/yellow]"
            )

    def _print_caveats() -> None:
        console.print()
        if not render.caveats:
            console.print("[bold]Caveats[/bold]: none")
            return
        console.print(f"[bold]Caveats ({len(render.caveats)})[/bold]")
        for message, hint in render.caveats:
            console.print(f"  [yellow]• {message}[/yellow]")
            if hint:
                _remediation_hint(hint, indent="      ")

    def _print_results_summary() -> None:
        console.print(f"\n[bold]Results ({', '.join(header_parts)})[/bold]")
        if malformed_count:
            console.print(
                f"  [red]{malformed_count} malformed result entr"
                f"{'y' if malformed_count == 1 else 'ies'} (missing "
                "required fields). Treating as failure to avoid silent "
                "acceptance of structurally-invalid packages.[/red]"
            )
        suff_markup = {
            "sufficient": "[green]sufficient[/green]",
            "insufficient": "[blue]insufficient[/blue]",
        }
        for ctrl_id, ctrl_results in sorted(by_ctrl.items()):
            ctrl = controls_map.get(ctrl_id, {})
            ctrl = ctrl if isinstance(ctrl, dict) else {}
            marker = (
                " [yellow](retired)[/yellow]"
                if bool(ctrl.get("deleted", False))
                else ""
            )
            n_pass = sum(
                1 for r in ctrl_results if r.get("result") == "pass"
            )
            n_fail = len(ctrl_results) - n_pass
            suff = sufficiency_map.get(ctrl_id, {})
            suff = suff if isinstance(suff, dict) else {}
            suff_status = suff.get("status", "pending")
            suff_disp = suff_markup.get(
                suff_status, f"[yellow]{suff_status}[/yellow]"
            )
            fail_disp = (
                f"[red]{n_fail} fail[/red]" if n_fail else f"{n_fail} fail"
            )
            console.print(
                f"  [bold]{ctrl_id}[/bold]{marker}  "
                f"{len(ctrl_results)} assertion(s): {n_pass} pass, "
                f"{fail_disp}  Sufficiency: {suff_disp}"
            )
            for r in ctrl_results:
                if r.get("result") != "pass":
                    _print_assertion_summary_row(r)
            if suff_status == "insufficient" and suff.get("details"):
                console.print(
                    f"    Sufficiency detail: {suff.get('details')}"
                )
        for as_id, as_results in sorted(by_asm.items()):
            asm = assumptions_map.get(as_id, {})
            asm = asm if isinstance(asm, dict) else {}
            marker = (
                " [yellow](retired)[/yellow]"
                if bool(asm.get("deleted", False))
                else ""
            )
            status = asm.get("status", "")
            status_marker = (
                f" [dim]({status})[/dim]"
                if status and status != "active"
                else ""
            )
            n_pass = sum(1 for r in as_results if r.get("result") == "pass")
            n_fail = len(as_results) - n_pass
            fail_disp = (
                f"[red]{n_fail} fail[/red]" if n_fail else f"{n_fail} fail"
            )
            console.print(
                f"  [bold]{as_id}[/bold]{marker}{status_marker}  "
                f"{len(as_results)} assertion(s): {n_pass} pass, "
                f"{fail_disp}  (assumption)"
            )
            for r in as_results:
                if r.get("result") != "pass":
                    _print_assertion_summary_row(r)
        for ft_id, ft_results in sorted(by_fn.items()):
            n_pass = sum(1 for r in ft_results if r.get("result") == "pass")
            n_fail = len(ft_results) - n_pass
            fail_disp = f"[red]{n_fail} fail[/red]" if n_fail else f"{n_fail} fail"
            console.print(f"  [bold]{ft_id}[/bold]  {len(ft_results)} assertion(s): "
                          f"{n_pass} pass, {fail_disp}  (functional test or model)")
            for r in ft_results:
                if r.get("result") != "pass":
                    _print_assertion_summary_row(r)
        if unmapped_results:
            console.print("\n[yellow bold]Unmapped results[/yellow bold]")
            console.print(
                "  These results reference assertions that don't appear in either\n"
                "  the controls or assumptions blocks of this package. Possible\n"
                "  causes: assertion hard-deleted after this run; run pulled from\n"
                "  a different model; envelope corrupted between sign and audit."
            )
            for r in unmapped_results:
                _print_assertion_summary_row(r)
            backend_orphans = vr.get("orphan_result_assertion_ids")
            if isinstance(backend_orphans, list) and backend_orphans:
                console.print(
                    f"  [dim]Backend marked {len(backend_orphans)} "
                    "assertion id(s) as orphaned in this run.[/dim]"
                )

    if render.summary:
        _register_caveats()
        _print_verdict()
        _print_trust_contract()
        _print_runs_summary()
        _render_standing(filed_report, pinned=bool(expected_ci_identity or key_pin))
        _print_disclosure_crosscheck()
        _print_caveats()
        _print_results_summary()
        if behavioural_report is not None:
            console.print("\n[bold]Group decisions[/bold]")
            for line in _behavioural_summary_lines(behavioural_report):
                console.print(line)
        if strength_report is not None and strength_report.controls:
            console.print("\n[bold]Evidence strength[/bold]")
            for line in _strength_summary_lines(strength_report):
                console.print(line)
        if commitments_report is not None and commitments_report.controls:
            console.print("\n[bold]Declared controls[/bold]")
            for line in _commitments_summary_lines(commitments_report):
                console.print(line)
        if ties_report is not None and ties_report.total:
            console.print("\n[bold]Evidence as approved[/bold]")
            console.print(_ties_line(ties_report))
        if isinstance(comp_raw, dict):
            _render_composition_summary(comp_raw)
        evidence_detail = render.take_saved()
        if evidence_detail:
            console.print()
            console.file.write(evidence_detail)
    else:
        _print_trust_contract()
        _print_verdict()
    console.print()

    sys.exit(1 if (has_failure or total_fail > 0) else 0)


@main.command(name="design-bundle")
@click.argument("bundle_file", type=click.Path(exists=True, dir_okay=False))
@click.option("--key-url", default="",
              help="JWKS URL of the Mipiti instance that signed the bundle "
                   "(default: https://api.mipiti.io/.well-known/jwks)")
@click.option("--platform-pubkey", "platform_pubkey_path", default=None,
              type=click.Path(exists=True, dir_okay=False),
              help="PEM public key of the platform, held by the auditor, used "
                   "instead of the JWKS.")
@click.option("--platform-pq-pubkey", "platform_pq_pubkey_path", default=None,
              type=click.Path(exists=True, dir_okay=False),
              help="The platform's ML-DSA-87 public key (PEM, raw, or base64), held "
                   "by the auditor, beside --platform-pubkey: the bundle's "
                   "post-quantum signature is checked against it.")
@click.option("--require-post-quantum/--allow-classical", default=True, show_default=True,
              envvar=REQUIRE_PQ_ENVVAR, expose_value=False,
              callback=lambda _ctx, _param, value: _set_require_post_quantum(value),
              help="By default the bundle is refused unless its manifest carries a "
                   "verifying ML-DSA-87 signature under a key the auditor holds "
                   "(--platform-pq-pubkey, or the platform's key set): the bundle's "
                   "own copy of a key its manifest names is what an ECDSA forger "
                   "could write. --allow-classical accepts the bundle on its ECDSA "
                   f"signature (also {REQUIRE_PQ_ENVVAR}=0).")
@click.option("--recheck", is_flag=True, default=False,
              help="Run Apalache on every certificate and tlapm on every proof.")
@click.option("--tools", "tools_mode", type=click.Choice(["auto", "local", "image"]),
              default="auto", show_default=True,
              help="Where the checkers run: the pinned tools installed here "
                   "(local), the pinned tools image through Docker (image), or "
                   "the installed tools where both are and the image otherwise.")
@click.option("--image", "image", default="",
              help="A tools image you built yourself from mipiti-verify's "
                   "design-check/ directory, by tag or digest, instead of the "
                   "image this release pins. It must hold the pinned tool "
                   "releases.")
@click.option("--jobs", default=1, type=click.IntRange(1, 64), show_default=True,
              help="Certificates and proofs re-checked at once.")
@click.option("--sample", default=0, type=click.IntRange(0), show_default=True,
              help="Re-check only this many obligations, drawn with --seed "
                   "(0: every one).")
@click.option("--seed", default=None, type=int,
              help="Seed of the sample, so another reader draws the same one.")
@click.option("--timeout", "recheck_timeout", default=600, type=int, show_default=True,
              help="Seconds allowed for each Apalache check and each tlapm run.")
def design_bundle(bundle_file: str, key_url: str, platform_pubkey_path: str | None,
                  platform_pq_pubkey_path: str | None, recheck: bool, tools_mode: str,
                  image: str, jobs: int, sample: int, seed: int | None,
                  recheck_timeout: int) -> None:
    """Verify a design proof bundle, and re-check its certificates and proofs.

    Checks the platform's signature over the manifest, every file against
    the manifest's hash, the coverage it states against the obligations
    it lists, and that every obligation decided by a certificate or proof
    has it, of that obligation and its kind. Each certificate and proof is
    checked to be about its own module and claim: the invariant's module
    extends only the certificate's module, states the module's claim, binds
    the constants and nothing else; a proof assumes nothing of its own,
    omits no step, and proves the claim of every behaviour of the module.

    With --recheck, Apalache's three checks run on every certificate (and
    two witnesses that they are not vacuous), and tlapm on every proof,
    with the commands the platform runs, built here: nothing in the bundle
    is executed. --sample K --seed S re-checks K obligations drawn with S.

    Exit 0 when everything holds (and, with --recheck, every certificate
    and proof selected was re-checked here); 1 otherwise.
    """
    from . import behavioural as B
    from . import design_bundle as DB

    try:
        with open(bundle_file, "rb") as fh:
            bundle = DB.read(fh.read())
        fp = DB.embedded_fingerprint(bundle)
    except DB.BundleError as e:
        console.print(f"[red]Not a design proof bundle: {e}[/red]")
        sys.exit(1)

    _JWKS_DOCS.clear()
    trusted = None
    if platform_pubkey_path:
        from cryptography.hazmat.primitives import serialization

        with open(platform_pubkey_path, "rb") as fh:
            trusted = serialization.load_pem_public_key(fh.read())
        console.print(f"  Platform key:    {platform_pubkey_path}")
    elif fp:
        trusted, _, used = _resolve_pubkey_from_jwks(fp, key_url)
        console.print(f"  Platform key:    {fp[:16]}... from {used}")
    # The post-quantum key the auditor holds, else the JWKS's companions (no
    # fetch of its own), else the bundle's copy of the key its manifest names,
    # which the requirement refuses (post_quantum.Check.anchored).
    pq_trust = None
    if platform_pq_pubkey_path:
        from .post_quantum import TrustedKeys
        try:
            pq_trust = TrustedKeys.pinned(
                _read_pq_public_key(platform_pq_pubkey_path),
                DB.fingerprint(trusted) if trusted is not None else "",
                "--platform-pq-pubkey")
        except ValueError as e:
            console.print(f"[red]--platform-pq-pubkey: {e}[/red]")
            sys.exit(2)
    else:
        pq_trust = _pq_trust_from_jwks(key_url)

    tools = None
    if recheck:
        tools, missing = B.resolve_tools(tools_mode, image or DB.pinned_image())
        for why in missing.values():
            console.print(f"  [yellow]{why}[/yellow]")

    result = DB.check(bundle, trusted, recheck=recheck, tools=tools,
                      timeout=float(recheck_timeout), jobs=jobs, sample=sample, seed=seed,
                      pq_trust=pq_trust)
    m = result.manifest
    console.print(f"\n[bold]Design proof bundle[/bold] {m.get('title', '')!s} "
                  f"(model {m.get('model_id', '?')} v{m.get('model_version', '?')}, "
                  f"{m.get('status', '?')})")
    if result.key_fingerprint:
        console.print(f"  Signed by:       {result.key_fingerprint[:16]}...")
    if result.post_quantum is not None and not result.post_quantum.failed:
        _print_pq(result.post_quantum)
    cov = result.coverage
    if cov:
        console.print(f"  Obligations:     {cov['obligations']}: {cov['proved']} proved, "
                      f"{cov['certified']} certified, {cov['to_judge']} to the judge, "
                      f"{cov['not_evaluated']} not evaluated")
    for problem in result.problems:
        console.print(f"  [red]✗ {problem}[/red]")
    for kind in ("certificate", "proof"):
        total = sum(1 for r in result.rechecks if r.kind == kind)
        if not total:
            continue
        failed = result.count(B.FAILED, kind)
        if recheck:
            parts = [f"{result.count(B.RECHECKED, kind)} re-checked"]
            if result.count(B.NOT_RECHECKED, kind):
                parts.append(f"{result.count(B.NOT_RECHECKED, kind)} not re-checked")
        else:
            parts = [f"{total - failed} about their module and claim"]
        if failed:
            parts.append(f"{failed} failed")
        console.print(f"  {kind.capitalize() + 's:':<17}{total}: " + ", ".join(parts))
    for r in result.rechecks:
        if r.status != B.RECHECKED and (recheck or r.status == B.FAILED):
            colour = "red" if r.status == B.FAILED else "yellow"
            console.print(f"    [{colour}]{r.kind} of {r.obligation_id}: {r.status}"
                          f"{' — ' + r.detail if r.detail else ''}[/{colour}]")
    if result.not_sampled:
        console.print(f"  Sample:          {sample} obligation(s) drawn with seed {seed}; "
                      f"{result.not_sampled} not re-checked in this run")
    if not recheck and not result.failed:
        console.print("  [dim]Certificates and proofs checked, not re-run: pass --recheck "
                      "to run Apalache and tlapm on them.[/dim]")
    ok = not result.failed and not (recheck and result.unsettled())
    console.print(f"\n  Verdict:         {'[green]VERIFIED[/green]' if ok else '[red]FAILED[/red]'}")
    sys.exit(0 if ok else 1)
