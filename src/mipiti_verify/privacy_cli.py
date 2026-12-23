"""The commands that set a repository's code privacy up, encrypt and approve
what a model holds, and open what CI encrypted.

Everything the server sends is printed with its unprintable characters
spelled out: a person approves what they read, so nothing served may hide or
rewrite it on their screen.
"""

from __future__ import annotations

import base64
import json
import re
import shlex
import subprocess
import sys
import webbrowser
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import click
import httpx

from . import protect as P
from .approvals import APPROVERS_FILE, ApprovalError, approver_line, problem, tie_problem
from .checkout import Checkout, committed_readers
from .client import MipitiClient, UnsafePath
from .code_refs import PATH_KEY_FILE, RefError, new_key_line
from .machine_keys import MachineKeyError, NoMachineKey, load_approval_key, new_approval_key
from .originals import (
    READERS_FILE,
    OriginalsError,
    Reader,
    lock,
    reader_line,
    share,
)
from .seen_check import SeenError, _git, components_of, opened_state, repo_identity
from .seen_locations import AGENT_KEY, LocationsError, load_agent_key, new_agent_key

#: How many items one request carries.
PAGE = 200


class Refused(Exception):
    """A command that cannot go on, with why."""


def plain(text: Any) -> str:
    """``text`` as a terminal may be sent it."""
    return "".join(c if c.isprintable() else c.encode("unicode_escape").decode("ascii")
                   for c in str(text))


def say(text: str = "", err: bool = False) -> None:
    click.echo("\n".join(plain(line) for line in text.split("\n")), err=err)


@contextmanager
def _told() -> Iterator[None]:
    """A command's own refusals, as one line and exit status 1."""
    try:
        yield
    except (Refused, RefError, ApprovalError, OriginalsError, MachineKeyError, LocationsError,
            SeenError, UnsafePath, httpx.HTTPError) as e:
        say(f"Error: {e}", err=True)
        sys.exit(1)


def _project(command: Any) -> Any:
    return click.option("--project-root", type=click.Path(exists=True), default=".",
                        help="Project root directory")(command)


def _server(command: Any) -> Any:
    command = click.option("--base-url", envvar="MIPITI_BASE_URL", default=None,
                           help="API base URL")(command)
    return click.option("--api-key", envvar="MIPITI_API_KEY", help="Mipiti API key")(command)


def _client(api_key: str | None, base_url: str | None) -> MipitiClient:
    try:
        return MipitiClient(api_key=api_key, base_url=base_url)
    except ValueError as e:
        raise Refused(str(e)) from e


def _repo(checkout: Checkout, named: str = "") -> str:
    repo = named.split("://", 1)[-1].strip("/").lower() if named else repo_identity(checkout.root)
    if repo.count("/") < 2:
        raise Refused("this checkout names no repository: pass --repo HOST/OWNER/NAME")
    return repo


# --- setting up ------------------------------------------------------------------


def _name(name: str | None) -> str:
    if not name:
        raise Refused("name this machine with --name, one word such as alice-laptop: it goes in "
                      "the repository beside the key")
    if not re.fullmatch(r"[A-Za-z0-9._@-]{1,64}", name):
        raise Refused("the name is one word of letters, digits, '.', '_', '@' or '-'")
    return name


def _append(path: Path, line: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    held = path.read_text(encoding="utf-8") if path.exists() else ""
    if held and not held.endswith("\n"):
        held += "\n"
    path.write_text(held + line + "\n", encoding="utf-8")


def _reader_key(name: str | None) -> bytes:
    """This machine's reader key, made where it has none; the public half."""
    try:
        AGENT_KEY.load()
    except NoMachineKey:
        new_agent_key(_name(name))
    return load_agent_key().public_key().public_bytes_raw()


@click.command()
@click.option("--name", default=None, help="One word for this machine, such as alice-laptop")
@click.option("--reader", is_flag=True,
              help="Also list this machine among those who can open the original explanations")
@_project
def init(name: str | None, reader: bool, project_root: str) -> None:
    """Set this repository and this machine up.

    Makes the repository's path key where it has none, this machine's
    approval key, and the line that lets it approve what CI runs. Commit the
    files it names by pull request. Run again, it changes nothing that is
    there.
    """
    with _told():
        checkout, changed = Checkout(Path(project_root)), []
        if (checkout.root / PATH_KEY_FILE).exists():
            _ = checkout.keys
        else:
            _append(checkout.root / PATH_KEY_FILE, new_key_line())
            changed.append(PATH_KEY_FILE)
        approvers = checkout.approvers
        try:
            private = load_approval_key()
        except NoMachineKey:
            _name(name)
            new_approval_key()
            private = load_approval_key()
        public = private.public_key().public_bytes_raw()
        if all(a.public != public for a in approvers):
            line = approver_line(_free(_name(name), [a.name for a in approvers]), public)
            _append(checkout.root / APPROVERS_FILE, line)
            changed.append(APPROVERS_FILE)
        if reader:
            readers = checkout.readers
            opens = _reader_key(name)
            if all(r.public != opens for r in readers):
                _append(checkout.root / READERS_FILE,
                        reader_line(_free(_name(name), [r.name for r in readers]), opens))
                changed.append(READERS_FILE)
        if not changed:
            say("This repository and this machine are set up.")
            return
        say("Commit by pull request:\n" + "\n".join(f"  {c}" for c in changed))
        hidden = [c for c in changed if _git(checkout.root, "check-ignore", c, check=False)]
        if hidden:
            say(f"Git ignores {', '.join(hidden)}: CI would not find them. Un-ignore them.",
                err=True)


def _free(name: str, taken: list[str]) -> str:
    if name in taken:
        raise Refused(f"the name {name} is already listed for another key: choose another")
    return name


# --- encrypting and approving ----------------------------------------------------


def _listed(items: list[P.Item]) -> None:
    for item in items:
        if item.now:
            say(f"\n{item.label or item.ref}")
            for field, value in item.shown.items():
                shown = value if isinstance(value, str) else \
                    json.dumps(value, ensure_ascii=False, sort_keys=True)
                say(f"  {field}: {shown}")


def _apply(model_id: str, project_root: str, repo_name: str, yes: bool, expect: str,
           api_key: str | None, base_url: str | None, only_approve: bool) -> None:
    checkout = Checkout(Path(project_root))
    repo, keys, private = _repo(checkout, repo_name), checkout.keys, load_approval_key()
    public = private.public_key().public_bytes_raw()
    approvers = checkout.approvers
    if all(a.public != public for a in approvers):
        raise Refused(f"{APPROVERS_FILE} does not list this machine's key: run "
                      "'mipiti-verify init'")

    def unapproved(s: dict[str, Any]) -> bool:
        return bool(problem(s.get("approval"), approvers, model_id, str(s.get("type")),
                            s.get("params") or {}, str(s.get("description") or ""))
                    or tie_problem(s.get("approval"), str(s.get("subject") or ""),
                                   str(s.get("subject_text") or "")))

    if yes and not expect:
        raise Refused("--yes needs --expect with the digest printed beside the list you read")
    with _client(api_key, base_url) as client:
        served = client.get_code_references(model_id, repo)
        if only_approve:
            served = [s for s in served if s.get("kind") == "assertion"]
        items = P.read_items(served, keys, model_id, private, unapproved,
                             P.repository_at(checkout.root, load_approval_key).files)
        failed = [i for i in items if i.problem]
        todo = P.changes(items)
        _listed(items)
        for item in failed:
            say(f"\nLeft as it is: {item.label or item.ref}: {item.problem}", err=True)
        if not todo:
            say("Nothing to encrypt or approve.")
            if failed:
                sys.exit(1)
            return
        digest = P.digest(items)
        say(f"\n{len(todo)} to encrypt or approve. Digest: {digest}")
        if expect and expect != digest:
            raise Refused("the list is not the one that digest was printed beside: read it again")
        if not yes and not click.confirm("CI will read and run exactly what is listed. Approve?"):
            raise Refused("nothing was changed")
        for start in range(0, len(todo), PAGE):
            client.protect_references(model_id, repo, todo[start:start + PAGE])
        say("Done.")
        if failed:
            sys.exit(1)


def _confirming(command: Any) -> Any:
    for option in (
            click.option("--expect", default="", help="The digest printed beside the list you "
                                                      "read; refused where the list changed"),
            click.option("--yes", is_flag=True, help="Do not ask (needs --expect)"),
            click.option("--repo", "repo_name", default="",
                         help="HOST/OWNER/NAME (default: this checkout's origin)")):
        command = option(command)
    return _project(_server(command))


@click.command()
@click.argument("model_id")
@_confirming
def approve(model_id: str, **options: Any) -> None:
    """Approve what CI runs for MODEL_ID.

    Lists every assertion no listed key approved as it stands, in full, with
    what it is evidence for, and signs them after one confirmation. One filed
    under another control since, or under a control reworded since, is listed
    again.
    """
    with _told():
        _apply(model_id, only_approve=True, **options)


@click.command()
@click.argument("model_id")
@_confirming
def protect(model_id: str, **options: Any) -> None:
    """Encrypt every path MODEL_ID holds of this repository, and approve its
    assertions, after one confirmation."""
    with _told():
        _apply(model_id, only_approve=False, **options)


@click.command(name="protect-json")
@click.argument("file", type=click.File("r", encoding="utf-8"), default="-")
@click.option("--model", "model_id", default="", help="The model the assertions are for, where "
                                                      "the JSON does not name it")
@_project
def protect_json(file: Any, model_id: str, project_root: str) -> None:
    """Encrypt the paths in a JSON request and approve its assertions.

    Reads FILE, or standard input, and prints the JSON to send. Contacts
    nothing. Assertions need what they are evidence for beside them:
    "evidence_for": {"id": "CTRL-01", "text": "the control's text"}. It is
    signed with each, and left out of what is printed.
    """
    with _told():
        click.echo(json.dumps(P.seal_request(
            _json(file), P.repository_at(Path(project_root), load_approval_key), model_id)))


@click.command(name="open-json")
@click.argument("file", type=click.File("r", encoding="utf-8"), default="-")
@_project
def open_json(file: Any, project_root: str) -> None:
    """Write out the encrypted paths in JSON the server sent.

    Reads FILE, or standard input, and prints it with every reference of this
    repository readable; another repository's stay as they are. Contacts
    nothing.
    """
    with _told():
        value = _json(file)
        repository = P.repository_at(Path(project_root), load_approval_key)
        repository.keys()  # A repository with no key is told, not passed over.
        click.echo(json.dumps(P.open_references(value, repository.keys), ensure_ascii=False))


def _json(file: Any) -> Any:
    try:
        return json.load(file)
    except ValueError as e:
        raise Refused(f"not JSON: {e}") from e


# --- what changed ----------------------------------------------------------------


@click.command()
@click.argument("model_id")
@click.option("--since", required=True, metavar="COMMIT", help="Compare HEAD with this commit")
@_project
@_server
def changed(model_id: str, since: str, project_root: str, api_key: str | None,
            base_url: str | None) -> None:
    """Count the files changed since COMMIT in each component of MODEL_ID.

    Prints the JSON ``reconcile`` takes: counts only, no path.
    """
    with _told():
        root = Checkout(Path(project_root)).root
        repo = _repo(Checkout(root))
        start = _git(root, "rev-parse", "--verify", "--end-of-options",
                     f"{since}^{{commit}}").decode().strip()
        files = [f for f in _git(root, "diff", "--name-only", "--no-renames", "-z", start,
                                 "HEAD").decode("utf-8", "surrogateescape").split("\0") if f]
        with _client(api_key, base_url) as client:
            state = client.get_seen(model_id, repo)
        if state is None:
            raise Refused("this server does not track what a model covers")
        components, whole = components_of(opened_state(state, root, repo), repo)
        # The deepest component holding a file is the one it counts for.
        components = [] if whole else sorted(components, key=lambda c: -len(c.path.strip("/")))
        counts: dict[str, int] = {}
        for f in files:
            held = next((c.id for c in components if c.holds(repo, f)), "")
            counts[held] = counts.get(held, 0) + 1
        in_none = counts.pop("", 0)
        click.echo(json.dumps({"since": start, "files": len(files), "in_none": in_none,
                               "components": counts}, sort_keys=True))


# --- who can open the originals --------------------------------------------------


def _private(service_account: str | None, unwrap: str | None) -> Any:
    """The reader key: this machine's, or a service account's, unwrapped in
    memory by the command given."""
    if not service_account and not unwrap:
        return load_agent_key()
    if not service_account or not unwrap:
        raise Refused("--service-account FILE and --unwrap COMMAND go together")
    from cryptography.hazmat.primitives.asymmetric import mlkem  # noqa: PLC0415

    wrapped = Path(service_account).read_text(encoding="ascii", errors="replace")
    try:
        seed = _through(unwrap, base64.b64decode("".join(wrapped.split()), validate=True))
        return mlkem.MLKEM1024PrivateKey.from_seed_bytes(seed)
    except ValueError as e:
        raise Refused(f"{service_account} did not unwrap to a reader key") from e


def _through(command: str, data: bytes) -> bytes:
    """``data`` through a command of the caller's own, such as a cloud
    provider's KMS client: standard input to standard output, no shell."""
    argv = shlex.split(command)
    try:
        out = subprocess.run(argv, input=data, stdout=subprocess.PIPE, timeout=120)
    except (OSError, IndexError, subprocess.SubprocessError) as e:
        raise Refused(f"the command could not run: {type(e).__name__}") from e
    if out.returncode or not out.stdout:
        raise Refused(f"the command failed (exit status {out.returncode})")
    return out.stdout


def _opening(command: Any) -> Any:
    for option in (
            click.option("--unwrap", default=None, metavar="COMMAND",
                         help="With --service-account: the command that decrypts it, standard "
                              "input to standard output"),
            click.option("--service-account", default=None, type=click.Path(exists=True),
                         help="A wrapped reader key ('readers new-service-account')"),
            click.option("--trusted-key", default="", type=click.Path(),
                         help="The public key file runs are signed with, where they are signed "
                              "with a key of your own"),
            click.option("--repo", "repo_name", default="",
                         help="HOST/OWNER/NAME (default: this checkout's origin)")):
        command = option(command)
    return _project(_server(command))


class _Opening:
    """What a command that opens originals needs."""

    def __init__(self, project_root: str, repo_name: str, trusted_key: str,
                 service_account: str | None, unwrap: str | None, api_key: str | None,
                 base_url: str | None) -> None:
        from .reading import pinned_fingerprint  # noqa: PLC0415

        self.checkout = Checkout(Path(project_root))
        self.repo = _repo(self.checkout, repo_name)
        try:
            self.pinned = pinned_fingerprint(trusted_key)
        except (OSError, ValueError) as e:
            raise Refused(f"--trusted-key: {e}") from e
        self.private = _private(service_account, unwrap)
        self.client = _client(api_key, base_url)
        self._verifier: Any = None

    def verifier(self, sealed: dict[str, Any]) -> Any:
        """One Sigstore verifier for every run, made where one needs it."""
        if self._verifier is None and (sealed.get("run") or {}).get("sigstore_bundle"):
            from sigstore.verify import Verifier  # noqa: PLC0415

            self._verifier = Verifier.production()
        return self._verifier

    def reader(self, named: str) -> Reader:
        """A reader by its name in the repository's file, as committed on its
        default branch: nobody else is given access."""
        here = repo_identity(self.checkout.root)
        if self.repo != here:
            raise Refused(f"run this in a checkout of {self.repo}: who may be given access is "
                          f"read from its default branch, and this is {here or 'no repository'}")
        found = next((r for r in committed_readers(self.checkout.root) if r.name == named), None)
        if found is None:
            raise Refused(f"{READERS_FILE} on the default branch lists no {named}: add the line "
                          "by pull request, and run this again once it is merged")
        return found

    def relock(self, model_id: str, reader: Reader, chosen: list[tuple[str, int]] | None = None,
               ) -> tuple[int, list[str]]:
        """Lock each run's key, or the keys of the ``chosen`` results, to
        ``reader``: how many were locked, and why others were not."""
        from .reading import run_key_of, signed_rows  # noqa: PLC0415

        done, failed = 0, []
        scope = "results" if chosen else "run"
        for sealed in self.client.sealed_runs(model_id, self.repo, bodies=False):
            ctx = sealed.get("context") or {}
            if not chosen and any(e.get("key_id") == reader.key_id and e.get("scope") == scope
                                  for e in sealed.get("locks") or []):
                continue
            try:
                rows = signed_rows(sealed.get("run") or {}, ctx, repo=self.repo,
                                   pinned=self.pinned, verifier=self.verifier(sealed))
                held = {(str(r.get("assertion_id")), int(r.get("tier") or 0)) for r in rows
                        if isinstance(r.get("original"), dict)
                        and r["original"].get("seal") == ctx.get("seal")}
                here = sorted(held & set(chosen)) if chosen else []
                if chosen and not here:
                    continue
                run_key = run_key_of(sealed, rows, self.private)
                entry = share(run_key, ctx, here, reader) if chosen else \
                    lock(run_key, reader, ctx)
            except OriginalsError as e:
                failed.append(f"the run at {str(ctx.get('commit'))[:12]}: {e}")
                continue
            self.client.add_lock(model_id, str(ctx["seal"]), entry)
            done += 1
        return done, failed


def _report(done: int, failed: list[str], who: str) -> None:
    say(f"{who} can now open {done} more run(s).")
    for why in failed:
        say(f"Not opened: {why}", err=True)
    if failed:
        sys.exit(1)


@click.group()
def readers() -> None:
    """Who can open the original explanations."""


@readers.command(name="list")
@_project
def readers_list(project_root: str) -> None:
    """The readers this checkout lists."""
    with _told():
        for reader in Checkout(Path(project_root)).readers:
            say(f"{reader.name}  {reader.key_id}"
                + ("  shared results only" if reader.results_only else ""))


@readers.command(name="new-key")
@click.argument("name")
def readers_new_key(name: str) -> None:
    """Make this machine's reader key, or find it, and print its line.

    Add the line to .mipiti/readers by pull request: runs from then on are
    encrypted for it. Someone who can already open the earlier ones adds it to
    those with 'readers add'.
    """
    with _told():
        click.echo(reader_line(_name(name), _reader_key(name)))


@readers.command(name="new-service-account")
@click.argument("name")
@click.option("--wrap", required=True, metavar="COMMAND",
              help="The command that encrypts standard input to standard output with your KMS key")
@click.option("--output", required=True, type=click.Path(dir_okay=False),
              help="Where to write the wrapped key; commit it")
def new_service_account(name: str, wrap: str, output: str) -> None:
    """Make a reader key no person holds, wrapped by your KMS key.

    The private key is never written: it goes to COMMAND and is forgotten.
    """
    from cryptography.hazmat.primitives.asymmetric import mlkem  # noqa: PLC0415

    with _told():
        _name(name)
        if Path(output).exists():
            raise Refused(f"{output} exists: a key is never replaced")
        private = mlkem.MLKEM1024PrivateKey.generate()
        seed = private.private_bytes_raw()
        wrapped = _through(wrap, seed)
        if seed in wrapped or base64.b64encode(seed) in wrapped:
            raise Refused("the command returned the key as it was given it: nothing was written")
        Path(output).write_text(base64.encodebytes(wrapped).decode("ascii"), encoding="ascii")
        say(f"Wrote the wrapped key to {output}. Commit it, and this line in {READERS_FILE}:",
            err=True)
        click.echo(reader_line(name, private.public_key().public_bytes_raw()))


@readers.command(name="add")
@click.argument("name")
@click.argument("model_ids", nargs=-1, required=True)
@_opening
def readers_add(name: str, model_ids: tuple[str, ...], **options: Any) -> None:
    """Let NAME open the earlier runs too.

    NAME is listed in .mipiti/readers on the repository's default branch. Run
    by anyone who can open those runs. No text is encrypted again, and no other
    reader changes.
    """
    with _told():
        opening = _Opening(**options)
        with opening.client:
            reader = opening.reader(name)
            if reader.results_only:
                raise Refused(f"{READERS_FILE} lists {name} for shared results only: use "
                              "'mipiti-verify share'")
            done, failed = 0, []
            for model_id in model_ids:
                more, why = opening.relock(model_id, reader)
                done, failed = done + more, failed + why
        _report(done, failed, reader.name)


@readers.command(name="remove")
@click.argument("name")
@click.argument("model_ids", nargs=-1)
@click.option("--even-if-unreadable", is_flag=True,
              help="Also delete the last key of a run, after which nobody can open it")
@_project
@_server
def readers_remove(name: str, model_ids: tuple[str, ...], even_if_unreadable: bool,
                   project_root: str, api_key: str | None, base_url: str | None) -> None:
    """Remove NAME from .mipiti/readers, and its keys to MODEL_IDS' runs.

    Commit the file by pull request: later runs are not encrypted for it. What
    it opened or copied before cannot be taken back.
    """
    with _told():
        checkout = Checkout(Path(project_root))
        reader = next((r for r in checkout.readers if r.name == name), None)
        if reader is None:
            raise Refused(f"{READERS_FILE} lists no {name}")
        if model_ids:
            with _client(api_key, base_url) as client:
                for model_id in model_ids:
                    gone = client.remove_locks(model_id, reader.key_id, even_if_unreadable)
                    say(f"{model_id}: {int(gone.get('removed') or 0)} key(s) removed, "
                        f"{int(gone.get('kept') or 0)} kept as the last of their run")
        path = checkout.root / READERS_FILE
        lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
        path.write_text("".join(
            line for line in lines if line.split("#", 1)[0].split()[:1] != [name]),
            encoding="utf-8")
        say(f"Removed {name} from {READERS_FILE}: commit it by pull request. What it opened "
            "before cannot be taken back.")


@click.command(name="share")
@click.argument("model_id")
@click.argument("results", nargs=-1, required=True, metavar="ASSERTION_ID...")
@click.option("--with", "to", required=True, metavar="NAME",
              help="Who to share with: a name .mipiti/readers lists on the default branch")
@_opening
def share_results(model_id: str, results: tuple[str, ...], to: str, **options: Any) -> None:
    """Let someone open the original explanations of chosen assertions only.

    List a person who should open nothing else with 'results-only' at the end
    of their line in .mipiti/readers.
    """
    with _told():
        opening = _Opening(**options)
        with opening.client:
            reader = opening.reader(to)
            done, failed = opening.relock(model_id, reader, [(r, 2) for r in results])
            if not done and not failed:
                raise Refused("no run holds an original of these assertions")
        _report(done, failed, reader.name)


@click.command(name="open")
@click.argument("model_id")
@click.argument("results", nargs=-1, metavar="[ASSERTION_ID]...")
@click.option("--output", "output_format", type=click.Choice(["page", "json"]), default="page",
              help="A page in your browser, served by this machine alone, or JSON")
@_opening
def open_originals(model_id: str, results: tuple[str, ...], output_format: str,
                   **options: Any) -> None:
    """Open the original explanations of MODEL_ID with this machine's key.

    Each is checked against its run's signature by this repository's CI before
    it is shown; one that does not match is told as altered.
    """
    from . import reading  # noqa: PLC0415

    with _told():
        opening = _Opening(**options)
        found: list[reading.Opened] = []
        with opening.client:
            for sealed in opening.client.sealed_runs(model_id, opening.repo, list(results)):
                found += reading.open_sealed_run(
                    sealed, opening.private, repo=opening.repo, pinned=opening.pinned,
                    verifier=opening.verifier(sealed))
        if results:
            found = [f for f in found if f.assertion_id in results]
        if output_format == "json":
            click.echo(json.dumps([{"assertion_id": f.assertion_id, "tier": f.tier,
                                    "commit": f.commit, "original": f.original,
                                    "problem": f.problem} for f in found]))
        else:
            def announce(url: str) -> None:
                say(f"Open {url}", err=True)
                webbrowser.open(url)

            reading.serve(reading.page(model_id, found), announce)
        if any(f.problem for f in found):
            sys.exit(1)


COMMANDS = (init, approve, protect, protect_json, open_json, changed, readers, share_results,
            open_originals)

__all__ = ["COMMANDS"]
