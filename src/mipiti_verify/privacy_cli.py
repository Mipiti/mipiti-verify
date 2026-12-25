"""The commands that set a repository's code privacy up, encrypt and approve
what a model holds, and open what CI encrypted.

Everything the server sends is printed with its unprintable characters
spelled out and inside its own place on the screen: a person approves what
they read, so nothing served may hide or rewrite it, or pass for a line of
the command's own.
"""

from __future__ import annotations

import base64
import json
import re
import shlex
import shutil
import subprocess
import sys
import webbrowser
from collections.abc import Iterator
from contextlib import contextmanager
from functools import cache
from pathlib import Path
from typing import Any

import click
import httpx

from . import path_key as K
from . import protect as P
from .approvals import (
    APPROVERS_FILE,
    ApprovalError,
    approver_line,
    listed_key,
    parse_approvers,
    problem,
    tie_problem,
)
from .checkout import Checkout, committed_readers
from .client import MipitiClient, UnsafePath
from .code_refs import PATH_KEY_FILE, RefError
from .file_access import repository_files
from .machine_keys import (
    CI_ENV_KEY,
    MachineKeyError,
    NoMachineKey,
    ensure_machine_key,
    load_approval_key,
    load_opening_key,
    load_unlocking_key,
    new_ci_key,
)
from .originals import (
    READERS_FILE,
    OriginalsError,
    Reader,
    lock,
    parse_readers,
    reader_line,
    share,
)
from .seen_check import SeenError, _git, components_of, opened_state, repo_identity
from .seen_locations import AGENTS_FILE, LocationsError

#: How many items one request carries.
PAGE = 200


class Refused(Exception):
    """A command that cannot go on, with why."""


def plain(text: Any) -> str:
    """``text`` as a terminal may be sent it, on one line."""
    return "".join(c if c.isprintable() else c.encode("unicode_escape").decode("ascii")
                   for c in str(text))


def say(text: str = "", err: bool = False) -> None:
    """Print a message of the command's own, whose line breaks are its own:
    what is not this program's goes into one through :func:`plain`, or is
    printed by :func:`show`."""
    click.echo("\n".join(plain(line) for line in text.split("\n")), err=err)


def show(name: str, value: Any, indent: str = "", err: bool = False) -> None:
    """Print a value under its name: beside it where it fits on the line, else
    folded below it, every line behind a bar. A long line is folded here and
    not by the terminal, so none of the value begins a line."""
    width = max(shutil.get_terminal_size().columns, 40)
    lines = [plain(line) for line in str(value).split("\n")]
    head = f"{indent}{plain(name)}:"
    if len(lines) == 1 and _columns(head + lines[0]) + 1 < width:
        click.echo(f"{head} {lines[0]}", err=err)
        return
    bar = f"{indent}  | "
    click.echo("\n".join([head, *(bar + part for line in lines
                                  for part in _folded(line, width - len(bar) - 1))]), err=err)


def _columns(text: str) -> int:
    """How wide ``text`` can stand: a character that is not ASCII may take
    two columns."""
    return sum(1 if c.isascii() else 2 for c in text)


def _folded(line: str, width: int) -> list[str]:
    parts, at = [""], 0
    for c in line:
        if at + _columns(c) > width:
            parts.append("")
            at = 0
        parts[-1] += c
        at += _columns(c)
    return parts


@contextmanager
def _told() -> Iterator[None]:
    """A command's own refusals, as one line and exit status 1."""
    try:
        yield
    except (Refused, RefError, ApprovalError, OriginalsError, MachineKeyError, LocationsError,
            SeenError, UnsafePath, httpx.HTTPError) as e:
        show("Error", e, err=True)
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


def _append(path: Path, line: str, read: Any) -> None:
    """``line`` added to a list, unless ``read`` would refuse the list with
    it, as it does one holding too many."""
    held = path.read_text(encoding="utf-8") if path.exists() else ""
    if held and not held.endswith("\n"):
        held += "\n"
    read(held + line + "\n")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(held + line + "\n", encoding="utf-8")


def _opening_public(name: str | None) -> bytes:
    """The public half of this machine's opening key, the machine's secret
    made where it has none."""
    try:
        private = load_opening_key()
    except NoMachineKey:
        _name(name)
        ensure_machine_key()
        private = load_opening_key()
    return private.public_key().public_bytes_raw()


# --- who holds the path key ------------------------------------------------------


def _key_file(checkout: Checkout) -> tuple[str, K.KeyFile]:
    """The path-key file's text and what it lists; both empty where there is
    no file."""
    path = checkout.root / PATH_KEY_FILE
    text = path.read_text(encoding="utf-8", errors="replace") if path.exists() else ""
    return text, K.parse(text)


def _saying(text: str, held: K.KeyFile) -> str:
    """The file's text made to say ``held``; refused where nobody could read
    it, as one listing too many."""
    now = K.rewritten(text, held)
    K.parse(now)
    return now


def _keep(checkout: Checkout, text: str, held: K.KeyFile) -> None:
    now = _saying(text, held)
    path = checkout.root / PATH_KEY_FILE
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(now, encoding="utf-8")


def _join(checkout: Checkout, name: str | None, public: bytes) -> bool:
    """This machine listed in the path-key file: as its first holder, whose
    key is made here, or as one waiting for a copy. Whether that changed the
    file."""
    text, held = _key_file(checkout)
    me = next((h for h in held.holders if h.public == public), None)
    if me is None:
        me = K.Holder(_free(_name(name), [h.name for h in held.holders]), public)
        if not held.holders:
            _keep(checkout, text, K.start(me.name, public))
            return True
        _keep(checkout, text, K.waiting(held, me.name, public))
    elif me.copies:
        _ = checkout.keys  # Said here where it does not open.
        return False
    say(f"{me.name} (key {me.key_id}) has no copy of the path key yet. Once its line is "
        f"committed, someone who has one runs 'mipiti-verify path-key add {me.name}' and "
        "commits the file.", err=True)
    return me not in held.holders


@click.group(name="path-key")
def path_key() -> None:
    """Who holds the key that encrypts this repository's paths.

    .mipiti/path-key lists each machine, and CI, with a copy only its own
    private key opens: the file holds no secret. Commit every change of it by
    pull request.
    """


@path_key.command(name="list")
@_project
def path_key_list(project_root: str) -> None:
    """The machines listed, their keys' fingerprints, and the path keys each
    has a copy of, the one in use first."""
    with _told():
        for h in _key_file(Checkout(Path(project_root)))[1].holders:
            say(f"{h.name}  {h.key_id}  {' '.join(h.keys) or 'waiting for a copy'}")


def _changed(project_root: str, change: Any) -> tuple[K.Holder, ...]:
    """The path-key file as ``change`` (of what it lists, and this machine's
    private key) makes it: the holders now."""
    checkout = Checkout(Path(project_root))
    text, held = _key_file(checkout)
    if not held.holders:
        raise Refused(f"this repository has no {PATH_KEY_FILE}: run 'mipiti-verify init'")
    now = change(held, load_unlocking_key())
    _keep(checkout, text, now)
    return now.holders


def _have_it(holders: tuple[K.Holder, ...]) -> None:
    for h in holders:
        if h.copies:
            say(f"  {h.name} (key {h.key_id})")


@path_key.command(name="add")
@click.argument("names", nargs=-1, required=True)
@_project
def path_key_add(names: tuple[str, ...], project_root: str) -> None:
    """Give NAMES, whose lines are in .mipiti/path-key, a copy of the key.

    Run by anyone who has one. Compare each fingerprint printed with the one
    that machine shows ('mipiti-verify path-key list').
    """
    with _told():
        for h in _changed(project_root, lambda held, private: K.give(held, private, names)):
            if h.name in names:
                say(f"{h.name} (key {h.key_id}) can now open the path key.")
        say(f"Commit {PATH_KEY_FILE} by pull request.")


def _rotated(now: tuple[K.Holder, ...]) -> None:
    say("A new key encrypts paths from here on. It was given to:")
    _have_it(now)
    say(f"Commit {PATH_KEY_FILE} by pull request. Then run 'mipiti-verify protect MODEL_ID' for "
        "each model, which encrypts what it holds with the new key. Citations are encrypted "
        "again by the next run on the default branch, and the baselines of the code seen by a run "
        "on each branch they are on. Drop the earlier key after those runs, with 'mipiti-verify "
        "path-key retire'.")


@path_key.command(name="remove")
@click.argument("name")
@_project
def path_key_remove(name: str, project_root: str) -> None:
    """Remove NAME, and make a new key it is not given.

    What NAME could read before, it still can: nothing takes a key back. The
    other files that list it are named, and left to you: taking an approver's
    line out also stops what it approved.
    """
    with _told():
        gone: list[K.Holder] = []

        def change(held: K.KeyFile, private: Any) -> K.KeyFile:
            gone.append(held.named(name))
            return K.rotate(held, private, name)

        _rotated(_changed(project_root, change))
        also = _also_listed(Checkout(Path(project_root)), gone[0])
        if also:
            say(f"{name} is still listed in {', '.join(also)}: take its line out of each, in the "
                "same pull request. Checks it approved stop until 'mipiti-verify approve' "
                "approves them again.")


def _also_listed(checkout: Checkout, gone: K.Holder) -> list[str]:
    """The other files with a line of this machine's: of its name, or its key."""
    public = base64.b64encode(gone.public).decode("ascii")
    out = []
    for file in (APPROVERS_FILE, READERS_FILE, AGENTS_FILE):
        path = checkout.root / file
        text = path.read_text(encoding="utf-8", errors="replace") if path.exists() else ""
        lines = [line.split("#", 1)[0].split() for line in text.splitlines()]
        if any(words and (words[0] == gone.name or words[1:2] == [f"{K.ALGORITHM}:{public}"])
               for words in lines):
            out.append(file)
    return out


@path_key.command(name="rotate")
@_project
def path_key_rotate(project_root: str) -> None:
    """Make a new key, given to everyone who has the one in use.

    After a merge or an edit by hand, the file no longer says who the key was
    given to. This settles it, once you confirm that everyone listed should
    have the new key.
    """
    def change(held: K.KeyFile, private: Any) -> K.KeyFile:
        if K.is_whole(held, private):
            return K.rotate(held, private)
        say(f"{PATH_KEY_FILE} changed by a merge or by hand. It lists:")
        _have_it(held.holders)
        if not click.confirm("Give each of them a new key?"):
            raise Refused("nothing was changed")
        return K.rotate(held, private, confirmed=True)

    with _told():
        _rotated(_changed(project_root, change))


@path_key.command(name="retire")
@click.argument("key_id")
@_project
def path_key_retire(key_id: str, project_root: str) -> None:
    """Drop the earlier key KEY_ID.

    What it encrypted no longer opens. First run 'mipiti-verify protect' on
    every model, then let CI run on the default branch and on every other
    branch you keep. A baseline of the code seen on a branch CI did not run
    on, or whose runs are not signed with Sigstore, is declared again. Earlier
    versions of a model keep what they were written with, and so does a
    proposal not yet decided.
    """
    with _told():
        _changed(project_root, lambda held, private: K.retire(held, private, key_id))
        say(f"Dropped {key_id}. Commit {PATH_KEY_FILE} by pull request.")


@path_key.command(name="new-ci-key")
@click.option("--name", default="ci", show_default=True, help="Its name in .mipiti/path-key")
@click.option("--store", default=None, metavar="COMMAND",
              help="The command that keeps the secret, given it on standard input, such as "
                   f"'gh secret set {CI_ENV_KEY}'")
@click.option("--print", "printed", is_flag=True,
              help="Print the secret instead, to paste into your CI's secret store")
@_project
def path_key_new_ci_key(name: str, store: str | None, printed: bool, project_root: str) -> None:
    """Make CI's key and list it.

    CI holds this one secret. It opens the path key and nothing else: it can
    approve no check.
    """
    with _told():
        if bool(store) == printed:
            raise Refused("say where the secret goes: --store COMMAND, or --print")
        secret, public = new_ci_key()
        checkout = Checkout(Path(project_root))
        text, held = _key_file(checkout)
        _free(_name(name), [h.name for h in held.holders])
        listed = K.give(K.waiting(held, name, public), load_unlocking_key(), [name])
        _saying(text, listed)  # Before the secret goes anywhere.
        if store:
            _run(store, secret.encode("ascii"))
        else:
            click.echo(secret)
        _keep(checkout, text, listed)
        say(f"Listed {name}. Commit {PATH_KEY_FILE} by pull request, and give the CI job the "
            f"secret as {CI_ENV_KEY}.", err=True)


@click.command()
@click.option("--name", default=None, help="One word for this machine, such as alice-laptop")
@click.option("--reader", is_flag=True,
              help="Also list this machine among those who can open the original explanations")
@_project
def init(name: str | None, reader: bool, project_root: str) -> None:
    """Set this repository and this machine up.

    Makes this machine's key where it has none, the repository's path key
    where it has none, and the lines that let this machine open the one and
    approve what CI runs. The files hold public keys and encrypted copies, no
    secret: commit them by pull request. Run again, it changes nothing that
    is there.
    """
    with _told():
        checkout, changed = Checkout(Path(project_root)), []
        opens = _opening_public(name)
        if _join(checkout, name, opens):
            changed.append(PATH_KEY_FILE)
        approvers = checkout.approvers
        public = load_approval_key().public_key().public_bytes_raw()
        if all(a.public != public for a in approvers):
            line = approver_line(_free(_name(name), [a.name for a in approvers]), public)
            _append(checkout.root / APPROVERS_FILE, line, parse_approvers)
            changed.append(APPROVERS_FILE)
        if reader:
            readers = checkout.readers
            if all(r.public != opens for r in readers):
                _append(checkout.root / READERS_FILE,
                        reader_line(_free(_name(name), [r.name for r in readers]), opens),
                        parse_readers)
                changed.append(READERS_FILE)
        if not changed:
            say("This machine is listed: nothing to change.")
            return
        say("Commit by pull request:\n" + "\n".join(f"  {c}" for c in changed))
        if len(_key_file(checkout)[1].holders) == 1:
            say("CI needs a key of its own: make it with 'mipiti-verify path-key new-ci-key'.")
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
            say()
            show(item.kind, item.label or item.ref)
            for field, value in item.shown.items():
                show(field, value if isinstance(value, str) else
                     json.dumps(value, ensure_ascii=False, sort_keys=True), "  ")


def _apply(model_id: str, project_root: str, repo_name: str, yes: bool, expect: str,
           api_key: str | None, base_url: str | None, only_approve: bool) -> None:
    checkout = Checkout(Path(project_root))
    repo, keys, approvers = _repo(checkout, repo_name), checkout.keys, checkout.approvers
    private = listed_key(load_approval_key(), approvers)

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
                             cache(lambda: frozenset(repository_files(checkout.root))))
        failed = [i for i in items if i.problem and not i.elsewhere]
        todo = P.changes(items)
        _listed(items)
        for item in failed:
            say(err=True)
            show("Left as it is", item.label or item.ref, err=True)
            show("because", item.problem, "  ", err=True)
        others = sum(i.elsewhere for i in items)
        if others:
            say(f"\n{others} encrypted with another repository's key: left for it.", err=True)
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
    assertions, after one confirmation.

    Run it again after 'path-key rotate' or 'path-key remove': what an earlier
    key encrypted is opened here and encrypted with the key in use. A citation
    is written again by the next run on the default branch that finds its
    lines, since only that shows it is of the same code.
    """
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
    signed with each, and left out of what is printed. Descriptions, notes and
    patterns are printed as they are: name no file in them.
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
        return load_opening_key()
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
    out = _run(command, data)
    if not out:
        raise Refused("the command answered nothing")
    return out


def _run(command: str, data: bytes) -> bytes:
    """The standard output of ``command``, given ``data``."""
    try:
        out = subprocess.run(shlex.split(command), input=data, stdout=subprocess.PIPE,
                             timeout=120)
    except (OSError, ValueError, IndexError, subprocess.SubprocessError) as e:
        raise Refused(f"the command could not run: {type(e).__name__}") from e
    if out.returncode:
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
        from .reading import as_served, run_key_of, signed_rows  # noqa: PLC0415

        done, failed = 0, []
        scope = "results" if chosen else "run"
        for sealed in map(as_served, self.client.sealed_runs(model_id, self.repo, bodies=False)):
            ctx = sealed["context"]
            # ``stands``: the server would store no other beside it for this
            # caller. A key it holds from a CI job alone keeps no person from
            # adding theirs.
            if not chosen and any(e.get("key_id") == reader.key_id and e.get("scope") == scope
                                  and e.get("stands") is True for e in sealed["locks"]):
                continue
            try:
                rows = signed_rows(sealed["run"], ctx, repo=self.repo,
                                   pinned=self.pinned, verifier=self.verifier(sealed))
                held = {(r["assertion_id"], r["tier"]) for r in rows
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
        show("Not opened", why, err=True)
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
    """Print this machine's line, its key made where it has none.

    Add the line to .mipiti/readers by pull request: runs from then on are
    encrypted for it. Someone who can already open the earlier ones adds it to
    those with 'readers add'.
    """
    with _told():
        click.echo(reader_line(_name(name), _opening_public(name)))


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
            for sealed in map(reading.as_served, opening.client.sealed_runs(
                    model_id, opening.repo, list(results))):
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


COMMANDS = (init, path_key, approve, protect, protect_json, open_json, changed, readers,
            share_results, open_originals)

__all__ = ["COMMANDS"]
