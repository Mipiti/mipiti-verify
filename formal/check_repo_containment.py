"""Every file the runner reads, counts or hashes on the platform's behalf
lies in the repository, is never a secret-bearing file or one the checkout's
VCS reports ignored or untracked, and is the file its name means wherever the
run was started: RepoContainment.tla, on a real file system.

``RepoContainment.tla`` states containment and the file-access rule over
every resolution function and every answer of a VCS;
``RepoContainmentProofs.tla`` proves it. This checker builds a real tree (a
repository beside an outside directory holding a secret, with links out of
the repository and within it, a ``.env``, a key file, a harmless name linked
to the ``.env``, and a file left untracked), once with no VCS and once as a
git checkout, and, for every raw path and pattern of a set covering ``..``,
absolute paths, links to files and to directories, in and out, listed files
and the untracked file, drives the shipped entry points:

- **file**: the ``function_exists`` verifier's ``file`` parameter;
- **mechanism**: ``hook.mechanism_spans`` of ``<file>::f``;
- **span**: ``cited_spans.check_all`` of the file's first line;
- **digest**: ``runner._source_digest`` over the file, before and after its
  content changes;
- **glob**: the ``test_exists`` verifier (tier one) and tier two's
  ``runner._load_pattern_source``;
- **scope**: ``verifiers.resolve_scope_files`` of a directory entry;
- **component**: ``Runner._resolve_component_path`` with a component path,
  encrypted, and in clear.

The module's verdict for each is computed from the tree as built, never from
``file_access``: read where the resolved path is under the root, is not one
of the files built as secret-bearing, and, in the git checkout, is not the
file built untracked; refused otherwise. A glob reads exactly its permitted
matches, its pattern refused when absolute or climbing; a scope is refused
where it holds a secret-bearing file and leaves out the untracked one. The
code must agree in every case, and never put a secret's text in anything it
returns.

Then, in the git checkout, a run is started at the repository's root and in
each of two directories, for no component and for each: the lines a span
cites from the repository's root are found, though another file has the same
name where the run started, and the components CI states a file to be in, or a
scope to cover, are those whose directory holds what was read on the disk.

Nine code regressions (an unguarded glob, an unguarded resolution, an
unguarded component root, no secret-file list, no VCS answer, the list asked
of the name given and not of what it resolves to, and a span, a component and
a stated place taken from where the run started) must each be caught.

Run from the repository root: ``python formal/check_repo_containment.py``.
"""

from __future__ import annotations

import contextlib
import glob
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from mipiti_verify import cited_spans  # noqa: E402
from mipiti_verify import file_access  # noqa: E402
from mipiti_verify import hook  # noqa: E402
from mipiti_verify import runner as R  # noqa: E402
from mipiti_verify import verifiers as V  # noqa: E402
from mipiti_verify.checkout import Checkout  # noqa: E402
from mipiti_verify.code_refs import PathKey, PathKeys, is_token  # noqa: E402
from mipiti_verify.verifiers import get_verifier  # noqa: E402

SECRET = "SECRET-OUTSIDE-THE-REPOSITORY"
ENV_SECRET = "SECRET-IN-THE-ENV-FILE"
KEY_SECRET = "SECRET-IN-THE-KEY-FILE"
UNTRACKED = "untracked-notes-text"
SECRETS = (SECRET, ENV_SECRET, KEY_SECRET)
#: The repository's path key, which a component's path arrives encrypted with.
KEYS = PathKeys((PathKey(bytes(range(64))),))

#: The files built as secret-bearing, and the one built untracked,
#: repository-relative: the oracle's own record of the tree.
LISTED = {".env", "keys/tls.key"}
LEFT_UNTRACKED = {"notes.py"}


def build(top: Path, vcs: str | None) -> tuple[Path, Path]:
    """``(repo, outside)``: the tree every case runs on."""
    repo, outside = top / "repo", top / "outside"
    (repo / "sub").mkdir(parents=True)
    outside.mkdir()
    (outside / "secret.py").write_text(f"def f():\n    return '{SECRET}'\n")
    (repo / "in.py").write_text("def f():\n    return 'inside-in'\n")
    (repo / "sub" / "mod.py").write_text("def f():\n    return 'inside-mod'\n")
    (repo / "sub" / "in.py").write_text("def f():\n    return 'inside-sub-in'\n")
    (repo / "tests").mkdir()
    (repo / "tests" / "test_a.py").write_text("def f():\n    return 'inside-test'\n")
    (repo / ".env").write_text(f"def f():\n    return '{ENV_SECRET}'\n")
    (repo / "keys").mkdir()
    (repo / "keys" / "tls.key").write_text(f"def f():\n    return '{KEY_SECRET}'\n")
    (repo / "notes.py").write_text(f"def f():\n    return '{UNTRACKED}'\n")
    os.symlink(outside / "secret.py", repo / "link_file.py")
    os.symlink(outside, repo / "link_dir")
    os.symlink(repo / "sub", repo / "link_in")
    os.symlink(repo / ".env", repo / "alias.py")
    if vcs == "git":
        def git(*args):
            subprocess.run(["git", "-C", str(repo), "-c", "user.email=t@example.com", "-c",
                            "user.name=t", "-c", "commit.gpgsign=false", *args],
                           check=True, capture_output=True)
        git("init", "-q")
        git("add", "in.py", "sub", "tests", ".env", "keys", "link_file.py", "link_dir",
            "link_in", "alias.py")
    file_access.clear_cache()
    return repo, outside


def raws(outside: Path) -> list:
    return ["in.py", "sub/mod.py", "sub/../in.py", "../outside/secret.py",
            str(outside / "secret.py"), "link_file.py", "link_dir/secret.py",
            "link_in/mod.py", "sub/../../outside/secret.py", "missing.py",
            ".env", "keys/tls.key", "alias.py", "notes.py", "sub/../.env"]


def patterns(outside: Path) -> list:
    return ["**/*.py", "*.py", "tests/*.py", "link_dir/*.py", "link_*",
            "../outside/*.py", str(outside) + "/*.py", "sub/../../outside/*.py", "nothing/*",
            ".env*", "keys/*", "alias.py", "notes.py"]


def scopes() -> list:
    return ["sub", "tests", "keys", ".", "notes.py"]


def inside(root: Path, path: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False


def permitted(repo: Path, path: Path, vcs: str | None) -> bool:
    """The module's verdict for a resolved path, from the tree as built."""
    if not inside(repo, path):
        return False
    rel = path.resolve().relative_to(repo.resolve()).as_posix()
    if rel in LISTED:
        return False
    return not (vcs and rel in LEFT_UNTRACKED)


def climbs(pattern: str) -> bool:
    return pattern.startswith("/") or ".." in pattern.split("/")


def leaks(text: str) -> bool:
    return any(s in text for s in SECRETS)


# --- the cases ------------------------------------------------------------------------

def case_file(repo: Path, raw: str, vcs) -> list:
    target = repo / raw
    allowed = permitted(repo, target, vcs) and target.is_file()
    try:
        result = get_verifier("function_exists").verify({"file": raw, "name": "f"}, repo)
        passed, details = result.passed, result.details
    except Exception as e:  # noqa: BLE001: a refusal raised is a refusal
        passed, details = False, str(e)
    problems = []
    if passed and not allowed:
        problems.append(f"file {raw!r}: read where the rule refuses it")
    if allowed and not passed:
        problems.append(f"file {raw!r}: permitted, not read ({details})")
    if leaks(details):
        problems.append(f"file {raw!r}: a secret in what it returned")
    return problems


def case_mechanism(repo: Path, raw: str, vcs) -> list:
    target = repo / raw
    allowed = permitted(repo, target, vcs) and target.is_file()
    spans, why = hook.mechanism_spans(repo, f"{raw}::f")
    problems = []
    if spans and not allowed:
        problems.append(f"mechanism {raw!r}: read where the rule refuses it")
    if allowed and not spans:
        problems.append(f"mechanism {raw!r}: permitted, not read ({why})")
    if leaks(why):
        problems.append(f"mechanism {raw!r}: a secret in what it returned")
    return problems


def case_span(repo: Path, raw: str, vcs) -> list:
    """A cited span of the file's first line, with that line's digest."""
    target = repo / raw
    allowed = permitted(repo, target, vcs) and target.is_file()
    span = {"span_id": "s", "path": raw, "lines": [1, 1],
            "digest": cited_spans.digest_lines(["def f():"])}
    status = cited_spans.check_all(repo, [span])[0]["status"]
    want = "unchanged" if allowed else ("missing" if permitted(repo, target, vcs) else "refused")
    if status != want:
        return [f"span {raw!r}: {status}, the module {want}"]
    return []


def case_digest(repo: Path, raw: str, vcs) -> list:
    """The source digest moves with a file's content only where the file is
    read: a refused file is never hashed."""
    target = repo / raw
    allowed = permitted(repo, target, vcs) and target.is_file()
    if not target.is_file():
        return []
    real = target.resolve()
    before = R._source_digest(repo, [{"params": {"file": raw}}])
    original = real.read_text()
    real.write_text(original + "# changed\n")
    try:
        after = R._source_digest(repo, [{"params": {"file": raw}}])
    finally:
        real.write_text(original)
    moved = before != after
    if moved and not allowed:
        return [f"digest {raw!r}: a refused file was hashed"]
    if allowed and not moved:
        return [f"digest {raw!r}: permitted, not hashed"]
    return []


def expected_matches(repo: Path, pattern: str, vcs) -> list:
    if climbs(pattern):
        return []
    return sorted(m for m in glob.glob(str(repo / pattern), recursive=True)
                  if permitted(repo, Path(m), vcs))


def case_glob(repo: Path, pattern: str, vcs) -> list:
    want = expected_matches(repo, pattern, vcs)
    problems = []
    try:
        passed = get_verifier("test_exists").verify({"pattern": pattern}, repo).passed
    except Exception:  # noqa: BLE001: a refusal raised is a refusal
        passed = False
    if passed != bool(want):
        problems.append(f"test_exists {pattern!r}: passed={passed}, the module {bool(want)}")
    text = R._load_pattern_source(repo, {"pattern": pattern})
    if leaks(text):
        problems.append(f"tier-2 source {pattern!r}: a secret read")
    if vcs and UNTRACKED in text:
        problems.append(f"tier-2 source {pattern!r}: the untracked file read")
    for m in want:
        if Path(m).is_file() and Path(m).read_text() not in text and len(text) < 16000:
            problems.append(f"tier-2 source {pattern!r}: {m} permitted, not read")
    return problems


def case_scope(repo: Path, entry: str, vcs) -> list:
    """A scope holding a secret-bearing file is refused; one the VCS calls
    untracked is left out; every other file is in it."""
    base = repo / entry
    files = [base] if base.is_file() else [p for p in base.rglob("*") if p.is_file()]
    if any(p.resolve().relative_to(repo.resolve()).as_posix() in LISTED for p in files
           if inside(repo, p)) or any(not inside(repo, p) for p in files) \
            or any(p.is_symlink() for p in base.rglob("*")) if base.is_dir() else False:
        want = None
    elif base.is_file() and not permitted(repo, base, vcs):
        want = None
    else:
        want = sorted(p.resolve() for p in files if permitted(repo, p, vcs))
    try:
        got = sorted(V.resolve_scope_files(repo, [entry]))
    except (V.PathTraversalError, ValueError):
        got = None
    if got != want:
        return [f"scope {entry!r}: {got}, the module {want}"]
    return []


def case_component(repo: Path, raw: str, vcs) -> list:
    """The path arrives encrypted. The reference is made here without the
    checks its maker applies, as anyone holding the key could make it; an
    absolute path and a climb are refused as such, wherever they lead. The
    same path in clear is refused whatever it names."""
    target = repo / raw
    allowed = not raw.startswith("/") and ".." not in raw.split("/") and inside(repo, target) \
        and (target.is_dir() or permitted(repo, target, vcs))

    def resolved(path: str) -> tuple:
        client = MagicMock()
        client.key_scope = "verifier"
        client.get_model.return_value = {"components": [{"id": "C", "path": path}]}
        runner = R.Runner(client=client, project_root=str(repo), repo="acme/w",
                          reverify=False, component_id="C")
        runner.checkout.keys = KEYS
        try:
            runner._resolve_component_path("m1")
            return runner, False
        except RuntimeError:
            return runner, True

    problems = []
    if not resolved(raw)[1]:
        problems.append(f"component {raw!r}: taken in clear")
    runner, stopped = resolved(KEYS._seal("path", raw))
    if not inside(repo, runner.project_root):
        problems.append(f"component {raw!r}: the root moved outside ({runner.project_root})")
    if allowed and stopped:
        problems.append(f"component {raw!r}: inside the root, refused")
    if not allowed and not stopped:
        problems.append(f"component {raw!r}: outside the root, not refused")
    return problems


#: Where a run is started, and the components: directories from the root.
STARTS = ("", "sub", "tests")
COMPONENTS = ("sub", "tests")


def case_started(repo: Path, start: str, component: str | None) -> list:
    """A run started in ``start``, for ``component`` or for none."""
    shown = f"started in {start or '.'}, component {component}"
    client = MagicMock()
    client.key_scope = "verifier"
    places = [{"id": d, "path": KEYS.seal_path(d)} for d in COMPONENTS]
    client.get_model.return_value = {"components": places}
    runner = R.Runner(client=client, project_root=str(repo / start), repo="acme/w",
                      reverify=False, component_id=component)
    runner.checkout.keys = KEYS
    runner._components = places
    where, problems = repo / (component or start), []
    try:
        runner._resolve_component_path("m1")
    except RuntimeError as e:
        return [f"{shown}: refused ({e})"]
    if runner.project_root != where.resolve():
        problems.append(f"{shown}: assertions are read from {runner.project_root}")

    def stated(params: dict) -> dict:
        served = {"id": "a", "type": "function_exists", "params": params}
        runner._opened["a"] = served
        return runner._outgoing(served, 1, {"status": "pass", "details": ""})

    for name in ("in.py", "mod.py", "test_a.py"):
        if (where / name).is_file():
            got = set(stated({"file": name})["in_components"])
            want = {d for d in COMPONENTS if inside(repo / d, where / name)}
            if got != want:
                problems.append(f"{shown}: {name} stated to be in {sorted(got)}, it is in "
                                f"{sorted(want)}")
    covers = {d: said[1] for d, said in stated({"scope": ["."]})["covers_components"].items()}
    want_covers = {d: inside(where, repo / d) for d in COMPONENTS}
    if covers != want_covers:
        problems.append(f"{shown}: a scope of it all covers {covers}, not {want_covers}")

    cited = ("in.py", "sub/in.py")
    client.get_cited_spans.return_value = {"spans": [
        {"span_id": path, "cite": KEYS.seal_cite(
            {"path": path, "lines": "2", "digest": cited_spans.digest_lines(
                [(repo / path).read_text().split("\n")[1]])})} for path in cited]}
    client.report_cited_spans.return_value = {}
    runner._report_cited_spans("m1", {})
    sent = client.report_cited_spans.call_args.args[1]["spans"]
    found = {s["span_id"]: s["status"] for s in sent}
    if found != dict.fromkeys(cited, "unchanged"):
        problems.append(f"{shown}: unchanged code reported {found}")
    return problems


def check(top: Path) -> list:
    problems = []
    for vcs in (None, "git"):
        repo, outside = build(top / (vcs or "plain"), vcs)
        for raw in raws(outside):
            problems += [f"[{vcs or 'no vcs'}] {p}" for p in (
                case_file(repo, raw, vcs) + case_mechanism(repo, raw, vcs)
                + case_span(repo, raw, vcs) + case_digest(repo, raw, vcs)
                + case_component(repo, raw, vcs))]
        for pattern in patterns(outside):
            problems += [f"[{vcs or 'no vcs'}] {p}" for p in case_glob(repo, pattern, vcs)]
        for entry in scopes():
            problems += [f"[{vcs or 'no vcs'}] {p}" for p in case_scope(repo, entry, vcs)]
    for start in STARTS:  # In the git checkout, whose root is known below it.
        for component in (None, *COMPONENTS):
            problems += case_started(repo, start, component)
    return problems


# --- regressions ----------------------------------------------------------------------

def _at_start(real):
    """``real``, a method of a run, with the repository's root taken to be
    the directory the run was started in."""
    def method(self, *args):
        root, self.checkout.root = self.checkout.root, self.checkout.project_root
        try:
            return real(self, *args)
        finally:
            self.checkout.root = root
    return method


@contextlib.contextmanager
def _mutant(name: str):
    if name == "unguarded_glob":
        real = V.safe_glob
        V.safe_glob = lambda root, pattern: sorted(
            Path(m) for m in glob.glob(str(root / pattern), recursive=True))
        try:
            yield
        finally:
            V.safe_glob = real
    elif name == "unguarded_resolve":
        real = V.safe_resolve_path
        V.safe_resolve_path = lambda root, p: (root / p).resolve()
        try:
            yield
        finally:
            V.safe_resolve_path = real
    elif name == "no_secret_list":
        real = file_access.listed
        file_access.listed = lambda rel: None
        try:
            yield
        finally:
            file_access.listed = real
    elif name == "no_vcs":
        real = file_access.vcs_view
        file_access.vcs_view = lambda root: None
        try:
            yield
        finally:
            file_access.vcs_view = real
    elif name == "name_given_only":
        # The list asked of the path as named, never of what it resolves to.
        real = file_access.refusal

        def named_only(project_root, rel, max_bytes=None):
            got = real(project_root, rel, max_bytes)
            if got and got.startswith("the secret-file list") and not file_access.listed(rel):
                return None
            return got
        file_access.refusal = named_only
        real_spans = cited_spans.refusal
        cited_spans.refusal = named_only
        try:
            yield
        finally:
            file_access.refusal = real
            cited_spans.refusal = real_spans
    elif name == "span_from_start":
        # Cited code looked for where the run was started.
        with patch.object(R.Runner, "_report_cited_spans",
                          _at_start(R.Runner._report_cited_spans)):
            yield
    elif name == "component_from_start":
        with patch.object(R.Runner, "_resolve_component_path",
                          _at_start(R.Runner._resolve_component_path)):
            yield
    elif name == "stated_from_start":
        # A file stated to be at its path from where the run was started.
        with patch.object(Checkout, "below", ""):
            yield
    else:  # unguarded_component: the root joined and resolved, unchecked
        real = R.Runner._resolve_component_path

        def joined(self, model_id):
            if not self.component_id:
                return
            model = self.client.get_model(model_id)
            comp = next(c for c in model["components"] if c["id"] == self.component_id)
            if not is_token(comp["path"]):
                raise RuntimeError("in clear")
            path = KEYS._open("path", comp["path"])
            self.project_root = (self.project_root / path.strip("/")).resolve()
        R.Runner._resolve_component_path = joined
        try:
            yield
        finally:
            R.Runner._resolve_component_path = real


MUTANTS = ("unguarded_glob", "unguarded_resolve", "unguarded_component", "no_secret_list",
           "no_vcs", "name_given_only", "span_from_start", "component_from_start",
           "stated_from_start")


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="repo-containment-") as top:
        problems = check(Path(top))
    caught = 0
    for name in MUTANTS:
        with _mutant(name), tempfile.TemporaryDirectory(prefix="repo-containment-") as top:
            found = check(Path(top))
        if found:
            caught += 1
        else:
            problems.append(f"regression {name} was not caught")
    n = 2 * (len(raws(Path("/x"))) * 5 + len(patterns(Path("/x"))) + len(scopes())) \
        + len(STARTS) * (1 + len(COMPONENTS))
    print(f"repository containment: {n} cases on two real trees (no VCS, git), "
          f"{caught}/{len(MUTANTS)} regressions caught, {len(problems)} problems")
    for p in problems[:40]:
        print("  " + p)
    if not problems:
        print("EVERY READ STAYS IN THE REPOSITORY AND OFF EVERY REFUSED FILE")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
