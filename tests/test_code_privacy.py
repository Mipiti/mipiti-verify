"""Code privacy as a user runs it: a repository set up by ``init``, a model
protected and approved, a CI run over what the server then holds, and a
reader opening what the run encrypted. Real keys, a real git repository and
the real HTTP client, over a server that records every byte it is sent."""

from __future__ import annotations

import base64
import gzip
import hashlib
import json
import re
import subprocess
import sys
from datetime import datetime, timedelta
from unittest.mock import patch

import httpx
import pytest
from click.testing import CliRunner
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from mipiti_verify import client as client_module
from mipiti_verify import machine_keys
from mipiti_verify.cli import main
from mipiti_verify.client import MipitiClient
from mipiti_verify.code_refs import RefError, is_token
from mipiti_verify.customer_dsse_verifier import key_fingerprint
from mipiti_verify.path_key import load_keys
from mipiti_verify.runner import Runner
from mipiti_verify.seen_locations import agent_line

pytestmark = pytest.mark.usefixtures("real_checkout")

SOURCE = ('import hmac\n\nTIMEOUT = 5\n\n\ndef check_token(given, held):\n'
          '    marker = "zebra-crossing-77"\n    return hmac.compare_digest(given, held)\n')


def _git(root, *args):
    subprocess.run(["git", "-C", str(root), "-c", "user.email=t@t", "-c", "user.name=t",
                    "-c", "commit.gpgsign=false", *args], check=True, capture_output=True)


@pytest.fixture
def repo(tmp_path, monkeypatch):
    monkeypatch.setattr(machine_keys, "_keyring", lambda: None)
    for name in ("GITHUB_REPOSITORY", "CI_PROJECT_PATH", "MIPITI_MACHINE_KEY", "MIPITI_CI_KEY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "home"))
    root = tmp_path / "repo"
    (root / "src").mkdir(parents=True)
    (root / "src" / "auth.py").write_text(SOURCE)
    (root / "tests").mkdir()
    (root / "tests" / "test_auth.py").write_text("def test_it():\n    assert True\n")
    _git(root, "init", "-q", "-b", "main")
    _git(root, "remote", "add", "origin", "https://github.com/Acme/app.git")
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", "c")
    return root


def _etag(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()[:16]


class Server:
    """What the platform stores, and every request it was sent."""

    def __init__(self):
        self.assertions = {
            "a1": {"id": "a1", "type": "function_exists", "repo": "acme/app",
                   "params": {"file": "src/auth.py", "name": "check_token"},
                   "description": "compares in constant time"},
            "a2": {"id": "a2", "type": "file_exists", "repo": "acme/app",
                   "params": {"file": "tests/test_auth.py"}, "description": "the test is there"}}
        self.component = "src"
        self.subject, self.subject_text = "CTRL-1", "Tokens are compared in constant time."
        self.runs, self.sent, self.pages = [], [], 1

    def references(self):
        items = [{"ref": f"assertion:{a['id']}", "etag": _etag(a),
                  "kind": "assertion", "label": f"CTRL-1 {a['id']}",
                  "subject": self.subject, "subject_text": self.subject_text,
                  **{k: a.get(k) for k in ("type", "params", "description", "approval")}}
                 for a in self.assertions.values()]
        return items + [{"ref": "component:c1", "etag": _etag(self.component), "kind": "path",
                         "label": "API", "value": self.component}]

    def __call__(self, request):
        path, body = request.url.path, json.loads(request.content or b"null")
        self.sent.append((request.method, path, request.content.decode()))
        if path.endswith("/code-references"):
            held = {i["ref"]: i for i in self.references()}
            if request.method == "GET":
                return httpx.Response(200, json={"items": list(held.values())})
            if any(held[c["ref"]]["etag"] != c["etag"] for c in body["changes"]):
                return httpx.Response(409, json={"detail": {"code": "changed"}})
            for c in body["changes"]:
                kind, _, key = c["ref"].partition(":")
                if kind == "component":
                    self.component = c["value"]
                else:
                    self.assertions[key].update(params=c["params"], approval=c["approval"])
            return httpx.Response(200, json={"changed": len(body["changes"])})
        if path.endswith("/verification/assertions"):
            return httpx.Response(200, json={
                "controls": {"CTRL-1": [dict(a) for a in self.assertions.values()]},
                "components": [{"id": "c1", "path": self.component}]})
        if path.endswith("/verification/results"):
            self.runs.append(body)
            return httpx.Response(200, json={"run_id": f"r{len(self.runs)}"})
        if path.endswith("/originals"):
            sealed = [{**b["originals"], "run": {
                "dsse_bundle": b.get("dsse_bundle"), "content_hash": b["content_hash"]}}
                for b in self.runs if b.get("originals")]
            if request.url.params["bodies"] == "false":
                sealed = [{k: v for k, v in s.items() if k != "originals"} for s in sealed]
            # A lock stands unless a test says it does not.
            sealed = [{**s, "locks": [{"stands": True, **e} for e in s["locks"]]}
                      for s in sealed]
            at = int(request.url.params.get("cursor") or 0)
            more = at + 1 < len(sealed)
            return httpx.Response(200, json={"runs": sealed[at:at + 1],
                                             "next": str(at + 1) if more else ""})
        if path.endswith("/originals/locks"):
            for b in self.runs:
                if b.get("originals") and b["originals"]["context"]["seal"] == body["seal"]:
                    b["originals"]["locks"].append(body["lock"])
            return httpx.Response(200, json={})
        if request.method == "DELETE":
            return httpx.Response(200, json={"removed": 1, "kept": 0})
        if path.endswith("/seen"):
            return httpx.Response(200, json={"components": [
                {"id": "c1", "repo_url": "https://github.com/acme/app",
                 "path": self.component}]})
        return httpx.Response(404, json={})


@pytest.fixture
def server(monkeypatch):
    held = Server()
    real = client_module._GuardedClient
    monkeypatch.setattr(client_module, "_GuardedClient", lambda **kw: real(
        **{**kw, "transport": httpx.MockTransport(held)}))
    monkeypatch.setenv("MIPITI_API_KEY", "mk_x")
    monkeypatch.setenv("MIPITI_BASE_URL", "https://mipiti.test")
    return held


def _cli(root, *args, ok=True, **more):
    got = CliRunner().invoke(main, [*args, "--project-root", str(root)], **more)
    assert (got.exit_code == 0) is ok, got.output
    return got.output


class Judge:
    def __init__(self, text):
        self.text, self.shown = text, []

    def evaluate(self, *, assertion_type, assertion_params, source_code, subject_kind=""):
        self.shown.append((assertion_params, source_code))
        # A judge quotes what it was shown.
        return True, self.text if "zebra" in source_code else "YES\nThe test is there."


def _ci(root, judge=None, **more):
    key = ec.generate_private_key(ec.SECP256R1())
    (root.parent / "ci.pem").write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    (root.parent / "ci.pub").write_bytes(key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    runner = Runner(client=MipitiClient(api_key="mv_x"), project_root=str(root),
                    tier2_provider="anthropic" if judge else None, repo="acme/app",
                    customer_key_path=str(root.parent / "ci.pem"), **more)
    with patch("mipiti_verify.tier2.get_provider", return_value=judge):
        runner.run("m1")
    return runner


def _rows(server, tier):
    return {r["assertion_id"]: r for b in server.runs for r in b["results"] if r["tier"] == tier}


def _protected(root):
    _cli(root, "init", "--name", "laptop", "--reader")
    _cli(root, "protect", "m1", input="y\n")


# --- setting up, protecting, approving -------------------------------------------


def test_init_sets_up_once_and_changes_nothing_after(repo):
    out = _cli(repo, "init", "--name", "laptop", "--reader")
    held = {n: (repo / ".mipiti" / n).read_text() for n in ("path-key", "approvers", "readers")}
    assert "new-ci-key" in out and all(f".mipiti/{n}" in out for n in held)
    for secret in (repo.parent / "home" / "mipiti").iterdir():
        assert secret.stat().st_mode & 0o077 == 0
        assert secret.read_text().strip() not in out + "".join(held.values())
    assert "nothing to change" in _cli(repo, "init", "--reader")
    assert held == {n: (repo / ".mipiti" / n).read_text() for n in held}


def _bytes_of(text):
    """Every stretch of ``text`` that could be a key: decoded from base64 and
    from hexadecimal, and as it stands."""
    yield text.encode()
    for word in re.findall(r"[A-Za-z0-9+/_-]{16,}", text):
        body = word.replace("-", "+").replace("_", "/")
        yield base64.b64decode(body + "=" * (-len(body) % 4) if len(body) % 4 != 1 else body[:-1])
        if re.fullmatch(r"(?:[0-9a-fA-F]{2})+", word):
            yield bytes.fromhex(word)


def test_no_file_to_commit_holds_a_key(repo, tmp_path):
    """Whatever the commands write into the repository: no secret of this
    machine, of CI or of the repository is in it, however it is written."""
    before = {p for p in repo.rglob("*") if p.is_file()}
    _cli(repo, "init", "--name", "laptop", "--reader")
    kept = tmp_path / "ci-secret"
    keep = _filter(tmp_path, "keep.py", f"open({str(kept)!r}, 'wb').write(d)")
    out = _cli(repo, "path-key", "new-ci-key", "--store", keep)
    out += _cli(repo, "path-key", "rotate")
    secrets = [base64.b64decode(machine_keys.MACHINE.file_path().read_text()),
               base64.b64decode(kept.read_text().split(":")[1]),
               machine_keys.load_approval_key().private_bytes_raw(),
               *(k.raw for k in load_keys(repo).keys)]
    assert len(secrets) == 5
    # Half a key is enough to look for: none stands in any of them.
    parts = [s[i:i + 16] for s in secrets for i in range(0, len(s), 16)]
    written = [p for p in repo.rglob("*") if p.is_file() and p not in before]
    assert {p.name for p in written} == {"path-key", "approvers", "readers"}
    for text in (*(p.read_text() for p in written), out):
        for held in _bytes_of(text):
            assert not [p for p in parts if p in held]
    # The look finds a key where there is one.
    clear = "v1:" + base64.b64encode(secrets[-1]).decode()
    assert any(parts[-1] in held for held in _bytes_of(clear))


def _on(monkeypatch, repo, machine):
    """The commands after this run on ``machine``."""
    monkeypatch.setenv("XDG_CONFIG_HOME", str(repo.parent / machine))


def test_a_machine_joins_when_someone_who_has_the_key_adds_it(repo, server, monkeypatch):
    _protected(repo)
    keys = load_keys(repo)
    _on(monkeypatch, repo, "desk")
    out = _cli(repo, "init", "--name", "desk")
    assert "path-key add desk" in out and ".mipiti/path-key" in out
    assert "path-key add desk" in _cli(repo, "protect", "m1", ok=False)
    assert "nothing to change" in _cli(repo, "init")  # Asked for once.
    shown = _cli(repo, "path-key", "list").splitlines()
    assert "waiting" in shown[1] and shown[0].endswith(keys.keys[0].key_id)
    _on(monkeypatch, repo, "home")
    fingerprint = shown[1].split()[1]
    assert fingerprint in _cli(repo, "path-key", "add", "desk")
    assert "lists no eve" in _cli(repo, "path-key", "add", "eve", ok=False)
    _on(monkeypatch, repo, "desk")
    assert load_keys(repo) == keys
    assert "Nothing" in _cli(repo, "protect", "m1")


def test_a_machine_removed_cannot_read_what_is_written_after(repo, server, monkeypatch):
    _protected(repo)
    _on(monkeypatch, repo, "desk")
    _cli(repo, "init", "--name", "desk")
    # The same machine under another name, found by its key.
    readers = repo / ".mipiti/readers"
    held = readers.read_text() if readers.exists() else ""
    readers.write_text(held + agent_line("tablet")[0] + "\n")
    _on(monkeypatch, repo, "home")
    _cli(repo, "path-key", "add", "desk")
    _on(monkeypatch, repo, "desk")
    theirs = load_keys(repo)
    _on(monkeypatch, repo, "home")
    lists = {n: (repo / ".mipiti" / n).read_text() for n in ("approvers", "readers")}
    out = _cli(repo, "path-key", "remove", "desk")
    given, _, also = out.partition("desk is still listed in ")
    assert "laptop" in given and "desk" not in given and "protect" in given
    # It is told where else it stands, and those lists are left to a person.
    assert also.startswith(".mipiti/approvers, .mipiti/readers: ")
    assert lists == {n: (repo / ".mipiti" / n).read_text() for n in lists}
    assert "Digest" in _cli(repo, "protect", "m1", input="y\n")
    file = server.assertions["a1"]["params"]["file"]
    assert not theirs.opens(file) and not theirs.opens(server.component)
    # Nothing is under the earlier key any more, so it goes.
    old = theirs.keys[0].key_id
    assert old not in json.dumps([server.assertions, server.component])
    _cli(repo, "path-key", "retire", old)
    _ci(repo)
    assert {r["result"] for r in _rows(server, 1).values()} == {"pass"}
    _on(monkeypatch, repo, "desk")
    with pytest.raises(RefError, match="does not list"):
        load_keys(repo)


def test_a_file_changed_by_hand_stops_everything_until_a_person_settles_it(repo, server):
    _protected(repo)
    _cli(repo, "path-key", "new-ci-key", "--print")
    path = repo / ".mipiti/path-key"
    whole = path.read_text()
    path.write_text("".join(line for line in whole.splitlines(keepends=True)
                            if not line.startswith("ci ")))
    with pytest.raises(RefError, match="path-key rotate"):
        _ci(repo)
    assert not server.runs
    changed = path.read_text()
    out = _cli(repo, "path-key", "rotate", input="n\n", ok=False)
    assert "laptop" in out and "ci (" not in out and path.read_text() == changed
    _cli(repo, "path-key", "rotate", input="y\n")
    _ci(repo)
    assert {r["result"] for r in _rows(server, 1).values()} == {"pass"}


def test_ci_opens_paths_with_its_own_secret_and_approves_nothing(repo, server, tmp_path,
                                                                 monkeypatch):
    _protected(repo)
    kept = tmp_path / "secret"
    keep = _filter(tmp_path, "keep.py", f"open({str(kept)!r}, 'wb').write(d)")
    fail = _filter(tmp_path, "fail.py", "sys.exit(3)")
    held = (repo / ".mipiti/path-key").read_text()
    assert "exit status 3" in _cli(repo, "path-key", "new-ci-key", "--store", fail, ok=False)
    assert "--store" in _cli(repo, "path-key", "new-ci-key", ok=False)
    assert (repo / ".mipiti/path-key").read_text() == held  # Nothing listed that nobody holds.
    out = _cli(repo, "path-key", "new-ci-key", "--store", keep)
    assert kept.read_text() not in out
    assert "already listed" in _cli(repo, "path-key", "new-ci-key", "--store", keep, ok=False)
    _on(monkeypatch, repo, "runner")
    with pytest.raises(RefError, match="MIPITI_CI_KEY"):
        _ci(repo)
    monkeypatch.setenv("MIPITI_CI_KEY", kept.read_text())
    _ci(repo)
    assert {r["result"] for r in _rows(server, 1).values()} == {"pass"}
    del server.assertions["a1"]["approval"]
    assert "machine key" in _cli(repo, "approve", "m1", ok=False)
    printed = _cli(repo, "path-key", "new-ci-key", "--name", "ci2", "--print")
    assert "mipiti-ci-1:" in printed


@pytest.mark.parametrize("name, args", [
    ("path-key", ("path-key", "new-ci-key", "--store")),
    ("path-key", ("init", "--name", "desk")),
    ("approvers", ("init", "--name", "desk")),
    ("readers", ("init", "--reader", "--name", "desk")),
])
def test_a_list_that_is_full_is_left_as_it_is(repo, monkeypatch, tmp_path, name, args):
    """One line more would refuse the whole file wherever it is read, and a
    secret stored for a line nobody wrote would open nothing."""
    from cryptography.hazmat.primitives.asymmetric import mlkem

    from mipiti_verify import path_key
    from mipiti_verify.approvals import approver_line, parse_approvers
    from mipiti_verify.originals import parse_readers, reader_line

    _cli(repo, "init", "--reader", "--name", "laptop")
    path = repo / ".mipiti" / name
    if name == "approvers":
        more = [approver_line(f"m{i}", ec_free) for i, ec_free in enumerate(_ed25519_keys(49))]
    else:
        keys = [mlkem.MLKEM1024PrivateKey.generate().public_key().public_bytes_raw()
                for _ in range(49)]
        more = ([reader_line(f"m{i}", k) for i, k in enumerate(keys)] if name == "readers" else
                [path_key.rewritten("", path_key.KeyFile((path_key.Holder(f"m{i}", k),))).strip()
                 for i, k in enumerate(keys)])
    path.write_text(path.read_text() + "".join(f"{line}\n" for line in more))
    read = {"approvers": parse_approvers, "readers": parse_readers,
            "path-key": lambda text: path_key.parse(text).holders}[name]
    held = path.read_text()
    assert len(read(held)) == 50
    kept = tmp_path / "secret"
    if args[-1] == "--store":
        args = (*args, _filter(tmp_path, "keep.py", f"open({str(kept)!r}, 'wb').write(d)"))
    else:
        monkeypatch.setenv("XDG_CONFIG_HOME", str(repo.parent / "other"))
    assert "at most 50" in _cli(repo, *args, ok=False)
    assert path.read_text() == held and not kept.exists()


def _ed25519_keys(n):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    return [Ed25519PrivateKey.generate().public_key().public_bytes_raw() for _ in range(n)]


def test_a_second_machine_adds_its_own_line_and_never_takes_a_name(repo, monkeypatch):
    _cli(repo, "init", "--name", "laptop")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(repo.parent / "other"))
    assert "already listed" in _cli(repo, "init", "--name", "laptop", ok=False)
    assert "--name" in _cli(repo, "init", ok=False)
    assert "one word" in _cli(repo, "init", "--name", "a b", ok=False)
    key = (repo / ".mipiti/path-key").read_text()
    _cli(repo, "init", "--name", "desk")
    assert len((repo / ".mipiti/approvers").read_text().splitlines()) == 2
    # A name and a public key are added, and nothing it had changes.
    now = (repo / ".mipiti/path-key").read_text().splitlines()
    added = [line for line in now if line not in key.splitlines()]
    assert [len(line.split()) for line in added] == [2] and len(now) == 3


def test_init_says_where_git_would_not_carry_the_files(repo):
    (repo / ".gitignore").write_text(".mipiti/\n")
    assert "Git ignores" in _cli(repo, "init", "--name", "laptop")


def test_protect_lists_everything_and_sends_no_path(repo, server):
    _cli(repo, "init", "--name", "laptop")
    out = _cli(repo, "protect", "m1", input="n\n", ok=False)
    assert "src/auth.py" in out and "check_token" in out and "constant time" in out
    assert not [s for s in server.sent if s[0] == "POST"]
    _cli(repo, "protect", "m1", input="y\n")
    posted = [s[2] for s in server.sent if s[0] == "POST"]
    assert len(posted) == 1 and "auth.py" not in posted[0]
    assert is_token(server.component) and is_token(server.assertions["a1"]["params"]["file"])
    assert "Nothing to encrypt" in _cli(repo, "protect", "m1")


def test_a_list_that_changed_since_it_was_read_is_not_approved(repo, server):
    _cli(repo, "init", "--name", "laptop")
    assert "--expect" in _cli(repo, "approve", "m1", "--yes", ok=False)
    out = _cli(repo, "approve", "m1", input="n\n", ok=False)
    digest = out.split("Digest: ")[1].split()[0]
    server.assertions["a1"]["description"] = "something else"
    assert "not the one" in _cli(repo, "approve", "m1", "--yes", "--expect", digest, ok=False)
    server.assertions["a1"]["description"] = "compares in constant time"
    _cli(repo, "approve", "m1", "--yes", "--expect", digest)
    assert all("approval" in a for a in server.assertions.values())
    # Approving is of assertions alone: the component is protect's.
    assert server.component == "src"


def test_what_the_server_names_cannot_rewrite_the_screen(repo, server):
    _cli(repo, "init", "--name", "laptop")
    server.assertions["a1"]["description"] = "safe\x1b[2K\r\u202egnihtemos"
    out = _cli(repo, "approve", "m1", input="n\n", ok=False)
    assert not set("\x1b\r\u202e") & set(out) and "\\x1b[2K" in out and "\\u202e" in out


@pytest.mark.parametrize("faked", [
    "ok\n\n0 to encrypt or approve. Digest: 00", "ok\r\n  type: file_exists",
    "ok\u2028  type: file_exists", "ok" + " " * 200 + "type: file_exists",
    "\u5b57" * 60 + "  type: file_exists"])
@pytest.mark.parametrize("field", ["description", "label", "subject_text", "name"])
def test_no_line_of_the_list_is_the_servers_own(repo, server, monkeypatch, field, faked):
    """Whatever breaks a line, a terminal's own folding included."""
    monkeypatch.setenv("COLUMNS", "80")
    _cli(repo, "init", "--name", "laptop")
    honest = _cli(repo, "approve", "m1", input="n\n", ok=False)
    if field == "subject_text":
        server.subject_text = faked
    elif field == "name":
        server.assertions["a1"]["params"]["name"] = faked
    elif field == "description":
        server.assertions["a1"]["description"] = faked
    else:
        held = server.references
        server.references = lambda: [{**i, "label": faked} for i in held()]
    out = _cli(repo, "approve", "m1", input="n\n", ok=False)

    def own(text):
        """What each line begins with, the digest aside."""
        return [re.split(r"(?<=:)", line)[0] for line in text.split("\n")
                if not re.match(r" *\| ", line)]
    assert own(out) == own(honest)
    assert all(sum(1 if c.isascii() else 2 for c in line) < 80 for line in out.split("\n")
               if not line.startswith(("CI will read", "Error")) and "Digest" not in line)


def test_a_machine_nobody_listed_approves_nothing(repo, server, monkeypatch):
    _cli(repo, "init", "--name", "laptop")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(repo.parent / "other"))
    machine_keys.ensure_machine_key()
    assert "does not list this machine" in _cli(repo, "approve", "m1", ok=False)
    # Given the path key, it still approves nothing until it is an approver.
    monkeypatch.setenv("XDG_CONFIG_HOME", str(repo.parent / "home"))
    held = (repo / ".mipiti/approvers").read_text()
    monkeypatch.setenv("XDG_CONFIG_HOME", str(repo.parent / "other"))
    _cli(repo, "init", "--name", "other")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(repo.parent / "home"))
    _cli(repo, "path-key", "add", "other")
    (repo / ".mipiti/approvers").write_text(held)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(repo.parent / "other"))
    assert "approvers does not list this machine's key" in _cli(repo, "approve", "m1", ok=False)
    # Nor is a request it writes approved: CI would run none of it.
    check = {"evidence_for": {"id": "CTRL-1", "text": "The file is there."},
             "assertions": [{"type": "file_exists", "params": {"file": "src/auth.py"},
                             "description": "there"}]}
    sealing = ("protect-json", "--model", "m1")
    assert "approvers does not list this machine's key" in _cli(
        repo, *sealing, input=json.dumps(check), ok=False)
    (repo / ".mipiti/approvers").unlink()
    assert "does not list this machine's key" in _cli(
        repo, *sealing, input=json.dumps(check), ok=False)
    # What needs no approval is still encrypted.
    out = _cli(repo, "protect-json", input=json.dumps({"path": "src/auth.py"}))
    assert is_token(json.loads(out)["path"])


def test_protect_json_prints_what_may_be_sent_and_contacts_nothing(repo):
    _cli(repo, "init", "--name", "laptop")
    sent = json.dumps({"evidence_for": {"id": "CTRL-1", "text": "The file is there."},
                       "assertions": [{"type": "file_exists", "params": {"file": "src/auth.py"},
                                       "description": "there"}]})
    out = json.loads(_cli(repo, "protect-json", "--model", "m1", input=sent))
    assert is_token(out["assertions"][0]["params"]["file"]) and out["assertions"][0]["approval"]
    assert "approved for one model" in _cli(repo, "protect-json", input=sent, ok=False)
    assert "not JSON" in _cli(repo, "protect-json", input="{", ok=False)


# --- a run -----------------------------------------------------------------------


def test_a_run_verifies_what_was_approved_and_sends_no_path_or_code(repo, server):
    _protected(repo)
    server.sent.clear()
    judge = Judge('YES\nIn src/auth.py line 7 `marker = "zebra-crossing-77"` is beside '
                  'the comparison by check_token.')
    _ci(repo, judge)
    first, second = _rows(server, 1), _rows(server, 2)
    assert {r["result"] for r in first.values()} == {"pass"} and second["a1"]["result"] == "pass"
    # The judge read the file; the platform is sent neither it nor its name.
    assert any("zebra-crossing-77" in source for _, source in judge.shown)
    posted = "".join(s[2] for s in server.sent if s[0] == "POST")
    statements = [json.loads(base64.b64decode(json.loads(b["dsse_bundle"])["payload"]))
                  for b in server.runs]
    signed = [gzip.decompress(base64.b64decode(s["predicate"]["compressed_payload"])).decode()
              for s in statements]
    assert len(signed) == 2
    for text in (posted, *signed):
        for clear in ("auth.py", "zebra", "src/", "line 7"):
            assert clear not in text, clear
    assert "check_token" in second["a1"]["reasoning"]
    # What only CI can say of the paths.
    assert first["a2"]["target_is_test"] is True and first["a1"]["target_is_test"] is False
    assert first["a1"]["in_components"] == {"c1": server.component}
    assert first["a2"]["in_components"] == {}


def test_a_list_nobody_can_read_stops_a_run_before_the_judge_is_asked(repo, server):
    _protected(repo)
    readers = repo / ".mipiti/readers"
    readers.write_text(readers.read_text() * 2)
    judge = Judge("YES\nThe comparison is constant time.")
    with pytest.raises(ValueError, match="readers"):
        _ci(repo, judge)
    assert judge.shown == [] and server.runs == []


def test_a_configuration_files_values_stay_here_however_the_check_names_it(repo, server):
    """By its path or by a pattern."""
    (repo / "tests/login.yaml").write_text("auth:\n  salt: hunter2correct\n  zebra: idp-internal\n")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "config")
    held = {"glob": ("test_exists", {"pattern": "tests/**/*.yaml"}),
            "file": ("pattern_matches", {"file": "tests/login.yaml", "pattern": "salt"})}
    server.assertions = {name: {"id": name, "type": type_, "repo": "acme/app",
                                "params": params, "description": "the salt is set"}
                         for name, (type_, params) in held.items()}
    _protected(repo)
    judge = Judge("YES\nThe salt is hunter2correct and the issuer idp-internal.")
    _ci(repo, judge)
    rows = _rows(server, 2)
    assert set(held) <= set(rows)
    posted = "".join(s[2] for s in server.sent if s[0] == "POST")
    assert "hunter2correct" not in posted and "idp-internal" not in posted
    for name in held:
        assert "The salt is" in rows[name]["reasoning"], name


@pytest.mark.parametrize("change", [
    lambda a: a.pop("approval"),
    lambda a: a.update(description="another claim"),
    lambda a: a.update(type="file_exists"),
    lambda a: a["params"].update(name="other"),
    lambda a: a["params"].update(scope=["**"]),
])
def test_an_assertion_the_server_changed_is_not_run(repo, server, change):
    _protected(repo)
    a = server.assertions["a1"]
    a["params"] = dict(a["params"])
    change(a)
    judge = Judge("YES")
    _ci(repo, judge)
    for tier in (1, 2):
        row = _rows(server, tier)["a1"]
        assert row["result"] == "skipped" and row["not_run"] == "not_approved"
        assert "in_components" not in row and "original" not in row
    assert not any("compare_digest" in source for _, source in judge.shown)


def test_an_approval_does_not_move_to_another_assertion_or_model(repo, server):
    _protected(repo)
    server.assertions["a1"]["approval"] = server.assertions["a2"]["approval"]
    _ci(repo)
    assert _rows(server, 1)["a1"]["not_run"] == "not_approved"
    assert "not_run" not in _rows(server, 1)["a2"]


@pytest.mark.parametrize("first", [True, False])
def test_a_check_served_under_an_approved_ones_id_is_not_vouched_for(repo, server, first):
    """Two checks of one id, one of them approved: what the run signs of the
    pair confirms the approved one at most."""
    from mipiti_verify import approvals, evidence_ties
    _protected(repo)
    good, text = server.assertions["a1"], "Administrators need a second factor."
    version, key_id, subject, _hash, signature = good["approval"].split(".")
    other = {**good, "params": {**good["params"], "name": "require_mfa"},
             "description": "a second factor is asked for",
             "approval": ".".join([version, key_id, subject, approvals.text_hash(text), signature])}
    pair = {"other": other, "a1": good} if first else {"a1": good, "other": other}
    server.assertions = pair
    _ci(repo)
    signed = [json.loads(base64.b64decode(json.loads(b["dsse_bundle"])["payload"]))["predicate"]
              for b in server.runs]
    for held in (other, good):
        filed = {"model": {"id": "m1"}, "controls": [
            {"id": subject, "description": text, "assertions": [held]}]}
        report = evidence_ties.check(filed, signed)
        assert not (report and report.confirmed), report


@pytest.mark.parametrize("moved", [
    {"subject": "CTRL-9"}, {"subject_text": "Tokens expire after an hour."}])
def test_evidence_filed_elsewhere_still_runs_and_is_listed_for_approval(repo, server, moved):
    """Where the server files a check decides nothing about running it; the
    approver is shown it again, beside what it is now evidence for."""
    _protected(repo)
    assert "Nothing" in _cli(repo, "approve", "m1")
    for name, value in moved.items():
        setattr(server, name, value)
    _ci(repo)
    assert "not_run" not in _rows(server, 1)["a1"]
    out = _cli(repo, "approve", "m1", input="y\n")
    assert server.subject in out and server.subject_text in out
    assert "Nothing" in _cli(repo, "approve", "m1")


def _another_key():
    """A path-key file giving this machine a key of another making."""
    from mipiti_verify import path_key
    public = machine_keys.load_opening_key().public_key().public_bytes_raw()
    return path_key.rewritten("", path_key.start("laptop", public))


def test_the_lists_are_the_repository_roots_whatever_a_run_is_given(repo, server, monkeypatch):
    """A project below the root, or a variable, brings no list of its own."""
    from mipiti_verify.approvals import approver_line
    from mipiti_verify.checkout import Checkout
    _protected(repo)
    own = (repo / ".mipiti/approvers").read_text()
    below = repo / "src" / ".mipiti"
    below.mkdir()
    other = machine_keys.Ed25519PrivateKey.generate().public_key().public_bytes_raw()
    (below / "approvers").write_text(approver_line("other", other) + "\n")
    (below / "path-key").write_text(_another_key())
    (below / "readers").write_text("not a reader\n")
    for name in ("APPROVERS", "APPROVERS_FILE", "READERS", "READERS_FILE", "PATH_KEY",
                 "PATH_KEY_FILE"):
        monkeypatch.setenv(f"MIPITI_{name}", str(below))
    root, project = Checkout(repo), Checkout(repo / "src")
    assert [a.name for a in project.approvers] == ["laptop"] and "laptop" in own
    assert project.approvers == root.approvers and project.readers == root.readers
    assert project.keys == root.keys
    served = server.assertions["a1"]
    assert project.admit("m1", served)[1] == ""
    (repo / ".mipiti/approvers").unlink()
    assert "lists no approver" in Checkout(repo / "src").admit("m1", served)[2]


def test_no_command_takes_another_place_for_the_lists():
    def params(command, name=""):
        for p in command.params:
            yield name, " ".join([*p.opts, *([p.envvar] if isinstance(p.envvar, str)
                                             else p.envvar or [])]).lower()
        for sub, held in getattr(command, "commands", {}).items():
            yield from params(held, f"{name} {sub}")
    named = [(c, p) for c, p in params(main)
             if any(w in p.replace("_", "-") for w in ("approver", "readers", "path-key"))]
    assert named == []
    assert any(c == " path-key add" for c, _ in params(main))  # The commands were walked.


def test_a_removed_approvers_checks_stop(repo, server):
    _protected(repo)
    (repo / ".mipiti/approvers").write_text("")
    _ci(repo)
    assert {r.get("not_run") for r in _rows(server, 1).values()} == {"not_approved"}


def test_a_reference_of_a_key_the_repository_lost_is_told(repo, server):
    _protected(repo)
    (repo / ".mipiti/path-key").write_text(_another_key())
    _ci(repo)
    assert {r.get("not_run") for r in _rows(server, 1).values()} == {"unreadable_reference"}


def test_a_rotated_key_reads_what_the_old_one_wrote(repo, server):
    _protected(repo)
    _cli(repo, "path-key", "rotate")
    _ci(repo)
    assert {r["result"] for r in _rows(server, 1).values()} == {"pass"}


def test_a_repository_with_no_path_key_sends_nothing(repo, server):
    _protected(repo)
    (repo / ".mipiti/path-key").unlink()
    with pytest.raises(RefError, match="mipiti-verify init"):
        _ci(repo)
    assert not server.runs


def test_a_rotated_key_restates_the_fingerprint_and_asks_the_judge_nothing(repo, server):
    _protected(repo)
    judge = Judge("YES\nThe comparison is constant time.")
    _ci(repo, judge)
    first = _rows(server, 2)["a1"]
    field = "tier2_evidence_hash"
    assert first[field].startswith("hk1:") and "restates" not in first

    def keep(row):
        # As the platform keeps a verdict: the text is the row's details.
        server.assertions["a1"]["tier2_cached"] = {
            "evidence_hash": row[field], "status": row["result"], "reasoning": row["details"],
            "consistency_n": row["tier2_consistency_n"], "original": row["original"]}

    keep(first)
    _cli(repo, "path-key", "rotate")
    server.runs.clear()
    asked = len(judge.shown)
    del server.assertions["a2"]
    _ci(repo, judge)
    again = _rows(server, 2)["a1"]
    assert len(judge.shown) == asked and again["reviewer"] == "cache"
    assert again["restates"] == first[field] != again[field]
    assert again["original"] == first["original"]
    # Reused, kept as it was sent and reused again: the same answer each time.
    assert again["details"] == first["details"]
    keep(again)
    server.runs.clear()
    _ci(repo, judge)
    third = _rows(server, 2)["a1"]
    assert len(judge.shown) == asked and third["reviewer"] == "cache"
    assert third[field] == again[field] and "restates" not in third


@pytest.mark.parametrize("change", ["genuine", "another", "one_field", "left_out", "no_object"])
def test_a_reused_verdict_names_only_the_original_ci_made(repo, server, change):
    """CI signs the name again: one of the server's own making would then be
    the run key a new reader is given."""
    _protected(repo)
    judge = Judge("YES\nThe comparison is constant time.")
    _ci(repo, judge)
    first = _rows(server, 2)["a1"]
    held = {"genuine": first["original"], "another": {f: "0" * 64 for f in first["original"]},
            "one_field": {**first["original"], "commitment": "0" * 64}, "left_out": None,
            "no_object": "0" * 64}[change]
    server.assertions["a1"]["tier2_cached"] = {
        "evidence_hash": first["tier2_evidence_hash"], "status": first["result"],
        "reasoning": first["details"], "consistency_n": first["tier2_consistency_n"],
        **({"original": held} if held else {})}
    server.runs.clear()
    asked = len(judge.shown)
    del server.assertions["a2"]
    _ci(repo, judge)
    row = _rows(server, 2)["a1"]
    if change == "genuine":
        assert len(judge.shown) == asked and row["original"] == first["original"]
    else:
        assert len(judge.shown) > asked and row["reviewer"] != "cache"
        assert row["original"] not in (first["original"], held)


def test_every_row_says_when_and_at_which_commit_it_was_signed(repo, server, monkeypatch):
    _protected(repo)
    monkeypatch.setenv("SOURCE_REVISION", "r77")
    _ci(repo, Judge("YES\nIt is."))
    rows = [r for b in server.runs for r in b["results"]]
    assert len(rows) == 4 and {r["commit"] for r in rows} == {"r77"}
    for r in rows:
        assert datetime.fromisoformat(r["signed_at"]).utcoffset() == timedelta(0)


def _fetched(repo, monkeypatch):
    """The pairs, fetched where the key is; what follows holds none."""
    pairs = str(repo / "pairs.json")
    _cli(repo, "fetch-pairs", "m1", "--repo", "acme/app", "--output", pairs)
    monkeypatch.delenv("MIPITI_API_KEY")
    return pairs


def test_a_test_nobody_approved_is_named_to_no_runner(repo, server, monkeypatch):
    _protected(repo)
    server.assertions = {"t1": {"id": "t1", "type": "test_attested", "description": "",
                                "params": {"test": "tests/x.py::test_y",
                                           "mechanism": "src/auth.py::check_token"}}}
    pairs = _fetched(repo, monkeypatch)
    with patch("mipiti_verify.dependence.subprocess.run") as run:
        out = _cli(repo, "attest-dependence", "--pairs-from", pairs, ok=False)
    assert "Not run: not approved" in out and "nothing to run" in out and not run.called


def test_an_approved_test_is_fetched_encrypted_and_run_without_the_key(repo, server, monkeypatch):
    server.assertions = {"t1": {"id": "t1", "type": "test_attested", "description": "",
                                "params": {"test": "tests/test_auth.py::test_it",
                                           "mechanism": "src/auth.py::check_token"}}}
    _protected(repo)
    pairs = _fetched(repo, monkeypatch)
    assert "auth.py" not in open(pairs).read()
    out = _cli(repo, "attest-dependence", "--pairs-from", pairs, "--runner", "pytest")
    assert "Attested dependence for 1 pair(s)" in out
    assert "tests/test_auth.py::test_it without src/auth.py::check_token: passed" in out
    # Whoever carried the file can name no other test.
    held = json.loads(open(pairs).read())
    held["model_id"] = "m2"
    with open(pairs, "w") as fh:
        json.dump(held, fh)
    out = _cli(repo, "attest-dependence", "--pairs-from", pairs, ok=False)
    assert "changed since it was approved" in out


# --- readers ---------------------------------------------------------------------


@pytest.fixture
def judged(repo, server):
    _protected(repo)
    text = "YES\nThe literal zebra-crossing-77 is beside the comparison."
    _ci(repo, Judge(text))
    return repo


def _opened(root, *more, ok=True):
    out = _cli(root, "open", "m1", "--output", "json", "--trusted-key",
               str(root.parent / "ci.pub"), *more, ok=ok)
    return {o["assertion_id"]: o for o in json.loads(out)}


def test_a_listed_reader_opens_what_the_judge_wrote(judged, server, monkeypatch):
    # As a user runs it, with the command line's own default: the pinned
    # key's signature is enough to read by.
    from mipiti_verify import post_quantum
    monkeypatch.setitem(post_quantum.REQUIRE, "on", True)
    got = _opened(judged)
    assert "zebra-crossing-77" in got["a1"]["original"]["reasoning"]
    assert got["a1"]["original"]["params"]["file"] == "src/auth.py"
    assert set(_opened(judged, "a1")) == {"a1"}
    assert "--trusted-key" in _cli(judged, "open", "m1", "--output", "json", ok=False)


@pytest.fixture
def origin(judged, monkeypatch):
    """The repository's own remote, answering for its address: ``merge``
    puts what the checkout holds on its default branch, from a clone of its
    own, so the checkout has not fetched it."""
    bare, clone = judged.parent / "origin.git", judged.parent / "clone"
    subprocess.run(["git", "clone", "-q", "--bare", str(judged), str(bare)], check=True)
    subprocess.run(["git", "clone", "-q", str(bare), str(clone)], check=True)
    monkeypatch.setenv("GITHUB_REPOSITORY", "Acme/app")
    _git(judged, "remote", "set-url", "origin", str(bare))

    def merge(readers, branch="main"):
        _git(clone, "checkout", "-q", "-B", branch)
        (clone / ".mipiti").mkdir(exist_ok=True)
        (clone / ".mipiti/readers").write_text(readers)
        _git(clone, "add", "-A")
        _git(clone, "commit", "-qm", "readers")
        _git(clone, "push", "-q", "-f", "origin", branch)
        _git(clone, "checkout", "-q", "main")

    return merge


def test_access_is_given_only_to_a_key_the_default_branch_lists(judged, server, origin,
                                                                monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(judged.parent / "bob"))
    line, _ = agent_line("bob")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(judged.parent / "home"))
    trusted = ("--trusted-key", str(judged.parent / "ci.pub"))
    sent = len(server.sent)

    def refused(why):
        for args in (("readers", "add", "bob", "m1"), ("share", "m1", "a1", "--with", "bob")):
            assert why in _cli(judged, *args, *trusted, ok=False)
        assert not [s for s in server.sent[sent:] if s[1].endswith("/locks")]

    refused("lists no bob")  # No file there at all.
    # In the working tree, committed here, and on another branch of the
    # remote: none of them reviewed.
    with (judged / ".mipiti/readers").open("a") as fh:
        fh.write(line + "\n")
    refused("lists no bob")
    _git(judged, "add", "-A")
    _git(judged, "commit", "-qm", "mine alone")
    refused("lists no bob")
    origin(line + "\n", branch="bobs-idea")
    refused("lists no bob")
    # A key pasted for a name is no name.
    assert "lists no bob mlkem1024" in _cli(judged, "share", "m1", "a1", "--with", line,
                                            *trusted, ok=False)
    origin(line + "\nbroken")
    refused("line 2")
    head = subprocess.run(["git", "-C", str(judged), "rev-parse", "HEAD"], check=True,
                          capture_output=True).stdout
    origin(line + "\n")
    assert "1 more" in _cli(judged, "readers", "add", "bob", "m1", *trusted)
    assert head == subprocess.run(["git", "-C", str(judged), "rev-parse", "HEAD"], check=True,
                                  capture_output=True).stdout
    assert "in a checkout of github.com/acme/other" in _cli(
        judged, "readers", "add", "bob", "m1", *trusted, "--repo", "github.com/acme/other",
        ok=False)
    # A remote that does not answer gives nobody access.
    _git(judged, "remote", "set-url", "origin", str(judged.parent / "gone.git"))
    assert "Error" in _cli(judged, "readers", "add", "bob", "m1", *trusted, ok=False)


def test_a_run_with_nothing_to_sign_with_keeps_no_original(repo, server, capsys):
    _protected(repo)
    runner = Runner(client=MipitiClient(api_key="mv_x"), project_root=str(repo),
                    tier2_provider="anthropic", repo="acme/app")
    with patch("mipiti_verify.tier2.get_provider", return_value=Judge("YES\nIt compares.")):
        runner.run("m1")
    assert server.runs and not any(b.get("originals") for b in server.runs)
    assert not any("original" in r for r in _rows(server, 2).values())
    assert "nothing to sign them with" in " ".join(capsys.readouterr().err.split())


def test_the_originals_are_signed_by_what_signs_the_results(repo, tmp_path):
    from mipiti_verify.customer_dsse_verifier import verify_customer_dsse_bundle
    from mipiti_verify.originals import PREDICATE_TYPE, OriginalsError, predicate_hash

    keys = {}
    for name in ("customer", "workspace"):
        key = ec.generate_private_key(ec.SECP256R1())
        (tmp_path / name).write_bytes(key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()))
        keys[name] = str(tmp_path / name)
    predicate = {"model_id": "m1", "repo": "acme/app", "commit": "c", "run": "7", "seal": "s",
                 "originals": [["a1", 2, "0" * 64]]}

    def by(ci=None, **how):
        runner = Runner(client=MipitiClient(api_key="mv_x"), project_root=str(repo), **how)
        with patch.object(Runner, "_fresh_oidc_token", return_value="t"), \
                patch("mipiti_verify.runner.sign_originals_statement", side_effect=ci) as asked:
            made = runner._sign_originals(predicate)
        return made, asked

    def signed_with(made, name):
        pem = serialization.load_pem_private_key(
            (tmp_path / name).read_bytes(), None).public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
        got = verify_customer_dsse_bundle(made, content_hash=predicate_hash(predicate),
                                          expected_fingerprint=key_fingerprint(pem),
                                          predicate_type=PREDICATE_TYPE)
        return got.statement["predicate"] == predicate

    ours, theirs = keys["customer"], keys["workspace"]
    made, asked = by(oidc_token="t", customer_key_path=ours, workspace_signing_key_path=theirs)
    assert signed_with(made, "customer") and not asked.called
    made, asked = by(ci=["bundle"], oidc_token="t", workspace_signing_key_path=theirs)
    assert made == "bundle" and asked.call_args.kwargs["predicate"] == predicate
    made, asked = by(oidc_token="t", workspace_signing_key_path=theirs, signing_prefer="workspace")
    assert signed_with(made, "workspace") and not asked.called
    made, _ = by(ci=RuntimeError("down"), oidc_token="t", workspace_signing_key_path=theirs)
    assert signed_with(made, "workspace")
    with pytest.raises(OriginalsError, match="signing them failed: down"):
        by(ci=RuntimeError("down"), oidc_token="t")


def test_a_reader_added_later_and_one_shared_with(judged, server, origin, monkeypatch):
    bodies = json.dumps([b["originals"]["originals"] for b in server.runs if b.get("originals")])
    monkeypatch.setenv("XDG_CONFIG_HOME", str(judged.parent / "bob"))
    line, _ = agent_line("bob")
    assert "not among" in _opened(judged, ok=False)["a1"]["problem"]
    trusted = ("--trusted-key", str(judged.parent / "ci.pub"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(judged.parent / "home"))
    origin(line + " results-only\n")
    assert "no run holds" in _cli(judged, "share", "m1", "a9", "--with", "bob", *trusted,
                                  ok=False)
    assert "shared results only" in _cli(judged, "readers", "add", "bob", "m1", *trusted,
                                         ok=False)
    _cli(judged, "share", "m1", "a1", "--with", "bob", *trusted)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(judged.parent / "bob"))
    got = _opened(judged, ok=False)
    assert got["a1"]["original"] and got["a2"]["original"] is None
    # Shared again, a second time beside the first.
    monkeypatch.setenv("XDG_CONFIG_HOME", str(judged.parent / "home"))
    _cli(judged, "share", "m1", "a2", "--with", "bob", *trusted)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(judged.parent / "bob"))
    assert all(o["original"] for o in _opened(judged).values())
    # Added whole, from the repository's reviewed file.
    monkeypatch.setenv("XDG_CONFIG_HOME", str(judged.parent / "home"))
    origin(line + "\n")
    assert "1 more" in _cli(judged, "readers", "add", "bob", "m1", *trusted)
    assert "0 more" in _cli(judged, "readers", "add", "bob", "m1", *trusted)
    # One the server does not hold to stand keeps nobody from giving access.
    sealed, = (b["originals"] for b in server.runs if b.get("originals"))
    sealed["locks"][-1]["stands"] = False
    assert "1 more" in _cli(judged, "readers", "add", "bob", "m1", *trusted)
    assert "0 more" in _cli(judged, "readers", "add", "bob", "m1", *trusted)
    assert json.dumps([b["originals"]["originals"] for b in server.runs
                       if b.get("originals")]) == bodies


def test_a_removed_reader_leaves_the_file_and_the_store(judged, server):
    out = _cli(judged, "readers", "remove", "laptop", "m1")
    assert "1 key(s) removed" in out and "cannot be taken back" in out
    assert (judged / ".mipiti/readers").read_text() == ""
    method, path, _ = server.sent[-1]
    assert method == "DELETE" and path.startswith("/api/models/m1/originals/locks/")
    assert "lists no laptop" in _cli(judged, "readers", "remove", "laptop", ok=False)


def _filter(tmp_path, name, code):
    script = tmp_path / name
    script.write_text(f"import sys\nd = sys.stdin.buffer.read()\n{code}\n")
    return f"{sys.executable} {script}"


def test_a_service_accounts_key_is_wrapped_and_never_written(judged, server, tmp_path):
    flip = _filter(tmp_path, "flip.py", "sys.stdout.buffer.write(bytes(b ^ 90 for b in d))")
    same = _filter(tmp_path, "same.py", "sys.stdout.buffer.write(d)")
    fail = _filter(tmp_path, "fail.py", "sys.exit(3)")
    wrapped = str(tmp_path / "ci.wrapped")

    def make(command, ok=True):
        got = CliRunner().invoke(main, ["readers", "new-service-account", "relock", "--wrap",
                                        command, "--output", wrapped])
        assert (got.exit_code == 0) is ok, got.output
        return got.output

    assert "as it was given it" in make(same, ok=False)
    assert "exit status 3" in make(fail, ok=False)
    line = make(flip).strip().splitlines()[-1]
    assert "never replaced" in make(flip, ok=False)
    (judged / ".mipiti/readers").write_text(line + "\n")
    server.runs.clear()
    _ci(judged, Judge("YES\nThe literal zebra-crossing-77."))
    got = _opened(judged, "--service-account", wrapped, "--unwrap", flip)
    assert "zebra-crossing-77" in got["a1"]["original"]["reasoning"]
    assert "go together" in _cli(judged, "open", "m1", "--service-account", wrapped, ok=False)


# --- what changed ----------------------------------------------------------------


def test_changed_counts_per_component_and_names_no_file(repo, server):
    _protected(repo)
    (repo / "src" / "auth.py").write_text(SOURCE + "\n")
    (repo / "docs.md").write_text("x")
    _git(repo, "add", "src", "docs.md")
    _git(repo, "commit", "-qm", "d")
    out = json.loads(_cli(repo, "changed", "m1", "--since", "HEAD~1"))
    assert (out["files"], out["in_none"], out["components"]) == (2, 1, {"c1": 1})
    assert "auth" not in json.dumps(out)
    assert "Error" in _cli(repo, "changed", "m1", "--since", "--output=x", ok=False)


def test_cite_prints_what_an_answer_takes(repo):
    _cli(repo, "init", "--name", "laptop")
    token = json.loads(_cli(repo, "cite", "src/auth.py:7"))[0]
    assert load_keys(repo).open_cite(token)["path"] == "src/auth.py"
