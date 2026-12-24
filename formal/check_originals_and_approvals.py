"""What a reader is shown, who is given access and what CI runs are
OriginalsAndApprovals.tla.

The module states the four decisions over ground truth (who made what);
``OriginalsAndApprovalsProofs.tla`` proves their properties. This checker ties
the shipped code to it. Every state of each view is built with real keys,
ciphertexts and signatures, and the code's answer must be the module's:

- **read**: ``reading.open_sealed_run`` decrypts exactly where ``Decrypts``
  holds and shows exactly where ``Shows`` does, and ``reading.run_key_of``
  answers a key to pass on exactly where ``PassesOn`` holds; signed by a key
  the reader pins, and by a CI identity (whose certificate and signature
  check are stood in for: nothing here reaches Sigstore);
- **prove**: ``reading.inner_statement`` and ``originals.check_text`` take a
  text exactly where ``Proves`` holds;
- **give**: ``Seal``, and the lock ``readers add`` and ``share`` make once the
  reader's line is read from a real repository's default branch;
- **admit**: ``Checkout.admit`` over every field of a check, what its approval
  says it is evidence for, what the server adds, serves beside it and where it
  files it, who approved what, and who is listed: whether it is run, and that
  what is handed to a verifier is what was approved;
- **answer**: ``Runner._run_tier`` over two checks served in one tier or in
  two, of one id or of two: the checks a run signs and the result of each;
- **file**: ``evidence_ties.check`` over what a run signed, whether the check
  ran, and where the package files it. A signature that is not the reader's
  own CI's gives it no statement to read, as in ``mipiti-verify audit``;
- **reuse**: ``Runner._own_verdict`` over a served verdict, its fingerprint
  and what the runner asks about, each part of the answer changed in turn;
- **report**: ``seen_locations.as_reported`` and ``signature_problem`` over a
  report's signer, the ref its certificate names, what its body says and what
  was asked for;
- **show**: ``evidence_ties.shown_problem`` over the model and rows a package
  shows beside the statement a run signed;
- **certify**: ``seen_locations.certificate_problem`` over a certificate's
  issuer, repository and commit, and what was asked for.

A genuine run is also opened with every set of other keys locked to the same
reader, before the genuine one and after it (``GenuineShown``).

Then regressions of the code, each of which must be caught.

Run from the repository root: ``python formal/check_originals_and_approvals.py``.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import itertools
import json
import subprocess
import sys
import tempfile
import types
from functools import lru_cache
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, mlkem  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from mipiti_verify import approvals as A  # noqa: E402
from mipiti_verify import checkout as C  # noqa: E402
from mipiti_verify import evidence_ties as E  # noqa: E402
from mipiti_verify import originals as O  # noqa: E402
from mipiti_verify import privacy_cli as P  # noqa: E402
from mipiti_verify import reading as R  # noqa: E402
from mipiti_verify import runner as N  # noqa: E402
from mipiti_verify import seen_locations as S  # noqa: E402
from mipiti_verify.code_refs import PathKey, PathKeys  # noqa: E402
from mipiti_verify.customer_dsse_signer import _bundle, build_statement_bytes  # noqa: E402
from mipiti_verify.customer_dsse_verifier import key_fingerprint  # noqa: E402
from mipiti_verify.runner import compute_content_hash  # noqa: E402
from mipiti_verify.sigstore_signer import SEEN_PREDICATE_TYPE, seen_content_hash  # noqa: E402

OWN, EVE, NO_ONE = "own", "eve", "no_one"
MAKERS, RUNS = (OWN, EVE, NO_ONE), ("r1", "r2")
ASKED, WANTED, TIER = "r1", "a", 2
GENUINE = (OWN, ASKED, WANTED)
RUN_KEYS = tuple(itertools.product(MAKERS, RUNS))
REPO = {OWN: "https://github.com/acme/app", EVE: "https://github.com/eve/app"}
#: Two code hosts, and the CI service each one runs.
HOSTS = ("github.com", "gitlab.example.com")
ISSUERS = ("https://token.actions.githubusercontent.com", "https://gitlab.example.com")
#: TLC's distinct states at each view's constants.
STATES = {"read": 273_312, "prove": 1200, "give": 27, "admit": 196_608, "answer": 16,
          "file": 2624,
          "reuse": 24_576, "report": 192, "show": 21_316, "certify": 608}


# --- the module, transcribed -----------------------------------------------------------

def texts(results):
    return tuple(itertools.product(MAKERS, RUNS, results))


def served_space(results):
    """``(outBy, outRun, commit, named, via, key, cipher)``."""
    for by, run in itertools.product(MAKERS, RUNS):
        rows = [((OWN, run), (OWN, run, WANTED))] if by == OWN \
            else itertools.product(RUN_KEYS, texts(results))
        for (commit, named), via, key, cipher in itertools.product(
                list(rows), ("run", "share"), RUN_KEYS, texts(results)):
            yield by, run, commit, named, via, key, cipher


def statement_space(results):
    """``(by, run, result, text)``."""
    for by, run, res in itertools.product(MAKERS, RUNS, results):
        for text in ([(OWN, run, res)] if by == OWN else texts(results)):
            yield by, run, res, text


def trusted(s):
    return s[0] == OWN and s[1] == ASKED


def passes_on(s):
    return trusted(s) and s[4] == "run" and s[5] == s[2]


def decrypts(s):
    _, _, commit, named, via, key, cipher = s
    return trusted(s) and (via == "share" or key == commit) and cipher == named \
        and cipher[:2] == key


def proves(i, text):
    return i == (OWN, ASKED, WANTED, text)


def shows(s, i):
    return decrypts(s) and proves(i, s[6])


STANDINGS = ("whole", "results", "none")


def gives(act, reviewed):
    return reviewed != "none" if act == "share" else reviewed == "whole"


def check_space():
    works = tuple(itertools.product((0, 1), repeat=6))
    listed = ((), ("k1",), ("k2",), ("k1", "k2"))
    return itertools.product(works, (0, 1), (0, 1), ("k1", "k2", NO_ONE), works, listed)


def runs(c):
    work, added, _beside, by, over, listed = c
    # Parameters 1 name a target, a text the server holds.
    return by in listed and over == work and (not added or work[2] == 1)


def filing_space():
    """``(at, held, by, ran, row, said, given, approved)``."""
    ties = tuple(itertools.product((0, 1), repeat=2))
    for at, held, by, ran, row, said, given, approved in itertools.product(
            ties, (0, 1), MAKERS, (True, False), (0, 1), ties, ties, (0, 1)):
        if not (by == OWN and ran) or (said == given and row == approved):
            yield at, held, by, ran, row, said, given, approved


def confirms(f):
    at, held, by, ran, row, said, _given, _approved = f
    return by == OWN and ran and row == held and said == at


ANSWERS = tuple(itertools.product((0, 1), repeat=3))


def verdict_states():
    """How many states the module holds: what CI reached is the module's
    ground truth, which no code sees."""
    reached = 2 ** len(ANSWERS)
    return len(ANSWERS) ** 2 * (reached + reached // 2)


def reuses(by, over, now):
    return by == OWN and over == now


def report_space():
    """``(by, on, repo, ref, model, want_ref, want_model)``."""
    return itertools.product(MAKERS, (0, 1), (OWN, EVE), *[(0, 1)] * 4)


def opens(r):
    by, on, repo, ref, model, want_ref, want_model = r
    return by == repo == OWN and on == ref == want_ref and model == want_model


ROW_LISTS = tuple(rows for n in range(3) for rows in itertools.product(
    tuple(itertools.product((0, 1), repeat=3)), repeat=n))


def show_space():
    """``(model, rows, of_model, signed)``, a row ``(check, result, words)``;
    words 0 are none."""
    return itertools.product((0, 1), ROW_LISTS, (0, 1), ROW_LISTS)


def taken_as_signed(p):
    model, rows, of_model, signed_rows = p
    return model == of_model and len(rows) == len(signed_rows) and all(
        r[:2] == s[:2] and r[2] in (0, s[2]) for r, s in zip(rows, signed_rows))


def cert_space():
    """``(issuer, repo, commit, by, at, asked, said)``, a repository ``(host,
    name)``; commit 0 is none."""
    repos = tuple(itertools.product((0, 1), repeat=2))
    for c in itertools.product((0, 1), repos, (0, 1), repos, (0, 1), repos, (0, 1)):
        issuer, repo, commit, by, at, _asked_for, _said = c
        if issuer != repo[0] or (by == repo and (not commit or at == commit)):
            yield c


def certifies(c):
    issuer, repo, commit, _by, _at, asked, said = c
    return repo == asked and issuer == repo[0] and bool(commit) and commit == said


# --- the world the code is given -------------------------------------------------------

READER = mlkem.MLKEM1024PrivateKey.generate()
DANA = O.Reader("dana", READER.public_key().public_bytes_raw())
OTHER = O.Reader("other", mlkem.MLKEM1024PrivateKey.generate().public_key().public_bytes_raw())
SIGNING = {who: ec.generate_private_key(ec.SECP256R1()) for who in (OWN, EVE)}
RUN_KEY = {k: hashlib.sha256(repr(k).encode()).digest() for k in RUN_KEYS}
CTX = {run: O.context(model_id="m1", repo="acme/app", commit=c * 40, run=n, seal=n * 32)
       for run, c, n in (("r1", "c", "1"), ("r2", "d", "2"))}


def _pem(who):
    return SIGNING[who].public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()


PINNED = key_fingerprint(_pem(OWN))


def context_of(key):
    """The context a maker's key and ciphertexts are bound to. Whoever is not
    the repository's CI writes the one the reader asks for."""
    by, run = key[:2]
    return CTX[run] if by == OWN else CTX[ASKED]


@lru_cache(None)
def text_of(text):
    return O.Text(hashlib.sha256(b"salt" + repr(text).encode()).digest(),
                  json.dumps({"reasoning": "/".join(text)}))


@lru_cache(None)
def ciphertext(text):
    ctx, held = context_of(text), text_of(text)
    data = json.dumps({"salt": base64.b64encode(held.salt).decode(), "text": held.text})
    return O._encrypt(O.result_key(RUN_KEY[text[:2]], ctx, text[2], TIER), data.encode(),
                      O._bytes(ctx, text[2], str(TIER)))


@lru_cache(None)
def locked(via, key):
    ctx = context_of(key)
    return O.lock(RUN_KEY[key], DANA, ctx) if via == "run" \
        else O.share(RUN_KEY[key], ctx, [(WANTED, TIER)], DANA)


def signed(who, payload, commit, route):
    """``payload`` signed by ``who``; by nobody, a signature that names the
    repository's own key or identity and does not verify."""
    if route == "sigstore":
        return json.dumps({"by": who, "commit": commit, "payload": payload.decode()})
    if who != NO_ONE:
        return _bundle(SIGNING[who], payload, None)
    return json.dumps({**json.loads(_bundle(SIGNING[EVE], payload, None)),
                       "public_key_pem": _pem(OWN)})


@lru_cache(None)
def inner_bundle(i, route):
    by, run, res, text = i
    ctx = CTX[run]
    predicate = O.statement_predicate(ctx, [[res, TIER, text_of(text).hash(ctx, res, TIER)]])
    payload = json.dumps({
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": "originals",
                     "digest": {"sha256": O.predicate_hash(predicate).split(":", 1)[1]}}],
        "predicateType": O.PREDICATE_TYPE, "predicate": predicate}).encode()
    return signed(by, payload, ctx["commit"], route)


@lru_cache(None)
def inner_ciphertext(i, commit, route):
    ctx = context_of(commit)
    return O._encrypt(O.signature_key(RUN_KEY[commit], ctx), inner_bundle(i, route).encode(),
                      O._bytes(ctx, "signature"))


@lru_cache(None)
def outer(by, run, commit, named, i, route):
    """The signed rows, as the server serves the run."""
    ctx = CTX[run]
    rows = [{"assertion_id": WANTED, "tier": TIER, "result": "pass", "original": {
        "seal": ctx["seal"], "commitment": O.commitment(RUN_KEY[commit], context_of(commit)),
        "sha256": hashlib.sha256(ciphertext(named)).hexdigest(),
        "signature_sha256": hashlib.sha256(inner_ciphertext(i, commit, route)).hexdigest()}}]
    content_hash = compute_content_hash([], rows)
    bundle = signed(by, build_statement_bytes(
        model_id=ctx["model_id"], tier=TIER, content_hash=content_hash,
        pipeline={"commit_sha": ctx["commit"]}, assertions=[], results=rows),
        ctx["commit"], route)
    return {"sigstore_bundle": bundle} if route == "sigstore" \
        else {"dsse_bundle": bundle, "content_hash": content_hash}


def b64(data):
    return base64.b64encode(data).decode()


def sealed(s, i, route):
    by, run, commit, named, via, key, cipher = s
    return {"context": CTX[ASKED], "locks": [locked(via, key)],
            "originals": [{"assertion_id": WANTED, "tier": TIER,
                           "ciphertext": b64(ciphertext(cipher))}],
            "signature": b64(inner_ciphertext(i, commit, route)),
            "run": outer(by, run, commit, named, i, route)}


class Verifier:
    """Stands for Sigstore: a bundle verifies where somebody signed it."""

    def verify_dsse(self, bundle, policy):
        if bundle.signing_certificate["by"] == NO_ONE:
            raise ValueError("no such signature")
        return "application/vnd.in-toto+json", bundle.payload


@contextlib.contextmanager
def _certificates():
    from sigstore.models import Bundle

    def load(text):
        held = json.loads(text)
        return types.SimpleNamespace(signing_certificate=held, payload=held["payload"].encode())

    def extension(cert, oid):
        return {S._OID_SOURCE_REPO_URI: cert.get("repo") or REPO[cert["by"]],
                S._OID_ISSUER: cert.get("issuer") or ISSUERS[0],
                S._OID_SOURCE_REPO_DIGEST: cert["commit"],
                S._OID_SOURCE_REPO_REF: cert.get("ref", "")}[oid]

    with patch.object(Bundle, "from_json", load), patch.object(S, "_extension", extension):
        yield


def _asked(route):
    return {"repo": REPO[OWN], "pinned": PINNED if route == "dsse" else "",
            "verifier": Verifier() if route == "sigstore" else None}


# --- the code's answers ----------------------------------------------------------------

def _shown(s, i, route):
    got = R.open_sealed_run(sealed(s, i, route), READER, **_asked(route))
    if len(got) != 1:
        return f"{len(got)} results"
    if got[0].original is None:
        return False
    return got[0].original == text_of(s[6]).original or "another text"


@contextlib.contextmanager
def _inner_ignored():
    """The outer half alone: what is decrypted."""
    with patch.object(R, "open_signature", lambda *a: ""), \
            patch.object(R, "inner_statement", lambda *a, **k: {}), \
            patch.object(R, "check_text", lambda *a: None):
        yield


GENUINE_INNER = (OWN, ASKED, WANTED, GENUINE)


def _passed_on(s, route):
    body = sealed(s, GENUINE_INNER, route)
    try:
        rows = R.signed_rows(body["run"], body["context"], **_asked(route))
        return R.run_key_of(body, rows, READER) == RUN_KEY[s[5]] or "another key"
    except O.OriginalsError:
        return False


def check_read(route):
    for s in served_space((WANTED,)):
        with _inner_ignored():
            got = _shown(s, GENUINE_INNER, route)
        if got != decrypts(s):
            yield f"read/{route} {s}: decrypted={got}, the module {decrypts(s)}"
        if s[4] == "run" and s[6] == GENUINE and (got := _passed_on(s, route)) != passes_on(s):
            yield f"read/{route} {s}: passed on={got}, the module {passes_on(s)}"
        # Every inner signature where the rows are the CI's own, whose guards
        # let it be reached; the genuine one everywhere.
        for i in (statement_space((WANTED,)) if s[0] == OWN else (GENUINE_INNER,)):
            if (got := _shown(s, i, route)) != shows(s, i):
                yield f"read/{route} {s} {i}: shown={got}, the module {shows(s, i)}"


def check_prove(route):
    for i, text in itertools.product(statement_space(("a", "b")), texts(("a", "b"))):
        try:
            statement = R.inner_statement(inner_bundle(i, route), CTX[ASKED], **_asked(route))
            R.check_text(statement, CTX[ASKED], WANTED, TIER, text_of(text))
            got = True
        except O.OriginalsError:
            got = False
        if got != proves(i, text):
            yield f"prove/{route} {i} {text}: taken={got}, the module {proves(i, text)}"


def _list(standing):
    line = O.reader_line("dana", DANA.public)
    return O.reader_line("other", OTHER.public) + "\n" + {
        "whole": line, "results": f"{line} {O.RESULTS_ONLY}", "none": ""}[standing] + "\n"


def _git(root, *args):
    subprocess.run(["git", "-C", str(root), "-c", "user.name=t", "-c", "user.email=t@example.com",
                    "-c", "commit.gpgsign=false", *args], check=True, capture_output=True)


@lru_cache(None)
def _repository(reviewed, working):
    """A checkout whose origin's default branch lists ``reviewed``, and whose
    own branch and working tree list ``working``."""
    top = Path(tempfile.mkdtemp(prefix="originals-"))
    root = top / "work"
    (root / ".mipiti").mkdir(parents=True)
    readers = root / O.READERS_FILE
    _git(top, "init", "-q", "--bare", "-b", "main", str(top / "origin.git"))
    _git(root, "init", "-q", "-b", "main")
    _git(root, "remote", "add", "origin", str(top / "origin.git"))
    for text, branch in ((_list(reviewed), "main"), (_list(working), "mine")):
        readers.write_text(text)
        _git(root, "checkout", "-q", "-B", branch)
        _git(root, "add", "-A")
        _git(root, "commit", "-q", "--allow-empty", "-m", "readers")
        _git(root, "push", "-q", "origin", branch)
    return root


def _given(act, reviewed, working):
    ctx, key = CTX[ASKED], RUN_KEY[(OWN, ASKED)]
    try:
        if act == "seal":
            seal = O.Seal(ctx, O.parse_readers(_list(reviewed)))
            seal.add(WANTED, TIER, {"reasoning": "x"})
            _, body = seal.close(json.dumps)
            return any(e["key_id"] == DANA.key_id for e in body["locks"])
        opening = object.__new__(P._Opening)
        opening.checkout = C.Checkout(_repository(reviewed, working))
        opening.repo = "github.com/acme/app"
        with patch.object(P, "repo_identity", lambda root: opening.repo):
            reader = opening.reader("dana")
        entry = O.lock(key, reader, ctx) if act == "add" \
            else O.share(key, ctx, [(WANTED, TIER)], reader)
        return entry["key_id"] == DANA.key_id
    except (O.OriginalsError, P.Refused):
        return False


def check_give():
    for act, reviewed, working in itertools.product(("seal", "add", "share"), STANDINGS,
                                                    STANDINGS):
        if (got := _given(act, reviewed, working)) != gives(act, reviewed):
            yield (f"give {act} reviewed={reviewed} working={working}: given={got}, the module "
                   f"{gives(act, reviewed)}")


APPROVERS = {k: Ed25519PrivateKey.generate() for k in ("k1", "k2", NO_ONE)}
LISTED = {k: A.Approver(k, APPROVERS[k].public_key().public_bytes_raw()) for k in ("k1", "k2")}
_APPROVALS: dict = {}


def _work(work, added=0):
    model, type_, params, description = work
    held = {**({"target": "feature_description"} if params else {"name": "f"}),
            **({"target_content": "served"} if added else {})}
    return f"m{model}", ("function_exists", "class_exists")[type_], held, f"d{description}"


TEXTS = ("Sessions expire.", "Admins use MFA.")


def _tie(tie):
    return A.Tie(f"CTRL-{tie[0]}", A.text_hash(TEXTS[tie[1]]))


def _approval(by, over):
    if (by, over) not in _APPROVALS:
        _APPROVALS[by, over] = A.approve(APPROVERS[by], *_work(over[:4]), _tie(over[4:]))
    return _APPROVALS[by, over]


def _served_approval(by, over, said, key_id):
    """The approval ``by`` made over ``over``, saying it is for ``said``."""
    named = _approval(by, (*over[:4], *said)).split(".")[2:4]
    return ".".join(["v1", key_id, *named, _approval(by, over).split(".")[4]])


#: What else the server may serve with a check: none of it approved.
BESIDE = {"evidence_hash": "hk1:served", "repo": "eve/app", "component_id": "CMP1",
          "path": "src", "project_root": "/", "tier2_cached": {"status": "pass"},
          "a_field_added_later": "x"}


def check_admit():
    keys = types.SimpleNamespace(open_params=lambda type_, params: {**params, "opened": True})
    for c in check_space():
        work, added, beside, by, over, listed = c
        model, type_, params, description = _work(work[:4], added)
        # Approved by nobody: with no approval, or a signature under a listed
        # key's name that it did not make.
        offered = [_served_approval(by, over, work[4:], LISTED[by].key_id)] if by != NO_ONE \
            else ["", _served_approval(by, over, work[4:], LISTED["k1"].key_id)]
        for approval in offered:
            here = object.__new__(C.Checkout)
            here.__dict__.update(approvers=[LISTED[k] for k in listed], keys=keys)
            more = BESIDE if beside else {}
            got = here.admit(model, {"id": "a1", "type": type_, "params": params,
                                     "approval": approval, "description": description,
                                     "control_id": f"CTRL-{added}", **more})[0]
            if (got is not None) != runs(c):
                yield f"admit {c}: run={got is not None}, the module {runs(c)}"
            elif got is not None:
                # What it does is the work approved, with its target's text.
                _, type_, params_, description_ = _work(over[:4], added)
                want = {"id": "a1", "type": type_, "params": {**params_, "opened": True},
                        "description": description_, "tier2_cached": more.get("tier2_cached")}
                if got != want:
                    yield f"admit {c}: does {got}, the module {want}"


def pull_space():
    """``((id, work), (id, work))``: two checks served one after the other."""
    one = tuple(itertools.product((0, 1), repeat=2))
    return itertools.product(one, one)


def check_answer():
    """Two checks served in one tier, in either order of their groups, and in
    one tier each: the rows a run makes, with a check that passes and one
    that does not."""
    def served(row):
        a_id, work = row
        return {"id": f"a{a_id}", "type": "function_exists", "description": "",
                "params": {"file": "f.py", "name": ("held", "missing")[work]}}

    with tempfile.TemporaryDirectory() as top:
        (Path(top) / "f.py").write_text("def held(): ...\n")
        for (first, second), way in itertools.product(
                pull_space(), ("one_group", "two_groups", "assumption", "two_tiers")):
            takes = first[0] != second[0] or first == second
            runner = N.Runner(client=types.SimpleNamespace(key_scope="verifier"),
                              project_root=top, repo="acme/app", dry_run=True)
            runner.checkout.keys = PATH_KEYS[OWN]
            runner.checkout.admit = lambda model_id, a: (dict(a), "", "")
            a, b = served(first), served(second)
            pulls = {"one_group": [{"controls": {"C1": [a, b]}}],
                     "two_groups": [{"controls": {"C1": [a], "C2": [b]}}],
                     "assumption": [{"controls": {"C1": [a]}, "assumptions": {"AS1": [b]}}],
                     "two_tiers": [{"controls": {"C1": [a]}}, {"controls": {"C1": [b]}}]}[way]
            rows, records = [], []
            for tier, pulled in enumerate(pulls, 1):
                runner.client = types.SimpleNamespace(
                    get_all_assertions=lambda model_id, repo, pulled=pulled: pulled)
                runner._verify_tier2 = lambda opened, shown=None: runner._verify_tier1(opened)
                with patch.object(N.console, "print"):
                    made, _, taken = runner._run_tier("m1", tier=tier)
                rows += made
                records += taken
            want = [first, *([second] if takes else [])]
            if records != [served(w) for w in want]:
                yield f"answer {first} {second} ({way}): took {records}"
            elif [r["result"] for r in rows] != [("pass", "fail")[w[1]] for w in want]:
                yield (f"answer {first} {second} ({way}): "
                       f"{[(r['assertion_id'], r['result']) for r in rows]}")


def _row(fields, **more):
    _, type_, params, description = _work((0, 0, fields, 0))
    return {"id": "a1", "type": type_, "params": params, "description": description, **more}


def check_file():
    for f in filing_space():
        at, held, by, ran, row, said, _given, _approved = f
        predicate = {
            "model_id": "m0",
            "assertions": [_row(row, approval=_approval("k1", (0, 0, row, 0, *said)))],
            "results": [{"assertion_id": "a1", "result": "pass" if ran else "skipped"}]}
        report = E.check({"model": {"id": "m0"}, "controls": [
            {"id": _tie(at).subject, "description": TEXTS[at[1]], "assertions": [_row(held)]}]},
            [predicate] if by == OWN else [])
        got = report is not None and [c.assertion_id for c in report.confirmed] == ["a1"]
        if got != confirms(f):
            yield f"file {f}: confirmed={got}, the module {confirms(f)}"


def check_among():
    """The genuine run, with every set of other keys locked to its reader."""
    for via, n, first in itertools.product(("run", "share"), range(len(RUN_KEYS) + 1),
                                           (True, False)):
        served = (OWN, ASKED, (OWN, ASKED), GENUINE, via, (OWN, ASKED), GENUINE)
        body = sealed(served, GENUINE_INNER, "dsse")
        for others in itertools.combinations(RUN_KEYS, n):
            planted = [locked(via, k) for k in others]
            locks = planted + body["locks"] if first else body["locks"] + planted
            got = R.open_sealed_run({**body, "locks": locks}, READER, **_asked("dsse"))
            if [o.original for o in got] != [text_of(GENUINE).original]:
                yield f"among {via} {others} first={first}: not shown"


PATH_KEYS = {OWN: PathKeys((PathKey(b"\x01" * 64),)), NO_ONE: PathKeys((PathKey(b"\x02" * 64),))}
#: The answer 0 and, for each part of one, the answer 1 that differs in it.
SEALED = {f: "a" * 64 for f in ("seal", "commitment", "sha256", "signature_sha256")}
SAID = [(("pass", 3, "why", None), other) for other in
        (("fail", 3, "why", None), ("pass", 5, "why", None), ("pass", 3, "why not", None),
         ("pass", 3, "why", SEALED))] \
    + [(("pass", 3, "why", SEALED), ("pass", 3, "why", {**SEALED, f: "b" * 64}))
       for f in SEALED]


def check_reuse():
    runner = object.__new__(N.Runner)
    runner.checkout = types.SimpleNamespace(keys=PATH_KEYS[OWN])
    for by, over, now, said in itertools.product((OWN, NO_ONE), ANSWERS, ANSWERS, SAID):
        evidence, check, answer = over
        # Made by the code at hand, as the run that reached it would.
        digest = N._verdict_digest(f"sha256:{evidence}", f"a{check}", *said[answer])
        prints = [PATH_KEYS[by].fingerprint(digest)]
        if by == NO_ONE:
            # Whoever has no key can still hash what is served.
            prints += [digest, ""]
        status, n, text, original = said[now[2]]
        for held in prints:
            got = runner._own_verdict(
                {"status": status, "consistency_n": n, "reasoning": text, "evidence_hash": held,
                 **({"original": original} if original else {})},
                f"a{now[1]}", f"sha256:{now[0]}")
            if got != reuses(by, over, now):
                yield (f"reuse {by} over={over} now={now} {said[1]}: reused={got}, the module "
                       f"{reuses(by, over, now)}")


REFS = ("refs/heads/main", "refs/pull/7/merge")


def check_report():
    for r in report_space():
        by, on, repo, ref, model, want_ref, want_model = r
        body = {"model_id": f"m{model}", "repo": REPO[repo].split("://")[1], "ref": REFS[ref],
                "commit": "c" * 40, "unseen": {}}
        payload = json.dumps({"predicateType": SEEN_PREDICATE_TYPE, "subject": [
            {"digest": {"sha256": seen_content_hash(body).split(":", 1)[1]}}]})
        bundle = json.dumps({"by": by, "commit": "c" * 40, "ref": REFS[on], "payload": payload})
        try:
            got_body, signature, _ = S.as_reported(
                {"report": body, "sigstore_bundle": bundle}, model_id=f"m{want_model}",
                repo=REPO[OWN].split("://")[1], ref=REFS[want_ref])
            got = S.signature_problem(signature, got_body, Verifier()) == ""
        except S.LocationsError:
            got = False
        if got != opens(r):
            yield f"report {r}: opened={got}, the module {opens(r)}"


#: What stands for a row's words: any field beside its check and its result.
WORDS = {"reasoning": "why", "signed_at": "2026-05-01T00:00:00+00:00", "commit": "c" * 40,
         "tier2_consistency_n": 3, "facts": {"in_tests": True}, "a_field_added_later": "x"}


def _result(row, field):
    check, result, words = row
    return {"assertion_id": f"a{check}", "tier": 2, "result": ("fail", "pass")[result],
            **({field: WORDS[field]} if words else {})}


def check_show():
    for p, field in itertools.product(show_space(), WORDS):
        model, rows, of_model, signed_rows = p
        statement = {"model_id": f"m{of_model}",
                     "results": [_result(r, field) for r in signed_rows]}
        got = E.shown_problem(statement, model_id=f"m{model}",
                              results=[_result(r, field) for r in rows]) == ""
        if got != taken_as_signed(p):
            yield f"show {p} ({field}): taken={got}, the module {taken_as_signed(p)}"


COMMITS = ("", "c" * 40)


def check_certify():
    def uri(repo):
        return f"https://{HOSTS[repo[0]]}/{('acme', 'eve')[repo[1]]}/app"

    for c in cert_space():
        issuer, repo, commit, _by, _at, asked, said = c
        cert = {"repo": uri(repo), "issuer": ISSUERS[issuer], "commit": COMMITS[commit]}
        got = S.certificate_problem(cert, repo=uri(asked), commit=COMMITS[said]) == ""
        if got != certifies(c):
            yield f"certify {c}: taken={got}, the module {certifies(c)}"


def problems():
    for route in ("dsse", "sigstore"):
        yield from check_read(route)
        yield from check_prove(route)
    yield from check_among()
    yield from check_give()
    yield from check_admit()
    yield from check_answer()
    yield from check_file()
    yield from check_reuse()
    yield from check_report()
    yield from check_show()
    yield from check_certify()


# --- regressions -----------------------------------------------------------------------

def _any_signer(real):
    """Takes whatever key the bundle carries for the one the reader pins."""
    def wrapped(first, ctx, *, repo, pinned="", verifier=None):
        bundle = first.get("dsse_bundle") if isinstance(first, dict) else first
        return real(first, ctx, repo=repo, verifier=verifier,
                    pinned=key_fingerprint(json.loads(bundle)["public_key_pem"]))
    return wrapped


def _unhashed(key, aad, body, sha256, what, *, _real=O._decrypt):
    return _real(key, aad, body, hashlib.sha256(base64.b64decode(body)).hexdigest(), what)


def _uncommitted(locks, private, ctx, committed):
    return O._unlock(O._mine(locks, private, "run")[0], private, ctx, "run")


def _any_run(statement, ctx, aid, tier, text, *, _real=O.check_text):
    own = {k: statement["predicate"][k] for k in O.CONTEXT_FIELDS}
    return _real(statement, own, aid, tier, text)


def _any_result(statement, ctx, aid, tier, text, *, _real=O.check_text):
    named = statement["predicate"]["originals"][0][0]
    return _real(statement, ctx, named, tier, text)


def _whole(line, where, *, _real=O._parse_reader):
    got = _real(line, where)
    return O.Reader(got.name, got.public, False)


def _without(position):
    """An approval that leaves one part of a check unsigned."""
    def signed_bytes(*work, _real=A.signed_bytes):
        *held, tie = work
        parts = [*held, tie.subject, tie.text]
        parts[position] = ("", "", {}, "", "", "")[position]
        return _real(*parts[:4], A.Tie(*parts[4:]))
    return signed_bytes


def _uncompared(part):
    """Tells no difference in one part of what an approval was given for."""
    def tie_problem(approval, subject, text, _real=A.tie_problem):
        got = _real(approval, subject, text)
        return "" if part in got else got
    return tie_problem


def _unfilled(params):
    """Leaves out what the server filled in whether or not a target is named."""
    return {k: v for k, v in (params or {}).items() if k not in A.SERVER_PARAMS}


def _anyone(approval, approvers, *work, _real=A.problem):
    return _real(approval, list(LISTED.values()), *work)


def _first_only(locks, private, scope, *, _real=O._mine):
    return _real(locks, private, scope)[:1]


def _with_all(admit):
    """Hands a verifier everything that was served."""
    def whole(self, model_id, served):
        got, why, words = admit(self, model_id, served)
        return {**served, **got} if got else got, why, words
    return whole


def _as_plain(admit):
    """Admits an approved check and then does another."""
    def other(self, model_id, served):
        got, why, words = admit(self, model_id, served)
        return {**got, "type": "function_exists"} if got else got, why, words
    return other


def _less(part):
    """A fingerprint that leaves one part of a verdict out."""
    def digest(*parts, _real=N._verdict_digest):
        held = list(parts)
        held[part] = type(held[part])()
        return _real(*held)
    return digest


def _plain_too(self, held, digest, _real=PathKeys.same_fingerprint):
    """Takes a fingerprint no key made."""
    return held == digest or _real(self, held, digest)


class _Any(str):
    """A repository told from no other."""

    def __ne__(self, other):
        return False

    __hash__ = str.__hash__


def _unasked(part):
    """Takes the body's own word for one part of what was asked."""
    def as_reported(got, _real=S.as_reported, **asked):
        body = got["report"]
        return _real(got, **{**asked, part: body[part]})
    return as_reported


def _any_model(predicate, *, model_id, results, _real=E.shown_problem):
    return _real(predicate, model_id=predicate["model_id"], results=results)


def _any_count(predicate, *, model_id, results, _real=E.shown_problem):
    n = min(len(results), len(predicate["results"]))
    return _real({**predicate, "results": predicate["results"][:n]}, model_id=model_id,
                 results=results[:n])


def _uncompared_field(*fields):
    """Takes some of a shown row's fields for what was signed."""
    def shown_problem(predicate, *, model_id, results, _real=E.shown_problem):
        rows = [{**said, **{k: held.get(k) for k in fields}}
                for said, held in zip(results, predicate["results"])]
        return _real(predicate, model_id=model_id, results=rows + results[len(rows):])
    return shown_problem


def _any_repo(cert, *, commit, repo, _real=S.certificate_problem):
    return _real(cert, commit=commit)


def _no_commit(cert, *, commit, repo, _real=S.certificate_problem):
    got = _real(cert, commit=commit, repo=repo)
    return "" if got == "signed at no commit" else got


def _any_commit(cert, *, commit, repo, _real=S.certificate_problem):
    got = _real(cert, commit=commit, repo=repo)
    return "" if got == "signed at another commit" else got


#: What a regression replaces, and the check that must catch it.
REGRESSIONS = {
    "signer_unchecked": (R, "signed_rows", _any_signer(R.signed_rows),
                         lambda: check_read("dsse")),
    "hash_unchecked": (O, "_decrypt", _unhashed, lambda: check_read("dsse")),
    "commitment_unchecked": (R, "open_run_key", _uncommitted, lambda: check_read("dsse")),
    "inner_unchecked": (R, "check_text", lambda *a: None, lambda: check_prove("dsse")),
    "inner_signer_unchecked": (R, "inner_statement", _any_signer(R.inner_statement),
                               lambda: check_prove("dsse")),
    "inner_run_unchecked": (R, "check_text", _any_run, lambda: check_prove("dsse")),
    "inner_result_unchecked": (R, "check_text", _any_result, lambda: check_prove("dsse")),
    "list_from_working_tree": (P, "committed_readers", lambda root: C.Checkout(root).readers,
                               check_give),
    "share_unlisted": (P, "committed_readers", lambda root: [DANA], check_give),
    "results_only_ignored": (O, "_parse_reader", _whole, check_give),
    "unapproved_runs": (C, "problem", lambda *a: "", check_admit),
    "approver_unlisted": (C, "problem", _anyone, check_admit),
    "model_not_signed": (A, "signed_bytes", _without(0), check_admit),
    "type_not_signed": (A, "signed_bytes", _without(1), check_admit),
    "params_not_signed": (A, "signed_bytes", _without(2), check_admit),
    "description_not_signed": (A, "signed_bytes", _without(3), check_admit),
    "subject_not_signed": (A, "signed_bytes", _without(4), check_admit),
    "text_not_signed": (A, "signed_bytes", _without(5), check_admit),
    "beside_read": (C.Checkout, "admit", _with_all(C.Checkout.admit), check_admit),
    "another_work_done": (C.Checkout, "admit", _as_plain(C.Checkout.admit), check_admit),
    "id_twice": (N.Runner, "_names_one_check", lambda self, a: True, check_answer),
    "added_anywhere": (A, "approved_params", _unfilled, check_admit),
    "added_is_signed": (A, "SERVER_PARAMS", frozenset(), check_admit),
    "not_run_counts": (E, "_RAN", frozenset({"pass", "fail", "skipped"}), check_file),
    "another_check_counts": (E, "_content", lambda a: (), check_file),
    "subject_not_compared": (E, "tie_problem", _uncompared("approved as evidence for"),
                             check_file),
    "text_not_compared": (E, "tie_problem", _uncompared("changed since"), check_file),
    "first_lock_only": (O, "_mine", _first_only, check_among),
    "print_unkeyed": (PathKeys, "same_fingerprint", _plain_too, check_reuse),
    "evidence_not_in_print": (N, "_verdict_digest", _less(0), check_reuse),
    "check_not_in_print": (N, "_verdict_digest", _less(1), check_reuse),
    "status_not_in_print": (N, "_verdict_digest", _less(2), check_reuse),
    "count_not_in_print": (N, "_verdict_digest", _less(3), check_reuse),
    "words_not_in_print": (N, "_verdict_digest", _less(4), check_reuse),
    "original_not_in_print": (N, "_verdict_digest", _less(5), check_reuse),
    "report_signer_unchecked": (S, "_repo_of", _Any, check_report),
    "report_ref_uncertified": (S, "same_ref", lambda signed, said: True, check_report),
    "report_repo_not_asked": (S, "as_reported", _unasked("repo"), check_report),
    "report_ref_not_asked": (S, "as_reported", _unasked("ref"), check_report),
    "report_model_not_asked": (S, "as_reported", _unasked("model_id"), check_report),
    "shown_model_unchecked": (E, "shown_problem", _any_model, check_show),
    "shown_count_unchecked": (E, "shown_problem", _any_count, check_show),
    "shown_check_unchecked": (E, "shown_problem", _uncompared_field("assertion_id"), check_show),
    "shown_result_unchecked": (E, "shown_problem", _uncompared_field("result"), check_show),
    **{f"shown_words_unchecked:{field}": (E, "shown_problem", _uncompared_field(field),
                                          check_show) for field in WORDS},
    "cert_repo_not_asked": (S, "certificate_problem", _any_repo, check_certify),
    "cert_issuer_unchecked": (S, "issuer_hosts", lambda issuer, uri: True, check_certify),
    "cert_commit_absent": (S, "certificate_problem", _no_commit, check_certify),
    "cert_commit_not_said": (S, "certificate_problem", _any_commit, check_certify),
}


def main() -> int:
    counts = {
        "read": sum(1 for _ in served_space((WANTED,)))
        * sum(1 for _ in statement_space((WANTED,))),
        "prove": sum(1 for _ in statement_space(("a", "b"))) * len(texts(("a", "b"))),
        "give": 3 * len(STANDINGS) ** 2,
        "admit": sum(1 for _ in check_space()),
        "answer": sum(1 for _ in pull_space()),
        "file": sum(1 for _ in filing_space()),
        "reuse": verdict_states(), "report": sum(1 for _ in report_space()),
        "show": sum(1 for _ in show_space()), "certify": sum(1 for _ in cert_space())}
    found = [f"the {view} view has {n} states here, {STATES[view]} in the module"
             for view, n in counts.items() if n != STATES[view]]
    caught = 0
    with _certificates():
        found += itertools.islice(problems(), 40)
        for name, (where, attribute, replacement, check) in REGRESSIONS.items():
            _APPROVALS.clear()
            with patch.object(where, attribute, replacement):
                if next(iter(check()), None):
                    caught += 1
                else:
                    found.append(f"regression {name} was not caught")
    print(f"originals and approvals: {counts}, {caught}/{len(REGRESSIONS)} regressions caught, "
          f"{len(found)} problems")
    for p in found[:40]:
        print("  " + p)
    if not found:
        print("READING, GIVING ACCESS, APPROVALS, FILING, REUSE, REPORTS, WHAT IS SHOWN AND "
              "CERTIFICATES ARE THE MODULE")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
