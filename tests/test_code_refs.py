"""Encrypted references (``mipiti_verify.code_refs``): one value, one token;
nobody without the key makes or opens one; what opens is checked again."""

from __future__ import annotations

import base64
import json

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESSIV
from hypothesis import given
from hypothesis import strategies as st

from mipiti_verify.code_refs import (
    PATH_KEY_FILE,
    PathKeys,
    RefError,
    is_token,
    load_keys,
    new_key_line,
    normalise,
    parse_keys,
)

#: Fixed keys: under a random one, a short word looked for in a token can be
#: spelled by its ciphertext by chance.
KEYS = parse_keys("v1:" + base64.b64encode(bytes(range(1, 65))).decode())
OTHER = parse_keys("v1:" + base64.b64encode(bytes(range(2, 66))).decode())
DIGEST = "ab" * 32


def test_one_path_gives_one_token_and_opens():
    token = KEYS.seal_path("src/app.py")
    assert is_token(token) and "app" not in token
    assert token == KEYS.seal_path("./src\\app.py") == KEYS.seal_path("src/app.py/")
    assert KEYS.seal_path("src/App.py") != token
    assert KEYS.open_path(token) == "src/app.py"


def test_the_format_is_fixed():
    """A known answer: another implementation must give these bytes."""
    keys = parse_keys("v1:" + base64.b64encode(bytes(range(64))).decode())
    _, key_id, body = keys.seal_path("a").split(".")
    assert key_id == keys.keys[0].key_id == "fdeab9ac"
    raw = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
    assert AESSIV(bytes(range(64))).decrypt(raw, [b"mipiti", b"path"]) == \
        b"a\x80" + b"\0" * 62


def test_length_shows_only_the_block():
    assert len(KEYS.seal_path("a")) == len(KEYS.seal_path("a" * 63))
    assert len(KEYS.seal_path("a" * 64)) > len(KEYS.seal_path("a"))


def test_a_token_opens_only_as_its_kind_and_under_its_key():
    token = KEYS.seal_path("src/app.py")
    for refused in (lambda: KEYS.open_path(token, "glob"), lambda: KEYS.open_hash(token),
                    lambda: OTHER.open_path(token), lambda: KEYS.open_path("src/app.py")):
        with pytest.raises(RefError) as caught:
            refused()
        assert "app.py" not in str(caught.value)


@given(st.integers(min_value=0, max_value=200), st.integers(min_value=1, max_value=255))
def test_an_altered_token_does_not_open(at, flip):
    prefix, key_id, body = KEYS.seal_path("src/app.py").split(".")
    raw = bytearray(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
    raw[at % len(raw)] ^= flip
    forged = f"{prefix}.{key_id}." + base64.urlsafe_b64encode(bytes(raw)).decode().rstrip("=")
    assert not KEYS.opens(forged)


@pytest.mark.parametrize("path", ["/etc/passwd", "C:\\x", "../up", "a/../../b", "a\\..\\b",
                                  ".env", "deploy/id_rsa", "a\nb"])
def test_a_path_out_of_the_repository_or_secret_is_refused_both_ways(path):
    with pytest.raises(RefError):
        KEYS.seal_path(path)
    # Made by someone holding the key, it is refused when opened too.
    with pytest.raises(RefError):
        KEYS.open_path(KEYS._seal("path", path))


def test_the_whole_repository_stays_empty():
    assert KEYS.seal_path("") == KEYS.seal_path("./") == "" == KEYS.open_path("")


def test_sealing_a_token_again_returns_it_and_refuses_a_foreign_one():
    token = KEYS.seal_path("src/app.py")
    assert KEYS.seal_path(token) == token
    with pytest.raises(RefError):
        OTHER.seal_path(token)


def test_a_citation_is_one_token():
    cite = {"path": "src/app.py", "lines": "3-9", "digest": DIGEST}
    token = KEYS.seal_cite(cite)
    assert is_token(token) and KEYS.open_cite(token) == cite
    for bad in ({**cite, "lines": "0"}, {**cite, "digest": "x"}, {**cite, "path": ""},
                {**cite, "path": "../a"}):
        with pytest.raises(RefError):
            KEYS.seal_cite(bad)


#: One assertion per shape a parameter can name a place in, and what must not
#: be readable once sealed.
PARAMS = [
    ("function_exists", {"file": "src/auth.py", "name": "login"}, ["auth"]),
    ("file_hash", {"file": "src/a.bin", "algorithm": "sha256", "expected_hash": DIGEST,
                   "scope_file": "src/pins.py"}, ["a.bin", "pins", DIGEST]),
    ("dependency_exists", {"manifest": "app/pyproject.toml", "package": "flask"}, ["app/"]),
    ("test_exists", {"pattern": "tests/**/test_auth*.py"}, ["tests", "auth"]),
    ("test_attested", {"test": "tests/test_auth.py::TestLogin::test_ok",
                       "mechanism": "src/auth.py::Login.check"}, ["test_auth", "TestLogin",
                                                                  "src/"]),
    ("test_attested", {"test": "tests.test_auth.TestLogin::test_ok"}, ["test_auth"]),
    ("test_attested", {"pattern": "tests/test_auth.py"}, ["test_auth"]),
    ("import_present", {"file": "web/a.ts", "module": "../lib/session"}, ["web", "session"]),
    ("sink_default_deny", {"scope": ["src/db/**/*.py", "src/q.py"], "sinks": [{"callee": "run"}],
                           "allowlist": [{"file": "src/db/admin.py", "site": "42",
                                          "callee": "run", "reason": "fixed",
                                          "reviewed_by": "a"}]}, ["src", "admin", "42"]),
    ("sink_default_deny", {"scope": "src"}, ["src"]),
]


@pytest.mark.parametrize("type_,params,hidden", PARAMS)
def test_params_are_sealed_whole_and_open_as_they_were(type_, params, hidden):
    sealed = KEYS.seal_params(type_, params)
    assert not [h for h in hidden if h in json.dumps(sealed)]
    assert KEYS.open_params(type_, sealed) == params
    assert KEYS.seal_params(type_, sealed) == sealed == KEYS.seal_params(type_, params)
    for keys in (OTHER, KEYS):
        with pytest.raises(RefError):
            keys.open_params(type_, sealed if keys is OTHER else params)


def test_what_is_no_place_stays_readable():
    for type_, params in [("test_attested", {"test": "test_ok"}),
                          ("import_present", {"module": "hmac"}),
                          ("pattern_matches", {"pattern": "a/b", "target": "feature_description"}),
                          ("function_exists", {"name": "login"})]:
        assert KEYS.seal_params(type_, params) == params == KEYS.open_params(type_, params)
    sealed = KEYS.seal_params(*PARAMS[4][:2])
    assert sealed["test"].endswith("::test_ok") and sealed["mechanism"].endswith("::Login.check")


def test_a_new_first_key_encrypts_and_the_old_one_still_opens():
    old = KEYS.seal_path("src/app.py")
    both = PathKeys(OTHER.keys + KEYS.keys)
    assert both.open_path(old) == "src/app.py"
    assert both.seal_path("src/app.py") == OTHER.seal_path("src/app.py") != old


def test_a_fingerprint_is_keyed_and_a_plain_one_still_matches():
    keyed = KEYS.fingerprint(DIGEST)
    assert DIGEST not in keyed and keyed == KEYS.fingerprint(DIGEST)
    assert KEYS.fingerprint(keyed) == keyed and KEYS.fingerprint("") == ""
    assert keyed != OTHER.fingerprint(DIGEST)
    both = PathKeys(OTHER.keys + KEYS.keys)
    assert both.same_fingerprint(keyed, DIGEST) and both.same_fingerprint(DIGEST, DIGEST)
    assert not both.same_fingerprint(keyed, "cd" * 32) and not both.same_fingerprint("", "")


@pytest.mark.parametrize("text", ["", "# only a comment\n", "v2:AAAA", "v1:AAAA", "nonsense",
                                  "v1:!!!"])
def test_a_key_file_that_is_not_one_is_refused(text):
    with pytest.raises(RefError):
        parse_keys(text)


def test_a_key_listed_twice_is_refused():
    line = new_key_line()
    with pytest.raises(RefError):
        parse_keys(f"{line}\n{line}\n")


def test_no_key_file_names_the_command_that_makes_one(tmp_path):
    with pytest.raises(RefError, match="mipiti-verify init"):
        load_keys(tmp_path)
    (tmp_path / ".mipiti").mkdir()
    (tmp_path / PATH_KEY_FILE).write_text(f"# paths\n{new_key_line()}  # first\n")
    assert len(load_keys(tmp_path).keys) == 1


@given(st.text(min_size=1, max_size=300))
def test_every_path_accepted_comes_back_in_its_one_spelling(path):
    try:
        token = KEYS.seal_path(path)
    except RefError:
        return
    if token:
        assert KEYS.open_path(token) == normalise(path)
        assert KEYS.seal_path(normalise(path)) == token
