"""The facts CI states about paths: a test file, the components holding a file,
the components a scope covers whole."""

from __future__ import annotations

import itertools
import re

import pytest

from mipiti_verify.code_refs import PathKey, PathKeys
from mipiti_verify.facts import facts, is_test_file, ranges_over, scope_covers
from mipiti_verify.verifiers import resolve_scope_files

KEYS = PathKeys((PathKey(bytes(range(64))),))
OTHER = PathKeys((PathKey(b"x" * 64),))
API = "services/api"


@pytest.mark.parametrize("entry,answer", [
    ("services/api", True), ("./services/api/", True), ("services", True), (".", True),
    ("services/api/**/*.py", True), ("**/*.py", True), ("**", True), ("services/**", True),
    ("services/**/*.py", True), ("*/api/**", True), ("**/api/**/*.py", True),
    ("services/a*/**/*", True), ("**/*.ts*", True),
    # Files of one directory, or one name at a fixed depth.
    ("services/*", False), ("services/*.py", False), ("services/api/*.py", False),
    ("services/*/handler.py", False), ("*.py", False), ("*/api/*.py", False),
    # A directory a pattern names is not entered; one file of each directory.
    ("**/api", False), ("services/**/handler.py", False),
    # Beneath the component, beside it, or with a like name.
    ("services/api/db", False), ("services/api/health.py", False), ("services/ap", False),
    ("services/worker/**", False), ("**/tests/**", False), ("services/**/tests/**", False),
    # Only some names.
    ("**/test_*.py", None), ("services/**/*.test.ts", None),
])
def test_whether_an_entry_covers_the_component(entry, answer):
    assert ranges_over(entry, API) is answer


def test_a_hidden_directory_is_a_directory_like_any_other():
    assert ranges_over(".github", ".github/workflows") is True
    assert ranges_over("github", ".github/workflows") is False


def test_covered_means_every_file_is_read_whatever_is_added(tmp_path):
    """Against the scan's own enumeration: over a tree with a file at every
    place these patterns can tell apart, an entry covers a directory exactly
    where the scan reads every Python file under it."""
    dirs = ["", *("/".join(p) for n in range(1, 6)
                  for p in itertools.product("ab", repeat=n))]
    for d in dirs:
        (tmp_path / d).mkdir(parents=True, exist_ok=True)
        for name in ("m.py", "a.py", "b.py"):
            if not (tmp_path / d / name).exists():
                (tmp_path / d / name).write_text("x = 1\n")
    entries = {"/".join(p) for n in (1, 2, 3, 4)
               for p in itertools.product(["a", "*", "**", "*.py"], repeat=n)
               if "*.py" not in p[:-1]}
    checked = 0
    for entry in sorted(entries):
        # Python before 3.13 reads a last ``**`` as directories alone.
        read = {p.relative_to(tmp_path.resolve()).as_posix() for p in resolve_scope_files(
            tmp_path, [entry + "/*" if entry.endswith("**") else entry])}
        for path in ("a", "b", "a/a", "a/b"):
            under = {f"{d}/{n}" for d in dirs if d == path or d.startswith(path + "/")
                     for n in ("m.py", "a.py", "b.py")}
            assert (ranges_over(entry, path) is True) == (under <= read), (entry, path)
            checked += 1
    assert checked > 500


def test_a_scope_covers_where_one_entry_does():
    assert scope_covers(["docs", "services/**"], API) is True
    assert scope_covers(["docs", "**/test_*.py"], API) is None
    assert scope_covers(["docs", "services/worker"], API) is False


@pytest.mark.parametrize("path,answer", [
    ("src/auth.py", False), ("src/latest.py", False), ("src/contest/a.py", False),
    ("tests/helpers.py", True), ("a/tests/x.py", True), ("web/__tests__/a.ts", True),
    ("src/test_auth.py", True), ("src/auth_test.go", True), ("a/b.spec.ts", True),
    ("conftest.py", True)])
def test_a_test_file(path, answer):
    assert is_test_file(path) is answer
    assert is_test_file(path, re.compile("^src/")) is (answer or path.startswith("src/"))


def test_the_facts_name_each_component_by_the_path_it_had():
    api, web = KEYS.seal_path(API), KEYS.seal_path("web")
    components = [{"id": "C1", "path": api}, {"id": "C2", "path": web},
                  {"id": "elsewhere", "path": OTHER.seal_path(API)},
                  {"id": "whole", "path": ""}, {"id": "clear", "path": API}]
    got = facts({"file": "services/api/auth.py", "scope": ["services/**"]}, components, KEYS)
    assert got == {"target_is_test": False, "in_components": {"C1": api},
                   "covers_components": {"C1": [api, True], "C2": [web, False]}}
    # A run started below the root: a parameter is relative to that directory.
    assert facts({"manifest": "auth.py", "scope": "."}, components, KEYS, API) == {
        **got, "covers_components": {"C1": [api, True], "C2": [web, False]}}
    assert facts({"name": "x"}, components, KEYS) == {}
