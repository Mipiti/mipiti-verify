"""What a result's text may say once it leaves CI (``mipiti_verify.outbound``)."""

from __future__ import annotations

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from mipiti_verify import outbound
from mipiti_verify.outbound import CODE, DIRECTORY, FILE, LINE, VALUE, WITHHELD, Outbound

SOURCE = '''
import hmac
# Rejects any caller that is not on the internal allow list today.
ADMIN_PASSWORD = "swan"
API = "sk-live-51HabcXYZ99"
RETRY_LIMIT = 48213
MODE = "strict"
TTL = 30

def verify_signature(request, session):
    if request.age > 300 or not session.valid:
        raise PermissionError("signature expired")
    return hmac.compare_digest(request.sig, session.expected)
'''
FILES = ["src/services/auth.py", "src/app.py", "docs/read me.txt", "Makefile"]


@pytest.fixture
def out():
    return Outbound([(SOURCE, False)], stated=["verify_signature rejects stale requests"],
                    files=FILES)


def test_copied_code_goes_and_names_stay(out):
    said = out.text("verify_signature calls hmac.compare_digest(request.sig, session.expected) "
                    "so PermissionError is raised otherwise.")
    assert said == f"verify_signature calls {CODE} so PermissionError is raised otherwise."


@pytest.mark.parametrize("text", [
    "The function verify_signature compares digests with hmac.compare_digest() and is sound.",
    "session.valid is checked, and request.age too.",
    "It returns true for a strict mode and false otherwise.",
    "There are 2 checks.",
])
def test_an_explanation_that_quotes_nothing_is_unchanged(out, text):
    assert out.text(text) == text


def test_reformatted_code_is_still_a_copy(out):
    assert out.text("It does `if  request.age>300  or not\n session.valid` first.") \
        == f"It does `{CODE}` first."


def test_a_copied_comment_goes(out):
    assert CODE in out.text("It rejects any caller that is not on the internal allow list today, "
                            "as stated.")


@pytest.mark.parametrize("text,gone", [
    ("The password is swan.", "swan"),
    ("It holds sk-live-51HabcXYZ99 in clear.", "sk-live-51HabcXYZ99"),
    ("It holds a key starting sk-live-51Ha... in clear.", "sk-live-51Ha"),
    ("The limit is 48213.", "48213"),
    ("The limit is 48,213.", "48,213"),
    ("The mode is 'strict'.", "strict"),
    ("The lifetime is '30'.", "30"),
])
def test_literal_values_go_short_ones_too(out, text, gone):
    said = out.text(text)
    assert gone not in said and (VALUE in said or CODE in said)


def test_a_value_the_assertion_states_stays():
    out = Outbound([(SOURCE, False)], stated=["MODE is 'strict'", "48213"])
    assert out.text("MODE is 'strict' and the limit 48213.") \
        == "MODE is 'strict' and the limit 48213."


def test_an_unquoted_configuration_value_goes():
    out = Outbound([("db_password: hunter\nhost: db7.internal\ndebug: true\n", True)])
    assert out.text("db_password is hunter at db7.internal with debug true") \
        == f"db_password is {VALUE} at {VALUE} with debug true"


def test_paths_and_lines_go(out):
    assert out.text("See src/services/auth.py:12, auth.py, services/auth.py and src/services/ "
                    "at lines 10-12 (line 4, L7), docs/read me.txt.") \
        == (f"See {FILE}, {FILE}, {FILE} and {DIRECTORY} at {LINE} ({LINE}, {LINE}), {FILE}.")


def test_a_path_from_the_disks_root_goes_whole(out):
    assert out.text("/home/me/app/src/services/auth.py:12:5 in /home/me/app/src/services/, "
                    "and /etc/hosts") == f"/{FILE} in /{DIRECTORY}, and /etc/hosts"


ODD = ["src/a#b/x.py", "pkg/$id/route.ts", "app/blog/[slug]/page.tsx", "app/(admin)/users/page.tsx",
       "app/@modal/(.)photo/[id]/page.tsx", "docs/read me.txt", "[id].tsx", "(x)/y.py"]


@pytest.mark.parametrize("path", ODD)
def test_a_path_goes_whole_whatever_characters_are_in_it(path):
    out = Outbound([], files=ODD)
    assert out.text(f"See {path}:12, it is fine.") == f"See {FILE}, it is fine."
    folder, _, _ = path.rpartition("/")
    if folder:
        assert folder not in out.text(f"in {folder}/ here")
        assert out.text("in " + path.replace("/", "\\") + " here") == f"in {FILE} here"


_STEP = st.from_regex(r"[a-z(\[$@][a-z0-9_ .()\[\]$#@+-]{1,8}[a-z0-9\])]", fullmatch=True)


@settings(max_examples=300, deadline=None)
@given(st.lists(_STEP, min_size=2, max_size=4),
       st.sampled_from(["", "(", "`", "*", "/home/me/", "at "]),
       st.sampled_from(["", ")", "`", "*", ":3", ", then"]))
def test_no_path_leaves_whatever_its_name_and_whatever_surrounds_it(parts, before, after):
    path = "/".join(parts)
    assert path not in Outbound([], files=[path]).text(f"It is {before}{path}{after} there")


def test_filtering_twice_changes_nothing(out):
    once = out.text("The password swan is used at line 3 of src/app.py via "
                    "hmac.compare_digest(request.sig, session.expected).")
    assert out.text(once) == once


def test_a_failure_withholds_the_text(out, monkeypatch):
    monkeypatch.setattr(out, "_code", lambda text: 1 / 0)
    assert out.explanation("anything") == WITHHELD


def test_an_exception_is_named_by_its_class():
    assert outbound.error(FileNotFoundError("/srv/secret/app.py")) == "FileNotFoundError"


_CODE_LINES = [ln.strip() for ln in SOURCE.splitlines()
               if len(ln.strip()) > 25 and any(c in ln for c in "(=>")]


@settings(max_examples=200)
@given(st.sampled_from(_CODE_LINES), st.text(alphabet="abcdefgh ,.", max_size=40),
       st.text(alphabet="abcdefgh ,.", max_size=40))
def test_a_line_of_the_source_never_leaves_whatever_surrounds_it(line, before, after):
    said = Outbound([(SOURCE, False)]).text(f"{before} {line} {after}")
    assert line not in said
