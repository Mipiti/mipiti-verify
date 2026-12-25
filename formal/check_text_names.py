"""A text that names a file is refused as TextNames.tla says.

``TextNamesProofs.tla`` proves that no text a writer makes from a file's path
is sent; this checker ties ``mipiti_verify.protect.named_files`` to the module.

* Written: every state of ``TextNames.cfg``, its mark, its detour, its other
  letter and its encodings each written in every way the code is to read them,
  is refused. The number of states must be TLC's.
* Read: every text of up to six characters of an alphabet is refused exactly
  where the module's reader finds the path, for a file in a directory and for
  one at the root: nothing named is sent, and nothing else is refused.

Then the regressions, each of which must be caught.

Run from the repository root: ``python formal/check_text_names.py``.
"""

from __future__ import annotations

import contextlib
import itertools
import re
import sys
from collections import deque
from pathlib import Path
from unittest.mock import patch
from urllib.parse import quote

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from mipiti_verify import protect as P  # noqa: E402
from mipiti_verify.code_refs import RefError  # noqa: E402

#: TLC's count for TextNames.cfg, and its constants.
STATES = 25851
CHARS, MARKS, JOINERS = "abx/-oD", "-", "abx"
PATH = "a/b"
MAX_TEXT, MAX_WRAPS = 7, 2

FILES = P.FileNames(["a/b"])
ROOTED = P.FileNames(["a.b"])


# --- the module, transcribed --------------------------------------------------------
#
# A state: (text, wraps, at), ``at`` counting from 0.

def steps(state):
    text, wraps, at = state
    if len(text) < MAX_TEXT:
        for k in range(len(text) + 1):
            for c in CHARS:
                around = (k <= at[0] or k > at[-1]) and not (
                    k in (at[0], at[-1] + 1) and c in JOINERS)
                within = any(at[i] < k <= at[i + 1] and (c in MARKS or (
                    c == "D" and PATH[i] == "/")) for i in range(len(at) - 1))
                if around or within:
                    yield (text[:k] + c + text[k:], wraps, tuple(p + (p >= k) for p in at))
    if wraps < MAX_WRAPS:
        yield (text, wraps + 1, at)


def states() -> set:
    first = (PATH, 0, tuple(range(len(PATH))))
    seen, queue = {first}, deque([first])
    while queue:
        for t in steps(queue.popleft()):
            if t not in seen:
                seen.add(t)
                queue.append(t)
    return seen


# --- each abstract character and encoding, as they are written ------------------------

MARK_FORMS = ("-", "*", "`", " ", "\u200b", "\u0301", "\u2063", "\u0345", "\n")
DETOUR_FORMS = ("/", "./", "x/../", "./x/y/../../", "\\")
OTHER_FORMS = ("\u0436", "\u652f")
OVER = (
    lambda t: quote(t, safe=""),
    lambda t: "".join(f"%{b:02x}" for b in t.encode()),
    lambda t: "".join(f"&#{ord(c)};" for c in t),
    lambda t: "".join(f"\\u{ord(c):04x}" for c in t),
    lambda t: "".join(f"\\{b:03o}" for b in t.encode()),
    lambda t: re.sub(r"([!-/:-@\[-`{-~])", r"\\\1", t),
    lambda t: "".join(f"<b>{c}</b>" for c in t),
    lambda t: "".join(f"[{c}](t)" for c in t),
    lambda t: "".join(f"\x1b[31m{c}\x1b[0m" for c in t),
)


def written(turn: int, text: str, wraps: int) -> str:
    """A state's text, its forms taken in turn from state to state."""
    out = ""
    for i, c in enumerate(text):
        # A detour begins after a slash; elsewhere one is a slash alone.
        after_slash = text[:i].rstrip(MARKS)[-1:] in ("/", "D")
        forms = {"-": MARK_FORMS, "D": DETOUR_FORMS if after_slash else "/",
                 "o": OTHER_FORMS}.get(c, c)
        out += forms[(turn + i) % len(forms)]
    for i in range(wraps):
        out = OVER[(turn // len(OVER) ** i) % len(OVER)](out)
    return out


def refused(text: str, files: P.FileNames) -> bool:
    try:
        return bool(P.named_files(text, files))
    except RefError:
        return True


# --- the module's reader, over the characters a text is written in ---------------------

#: Between the path's characters: marks, and after its slash the ways round to
#: the same place that are one step long (longer ones are the states' part).
READ = re.compile(r"(?<![a-z0-9])a[-\s]*/(?:[-\s]*\.?[-\s]*/)*[-\s]*b(?![a-z0-9])")
READ_ROOTED = re.compile(r"(?<![a-z0-9])a-*\.-*b(?![a-z0-9])")
ALPHABET = "abx/-. \u0436"


def check(every: set, texts: list, quick: bool = False) -> tuple[int, list]:
    problems, cases = [], 0
    # A state's ``at`` is the writer's; the texts alone are written.
    for turn, (text, wraps) in enumerate(sorted({s[:2] for s in every})):
        for shift in (0, 7, 20, 41):
            cases += 1
            said = written(turn + shift, text, wraps)
            if not refused(said, FILES):
                problems.append(f"sent: {ascii(said)}, which is {text!r} in {wraps} encodings")
                if quick:
                    return cases, problems
    for text in texts:
        cases += 2
        for files, reader in ((FILES, READ), (ROOTED, READ_ROOTED)):
            if refused(text, files) != bool(reader.search(text)):
                problems.append(f"{ascii(text)}: refused {refused(text, files)}, the module "
                                f"{bool(reader.search(text))}")
                if quick:
                    return cases, problems
    return cases, problems


def main() -> int:
    every = states()
    texts = ["".join(t) for n in range(3, 7) for t in itertools.product(ALPHABET, repeat=n)
             if "a" in t and "b" in t and ("/" in t or "." in t)]
    # A step up and back is one the reader above does not follow.
    texts = [t for t in texts if ".." not in re.sub(r"[-\s]", "", t)]
    cases, problems = check(every, texts)
    if len(every) != STATES:
        problems.append(f"{len(every)} states, TLC's {STATES}")
    caught = 0
    for name, broken in REGRESSIONS.items():
        with broken():
            if check(every, texts, quick=True)[1]:
                caught += 1
            else:
                problems.append(f"regression {name} was not caught")
    print(f"text names: {len(every)} states, TLC's, {len(texts)} texts, {cases} cases; "
          f"{caught}/{len(REGRESSIONS)} regressions caught, {len(problems)} problems")
    for p in problems[:40]:
        print("  " + p)
    if not problems:
        print("NO TEXT THAT NAMES A FILE IS SENT")
    return 1 if problems else 0


# --- regressions --------------------------------------------------------------------

def _patched(**names):
    return lambda: patch.multiple(P, **names)


@contextlib.contextmanager
def _dash_kept():
    kept = P._kept
    with patch.multiple(P, _kept=lambda c: "-" if c == "-" else kept(c), _READING=_AllKept(kept)):
        yield


class _AllKept(dict):
    def __init__(self, kept) -> None:
        super().__init__()
        self.kept = kept

    def __missing__(self, code):
        return "-" if chr(code) == "-" else self.kept(chr(code))


def _marks_join(text: str, at: int) -> bool:
    return 0 <= at < len(text) and (text[at].isascii() and text[at].isalnum() or text[at] == "-")


def _nothing_joins(_text: str, _at: int) -> bool:
    return False


def _one_layer(text: str):
    yield text
    yield from {undo(text) for undo in P._UNDO}


_forms = P._forms


def _deep_passes(text: str):
    with contextlib.suppress(RefError):
        yield from _forms(text)


#: The module's mutants, then every way of writing over that is not undone, a
#: step up and back not followed, and a word that only begins as a name does.
REGRESSIONS = {
    "marks_kept": _dash_kept,
    "detours_kept": _patched(_straight=lambda steps: steps),
    "marks_join": _patched(_joined=_marks_join),
    "one_layer": _patched(_forms=_one_layer),
    "deep_passes": _patched(_forms=_deep_passes, _FORMS=3),
    "nothing_joins": _patched(_joined=_nothing_joins),
    **{f"undo_{i}": _patched(_UNDO=P._UNDO[:i] + P._UNDO[i + 1:]) for i in range(len(P._UNDO))},
}


if __name__ == "__main__":
    sys.exit(main())
