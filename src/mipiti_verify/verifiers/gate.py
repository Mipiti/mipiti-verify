"""``function_gated``: one function does nothing, and gives nothing, until its
check has passed.

Where a rule is enforced inside the one function that does the protected
thing, every caller runs it, however the caller reached the function. So this
type lists no callers: it reads the function's own statements from the first
one, and passes only where

* each statement until the check gives a name a value, refuses, or makes a
  call the assertion names in ``before``;
* the check is made on every way through, on a value made of ``source``; and
* where the check does not pass, the function ends there, by raising, by
  returning the error, or with what ``on_refusal`` states; and
* the check has run when its answer is looked at: it is waited for, compared
  whole with the answer it passes with, or defined in the file as giving its
  answer at once. A promise of an answer is no refusal, and holds as true.

What comes after the check runs only once it has passed, so it is not read.
Anything ``languages.statements`` cannot read is a failure, as is any use of
the function's name or the check's that ``languages.uses`` does not know to
leave it standing for the one function (``formal/KeptNames.tla``).

What it does not decide: whether the check refuses what it should (a signed
test and the semantic review do), what other functions do, what code runs with
no call written (what a type defines for an operator, a conversion, reading a
member or leaving scope, and what an imported module runs), and whether code
elsewhere replaces the function or its check: while the program runs, or by a
class that extends its own. The rule is ``formal/GateRead.tla``.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Iterator, Optional

from . import SOUNDNESS_FUNCTION, PathTraversalError, VerifierResult, register, safe_read_bytes, safe_read_file
from ..definition_extract import extract_definition
from ..languages import statements as S
from ..languages.definitions import language_of
from ..languages.source_text import Unreadable, characters

RETURNS, TRUE, FALSE, NULL, ZERO, ONE, NONNEGATIVE = (
    "returns", "true", "false", "null", "zero", "one", "nonnegative")
PASSES = (RETURNS, TRUE, FALSE, NULL, ZERO, ONE, NONNEGATIVE)
RECEIVER = "receiver"
NOTHING = "nothing"

#: Languages in which a call has no way to raise, or raising is no refusal.
_NO_RAISING = frozenset({"go"})
#: Languages in which more than ``true`` holds, a promise of an answer with it.
_LOOSE = frozenset({"python", "javascript", "typescript", "tsx", "ruby", "php"})
#: Languages in which a call whose refusal ends the function is marked as one,
#: and the compiler holds it to that.
_MARKED = frozenset({"rust", "swift"})

_UNWAITED = ("the check may give only the promise of an answer here, which refuses nothing: wait for it, compare its "
             "answer whole with the one it passes with, or define it in this file as giving its answer at once")
#: Kotlin calls the function that takes the value, whichever file holds it.
_UNSEEN = ("the check may give only the promise of an answer here, which refuses nothing: have it answer, and look at "
           "its answer in a condition")

_MAX_PROBLEMS = 20
_MAX_NAMES = 50


@dataclass(frozen=True)
class Claim:
    file: str
    function: str
    check: str
    argument: object
    source: tuple
    passes: str
    on_refusal: Optional[tuple]     # the literals it returns; empty for nothing
    before: frozenset


def _dotted(name) -> str:
    out = str(name).strip()
    for sign in ("::", "->", "?.", "&."):
        out = out.replace(sign, ".")
    return out.removeprefix("new ").replace("$", "").replace(" ", "")


def claim_of(params: dict) -> tuple:
    """``(claim, problems)``."""
    problems = []

    def text(key: str, value) -> str:
        if not isinstance(value, str) or not value.strip():
            problems.append(f"'{key}' must be given")
            return ""
        return value.strip()

    def names(key: str, value, needed: bool) -> list:
        if value is None and not needed:
            return []
        if isinstance(value, str):
            value = [value]
        if not isinstance(value, list) or needed and not value or len(value or ()) > _MAX_NAMES \
                or not all(isinstance(v, str) and v.strip() for v in value or ()):
            problems.append(f"'{key}' must be a list of at most {_MAX_NAMES} names")
            return []
        return value

    file, function = text("file", params.get("file")), text("function", params.get("function"))
    check = _dotted(text("check", params.get("check")))
    text("property", params.get("property"))
    passes = params.get("passes", RETURNS)
    if passes not in PASSES:
        problems.append(f"'passes' must be one of {', '.join(PASSES)}")
    argument = params.get("argument")
    if isinstance(argument, str) and argument.strip().isdigit():
        argument = int(argument)
    if argument is not None and (isinstance(argument, bool) or not isinstance(argument, (int, str))
                                 or isinstance(argument, int) and argument < 0 or argument == ""):
        problems.append("'argument' must be an index, a name or 'receiver'")
    source = names("source", params.get("source"), argument is not None)
    if argument is None and params.get("source"):
        problems.append("'source' says what the checked argument is made of, so 'argument' must be given too")
    on_refusal = params.get("on_refusal")
    if on_refusal is not None and (not isinstance(on_refusal, str) or not on_refusal.strip()):
        problems.append("'on_refusal' must be what the function returns when it refuses, or 'nothing'")
        on_refusal = None
    stated = None if on_refusal is None else _stated(on_refusal)
    if on_refusal is not None and stated is None:
        problems.append("'on_refusal' must state every value: literals, with a comma between two of them")
    before = names("before", params.get("before"), False)
    # A name of signs alone would stand for whatever has no name to read.
    for key, given in (("check", [str(params.get("check") or "_")]), ("source", source), ("before", before)):
        if not all(any(c.isalnum() or c in "_\"'`" for c in v) for v in given):
            problems.append(f"'{key}' must hold names")
    if check and check in {_dotted(b) for b in before}:
        problems.append("'before' names the check itself")
    if problems:
        return None, problems
    return Claim(file, function.replace("::", ".").replace("#", "."), check, argument,
                 tuple(_word(s) for s in source), passes,
                 stated, frozenset(_dotted(b) for b in before)), []


def _word(value: str) -> str:
    """One name or literal of ``source``, as the reading writes it."""
    text = value.strip()
    if text[-1:] in ("\"", "'", "`") and len(text) > 1:
        return S.written(text)
    if text.startswith("[") and text.endswith("]"):
        return f"[{_word(text[1:-1])}]"
    return S.written(_dotted(text))


def _stated(value: str) -> Optional[tuple]:
    """The literals ``on_refusal`` states, as the reading writes them: none
    for ``nothing``. ``None`` where one is empty or its quote is not closed.
    A comma inside quotes is part of the literal."""
    if value.strip() == NOTHING:
        return ()
    parts, part, quote, escaped = [], "", "", False
    for c in value:
        if c == "," and not quote:
            parts.append(part.strip())
            part = ""
            continue
        part += c
        if escaped:
            escaped = False
        elif quote:
            escaped = c == "\\"
            quote = "" if c == quote else quote
        elif c in "\"'`":
            quote = c
    parts.append(part.strip())
    return None if quote or not all(parts) else tuple(S.written(p) for p in parts)


class _Refused(Exception):
    """The function is not shown to be gated."""

    def __init__(self, line: int, why: str) -> None:
        super().__init__(why)
        self.line, self.why = line, why


_OPEN, _PASSED = "open", "passed"


class _Reading:
    """One function read against one claim."""

    def __init__(self, claim: Claim, language: str, function: S.Function) -> None:
        self.claim, self.language, self.function = claim, language, function
        self.made_of: dict = {}     # local name -> what its value is made of, or None
        self.answers: dict = {}     # local name of the check's answer -> whether it was waited for
        self.unwaited = 0           # where an answer is used that may be only the promise of one

    # -- what a value is made of -------------------------------------------
    def _made_of(self, e: S.Expression) -> Optional[tuple]:
        """Every name in a value, in the order they are read, a local name
        by what it was given; ``None`` for a value made another way."""
        if e.kind == S.NAME:
            if e.text in self.made_of:
                return self.made_of[e.text] if self.function.bound.get(e.text) == 1 else None
            if e.text in self.function.parameters and self.function.bound.get(e.text, 0) > 1:
                return None
            if e.text not in self.function.parameters and self.function.bound.get(e.text, 0):
                return None
            return (e.text,)
        if e.kind == S.LITERAL:
            return (e.text,)
        if e.kind == S.MEMBER:
            base = self._made_of(e.parts[0])
            return None if base is None else _member_of(base, "." + e.text)
        if e.kind == S.INDEX:
            base, key = self._made_of(e.parts[0]), self._made_of(e.parts[1])
            if base is None or key is None:
                return None
            return (*base, f"[{key[0]}]") if e.parts[1].kind == S.LITERAL else (*base, *key)
        if e.kind == S.CALL:
            if any(spread for _label, spread in e.labels):
                return None
            callee = e.parts[0]
            path = S.called(callee)
            if path and S.root_of(path) not in self.made_of:
                out: Optional[tuple] = (path,)
            else:
                out = self._made_of(callee)
            for part in e.parts[1:]:
                more = self._made_of(part)
                out = None if out is None or more is None else (*out, *more)
            return out
        return None

    # -- calls -------------------------------------------------------------
    def _is_check(self, e: S.Expression) -> bool:
        return e.kind == S.CALL and S.called(e.parts[0]) == self.claim.check

    def _allowed(self, e: Optional[S.Expression], an_error: bool = False) -> None:
        """Refuses unless every call in ``e`` may run before the check. What
        makes the error a refusal raises is one of them: it may be any
        function. ``an_error``: Rust's ``Err(…)``, which holds a value."""
        if e is None:
            return
        for one in e.every():
            if one.kind == S.UNREAD:
                raise _Refused(one.line, f"{one.text} is not read")
            if one.kind != S.CALL:
                continue
            if self._is_check(one):
                raise _Refused(one.line, "the check is made where its answer may not decide")
            path = S.called(one.parts[0]) or "." + one.parts[0].text
            if path == ".":
                raise _Refused(one.line, "a call of something that is not a name runs before the check")
            if path in self.function.bound and path not in self.function.parameters \
                    and path not in self.function.imported:
                raise _Refused(one.line, f"'{path}' is a name the function itself gives a value, and is called "
                                         "before the check")
            in_check = self.claim.check.startswith(path + "().")
            if not (path in self.claim.before or path in self.claim.source or in_check or an_error and one is e):
                raise _Refused(one.line, f"'{path}' runs before the check and 'before' does not name it")
            if path not in self.claim.source and any(S.ADDRESSED in p.marks for p in one.parts[1:]):
                raise _Refused(one.line, f"'{path}' is handed a value it may change before the check")

    def _checked(self, e: S.Expression) -> None:
        """Refuses unless this call of the check is given the declared value."""
        claim = self.claim
        if S.SKIPPABLE in e.marks or any(S.SKIPPABLE in p.marks for p in e.parts[0].every()):
            raise _Refused(e.line, "the check may be skipped, or its refusal dropped")
        if claim.passes == RETURNS and self.language not in _MARKED and S.AWAITED not in e.marks:
            self.unwaited = e.line
        for part in e.parts[0].parts:
            self._allowed(part)
        given = list(zip(e.parts[1:], e.labels))
        for part, _label in given:
            self._allowed(part)
        if claim.argument is None:
            if given:
                raise _Refused(e.line, "the check is given a value and 'argument' does not say which")
            return
        if any(spread for _part, (_name, spread) in given):
            raise _Refused(e.line, "the check is given unpacked values")
        value = None
        if claim.argument == RECEIVER:
            value = e.parts[0].parts[0] if e.parts[0].kind == S.MEMBER else None
        elif isinstance(claim.argument, int):
            if claim.argument < len(given) and (not given[claim.argument][1][0] or self.language == "swift"):
                value = given[claim.argument][0]
        else:
            value = next((part for part, (name, _s) in given if name == claim.argument), None)
        if value is None:
            raise _Refused(e.line, "the check is not given the declared argument")
        made = self._made_of(value)
        if made is None:
            raise _Refused(e.line, "what the checked value is made of is not read, or a name in it is given "
                                   "a value more than once")
        if made != claim.source:
            raise _Refused(e.line, "the checked value is not made of 'source'")

    def _raising(self, e: S.Expression) -> Optional[S.Expression]:
        """The check in ``e``, where its not passing ends the function there."""
        if self.language == "rust":
            propagated = S.PROPAGATED in e.marks
            while e.kind == S.CALL and e.parts[0].kind == S.MEMBER and not self._is_check(e) \
                    and e.parts[0].text in ("unwrap", "expect", "map_err"):
                propagated |= e.parts[0].text != "map_err"
                if any(p.kind not in (S.LITERAL, S.NAME, S.MEMBER) for p in e.parts[1:]):
                    return None
                e = e.parts[0].parts[0]
            if self._is_check(e) and not propagated:
                raise _Refused(e.line, "the check's answer is not looked at")
            return e if self._is_check(e) else None
        if not self._is_check(e):
            return None
        if self.language == "swift" and S.PROPAGATED not in e.marks:
            raise _Refused(e.line, "the check is not called with 'try', so it cannot raise")
        return e

    # -- conditions --------------------------------------------------------
    def _follows(self, e: S.Expression, holds: bool) -> Iterator[tuple]:
        """What must be so where ``e`` holds, or where it does not."""
        if e.kind == S.OPERATOR and e.text == S.NOT:
            yield from self._follows(e.parts[0], not holds)
        elif e.kind == S.OPERATOR and e.text == (S.AND if holds else S.OR):
            for part in e.parts:
                yield from self._follows(part, holds)
        else:
            yield e, holds

    def _means_passed(self, e: S.Expression, holds: bool) -> Optional[S.Expression]:
        """The check, or the name of its answer, that ``e`` shows passed."""
        passes, sign, other, whole = self.claim.passes, "", "", False
        if e.kind == S.OPERATOR and e.text in (S.EQUAL, S.UNEQUAL, S.LESS, S.AT_LEAST) and len(e.parts) == 2:
            whole = S.CONVERTED not in e.marks
            left, right = e.parts
            if right.kind != S.LITERAL and left.kind == S.LITERAL and e.text in (S.EQUAL, S.UNEQUAL):
                left, right = right, left
            if right.kind != S.LITERAL:
                return None
            sign, other, e = e.text, right.text, left
        if not (self._is_check(e) or e.kind == S.NAME and e.text in self.answers):
            return None
        # ``at_once``: a promise of an answer would not have come this far.
        if not sign:
            shown = passes == TRUE and holds or passes == FALSE and not holds
            at_once = passes == FALSE
        elif sign in (S.LESS, S.AT_LEAST):
            shown = passes == NONNEGATIVE and other == "0" and holds == (sign == S.AT_LEAST)
            at_once = False
        else:
            equal = holds == (sign == S.EQUAL)
            wanted = {TRUE: "true", FALSE: "false", NULL: "null", ZERO: "0", ONE: "1"}.get(passes)
            unwanted = {TRUE: "false", FALSE: "true"}.get(passes)
            shown = equal and other == wanted or not equal and other == unwanted and self.language not in _LOOSE
            at_once = equal and whole
        if not shown:
            return None
        waited = self.answers[e.text] if e.kind == S.NAME else S.AWAITED in e.marks
        if self.language in _LOOSE and not at_once and not waited:
            self.unwaited = e.line
        return e

    # -- refusals ----------------------------------------------------------
    def _refusal(self, body: tuple, line: int, facts: list) -> None:
        """Refuses unless ``body`` only runs what may run and ends the
        function with a refusal. ``facts``: what is so where it runs."""
        steps = [s for s in body if s.kind != S.NOTHING]
        if not steps:
            raise _Refused(line, "a refusal is caught, or found, and the function carries on")
        for s in steps[:-1]:
            if s.kind != S.RUN:
                raise _Refused(s.line, "a refusal does more than end the function")
            self._allowed(s.value)
        last = steps[-1]
        if last.kind == S.RAISE:
            for value in (last.value, *last.values):
                self._allowed(value)
            return
        if last.kind != S.RETURN:
            if last.kind == S.UNREAD:
                raise _Refused(last.line, f"{last.text} is not read")
            raise _Refused(last.line, "a refusal is caught, or found, and the function carries on")
        for value in last.values:
            self._allowed(value, an_error=self._is_error(value))
        if self.claim.on_refusal is not None:
            # Only a literal says what it is; a name, a call or anything not
            # read may be the very thing the check guards.
            if all(v.kind == S.LITERAL for v in last.values) \
                    and tuple(v.text for v in last.values) == self.claim.on_refusal:
                return
        if last.values and self._returns_error(last.values, facts):
            return
        raise _Refused(last.line, "where the check has not passed the function returns something that is neither "
                                  "an error nor 'on_refusal'")

    def _own_names(self) -> set:
        return set(self.function.bound) | set(self.function.parameters)

    def _is_error(self, e: S.Expression) -> bool:
        return self.language == "rust" and e.kind == S.CALL and S.called(e.parts[0]) == "Err"

    def _returns_error(self, values: tuple, facts: list) -> bool:
        *rest, last = values
        if self.language == "rust":
            return not rest and self._is_error(last)
        # One value for each result, the last of them declared an error: a
        # lone call may stand for every result at once.
        if self.language != "go" or len(values) != self.function.error_result \
                or any(v.kind != S.LITERAL for v in rest):
            return False
        if last.kind == S.CALL:
            return True         # named in ``before``
        path = S.called(last)
        if not path:
            return False
        if S.root_of(path) not in self._own_names():
            return True         # an error the package names
        return any(e.kind == S.OPERATOR and e.text in (S.EQUAL, S.UNEQUAL) and len(e.parts) == 2
                   and S.called(e.parts[0]) == path and e.parts[1].text == "null"
                   and holds == (e.text == S.UNEQUAL) for e, holds in facts)

    # -- statements --------------------------------------------------------
    def read(self) -> None:
        if self._block(self.function.body) != _PASSED:
            raise _Refused(self.function.line, "the function reaches its end without the check")

    def _block(self, body: tuple) -> str:
        for s in body:
            if self._statement(s) == _PASSED:
                return _PASSED
        return _OPEN

    def _statement(self, s: S.Statement) -> str:
        if s.kind == S.NOTHING:
            return _OPEN
        if s.kind == S.UNREAD:
            raise _Refused(s.line, f"{s.text} is not read, and comes before the check")
        if s.kind == S.BIND:
            return self._bind(s)
        if s.kind == S.RUN:
            check = self._raising(s.value) if self.claim.passes == RETURNS else None
            if check is not None:
                self._checked(self._with_marks(s.value, check))
                return _PASSED
            if self._is_check(s.value):
                raise _Refused(s.line, "the check's answer is not looked at")
            self._allowed(s.value)
            return _OPEN
        if s.kind == S.REFUSE_IF:
            return self._condition(s)
        if s.kind == S.TRY:
            state = self._block(s.body)
            for handler in s.handlers:
                self._refusal(handler, s.line, [])
            return state
        if s.kind == S.RETURN and len(s.values) == 1 and self.claim.passes == RETURNS:
            check = self._raising(s.values[0])
            if check is not None:
                self._checked(self._with_marks(s.values[0], check))
                return _PASSED
        raise _Refused(s.line, "the function returns before the check" if s.kind == S.RETURN
                       else "the function always raises before the check")

    @staticmethod
    def _with_marks(outer: S.Expression, check: S.Expression) -> S.Expression:
        return check.marked(*outer.marks)

    def _bind(self, s: S.Statement) -> str:
        check = self._raising(s.value) if self.claim.passes == RETURNS else \
            s.value if self._is_check(s.value) else None
        for name, _pick in s.targets:
            self.answers.pop(name, None)
        if check is not None:
            self._checked(self._with_marks(s.value, check))
            if self.claim.passes == RETURNS:
                return _PASSED
            answer = s.targets[-1][0]       # an error, or a verdict, is given last
            if answer == "_" or len(s.targets) > 1 and self.language != "go":
                raise _Refused(s.line, "the check's answer is not looked at")
            self.answers[answer] = S.AWAITED in s.value.marks
            for name, _pick in s.targets:
                self.made_of[name] = None
            return _OPEN
        self._allowed(s.value)
        made = self._made_of(s.value)
        for name, pick in s.targets:
            self.made_of[name] = None if made is None else made if not pick else \
                _member_of(made, pick) if pick.startswith(".") else (*made, pick)
        return _OPEN

    def _condition(self, s: S.Statement) -> str:
        for first in s.before:
            if first.kind != S.BIND:
                raise _Refused(s.line, "a condition's first statement is not read")
            self._bind(first)
        shown = [c for c in (self._means_passed(e, holds) for e, holds in self._follows(s.value, not s.when))
                 if c is not None]
        checks = [e for e in s.value.every() if self._is_check(e)]
        for check in checks:
            if check not in shown:
                raise _Refused(check.line, "the check's answer is looked at for something other than what 'passes' "
                                           "states, or not on every way")
            self._checked(check)
        self._allowed_but(s.value, checks)
        self._refusal(s.body, s.line, list(self._follows(s.value, s.when)))
        for first in s.before:          # its names are gone after it
            for name, _pick in first.targets:
                self.answers.pop(name, None)
                self.made_of[name] = None
        return _PASSED if shown else _OPEN

    def _allowed_but(self, e: S.Expression, checks: list) -> None:
        if e in checks:
            return
        if e.kind == S.OPERATOR:
            for part in e.parts:
                self._allowed_but(part, checks)
            return
        self._allowed(e)


def _member_of(base: tuple, member: str) -> tuple:
    """A member of a value: one more part of a lone name, else a part of its
    own."""
    if len(base) == 1 and base[0][:1] not in ("\"", "[", ".") and not base[0].endswith("()"):
        return (base[0] + member,)
    return (*base, member)


def read_gate(claim: Claim, content: str) -> tuple:
    """``(problems, line)``: why the function is not shown to be gated, each
    ``(line, why)``, and where the function is."""
    language = language_of(claim.file)
    try:
        source = S.read_file(language, content)
        function = source.function(claim.function)
    except S.Unread as e:
        return [(0, str(e))], 0
    problems = list(function.problems)
    if claim.passes == RETURNS and language in _NO_RAISING:
        problems.append((0, "a call in this language does not raise: 'passes' must state the check's answer"))
        return problems, function.line
    root = S.root_of(claim.check)
    if root in function.parameters:
        problems.append((function.line, "the function's caller hands in the check"))
    elif function.bound.get(root, 0) and root not in function.imported:
        problems.append((function.line, "the function gives the check's name another value"))
    problems += source.check_problems(claim.check, function)
    problems += source.changes(claim.function, claim.check)
    reading = _Reading(claim, language, function)
    try:
        reading.read()
    except _Refused as e:
        problems.append((e.line, e.why))
    if reading.unwaited and not source.answers_at_once(claim.check, claim.function):
        problems.append((reading.unwaited, _UNSEEN if language == "kotlin" else _UNWAITED))
    return list(dict.fromkeys(problems)), function.line


def review_source(params: dict, project_root: Path) -> str:
    """The code the semantic review is shown: the function, and the check
    where the same file defines it. Empty where there is none to show."""
    claim, _problems = claim_of(params)
    if claim is None:
        return ""
    try:
        content = safe_read_file(project_root, claim.file)
    except PathTraversalError:
        return ""
    if content is None:
        return ""
    language = language_of(claim.file)
    held = extract_definition(content, "function", claim.function, language=language)
    if held is None:
        return ""
    name = claim.check.rsplit(".", 1)[-1]
    check = extract_definition(content, "function", name, language=language)
    return (f"--- The function under review ---\n{held}\n\n--- The check it makes ---\n"
            + (check if check is not None else f"'{name}' is not defined in this file."))


def _facts(read: bool, violations: int) -> dict:
    """What the run examined: the one function, or nothing."""
    return {"files": int(read), "sites": int(read), "allowlisted": 0, "violations": violations}


@register("function_gated", soundness=SOUNDNESS_FUNCTION)
class FunctionGatedVerifier:
    """One function does nothing the assertion does not name, and gives
    nothing, until its check has passed on the value the assertion names."""

    def verify(self, params: dict, project_root: Path) -> VerifierResult:
        claim, problems = claim_of(params)
        if claim is None:
            return VerifierResult(False, "Cannot be evaluated: " + "; ".join(problems[:_MAX_PROBLEMS]),
                                  facts=_facts(False, 0))
        if params.get("target"):
            raise ValueError("This assertion type verifies a repository file and does not accept a 'target'")
        try:
            data = safe_read_bytes(project_root, claim.file)
        except PathTraversalError as e:
            return VerifierResult(False, str(e), facts=_facts(False, 0))
        if data is None:
            return VerifierResult(False, f"File not found: {claim.file}", facts=_facts(False, 0))
        try:
            content = characters(data)
        except Unreadable as e:
            return VerifierResult(False, f"'{claim.function}' is not shown to be gated: {e}", facts=_facts(False, 1))
        found, line = read_gate(claim, content)
        facts = _facts(line > 0, len(found))
        if found:
            said = "; ".join(f"line {at}: {why}" if at else why for at, why in found[:_MAX_PROBLEMS])
            return VerifierResult(False, f"'{claim.function}' is not shown to be gated: {said}", facts=facts)
        ran = ", ".join(sorted(claim.before)) or "nothing"
        return VerifierResult(
            True, f"'{claim.function}' ({claim.file}:{line}) gives nothing until '{claim.check}' has passed; "
                  f"named as running before it: {ran}; not seen: what a type defines for an operator, a conversion, "
                  f"reading a member or leaving scope, and what a module the function imports runs", facts=facts)
