"""What a judge's explanation may say once it leaves CI.

It could quote the code it is about. Before a result is signed or sent, its
text passes through :class:`Outbound`, which compares it with the source the
check read and with what the server holds of the check, and removes:

- **copied code**: four or more consecutive lexemes of the source with an
  operator, a bracket or a number among them, or eight or more of any kind
  (a copied comment);
- **literal values** of the source: quoted in the text, assigned to a name
  that suggests a secret, or not a plain lowercase word; numbers when quoted,
  secret-named or of four digits or more;
- **paths** of the repository, and line numbers;
- **what the server holds encrypted**: each such value of the check, however
  it is spelled, whether or not it names anything that exists.

Names of functions, classes and variables stay, and so does any value the
assertion states in clear. The comparison is deterministic, so the same text
over the same source always leaves the same way. It removes copies: a
paraphrase is not one.
"""

from __future__ import annotations

import bisect
import re
from pathlib import PurePosixPath
from typing import Any, Iterable

CODE = "[code removed]"
VALUE = "[value removed]"
FILE = "[file]"
DIRECTORY = "[directory]"
LINE = "[line]"
WITHHELD = "[explanation withheld]"

#: A run of this many consecutive lexemes of the source is a copy, where one
#: of them is more than a name or what joins names; of this many, always.
RUN = 4
LONG_RUN = 8

#: Values too common to say anything.
_COMMON = frozenset({"", "true", "false", "null", "none", "nil", "undefined", "yes", "no",
                     "on", "off"})
_SECRET = re.compile(r"(?i)pass(word|wd|phrase)?|secret|token|key|credential|salt|\bpin\b|auth")
_LEXEME = re.compile(r"[^\W\d]\w*|\d[\w.]*\w|\d|[^\w\s]")
_QUOTES = "\"'`\u2018\u2019\u201c\u201d"
#: What joins names into a qualified name, or prose into a sentence.
_JOINS = frozenset(".:,-/;")
_STRING = re.compile(r'"""(.*?)"""|\'\'\'(.*?)\'\'\'|"((?:\\.|[^"\\\n])*)"|'
                     r"'((?:\\.|[^'\\\n])*)'|`((?:\\.|[^`\\])*)`", re.S)
_ASSIGNED = re.compile(r"""(?m)["']?([A-Za-z_][\w.\-]*)["']?[ \t]*(?::=|=>|[:=])[ \t]*"""
                       r"""(?:"((?:\\.|[^"\\\n])*)"|'((?:\\.|[^'\\\n])*)'|([^\s"'#,;][^\n#]*))""")
_NUMBER = re.compile(r"(?<![\w.])\d[\d_,.]*\d(?![\w])|(?<![\w.])\d(?![\w.])")
_LINES = re.compile(r"(?i)\b(?:lines?|ln\.?)\s*[:#]?\s*\d+(?:\s*(?:-|\u2013|to|and|,)\s*\d+)*"
                    r"|\bL\d+(?:-L?\d+)?\b")
#: The line, or the line and column, written after a path.
_AT_LINE = re.compile(r"(?::\d+(?:-\d+)?)*")
_PATHISH = re.compile(r"[\w.@+~\-]+(?:[/\\][\w.@+~\-]+)*[/\\]?")
#: What a path, a module or a glob is made of, and what stands between.
_PART = re.compile(r"[^\s/\\.:*?\[\]{}(),;\"'`\u2018\u2019\u201c\u201d]+")
_JOIN = re.compile(r"[/\\.:*?\[\]{}]+")
_HEX = re.compile(r"(?i)[0-9a-f]{6,}")
_SPAN = re.compile(r"\d+(?:-\d+)?")
_PLAIN = re.compile(r"[a-z]+")
_NAME = re.compile(r"[^\W\d]\w*")

#: Files whose unquoted right-hand sides are values, not expressions.
CONFIG_SUFFIXES = frozenset({".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".properties",
                             ".env", ".json", ".tfvars", ".xml", ""})


def _digits(text: str) -> str:
    return re.sub(r"\D", "", text)


def _strings(source: str) -> set[str]:
    return {next(g for g in m.groups() if g is not None).strip()
            for m in _STRING.finditer(source)}


class _Source:
    """What one source could be quoted for."""

    def __init__(self, text: str, config: bool) -> None:
        self.grams: dict[int, set[tuple[str, ...]]] = {RUN: set(), LONG_RUN: set()}
        lexemes = [t for t in _LEXEME.findall(text) if t not in _QUOTES]
        for size, held in self.grams.items():
            held.update(tuple(lexemes[i:i + size]) for i in range(len(lexemes) - size + 1))
        self.secret: set[str] = set()
        self.values: set[str] = set(_strings(text))
        for m in _ASSIGNED.finditer(text):
            name, double, single, bare = m.groups()
            value = double if double is not None else single
            if value is None:
                if not config:
                    # An expression, not a value; a bare number is one.
                    if not re.fullmatch(r"\d[\w.]*[,;)\]}]*", bare.strip()):
                        continue
                value = bare.strip().rstrip(",;)]}")
            value = value.strip()
            self.values.add(value)
            if _SECRET.search(name):
                self.secret.add(value)
        self.numbers = {_digits(n) for n in _NUMBER.findall(text)}
        # A name is one used as a name: outside every string and, in a
        # configuration file, left of the value.
        bare_text = _STRING.sub(" ", text)
        self.names = set() if config else set(_NAME.findall(bare_text))


class _Hidden:
    """The values the server holds encrypted, by how a text may spell them."""

    def __init__(self, values: Iterable[str]) -> None:
        #: Two parts that follow each other in a path, a module or a glob;
        #: parts that say something alone; values with a space in them.
        self.pairs: set[tuple[str, str]] = set()
        self.alone: set[str] = set()
        self.spaced: set[str] = set()
        self.hashes: set[str] = set()
        self.lines: set[str] = set()
        for value in values:
            text = str(value).strip().lower()
            if _HEX.fullmatch(text) and len(text) >= 32:
                self.hashes.add(text)
                continue
            if _SPAN.fullmatch(text):
                self.lines.update((text, *text.split("-")))
                continue
            parts = _PART.findall(text)
            self.pairs.update(zip(parts, parts[1:]))
            self.alone.update(p for p in parts if len(p) > 2 and not _PLAIN.fullmatch(p))
            if len(parts) == 1:
                self.alone.update(parts)
            if " " in text:
                steps = text.replace("\\", "/").split("/")
                self.spaced.update("/".join(steps[i:]) for i in range(len(steps))
                                   if " " in "/".join(steps[i:]))

    def spans(self, text: str, stated: set[str]) -> list[tuple[int, int, str]]:
        low = text.lower()
        # A letter whose lower case is longer would move what follows it.
        if len(low) != len(text):
            raise ValueError("a text whose lower case has another length")
        out = [(m.start(), m.end(), FILE) for v in self.spaced
               for m in re.finditer(re.escape(v), low)]
        parts = [(m.start(), m.end(), m.group()) for m in _PART.finditer(low)]
        for (a, b, one), (c, d, two) in zip(parts, parts[1:]):
            if (one, two) in self.pairs and _JOIN.fullmatch(low, b, c):
                out.append((a, d, FILE))
        for a, b, part in parts:
            if part in self.alone and part not in stated:
                out.append((a, b, FILE))
            if part in self.lines:
                out.append((a, b, LINE))
        for m in _HEX.finditer(low):
            if any(m.group() in h for h in self.hashes):
                out.append((*m.span(), VALUE))
        return out


class Outbound:
    """The text filter of one result.

    ``sources``: the texts the check read, each with whether it is a
    configuration file. ``stated``: texts whose values may be repeated (the
    assertion's own parameters and description, as the server holds them).
    ``files``: every path of the repository. ``hidden``: the values the server
    holds encrypted."""

    def __init__(self, sources: Iterable[tuple[str, bool]] = (), stated: Iterable[str] = (),
                 files: Iterable[str] = (), hidden: Iterable[str] = ()) -> None:
        self._hidden = _Hidden(hidden)
        self._sources = [_Source(text, config) for text, config in sources]
        self._stated = " \n ".join(str(s) for s in stated)
        self._stated_lexemes = set(_LEXEME.findall(self._stated))
        self._files = {str(f) for f in files if str(f)}
        self._names = {PurePosixPath(f).name for f in self._files}
        self._names = {n for n in self._names if "." in n.strip(".")}
        self._dirs = {str(p) for f in self._files for p in PurePosixPath(f).parents
                      if str(p) != "."}
        self._tails = {"/".join(PurePosixPath(f).parts[i:]) for f in self._files
                       for i in range(1, len(PurePosixPath(f).parts) - 1)}
        # What _PATHISH would cut in pieces is searched for as it is.
        self._odd = [(p, mark) for held, mark in (
            (self._files | self._tails | self._names, FILE), (self._dirs, DIRECTORY))
            for p in held if not _PATHISH.fullmatch(p)]

    # -- what is removed

    def _code(self, text: str) -> list[tuple[int, int, str]]:
        lexemes = [(m.group(), m.start(), m.end()) for m in _LEXEME.finditer(text)
                   if m.group() not in _QUOTES]
        words = [w for w, _, _ in lexemes]
        spans = []
        for source in self._sources:
            for size, held in source.grams.items():
                marked = [False] * len(words)
                for i in range(len(words) - size + 1):
                    if tuple(words[i:i + size]) in held:
                        marked[i:i + size] = [True] * size
                start = None
                for i, on in enumerate([*marked, False]):
                    if on and start is None:
                        start = i
                    elif not on and start is not None:
                        if size == LONG_RUN or self._telling(words[start:i]):
                            spans.append((lexemes[start][1], lexemes[i - 1][2], CODE))
                        start = None
        return spans

    @staticmethod
    def _telling(run: list[str]) -> bool:
        """Whether a short run is code and not a name, a call named with
        empty brackets, or plain words. A bracket at either end joins the run
        to what is not a copy, so it says nothing."""
        words = " ".join(run).strip("()[]{} ").replace("( )", " ").split()
        return any(not _NAME.fullmatch(w) and w not in _JOINS for w in words)

    def _is_stated(self, value: str) -> bool:
        if _LEXEME.fullmatch(value):
            return value in self._stated_lexemes
        return value in self._stated

    def _literals(self, text: str) -> list[tuple[int, int, str]]:
        spans = []
        names: set[str] = set().union(*(s.names for s in self._sources))
        for source in self._sources:
            for value in source.values | source.secret:
                if value.lower() in _COMMON or self._is_stated(value):
                    continue
                secret = value in source.secret
                bare = secret or not (_PLAIN.fullmatch(value) or value in names)
                body = r"\s+".join(re.escape(p) for p in value.split())
                if not body:
                    continue
                for m in re.finditer(rf"(?<![\w]){body}(?![\w])" if value[0].isalnum()
                                     and value[-1].isalnum() else body, text):
                    if bare and re.fullmatch(r"\W{1,2}", value) and not secret:
                        # A separator is only a value when it is quoted.
                        if not self._quoted(text, *m.span()):
                            continue
                    if bare or self._quoted(text, *m.span()):
                        spans.append((*m.span(), VALUE))
                if bare and len(value) >= 8:
                    spans += self._pieces(text, value, names)
            for m in _NUMBER.finditer(text):
                digits = _digits(m.group())
                if digits not in source.numbers or self._is_stated(m.group()):
                    continue
                if len(digits) >= 4 or self._quoted(text, *m.span()):
                    spans.append((*m.span(), VALUE))
        return spans

    def _pieces(self, text: str, value: str, names: set[str]) -> list[tuple[int, int, str]]:
        """Parts of a long value, six characters or more, that are no word."""
        out = []
        for m in re.finditer(r"[^\s\"'`(),;]{6,}", text):
            piece = m.group().strip(".*\u2026:!?")
            if len(piece) >= 6 and piece in value and not _PLAIN.fullmatch(piece.lower()) \
                    and piece not in names and not self._is_stated(piece):
                at = m.start() + m.group().index(piece)
                out.append((at, at + len(piece), VALUE))
        return out

    @staticmethod
    def _quoted(text: str, start: int, end: int) -> bool:
        return start > 0 and end < len(text) and text[start - 1] in _QUOTES \
            and text[end] in _QUOTES

    def _paths(self, text: str) -> list[tuple[int, int, str]]:
        slashed = text.replace("\\", "/")
        spans = [(m.start(), _AT_LINE.match(text, m.end()).end() if mark == FILE else m.end(),
                  mark) for p, mark in self._odd if p in slashed
                 for m in re.finditer(re.escape(p), slashed)]
        for m in _PATHISH.finditer(text):
            word = m.group().rstrip(".-")
            path = word.replace("\\", "/")
            while path.startswith("./"):
                path = path[2:]
            bare = path.strip("/")
            # A path from the disk's root ends in the repository's own.
            ends = {bare[i + 1:] for i, c in enumerate(bare) if c == "/"}
            ends = {e for e in ends if "/" in e}
            if bare in self._files or bare in self._names or bare in self._tails \
                    or not ends.isdisjoint(self._files):
                end = m.start() + len(word)
                spans.append((m.start(), _AT_LINE.match(text, end).end(), FILE))
            elif "/" in path and (bare in self._dirs or not ends.isdisjoint(self._dirs)):
                spans.append((m.start(), m.start() + len(word), DIRECTORY))
        return spans

    # -- the one entry

    def text(self, text: str) -> str:
        """``text`` as it may leave. Every span is found in the text as it
        was written, then replaced together, so no replacement hides or makes
        another."""
        if not text:
            return text
        return self._without(text, [
            *self._code(text), *self._literals(text), *self._paths(text), *self._unsaid(text),
            *((m.start(), m.end(), LINE) for m in _LINES.finditer(text))])

    def _unsaid(self, text: str) -> list[tuple[int, int, str]]:
        return self._hidden.spans(text, {w.lower() for w in self._stated_lexemes})

    def described(self, text: str) -> str:
        """An explanation of the server's own text, the feature description:
        only what the server holds encrypted is removed from it."""
        try:
            return self._without(text, self._unsaid(text))
        except Exception:
            return WITHHELD

    @staticmethod
    def _without(text: str, spans: list[tuple[int, int, str]]) -> str:
        order = {CODE: 0, VALUE: 1, FILE: 2, DIRECTORY: 3, LINE: 4}
        out, at = [], 0
        for start, end, mark in _merged(spans, order):
            out += [text[at:start], mark]
            at = end
        return "".join([*out, text[at:]])

    def explanation(self, text: str) -> str:
        """:meth:`text`, or :data:`WITHHELD` where it cannot be filtered: a
        failure never lets the text through."""
        try:
            return self.text(text)
        except Exception:
            return WITHHELD


def _merged(spans: list[tuple[int, int, str]],
            order: dict[str, int]) -> list[tuple[int, int, str]]:
    out: list[tuple[int, int, str]] = []
    for start, end, mark in sorted(spans):
        if out and start < out[-1][1]:
            a, b, held = out[-1]
            out[-1] = (a, max(b, end), min(held, mark, key=order.__getitem__))
        else:
            out.append((start, end, mark))
    return out


def error(exc: BaseException) -> str:
    """An exception as a result names it: its class. The message, which may
    hold a path or a value, stays in the local report."""
    return type(exc).__name__


def is_config(path: str) -> bool:
    return PurePosixPath(path).suffix.lower() in CONFIG_SUFFIXES \
        or PurePosixPath(path).name.startswith(".env")


__all__ = ["CODE", "DIRECTORY", "FILE", "LINE", "Outbound", "VALUE", "WITHHELD", "error",
           "is_config"]
