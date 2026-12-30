"""The text a Verilog or SystemVerilog build may compile, before it is parsed.

A macro stands for whatever its definition holds, and a condition decides
which lines are compiled at all, so what a line drives is not read from the
line alone. :func:`read` answers for one file of a scope with the texts it
stands for: every macro written out, every condition's lines kept, one text
for each definition a macro may have. Nothing is guessed: a macro no file of
the scope defines, one whose definition a build may set first, a directive
that changes the language, and text whose reading tools disagree on are each
refused (:class:`Unreadable`).

Rows are kept, so a place in a text is on the row it has in the file.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field, replace
from itertools import product
from typing import Iterator, Optional

from .source_text import Unreadable, line_of

_TOKEN = re.compile(
    r"(?P<continued>\\\r?\n)|(?P<newline>\r?\n)|(?P<space>[ \t\f\r]+)"
    r"|(?P<line_comment>//[^\n]*)|(?P<comment>/\*(?:[^*]|\*+[^*/])*\*+/)"
    r'|(?P<string>"(?:[^"\\\n]|\\(?:.|\r?\n))*")'
    r'|(?P<paste>``)|(?P<quote>`\\`"|`")|(?P<macro>`\\?[A-Za-z_][\w$]*)'
    r"|(?P<escaped>\\[^\s]+)|(?P<name>[A-Za-z_][\w$]*)"
    r"|(?P<based>'[sS]?[bBoOdDhH][ \t]*[0-9a-fA-FxXzZ?_]+)|(?P<number>[0-9][\w.]*)|(?P<other>.)",
)
_PLAIN = re.compile(r"^[A-Za-z_][\w$]*$")

_CONDITIONS = frozenset({"ifdef", "ifndef", "elsif", "else", "endif"})
# Directives that change nothing a line drives. The number of words each takes
# is the rest of its line.
_WITHOUT_EFFECT = frozenset({"timescale", "default_nettype", "celldefine", "endcelldefine", "resetall", "line",
                             "undef", "undefineall", "nounconnected_drive"})
_REFUSED = {
    "begin_keywords": "changes which words are the language's own",
    "end_keywords": "changes which words are the language's own",
    "unconnected_drive": "gives a value to whatever is left unconnected",
    "pragma": "is read differently by each tool",
    "protect": "hides the text that follows",
    "protected": "hides the text that follows",
    "uselib": "takes modules from outside the files",
}
# How deep one macro may stand in another, and how many texts one use may
# stand for, before the file is refused rather than read for ever.
_MAX_DEPTH = 40
_MAX_TEXTS = 64


@dataclass(frozen=True)
class Token:
    kind: str
    text: str
    start: int
    end: int


@dataclass(frozen=True)
class Definition:
    params: Optional[tuple]     # ((name, default or None), ...); None where it takes none
    body: str


@dataclass
class Definitions:
    """Every definition of every macro in a scope, whatever condition it
    stands under, and the macros a build may define before the files do."""

    by_name: dict = field(default_factory=dict)
    settable: set = field(default_factory=set)


@dataclass
class Text:
    """One text a file stands for."""

    text: str
    pieces: list                # (start, end) of the lines each condition decides on
    chosen: list                # (start, end) of what a macro with several definitions stands for
    places: list                # offsets where text was taken out: an included file, a check
    includes: list              # the paths included, as written
    switched: list = field(default_factory=list)    # the pieces a comment leaves out for some tools

    def without(self, piece: tuple) -> tuple["Text", "Text"]:
        """The text with ``piece`` left out, and the one that always has it."""
        start, end = piece
        gone = "".join(c if c == "\n" else " " for c in self.text[start:end])
        left = {"pieces": [p for p in self.pieces if p != piece], "switched": [p for p in self.switched if p != piece]}
        return replace(self, text=self.text[:start] + gone + self.text[end:], **left), replace(self, **left)


def tokens(text: str) -> list[Token]:
    out: list = []
    at = 0
    while at < len(text):
        m = _TOKEN.match(text, at)
        if m is None:
            raise Unreadable("a character that starts nothing")
        kind = m.lastgroup
        word = m.group()
        if kind == "other" and (word == '"' or text.startswith("/*", at)):
            raise Unreadable(f"a {'string' if word == chr(34) else 'comment'} that does not end")
        out.append(Token(kind, word, at, m.end()))
        at = m.end()
    return out


# A comment that tells a tool to leave out the lines up to the next one: under
# a name joined by a low line wherever it stands, in two words only where the
# comment says nothing else.
_SWITCH = re.compile(
    r"\b(rtl_synthesis|translate|synthesis|compile|read)_(off|on)\b"
    r"|^(?://|--|/\*)\s*(?:(?:pragma|synopsys|synthesis)\s+)?(rtl_synthesis|translate|synthesis|compile|read)\s+"
    r"(off|on)\s*(?:\*/)?\s*$", re.I)


def switch(comment: str) -> Optional[tuple]:
    """``(which switch, whether it leaves out)`` for a comment some tools take
    as one, ``None`` for any other."""
    m = _SWITCH.search(comment)
    return ((m.group(1) or m.group(3)).lower(), (m.group(2) or m.group(4)).lower() == "off") if m else None


def _marked(comment: str) -> str:
    """The mark :func:`_conditions` reads in a comment's place."""
    found = switch(comment)
    return " " if found is None else f" `__{'off' if found[1] else 'on'}_{found[0]} "


def _no_switch(found: list) -> None:
    if any(t.kind in ("comment", "line_comment") and switch(t.text) for t in found):
        raise Unreadable("a comment that leaves lines out, inside a directive or a macro")


def _switched(opened: dict, pieces: list, which: str, off: bool, start: int, end: int) -> None:
    """Note a comment at ``start`` that leaves lines out, or takes them in."""
    if off and which in opened:
        raise Unreadable("a comment that leaves lines out where they already are")
    if off:
        opened[which] = end
    elif which in opened:
        pieces.append((opened.pop(which), start))


def _named(token: Token) -> str:
    """The macro or directive a token names."""
    return token.text.lstrip("`").lstrip("\\")


def _plain(token: Token) -> str:
    """A token as the parser is given it. An escaped name that could be
    written plainly is the plain name."""
    if token.kind == "escaped" and _PLAIN.match(token.text[1:]):
        return token.text[1:] + " "
    return token.text


def _rows(text: str) -> str:
    return "\n" * text.count("\n")


# ---------------------------------------------------------------------------
# Definitions
# ---------------------------------------------------------------------------

def _to_line_end(line: list, i: int) -> int:
    """The index of the token that ends the directive starting before ``i``.
    A row that ends in a backslash goes on, one that ends in a comment too."""
    while i < len(line):
        if line[i].kind == "newline" and not (
                line[i - 1].kind == "line_comment" and line[i - 1].text.endswith("\\")):
            break
        i += 1
    return i


def _parameters(found: list, i: int) -> tuple:
    """``(parameters, next index)`` for the list opening at ``i``."""
    groups, i = _arguments(found, i, "a macro's parameters")
    out: list = []
    for group in groups:
        name, eq, default = group.partition("=")
        if not _PLAIN.match(name.strip()):
            if len(groups) == 1 and not group.strip():
                return (), i
            raise Unreadable("a macro's parameter that is not a name")
        out.append((name.strip(), default.strip() if eq else None))
    return tuple(out), i


def _arguments(found: list, i: int, what: str) -> tuple:
    """``([argument text], next index)`` for the brackets opening at ``i``."""
    depth = 0
    groups: list = [""]
    while i < len(found):
        token = found[i]
        i += 1
        if token.kind == "other" and token.text in "([{":
            depth += 1
            if depth == 1:
                continue
        elif token.kind == "other" and token.text in ")]}":
            depth -= 1
            if depth == 0:
                return groups, i
        elif token.kind == "other" and token.text == "," and depth == 1:
            groups.append("")
            continue
        groups[-1] += " " if token.kind in ("line_comment", "comment", "newline", "continued") else token.text
    raise Unreadable(f"{what} do not end")


def collect(text: str, out: Definitions) -> None:
    """Add every macro ``text`` defines to ``out``."""
    found = tokens(text)
    tested: list = []       # the macros each open condition has tested so far
    i = 0
    while i < len(found):
        token = found[i]
        i += 1
        if token.kind != "macro":
            continue
        word = _named(token)
        if word in _CONDITIONS:
            if word in ("ifdef", "ifndef"):
                tested.append(set())
            if word in ("ifdef", "ifndef", "elsif"):
                name, i = _tested(found, i)
                if tested:
                    tested[-1].add(name)
            elif word == "endif" and tested:
                tested.pop()
        elif word == "define":
            i = _skip_space(found, i)
            if i >= len(found) or found[i].kind not in ("name", "escaped"):
                raise Unreadable("a macro defined without a name")
            name = found[i].text.lstrip("\\")
            i += 1
            params = None
            if i < len(found) and found[i].text == "(":
                params, i = _parameters(found, i)
            end = _to_line_end(found, i)
            _no_switch(found[i:end])
            body = "".join(" " if t.kind in ("line_comment", "comment", "continued", "newline") else t.text
                           for t in found[i:end]).strip()
            held = out.by_name.setdefault(name, [])
            if (made := Definition(params, body)) not in held:
                held.append(made)
            if any(name in names for names in tested):
                out.settable.add(name)
            i = end


def _skip_space(found: list, i: int) -> int:
    while i < len(found) and found[i].kind in ("space", "continued", "comment"):
        i += 1
    return i


def _tested(found: list, i: int) -> tuple:
    i = _skip_space(found, i)
    if i >= len(found) or found[i].kind not in ("name", "escaped"):
        raise Unreadable("a condition on something other than one macro")
    return found[i].text.lstrip("\\"), i + 1


def _joined_differently(body: list, at: int) -> bool:
    """Whether tools differ on what the join at ``at`` makes: some keep the
    space beside it, which matters only between two words."""
    left, right = at - 1, at + 1
    spaced = False
    while left >= 0 and body[left].kind == "space":
        left, spaced = left - 1, True
    while right < len(body) and body[right].kind == "space":
        right, spaced = right + 1, True
    kinds = [body[j].kind for j in (left, right) if 0 <= j < len(body)]
    if "macro" in kinds or "paste" in kinds:
        return True
    return spaced and all(k in ("name", "number", "based") for k in kinds)


# ---------------------------------------------------------------------------
# Text that only checks
# ---------------------------------------------------------------------------

# System calls that read what they are given and store into none of it.
READ_ONLY_CALLS = frozenset(
    "$display $displayb $displayh $displayo $write $writeb $writeh $writeo $strobe $monitor $error $fatal $warning "
    "$info $fdisplay $fwrite $fstrobe $sformatf $psprintf $time $stime $realtime $finish $stop $signed $unsigned "
    "$clog2 $bits $isunknown $onehot $onehot0 $countones $countbits $past $stable $changed $rose $fell $sampled "
    "$size $left $right $high $low $increment $dimensions $unpacked_dimensions $typename $rtoi $itor $realtobits "
    "$bitstoreal $shortrealtobits $bitstoshortreal $ceil $floor $ln $log10 $exp $sqrt $pow $test$plusargs".split())

_CHECKS = frozenset({"assert", "assume", "cover"})
_STARTS = _CHECKS | {"always", "always_ff", "always_comb", "always_latch", "initial", "final"}
_CHECK_WORDS = _STARTS | {"property", "disable", "iff", "posedge", "negedge", "edge", "begin", "end", "if", "else",
                          "not", "and", "or", "inside", "intersect", "throughout", "within", "until", "until_with",
                          "s_until", "s_until_with", "s_eventually", "eventually", "s_always", "nexttime",
                          "s_nexttime", "implies", "first_match"}
_COMPARES = re.compile(r"===|!==|==\?|!=\?|==|!=|>=|\|=>|#=#")


def only_checks(text: str) -> bool:
    """Whether ``text`` is whole statements that check and report, and store
    into nothing: what an assertion macro stands for. Such text drives nothing
    in any build, so it needs no parser that reads every assertion.

    It starts with a word no statement before it can take in, ends its own
    last statement, holds only words of checking beside the names it reads,
    calls only what reads, and assigns nowhere."""
    found = [t for t in tokens(text) if t.kind not in ("space", "newline", "continued", "comment", "line_comment")]
    if not found:
        return True
    words = [t.text for t in found]
    first = words[2:3] if found[0].kind == "name" and words[1:2] == [":"] else words[:1]
    if first[0:1] == [] or first[0] not in (_CHECKS if len(words) > 1 and words[1] == ":" else _STARTS):
        return False
    if words[-1] not in (";", "end"):
        return False
    depth = blocks = 0
    for at, token in enumerate(found):
        before = found[at - 1] if at else None
        after = words[at + 1] if at + 1 < len(words) else ""
        touching = before is not None and before.end == token.start
        if token.kind not in ("name", "number", "based", "string", "other"):
            return False
        if token.kind == "name":
            if touching and before.text == "$":
                if "$" + token.text not in READ_ONLY_CALLS:
                    return False
                continue
            if token.text in _CHECK_WORDS:
                blocks += {"begin": 1, "end": -1}.get(token.text, 0)
                if blocks < 0:
                    return False
                continue
            # An unknown word beside a name is a declaration or a placing, and
            # one before a bracket is a call or a placing.
            if after == "(" or (before is not None and before.kind == "name" and before.text not in _CHECK_WORDS):
                return False
        elif token.kind == "other":
            if token.text in "([{":
                depth += 1
            elif token.text in ")]}":
                depth -= 1
                if depth < 0:
                    return False
            elif token.text == "." and (before is None or not (before.kind == "name" or before.text == "]")):
                return False
            elif token.text in "+-" and touching and before.text == token.text:
                return False
            elif token.text == ">" and touching and before.text == "-" and not depth:
                return False
            elif token.text == "=" and touching and before.text == "<" and not depth:
                return False
            elif token.text == "`":
                return False
    if depth or blocks:
        return False
    plain = "".join('""' if t.kind == "string" else text[t.start:t.end] if t.kind != "comment" else " "
                    for t in tokens(text))
    if "<<=" in plain or ">>=" in plain:
        return False
    return "=" not in _COMPARES.sub(" ", plain).replace("<=", " ")


def _compiled(text: str) -> Optional[list]:
    """What the conditions in ``text`` may leave of it, or ``None`` where
    they do not close or leave too much to read."""
    found = tokens(text)
    # Each open condition: what stood before it, and what each branch leaves.
    opened: list = []
    now = [""]
    i = 0
    while i < len(found):
        token = found[i]
        i += 1
        word = _named(token) if token.kind == "macro" else ""
        if word not in _CONDITIONS:
            now = [t + token.text for t in now]
            continue
        if word in ("ifdef", "ifndef", "elsif"):
            _name, i = _tested(found, i)
        if word in ("ifdef", "ifndef"):
            opened.append((now, [], False))
            continue
        if not opened:
            return None
        before, left, _last = opened.pop()
        left = left + now
        now = before
        if word == "endif":
            now = list(dict.fromkeys(left if _last else left + before))
            if len(now) > _MAX_TEXTS:
                return None
        else:
            opened.append((before, left, word == "else"))
    return None if opened else now


# ---------------------------------------------------------------------------
# Writing macros out
# ---------------------------------------------------------------------------

class _Expander:
    def __init__(self, known: Definitions) -> None:
        self.known = known

    def use(self, found: list, i: int, depth: int) -> tuple:
        """``([text], next index)``: everything the use at ``i`` may stand for."""
        name = _named(found[i])
        if depth > _MAX_DEPTH:
            raise Unreadable(f"the macro {name} stands in itself")
        if name in ("__FILE__", "__LINE__"):
            return ['""' if name == "__FILE__" else "1"], i + 1
        held = self.known.by_name.get(name)
        if not held:
            raise Unreadable(f"the macro {name} is defined in no file of the scope")
        if name in self.known.settable:
            raise Unreadable(f"the macro {name} is one a build may set before the files do")
        takes = {d.params is not None for d in held}
        if len(takes) > 1:
            raise Unreadable(f"the macro {name} is defined with and without parameters")
        arguments: list = []
        after = i + 1
        if takes == {True}:
            after = i + 1
            while after < len(found) and found[after].kind in ("space", "newline", "continued", "comment",
                                                               "line_comment"):
                after += 1
            if after >= len(found) or found[after].text != "(":
                raise Unreadable(f"the macro {name} is used without its arguments")
            arguments, after = _arguments(found, after, f"the arguments of the macro {name}")
        out: list = []
        for definition in held:
            out += self.texts(self._filled(name, definition, arguments), depth + 1)
        return self._bounded(name, out), after

    @staticmethod
    def _bounded(name: str, texts: list) -> list:
        texts = list(dict.fromkeys(texts))
        if len(texts) > _MAX_TEXTS:
            raise Unreadable(f"the macro {name} may stand for more than {_MAX_TEXTS} texts")
        return texts

    @staticmethod
    def _filled(name: str, definition: Definition, arguments: list) -> str:
        """A definition's body with the arguments in the parameters' places."""
        given: dict = {}
        params = definition.params or ()
        if len(arguments) > max(len(params), 1) or (not params and any(a.strip() for a in arguments)):
            raise Unreadable(f"the macro {name} is given more arguments than it takes")
        for at, (param, default) in enumerate(params):
            written = arguments[at].strip() if at < len(arguments) else ""
            if not written and default is None and at >= len(arguments):
                raise Unreadable(f"the macro {name} is given fewer arguments than it takes")
            given[param] = written or default or ""
        body = tokens(definition.body)
        out: list = []
        quoted = False
        for at, token in enumerate(body):
            if token.kind == "paste":
                if _joined_differently(body, at):
                    raise Unreadable(f"the macro {name} joins text in a way tools read differently")
            elif token.kind == "quote":
                if token.text != '`"':
                    raise Unreadable(f"the macro {name} quotes a quote")
                quoted = not quoted
                out.append('"')
            elif token.kind == "name":
                put = given.get(token.text, token.text)
                out.append(put.replace("\\", "").replace('"', "") if quoted else put)
            elif quoted and token.kind == "string":
                raise Unreadable(f"the macro {name} quotes a string")
            elif token.kind == "escaped" and "`" in token.text:
                raise Unreadable(f"the macro {name} joins an escaped name, which tools read differently")
            else:
                out.append(token.text)
        if quoted:
            raise Unreadable(f"the macro {name} opens a string it does not close")
        return "".join(out)

    def texts(self, text: str, depth: int) -> list:
        """Every text ``text`` may stand for, on one row."""
        parts: list = []
        found = tokens(text)
        i = 0
        while i < len(found):
            token = found[i]
            if token.kind == "macro" and _named(token) not in _CONDITIONS:
                word = _named(token)
                if word == "define" or word == "include" or word in _WITHOUT_EFFECT or word in _REFUSED:
                    raise Unreadable(f"a macro that holds the directive {word}")
                made, i = self.use(found, i, depth)
                parts.append(made)
                continue
            if token.kind in ("paste", "quote"):
                raise Unreadable("text joined or quoted outside a macro's definition")
            i += 1
            parts.append([" " if token.kind in ("newline", "continued", "comment", "line_comment")
                          else _plain(token)])
        count = 1
        for part in parts:
            count *= len(part)
            if count > _MAX_TEXTS:
                raise Unreadable(f"macros that may stand for more than {_MAX_TEXTS} texts together")
        return ["".join(choice) for choice in product(*parts)]


# ---------------------------------------------------------------------------
# One file
# ---------------------------------------------------------------------------

def read(text: str, known: Definitions) -> list[Text]:
    """The texts ``text`` stands for, between them holding everything each of
    its macros may be. Raises :class:`Unreadable` where that cannot be told."""
    parts, taken_out, includes = _written_out(text, _Expander(known))
    widest = max((len(made) for made, _rows_after in parts), default=1)
    out: list = []
    for choice in range(widest):
        written: list = []
        at = 0
        chosen: list = []
        places: list = []
        for index, (made, rows) in enumerate(parts):
            if index in taken_out:
                places.append(at)
            put = made[min(choice, len(made) - 1)]
            if len(made) > 1:
                chosen.append((at, at + len(put)))
            written.append(put + rows)
            at += len(written[-1])
        blanked, pieces, switched = _conditions("".join(written))
        out.append(Text(blanked, pieces + switched, chosen, places, includes, switched))
    return out


def _without_checks(texts: list) -> tuple:
    """``(texts, whether any was one that only checks)``, such a text taken
    out: it drives nothing whatever a build defines."""
    out: list = []
    for text in texts:
        left = _compiled(text)
        checks = left is not None and all(only_checks(t) for t in left)
        out.append(" " if checks else text)
    return list(dict.fromkeys(out)), out != texts


def _written_out(text: str, expander: _Expander) -> tuple:
    """``([(texts, rows to add after)], {indexes of parts taken out},
    [included path])``."""
    found = tokens(text)
    parts: list = []
    taken_out: set = set()
    includes: list = []
    i = 0
    while i < len(found):
        token = found[i]
        if token.kind in ("line_comment", "comment"):
            parts.append(([_marked(token.text)], _rows(token.text)))
        elif token.kind in ("paste", "quote", "continued"):
            raise Unreadable("text joined, quoted or continued outside a macro's definition")
        elif token.kind != "macro" or _named(token) in _CONDITIONS:
            parts.append(([_plain(token)], ""))
        else:
            word = _named(token)
            if word in _REFUSED:
                raise Unreadable(f"the directive {word}, which {_REFUSED[word]}")
            if word == "define" or word in _WITHOUT_EFFECT or word == "include":
                end = _to_line_end(found, i + 1)
                rest = found[i + 1:end]
                _no_switch(rest)
                if word == "include":
                    paths = [t for t in rest if t.kind not in ("space", "comment", "line_comment")]
                    if len(paths) != 1 or paths[0].kind != "string":
                        raise Unreadable("a file included by something other than its quoted name, alone on its row")
                    includes.append(paths[0].text[1:-1])
                    taken_out.add(len(parts))
                parts.append(([" "], _rows("".join(t.text for t in rest))))
                i = end
                continue
            made, after = expander.use(found, i, 0)
            _no_switch(found[i:after])
            made, checked = _without_checks(made)
            if checked:
                taken_out.add(len(parts))
            parts.append((made, _rows("".join(t.text for t in found[i:after]))))
            i = after
            continue
        i += 1
    return parts, taken_out, includes


def _conditions(text: str) -> tuple:
    """``(text with its conditions blanked, [(start, end) of each branch],
    [(start, end) of what a comment leaves out for some tools])``."""
    out = list(text)
    pieces: list = []
    switched: list = []
    opened: list = []
    off: dict = {}
    found = tokens(text)
    i = 0
    while i < len(found):
        token = found[i]
        i += 1
        if token.kind != "macro":
            continue
        word = _named(token)
        end = token.end
        if word.startswith("__"):
            state, _, which = word[2:].partition("_")
            _switched(off, switched, which, state == "off", token.start, end)
            out[token.start:end] = " " * (end - token.start)
            continue
        if word in ("ifdef", "ifndef", "elsif"):
            _name, i = _tested(found, i)
            end = found[i - 1].end
        if word in ("elsif", "else", "endif"):
            if not opened:
                raise Unreadable(f"an {word} that closes no condition")
            pieces.append((opened.pop(), token.start))
        if word != "endif":
            opened.append(end)
        out[token.start:end] = [c if c == "\n" else " " for c in text[token.start:end]]
    if opened or off:
        raise Unreadable("a condition that does not end")
    return "".join(out), pieces, switched


_VHDL_TOKEN = re.compile(
    r"(?P<comment>--[^\n]*|/\*(?:[^*]|\*+[^*/])*\*+/)"
    r'|(?P<string>"(?:[^"\n]|"")*")|(?P<escaped>\\(?:[^\\\n]|\\\\)+\\)|(?P<name>[A-Za-z]\w*)'
    r"|(?P<number>[0-9][\w.]*)|(?P<space>\s+)|(?P<other>.)")
_VHDL_WORDS = frozenset(
    "abs access after alias and architecture array assert attribute begin block body buffer bus case component "
    "configuration constant disconnect downto else elsif end entity exit file for function generate generic group "
    "guarded if impure in inertial inout is label library linkage literal loop map mod nand new next nor not null of "
    "on open or others out package port postponed procedure process pure range record register reject rem report "
    "return rol ror select severity shared signal sla sll sra srl subtype then to transport type unaffected units "
    "until use variable wait when while with xnor xor".split())
# Words of the language in its newer versions alone, and names in the others.
_VHDL_NEWER = frozenset(
    "assume assume_guarantee context cover default fairness force parameter private property protected release "
    "restrict restrict_guarantee sequence strong view vmode vprop vunit".split())


def vhdl_tokens(text: str) -> list[Token]:
    """The tokens of a VHDL file. A quote after a name asks for one of its
    attributes or gives it a type, and starts no character: what follows a
    character may be a string or a comment, so which it is decides what the
    rest of the file says."""
    out: list = []
    before: Optional[Token] = None      # the last token that is neither a space nor a comment
    marks = False                       # whether a quote after a name stands before that
    at = 0
    while at < len(text):
        m = _VHDL_TOKEN.match(text, at)
        kind, word = m.lastgroup, m.group()
        if kind == "other":
            if word == "`":
                raise Unreadable("a tool directive decides which of its lines are compiled")
            if word in '"%\\' or text.startswith("/*", at):
                raise Unreadable(f"at line {line_of(text, at)} a string, a name or a comment that does not end")
            if word == "'":
                named = _named_before(before, marks)
                if named is None:
                    raise Unreadable(f"at line {line_of(text, at)} a quote that versions of the language read "
                                     f"differently")
                if named:
                    kind = "mark"
                elif text[at + 2:at + 3] == "'" and text[at + 1] != "\n":
                    kind, word = "character", text[at:at + 3]
                else:
                    raise Unreadable(f"at line {line_of(text, at)} a quote that starts nothing")
        token = Token(kind, word, at, at + len(word))
        out.append(token)
        at = token.end
        if kind not in ("space", "comment"):
            marks = before is not None and before.kind == "mark"
            before = token
    return out


def _named_before(token: Optional[Token], marks: bool) -> Optional[bool]:
    """Whether what stands before a quote is a name, or ``None`` where the
    version of the language decides."""
    if token is None:
        return False
    if token.kind == "name":
        word = token.text.lower()
        if marks or word == "all":
            return True
        return None if word in _VHDL_NEWER else word not in _VHDL_WORDS
    if token.kind in ("string", "character", "number", "mark"):
        return None
    return token.kind == "escaped" or token.text in (")", "]")


def read_vhdl(text: str) -> Text:
    """The text of a VHDL file with its comments blanked, and the pieces of it
    a comment leaves out for some tools."""
    out = list(text)
    pieces: list = []
    off: dict = {}
    for token in vhdl_tokens(text):
        if token.kind != "comment":
            continue
        found = switch(token.text)
        if found is not None:
            _switched(off, pieces, *found, token.start, token.end)
        out[token.start:token.end] = [c if c == "\n" else " " for c in token.text]
    if off:
        raise Unreadable("a condition that does not end")
    return Text("".join(out), pieces, [], [], [], list(pieces))


def names(text: str) -> Iterator[Token]:
    """The names written in ``text``, outside its strings and comments."""
    return (t for t in tokens(text) if t.kind in ("name", "escaped"))
