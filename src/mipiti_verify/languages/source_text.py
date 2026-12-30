"""Whether a source file reads the same here as to whatever compiles it.

A compiler does not start from the text a parser is given. It decodes the
file, and its language may end lines, join them, replace characters or skip
part of the file before the first token is read. Where that gives other code
than the text shows, a check of the text says nothing about what runs, so the
file is refused (:class:`Unreadable`) rather than read.

Two steps. :func:`decode` answers from the bytes: they are UTF-8, name no
other encoding, and hold nothing a compiler of the language rewrites into
other code. :func:`differs` answers from the parsed tree, for what can be told
only once strings and comments are known. ``formal/SourceText.tla`` states the
rule.

What a build command sets (a compiler told to read another encoding, a macro)
is outside the files and is not seen.
"""

from __future__ import annotations

import codecs
import re
import unicodedata
from bisect import bisect_right
from typing import Optional

from .definitions import walk


class Unreadable(ValueError):
    """Why the code a compiler reads cannot be told from the text."""


_C_FAMILY = frozenset({"c", "cpp"})


def line_of(text: str, at: int) -> int:
    return text.count("\n", 0, at) + 1


def _refuse(text: str, at: int, why: str) -> None:
    raise Unreadable(f"at line {line_of(text, at)} {why}")


# ---------------------------------------------------------------------------
# From the bytes
# ---------------------------------------------------------------------------

def decode(data: bytes, language: str) -> str:
    """The text of ``data``, a file of ``language``."""
    text = characters(data)
    examine(text, language)
    return text


def characters(data: bytes) -> str:
    """The characters of ``data``, each the one that was written."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as e:
        row = data.count(b"\n", 0, e.start) + 1
        raise Unreadable(f"at line {row} it is not UTF-8, so its characters cannot be told") from None
    lone = _LONE_RETURN.search(text)
    if lone is not None:
        _refuse(text, lone.start(), _RETURN)
    return text.removeprefix("\ufeff").replace("\r\n", "\n")


def examine(text: str, language: str) -> None:
    """Refuse ``text`` where a compiler of ``language`` rewrites it into other
    code before it reads it."""
    _line_ends(text)
    for pattern, languages, why in _REWRITTEN:
        if language in languages:
            found = pattern.search(text)
            if found is not None:
                _refuse(text, found.start(), why)
    if language == "java":
        _java_escapes(text)
    if language in ("python", "ruby"):
        _named_encoding(text)


# A form feed on a line of its own separates pages and is in no comment, no
# name and no string of one line.
_PAGE = re.compile(r"(?:^|\n)[ \t]*\f[ \t\f]*(?=\r?\n|$)")
_LONE_RETURN = re.compile(r"\r(?!\n)")
_RETURN = "a carriage return stands alone, which ends a line for some compilers and not for others"
_ODD = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u2028\u2029]|\r(?!\n)")


def _line_ends(text: str) -> None:
    """Refuse the characters some compilers end a line or a file at, or skip."""
    pages = [m.span() for m in _PAGE.finditer(text)] if "\f" in text else []
    for m in _ODD.finditer(text):
        if m.group() == "\f" and any(start <= m.start() < end for start, end in pages):
            continue
        what = _RETURN if m.group() == "\r" else (
            f"the character U+{ord(m.group()):04X} is one some compilers end a line or a file at, or leave out")
        _refuse(text, m.start(), what)


_REWRITTEN = (
    (re.compile(r"\?\?[=/'()!<>-]"), _C_FAMILY,
     "three characters stand for another one (a trigraph) in some versions of the language"),
    (re.compile(r"\\[ \t]+\r?\n"), _C_FAMILY,
     "a blank follows the backslash that ends the line, which compilers read differently"),
    (re.compile(r"[^\s]\\\r?\n[^\s]"), _C_FAMILY,
     "a backslash joins the line to the next with no blank between, which may join two halves of a name"),
    (re.compile(r"%:%:"), _C_FAMILY, "the characters %:%: join two halves of a name"),
    (re.compile(r"""(?<![\w"'])(?:u8|[uUL])?R\""""), frozenset({"c"}),
     "a raw string is one only in some versions of the language"),
    (re.compile(r"""\bpragma(?:[ \t]|\\\r?\n|/\*(?:[^*]|\*+[^*/])*\*+/)*(?:weak|redefine_extname"""
                r"""|comment\s*\(\s*linker)\b"""
                r"""|\b_Pragma\s*\(\s*(?:u8|[uUL])?R?"[^"\n]*\b(?:weak|redefine_extname|linker)\b"""
                r"""|\b__pragma\s*\(\s*(?:weak|redefine_extname|comment\s*\(\s*linker)\b"""), _C_FAMILY,
     "a directive gives a function another one's name"),
    (re.compile(r"//go:linkname\b"), frozenset({"go"}), "a comment gives a function another one's name"),
    (re.compile(r'"""'), frozenset({"verilog", "systemverilog"}),
     "three quotes start a string of many lines only in some versions of the language"),
)


# A Java compiler replaces each of these before it reads anything else. A
# backslash that another one escapes starts none.
_JAVA_ESCAPE = re.compile(r"(\\+)(u+)([0-9A-Fa-f]{4})?")


def _java_escapes(text: str) -> None:
    for m in _JAVA_ESCAPE.finditer(text):
        if len(m.group(1)) % 2 == 0:
            continue
        code = int(m.group(3), 16) if m.group(3) else 0
        if code < 128 and not (chr(code).isalnum() or code == 32):
            _refuse(text, m.start(), "a character is written by its number, which the compiler reads as code")


_ENCODING = re.compile(r"coding[:=][ \t]*([-\w.]+)")
_SAME_ASCII = frozenset({"iso8859-1", "iso8859-15", "cp1252"})


def _named_encoding(text: str) -> None:
    """Refuse a file whose first lines name an encoding other than the one it
    was read in."""
    for row in text.split("\n")[:3]:
        if not row.lstrip().startswith("#"):
            continue
        for name in _ENCODING.findall(row):
            try:
                known = codecs.lookup(name).name
            except (LookupError, ValueError):
                known = ""
            if known in ("utf-8", "ascii") or (known in _SAME_ASCII and text.isascii()):
                continue
            raise Unreadable(f"it names its own encoding, {name[:40]}, which it is not read in here")


# ---------------------------------------------------------------------------
# From the tree
# ---------------------------------------------------------------------------

# The innermost nodes that hold text rather than code. Any other node is code.
_TEXT = frozenset({
    "comment", "line_comment", "block_comment", "multiline_comment", "doc_comment", "html_comment",
    "string", "string_fragment", "string_content", "string_literal", "template_string", "regex", "regex_pattern",
    "jsx_text", "interpreted_string_literal", "interpreted_string_literal_content", "raw_string_literal",
    "raw_string_literal_content", "rune_literal", "char_literal", "character_literal", "character",
    "character_literal_content", "multiline_string_fragment", "raw_string_content", "string_literal_content",
    "verbatim_string_literal", "heredoc_content", "uninterpreted", "text", "line_str_text", "multi_line_str_text",
    "raw_str_part", "raw_str_end_part", "nowdoc_string", "bare_string", "regex_literal",
})
# Text with parts of its own: the parts are nodes, the letters between are not.
_HOLDS_TEXT = frozenset({"character_escape_seq", "diagnostic"})
_BEYOND_ASCII = re.compile(r"[^\x00-\x7f]+")


def differs(text: str, language: str, root) -> str:
    """Why the code a compiler reads in ``text`` may not be what ``root``, its
    tree, shows, or nothing."""
    try:
        _names(text, root, _skipped(text, root))
        if language in _C_FAMILY:
            _c(text, language, root)
        if language in _OPENS:
            _holes(language, root)
        check = {"csharp": _csharp, "go": _go, "php": _php, "ruby": _ruby, "rust": _rust, "swift": _swift}.get(language)
        if check is not None:
            check(text, root)
    except Unreadable as e:
        return str(e)
    return ""


def _at(root, text: str, start: int, end: int):
    """The innermost node that holds ``text[start:end]``."""
    first = len(text[:start].encode("utf-8"))
    return root.descendant_for_byte_range(first, first + len(text[start:end].encode("utf-8")))


# What a tree may leave out: marks, and the words the grammars name no node for.
_LEFT_OUT = re.compile(r"[^\w]*|constructor|[uUlL]+|__END__")
_BLOCK_COMMENT = re.compile(rb"/\*.*\*/", re.S)


def _skipped(text: str, root) -> list:
    """``(start, end)``, in bytes, of each comment the tree has no node for.
    Any other words it leaves out may be code nobody judged."""
    data = text.encode("utf-8")
    out: list = []
    for node in walk(root):
        if not node.child_count or node.type in _TEXT or node.type in _HOLDS_TEXT or (
                node.type == "interpolation_format_clause" and b"(" not in node.text):
            continue
        at = node.start_byte
        for start, end in [(c.start_byte, c.end_byte) for c in node.children] + [(node.end_byte, node.end_byte)]:
            before, at = at, max(at, end)
            left = data[before:start].strip()
            if not left or _LEFT_OUT.fullmatch(left.decode("utf-8", "replace")):
                continue
            if _BLOCK_COMMENT.fullmatch(left) and left.count(b"*/") == 1:
                out.append((before, start))
                continue
            row = data.count(b"\n", 0, start) + 1
            raise Unreadable(f"at line {row} the parser leaves out text that is no comment")
    return out


def _names(text: str, root, comments: list) -> None:
    """Outside strings and comments, a character beyond ASCII is part of a
    name, and every compiler takes the name as it is written."""
    for m in _BEYOND_ASCII.finditer(text):
        run = m.group()
        plain = all(("a" + c).isidentifier() for c in run)
        if plain and unicodedata.is_normalized("NFC", run) and not unicodedata.combining(run[0]):
            continue
        at = len(text[:m.start()].encode("utf-8"))
        if any(start <= at < end for start, end in comments):
            continue
        node = _at(root, text, m.start(), m.end())
        if node is None or node.type not in _TEXT:
            _refuse(text, m.start(), "a name or the space between two holds a character that compilers leave out "
                                     "or replace")


# Where a C compiler takes the name of a function from text.
_NAMED_BY_TEXT = re.compile(r"\b(?:asm|__asm|__asm__|alias|__alias__|weakref|__weakref__|ifunc|__ifunc__)\b")
_PIECES = re.compile(r'(?P<string>"(?:[^"\\]|\\.)*")|(?P<space>\s+|\\\r?\n)|(?P<name>[A-Za-z_]\w*)|(?P<other>.)', re.S)
_BY_CODE = re.compile(r"\\[0-7xuUN]")


def _c_tokens(number: str, raw: str):
    return re.compile(
        r"""(?P<line>//(?:[^\\\n]|\\\n|\\)*)|(?P<block>/\*.*?\*/)|(?P<open>/\*)"""
        + raw +
        r"""|(?P<text>(?:u8|[uUL])?(?:"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'))"""
        r"""|(?P<lone>["'](?:[^\\\n]|\\\n|\\)*)|(?P<end>\n)|(?P<blank>(?:[ \t\f]|\\\n)+)"""
        r"""|(?P<word>[A-Za-z_$\x80-\xff][\w$\x80-\xff]*)"""
        r"""|(?P<number>\.?[0-9](?:[eEpP][+-]|""" + number + r"""|\.)*)|(?P<hash>\#)|(?P<other>.)""", re.S | re.A)


_C_TOKENS = {
    "c": _c_tokens(r"\w", ""),
    "cpp": _c_tokens(r"'?\w", r"""|(?P<raw>(?:u8|[uUL])?R"(?P<mark>[^\s()\\"]{0,16})\(.*?\)(?P=mark)")"""),
}
_DIRECTIVE = re.compile(r"\#(?:[ \t]|\\\n)*(\w*)", re.A)
# The directives whose line is read as code is. The text of any other is read
# by some compilers as code and by others as it stands.
_READ_AS_CODE = frozenset({"", "define", "undef", "if", "ifdef", "ifndef", "elif", "elifdef", "elifndef", "else",
                           "endif"})
_INCLUDES = frozenset({"include", "include_next", "import", "embed"})
_HEADER = re.compile(r"[ \t]*<[^>\n]*>")
_WHOLE_LINE = re.compile(r"(?:[^\\\n]|\\\n|\\)*")
_C_TEXTS = frozenset({"string_literal", "raw_string_literal", "char_literal"})
_C_HOLDS_TEXT = _C_TEXTS | {"preproc_arg", "user_defined_literal", "concatenated_string"}
_TWO_WAYS = "where a comment or a string starts or ends can be read two ways"


def _c_text(text: str, language: str, root) -> None:
    """Read the comments and the strings a second time, by the language's own
    order: both readings must find the same ones."""
    held = text.encode("utf-8").decode("latin-1")
    comments, texts, lone, free, first, at = [], [], [], [], True, 0
    while at < len(held):
        m = _C_TOKENS[language].match(held, at)
        kind, start, at = m.lastgroup, at, m.end()
        if kind == "open":
            _refuse(held, start, _TWO_WAYS)
        if kind in ("line", "block"):
            comments.append((start, start + len(m.group().rstrip())))
        elif kind in ("text", "raw", "mark"):
            texts.append((start, at))
        elif kind == "lone":
            lone.append((start, at))
        elif kind == "hash" and first:
            directive = _DIRECTIVE.match(held, start)
            at = directive.end()
            if not directive.group(1) and held.startswith("/", at):
                _refuse(held, start, _TWO_WAYS)
            if directive.group(1) in _INCLUDES:
                header = _HEADER.match(held, at)
                at = header.end() if header is not None else at
            elif directive.group(1) not in _READ_AS_CODE:
                at = _WHOLE_LINE.match(held, at).end()
                free.append((start, at))
        first = kind in ("line", "block", "blank") and first or kind == "end"
    _agree(held, root, comments, texts, lone, free)
    if language == "c":
        _c_of_1990(held, comments)


def _agree(held: str, root, comments: list, texts: list, lone: list, free: list) -> None:
    ends = [end for _start, end in free]
    starts = [start for start, _end in free]

    def freely(start: int) -> Optional[int]:
        k = bisect_right(starts, start) - 1
        return ends[k] if k >= 0 and start < ends[k] else None

    read: set = set()
    named: set = set()
    for node in walk(root):
        if node.type == "comment" or node.type in _C_TEXTS:
            within = freely(node.start_byte)
            if within is not None:
                if node.end_byte > within:
                    _refuse(held, node.start_byte, _TWO_WAYS)
            elif node.type == "comment":
                read.add((node.start_byte, node.start_byte + len(node.text.decode("latin-1").rstrip())))
            else:
                named.add(node.start_byte)
    # The parser keeps some comments in the words of a macro, which are judged.
    apart = {one for one in read ^ set(comments)
             if one in read or not _within(root, *one, ("preproc_arg",))}
    apart |= {(start, start) for start in named - {start for start, _end in texts}}
    if apart:
        _refuse(held, min(apart)[0], _TWO_WAYS)
    for spans, holders in ((texts, _C_HOLDS_TEXT), (lone, ("preproc_arg",))):
        for start, end in spans:
            if not _within(root, start, end, holders):
                _refuse(held, start, _TWO_WAYS)


def _within(root, start: int, end: int, holders) -> bool:
    node = root.descendant_for_byte_range(start, end)
    while node is not None and node.type not in holders:
        node = node.parent
    return node is not None


def _c_of_1990(held: str, comments: list) -> None:
    """There ``//*`` is a sign and the start of a comment of many lines, which
    may end before the line does."""
    for start, end in comments:
        if held.startswith("//*", start):
            close = held.find("*/", start + 3)
            line = _WHOLE_LINE.match(held, close + 2) if close >= 0 else None
            if line is not None and re.search(r"\w", line.group()) and any(
                    s <= close < e and held.startswith("//", s) for s, e in comments):
                _refuse(held, close, _TWO_WAYS)


def _c(text: str, language: str, root) -> None:
    """Text that names a function is written whole and plainly, so that the
    name can be found in it."""
    _c_text(text, language, root)
    for node in walk(root):
        if node.type in ("gnu_asm_expression", "attribute_specifier", "attribute_declaration", "preproc_arg"):
            held = node.text.decode("utf-8")
            row = f"at line {node.start_point[0] + 1}"
            if not _NAMED_BY_TEXT.search(held):
                continue
            if "ifunc" in held:
                raise Unreadable(f"{row} which function a name stands for is chosen when the program is loaded")
            code = node.child_by_field_name("assembly_code") if node.type == "gnu_asm_expression" else None
            if (code is not None and code.type not in ("string_literal", "concatenated_string", "raw_string_literal")
                    ) or _in_pieces(held):
                raise Unreadable(f"{row} text that may name a function is put together from pieces")


def _in_pieces(held: str) -> bool:
    before = None
    for m in _PIECES.finditer(held):
        if m.lastgroup == "space":
            continue
        if m.lastgroup == "string" and _BY_CODE.search(m.group()):
            return True
        if before is not None:
            kinds = (before.lastgroup, m.lastgroup)
            if kinds in (("string", "name"), ("name", "string")):
                return True
            if kinds == ("string", "string"):
                left, right = (re.sub(r"\\.", " ", one.group()) for one in (before, m))
                if re.search(r'\w"$', left) and re.match(r'"\w', right):
                    return True
        before = m
    return False


_ENTRY_POINT = re.compile(r"\bEntryPoint\s*=\s*(?P<plain>\"\w+\"\s*[,)\]])?")
_CONDITION = re.compile(r"(?:^|\n)\s*#\s*(?:if|elif|else|endif)\b")


def _csharp(text: str, root) -> None:
    """Lines a condition leaves out are not read, so a comment or a string
    opened there is none. The name a method has in a library is written whole."""
    for node in walk(root):
        if node.type == "attribute" and any(
                m.group("plain") is None for m in _ENTRY_POINT.finditer(node.text.decode("utf-8"))):
            raise Unreadable(f"at line {node.start_point[0] + 1} the name a method has in a library is not written "
                             f"as one plain text")
        if node.type == "comment" and node.start_point[0] != node.end_point[0] and _HASHED.match(
                text.split("\n", node.start_point[0] + 1)[node.start_point[0]]):
            raise Unreadable(f"at line {node.start_point[0] + 1} {_TWO_WAYS}")
        if node.type == "interpolation" and b'""' in node.text and b"@" in node.parent.text[:3]:
            raise Unreadable(f"at line {node.start_point[0] + 1} two quotes in the code of such a text are one in some "
                             f"versions of the language")
    for m in _CONDITION.finditer(text):
        node = _at(root, text, m.end() - 1, m.end())
        while node is not None:
            if node.type in _TEXT or "string" in node.type:
                _refuse(text, m.end(), "a condition stands inside a comment or a string")
            node = node.parent


_HASHED = re.compile(r"\s*#")
# What stands for one brace, and a hole that only reads a name.
_NO_HOLE = re.compile(r"\{\{|\{\s*[\w.]+\s*(?:[,:][^{}()\"]*)?\}")
_LETTERS = frozenset({"string_content", "string_fragment", "heredoc_content", "line_str_text", "multi_line_str_text",
                      "raw_str_part", "raw_str_end_part"})
_RUBY_LITERAL = re.compile(rb":?'|%[qswi]\W")


def _holes(language: str, root) -> None:
    """The code in the holes of a text is in the tree. Where the letters of a
    text still show the mark that opens a hole, the parser missed one."""
    quoted = language == "ruby" and any(n.type == "heredoc_beginning" and b"'" in n.text for n in walk(root))
    for node in walk(root):
        letters = [c for c in node.children if c.type in _LETTERS]
        if not letters:
            continue
        opened = _OPENS[language](node, quoted)
        if opened is None:
            continue
        held, end = "", None
        for child in letters:
            held += ("" if child.start_byte == end else "\n") + child.text.decode("utf-8")
            end = child.end_byte
        if opened(held):
            raise Unreadable(f"at line {node.start_point[0] + 1} a text holds code the parser takes for letters")


def _csharp_opens(node, _quoted: bool):
    if node.type != "interpolated_string_expression":
        return None
    if any(c.type == "interpolation_quote" for c in node.children):
        mark = "{" * next((c.text.count(b"$") for c in node.children if c.type == "interpolation_start"), 1)
        return lambda held: mark in held
    return lambda held: "{" in _NO_HOLE.sub("", held)


def _kotlin_opens(node, _quoted: bool):
    if node.text.lstrip(b"$").startswith(b'"""'):
        return lambda held: "${" in held
    return lambda held: "${" in re.sub(r"\\.|\$\{[\w.]+\}", " ", held, flags=re.S)


def _script_opens(node, _quoted: bool):
    return (lambda held: "${" in held) if node.type == "template_string" else None


def _ruby_opens(node, quoted: bool):
    opener = node.parent if node.type in ("bare_string", "bare_symbol") else node
    if _RUBY_LITERAL.match(opener.text) or (node.type == "heredoc_body" and quoted):
        return None
    return lambda held: "#{" in held


def _php_opens(node, _quoted: bool):
    if node.type == "string":
        return None
    return lambda held: re.search(r"(?<!\\)\{\$|\$\{", held) is not None


def _swift_opens(node, _quoted: bool):
    marks = len(node.text) - len(node.text.lstrip(b"#"))
    return lambda held: "\\" + "#" * marks + "(" in held


_OPENS = {"csharp": _csharp_opens, "kotlin": _kotlin_opens, "javascript": _script_opens, "typescript": _script_opens,
          "tsx": _script_opens, "ruby": _ruby_opens, "php": _php_opens, "swift": _swift_opens}


def _swift(text: str, root) -> None:
    for node in walk(root):
        if node.type == "regex_literal" and node.text[:1] == b"/":
            raise Unreadable(f"at line {node.start_point[0] + 1} a pattern between two slashes is one only in some "
                             f"versions of the language; write it between #/ and /#")
        if node.type == "regex_literal":
            close = b"/" + b"#" * (len(node.text) - len(node.text.lstrip(b"#")))
            if node.text.find(close) != len(node.text) - len(close):
                raise Unreadable(f"at line {node.start_point[0] + 1} {_TWO_WAYS}")


_LINK_NAME = re.compile(r"\blink_name\s*=\s*(?P<plain>\"[\w.$]+\")?")


def _rust(text: str, root) -> None:
    for node in walk(root):
        if node.type == "attribute" and any(
                m.group("plain") is None for m in _LINK_NAME.finditer(node.text.decode("utf-8"))):
            raise Unreadable(f"at line {node.start_point[0] + 1} the name a function has in a library is not written "
                             f"as one plain text")


def _go(text: str, root) -> None:
    for node in walk(root):
        if node.type == "import_spec" and (path := node.child_by_field_name("path")) is not None:
            if path.text[1:-1] == b"C":
                raise Unreadable(f"at line {node.start_point[0] + 1} it imports C, whose code stands in a comment")


def _php(text: str, root) -> None:
    data = text.encode("utf-8")
    for node in walk(root):
        row = f"at line {node.start_point[0] + 1}"
        if node.type == "php_tag":
            after = data[node.end_byte:node.end_byte + 1]
            if node.text != b"<?=" and (node.text.lower() != b"<?php" or after.strip()):
                raise Unreadable(f"{row} code is opened by a mark only some settings of PHP read")
        elif node.type == "text" and b"<?" in node.text:
            raise Unreadable(f"{row} text holds a mark that opens code under some settings of PHP")
        elif node.type == "attribute_list" and any(
                n.type in _TEXT and n.start_point[0] != n.end_point[0] for n in walk(node)):
            raise Unreadable(f"{row} a text or a comment of many lines stands in an attribute, whose first line alone "
                             f"is a comment in some versions of the language")
        elif node.type == "declare_directive" and b"encoding" in node.text.lower():
            raise Unreadable(f"{row} it names its own encoding")


def _ruby(text: str, root) -> None:
    """``a <<B``, ``a /b/``, ``a %(b)`` and ``a ?b`` give a method some text,
    or are sums where the name before the space is a variable."""
    asked: list = []
    variables: set = set()
    for node in walk(root):
        if node.type == "identifier":
            parent = node.parent
            called = parent.child_by_field_name("method") if parent is not None and parent.type == "call" else None
            if called is None or called.id != node.id:
                variables.add(node.text)
        elif node.type == "regex":
            variables.update(name.encode("utf-8") for name in re.findall(r"\(\?<(\w+)>", node.text.decode("utf-8")))
        elif node.type == "argument_list" and node.parent is not None and node.parent.type == "call":
            call = node.parent
            method = call.child_by_field_name("method")
            if (node.text[:1] in (b"/", b"%", b"?") or node.text[:2] == b"<<") and method is not None and (
                    call.child_by_field_name("receiver") is None):
                asked.append(method)
    for method in asked:
        if method.text in variables or re.fullmatch(rb"it|_[1-9]", method.text):
            raise Unreadable(f"at line {method.start_point[0] + 1} what follows the name is text only where the name "
                             f"is no variable; write the argument in brackets")


__all__ = ["Unreadable", "characters", "decode", "differs", "examine", "line_of"]
