"""How a file's text brings in names from elsewhere, for each tree-sitter
language ``library_trees`` reads.

An import either names what it takes (``Entry.name``), takes the module
itself (``name`` empty, ``bound`` its name here), or opens the whole of it
(``open``), so that the file does not show which of its names came from
there. An import a language's reader below does not recognise is an
``unread`` entry: the caller counts it as a violation where it names the
library, never as nothing.
"""

from __future__ import annotations

from typing import Iterator, NamedTuple

import re2

from ..languages import calls as C
from ..languages.definitions import node_text, walk

_PARTS = re2.compile(r"[A-Za-z_][A-Za-z0-9_-]*")


class Entry(NamedTuple):
    line: int
    path: tuple         # the parts of the path, as written
    name: str = ""      # the one name taken, "" for the module itself
    bound: str = ""     # what it is called here
    open: bool = False
    unread: bool = False


def parts_of(text: str) -> tuple:
    return tuple(_PARTS.findall(text))


def _text(node) -> str:
    return node_text(node).strip().strip("\"'`<>") if node is not None else ""


def _kids(node, *types) -> list:
    return [c for c in C.named_children(node) if c.type in types]


def _last_of(line: int, path: tuple, bound: str) -> Entry:
    """The last part of a path, taken under a name; a path of one part is the
    module itself."""
    return Entry(line, path[:-1], path[-1], bound) if len(path) > 1 else Entry(line, path, bound=bound)


def _js(node) -> Iterator[Entry]:
    line, source = C.line_of(node), C.field(node, "source")
    required = next(iter(_kids(node, "import_require_clause")), None)
    if required is not None:
        yield Entry(line, parts_of(_text(C.field(required, "source"))), bound=_text(C.named_children(required)[0]))
        return
    if source is None:
        return
    path = parts_of(_text(source))
    if node.type == "export_statement":
        yield Entry(line, path, unread=True)        # passed on to whoever imports this file
        return
    clause = next(iter(_kids(node, "import_clause")), None)
    if clause is None:
        yield Entry(line, path)
        return
    for one in C.named_children(clause):
        if one.type == "identifier":
            yield Entry(line, path, bound=_text(one))
        elif one.type == "namespace_import":
            yield Entry(line, path, bound=_text(C.named_children(one)[0]))
        elif one.type == "named_imports":
            for spec in C.named_children(one):
                name = _text(C.field(spec, "name"))
                yield Entry(line, path, "" if name == "default" else name, _text(C.field(spec, "alias")) or name)
        else:
            yield Entry(line, path, unread=True)


def _go(node) -> Iterator[Entry]:
    for spec in walk(node):
        if spec.type != "import_spec":
            continue
        path, named = parts_of(_text(C.field(spec, "path"))), C.field(spec, "name")
        alias = _text(named)
        # ``example.com/siglib/v2`` is package siglib.
        last = [p for p in path if not re2.fullmatch(r"v[0-9]+", p)] or list(path)
        yield Entry(C.line_of(spec), path, bound="" if alias in (".", "_") else alias or (last[-1] if last else ""),
                    open=alias == ".")


def _rust(node) -> Iterator[Entry]:
    line = C.line_of(node)
    public = any(c.type == "visibility_modifier" for c in node.children)

    def tree(one, path: tuple) -> Iterator[Entry]:
        if one.type in ("identifier", "crate", "super", "self"):
            name = _text(one)
            if name == "self":
                yield Entry(line, path, bound=path[-1] if path else "")
            else:
                yield Entry(line, path + (name,) if not path else path, name if path else "", name)
        elif one.type == "scoped_identifier":
            yield from tree(C.field(one, "name"), path + parts_of(_text(C.field(one, "path"))))
        elif one.type == "use_as_clause":
            for found in tree(C.field(one, "path"), path):
                yield found._replace(bound=_text(C.field(one, "alias")))
        elif one.type == "scoped_use_list":
            yield from tree(C.field(one, "list"), path + parts_of(_text(C.field(one, "path"))))
        elif one.type == "use_list":
            for child in C.named_children(one):
                yield from tree(child, path)
        elif one.type == "use_wildcard":
            yield Entry(line, path + parts_of(_text(one)), open=True)
        else:
            yield Entry(line, path + parts_of(_text(one)), unread=True)

    argument = C.field(node, "argument")
    for found in tree(argument, ()) if argument is not None else ():
        yield found._replace(unread=True) if public else found


def _java(node) -> Iterator[Entry]:
    path = parts_of(_text(C.named_children(node)[0]))
    if _kids(node, "asterisk"):
        yield Entry(C.line_of(node), path, open=True)
    else:
        yield Entry(C.line_of(node), path[:-1], path[-1], path[-1])


def _kotlin(node) -> Iterator[Entry]:
    path = parts_of(_text(C.named_children(node)[0]))
    alias = next(iter(_kids(node, "import_alias")), None)
    if _kids(node, "wildcard_import"):
        yield Entry(C.line_of(node), path, open=True)
    else:
        bound = _text(C.named_children(alias)[0]) if alias is not None else path[-1]
        yield Entry(C.line_of(node), path[:-1], path[-1], bound)


def _csharp(node) -> Iterator[Entry]:
    alias = C.field(node, "name")
    kids = [c for c in C.named_children(node) if alias is None or c.id != alias.id]
    path = parts_of(_text(kids[-1])) if kids else ()
    if alias is None:
        yield Entry(C.line_of(node), path, open=True)
    else:
        yield _last_of(C.line_of(node), path, _text(alias))


def _swift(node) -> Iterator[Entry]:
    yield Entry(C.line_of(node), parts_of(_text(C.named_children(node)[-1])), open=True)


def _php(node) -> Iterator[Entry]:
    prefix: tuple = ()
    for one in C.named_children(node):
        if one.type == "namespace_name":
            prefix = parts_of(_text(one))
    for clause in walk(node):
        if clause.type != "namespace_use_clause":
            continue
        alias = C.field(clause, "alias")
        named = next(c for c in C.named_children(clause) if alias is None or c.id != alias.id)
        path = prefix + parts_of(_text(named))
        yield _last_of(C.line_of(clause), path, _text(alias) or path[-1])


def _cpp(node) -> Iterator[Entry]:
    line = C.line_of(node)
    if node.type == "preproc_include":
        yield Entry(line, parts_of(_text(C.field(node, "path"))), open=True)
    elif node.type == "namespace_alias_definition":
        yield Entry(line, parts_of(_text(C.named_children(node)[-1])), bound=_text(C.field(node, "name")))
    else:
        path = parts_of(_text(C.named_children(node)[-1]))
        if any(c.type == "namespace" for c in node.children):
            yield Entry(line, path, open=True)
        else:
            yield Entry(line, path[:-1], path[-1], path[-1])


def _ruby(node) -> Iterator[Entry]:
    if _text(C.field(node, "method")) not in ("require", "require_relative", "load", "autoload") \
            or C.field(node, "receiver") is not None:
        return
    given = C.named_children(C.field(node, "arguments") or node)
    if given and given[-1].type == "string" and not any(n.type == "interpolation" for n in walk(given[-1])):
        yield Entry(C.line_of(node), parts_of(_text(given[-1])), open=True)
    # One of a computed name is ``library_trees``'s to report.


_READERS = {
    "javascript": (_js, ("import_statement", "export_statement")),
    "go": (_go, ("import_declaration",)),
    "rust": (_rust, ("use_declaration",)),
    "java": (_java, ("import_declaration",)),
    "kotlin": (_kotlin, ("import_header",)),
    "csharp": (_csharp, ("using_directive",)),
    "swift": (_swift, ("import_declaration",)),
    "php": (_php, ("namespace_use_declaration",)),
    "cpp": (_cpp, ("preproc_include", "using_declaration", "namespace_alias_definition")),
    "ruby": (_ruby, ("call",)),
}
_READERS["typescript"] = _READERS["tsx"] = _READERS["javascript"]


def imports_of(language: str, root) -> list:
    """Every import of a tree, in document order."""
    read, types = _READERS[language]
    return sorted(e for node in walk(root) if node.type in types for e in read(node))
