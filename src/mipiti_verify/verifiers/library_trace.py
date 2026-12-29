"""Which calls in a scope are calls of a named library's method.

``typed_boundary`` with a sink that names its ``library`` judges only the
calls made on what that library gave, so a method whose name is ordinary
(``verify``, ``load``) can be checked over a whole component. That is sound
only while the run knows every place such an object can be. This module
follows it: from each import of the library, through every name it is bound
to, in the file and in any file that takes the name from there. Wherever the
object goes that is not a name (an argument, a return, a container, an
attribute), the run counts a violation rather than lose sight of it, and so
does every way of reaching a name the source does not show (a computed
import, evaluated code), in any file of the scope.

``formal/LibraryTrace.tla`` states the rule and why it is enough.

Every file is parsed, one at a time, and only a short summary of it is kept
(``Summary``); the trees of the files that hold the object are kept, since
their calls are judged.

What stays outside the reading, stated in every report: code that is not
this repository's Python (compiled code, another package that uses the
library), a repository file that the scope does not import and that reaches
it only by a computed name, and the interpreter's own ways to walk frames and objects.
"""

from __future__ import annotations

import ast
import os
import warnings
from collections import OrderedDict
from dataclasses import dataclass, field
from pathlib import Path
from typing import NamedTuple, Optional

from ..languages.definitions import hash_of

# What a name or an expression holds.
LIBRARY = "library"    # the library's module
ACCESS = "access"      # an object that gives access: an instance, any attribute of one
TYPE = "type"          # a name declared to give access: a class, whose method may be called on it
METHOD = "method"      # the sink itself, not yet called
UNBOUND = "unbound"    # the sink read off such a name: its first argument may be the object
OTHER = "no_access"    # a library name declared to give no access
CARRIER = "carrier"    # a module that holds one of the above under a name

_METHODS = frozenset({METHOD, UNBOUND})
_HELD = frozenset({LIBRARY, ACCESS, TYPE}) | _METHODS


_UNLIKE = "one name holds different things of the library in different places"


def _alike(one: str, other: str) -> bool:
    """Whether what is taken from a name that may hold either is read the
    same way. A module's names are held to the declaration and an object's
    are not, and the sink itself is called where an object is not."""
    return one == other or ({one, other} <= {ACCESS, TYPE, OTHER}) or {one, other} == _METHODS


def _wider(one: str, other: str) -> str:
    """The kind of a name that may hold either."""
    if one == other:
        return one
    for kind in (UNBOUND, METHOD, TYPE):
        if kind in (one, other):
            return kind
    return ACCESS


# How many times the scope is read again for names a round found.
MAX_ROUNDS = 12

# Parts of the tracing ``formal/check_sound.py`` switches off, one at a time,
# to show each is needed; empty in every run.
FEATURE_REBINDINGS = "library_rebindings"
FEATURE_EXPORTS = "library_exports"
FEATURE_PLACES = "library_places"
FEATURE_COMPUTED = "library_computed"
FEATURE_HANDED = "library_handed"

# Names that import or run what the source does not show. ``compile``,
# ``eval`` and ``exec`` count as bare names only: ``re.compile`` is another
# function.
_IMPORTERS = frozenset({"import_module", "__import__"})
_EVALUATORS = frozenset({"eval", "exec", "compile"})
_LOADERS = frozenset({
    "spec_from_file_location", "spec_from_loader", "module_from_spec", "exec_module", "load_module",
    "run_module", "run_path", "SourceFileLoader", "SourcelessFileLoader", "ExtensionFileLoader",
    "resolve_name", "__globals__", "f_globals", "f_locals", "__builtins__"})
_NAMESPACES = frozenset({"globals", "locals", "vars"})


class LibrarySink(NamedTuple):
    """One declared sink that names its library."""

    key: str
    library: str
    callee: str
    access: frozenset
    no_access: frozenset


class Finding(NamedTuple):
    line: int
    name: str
    path: str
    note: str


class Imported(NamedTuple):
    """One imported path: ``from a.b import c`` is ``("a", "b", "c")``."""

    level: int
    parts: tuple
    is_from: bool


@dataclass(frozen=True)
class Summary:
    """What of a file decides whether its tree is needed."""

    content_hash: str
    imports: tuple = ()
    taken: frozenset = frozenset()       # names imported from, or read as an attribute of, anything
    names: frozenset = frozenset()       # every other name read
    star: bool = False
    computed: tuple = ()                 # Findings: names the source does not show
    unparsed: str = ""
    functions: frozenset = frozenset()   # names of the functions and classes defined


def _leaf(node) -> str:
    return node.id if isinstance(node, ast.Name) else node.attr if isinstance(node, ast.Attribute) else ""


def dotted(node) -> str:
    parts: list = []
    while isinstance(node, (ast.Attribute, ast.Call)):
        if isinstance(node, ast.Call):
            node = node.func
            continue
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return ".".join(reversed(parts))


def _literal_path(call: ast.Call) -> Optional[tuple]:
    """The path a call of an importer names in its text, else ``None``."""
    first = call.args[0] if call.args else next((k.value for k in call.keywords if k.arg == "name"), None)
    if isinstance(first, ast.Constant) and isinstance(first.value, str):
        return tuple(p for p in first.value.split(".") if p)
    return None


def _loaded(node) -> tuple:
    """``(the table of loaded modules, the key node)`` where ``node`` takes
    one module out of a ``modules`` table, else ``(None, None)``."""
    if isinstance(node, ast.Subscript):
        table, key = node.value, node.slice
    elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
            and node.func.attr in ("get", "pop") and node.args:
        table, key = node.func.value, node.args[0]
    else:
        return None, None
    return (table, key) if _is_table(table) else (None, None)


def _is_table(node) -> bool:
    """``sys.modules``, whatever ``sys`` was imported as."""
    return isinstance(node, ast.Attribute) and node.attr == "modules"


def _loaded_path(node) -> Optional[tuple]:
    """The path a lookup among the loaded modules names in its text: ``()``
    for the file's own module; ``None`` where it is not such a lookup or the
    name is computed (``__main__`` is whatever file was run)."""
    _table, key = _loaded(node)
    if isinstance(key, ast.Name) and key.id == "__name__":
        return ()
    if isinstance(key, ast.Constant) and isinstance(key.value, str) and key.value != "__main__":
        return tuple(p for p in key.value.split(".") if p) or None
    return None


def _computed(nodes: list) -> list:
    """Every way in a file to reach a name its text does not show."""
    out: list = []
    fine: set = set()       # the importers called, and the module tables read, by a name in the text
    builtins = {a.asname or a.name for n in nodes if isinstance(n, ast.Import)
                for a in n.names if a.name == "builtins"} | {"builtins"}
    read_from = {n.value for n in nodes if isinstance(n, ast.Attribute)}
    for node in nodes:
        if isinstance(node, ast.Call) and _leaf(node.func) in _IMPORTERS:
            fine.add(node.func)
            if _literal_path(node) is None:
                out.append(Finding(node.lineno, _leaf(node.func), dotted(node.func),
                                   "imports a module by a name computed when it runs"))
        elif isinstance(node, ast.Call) and _leaf(node.func) == "getattr" and len(node.args) > 1:
            name = node.args[1].value if isinstance(node.args[1], ast.Constant) else None
            if name in _IMPORTERS | _LOADERS | {"modules"} or (
                    _leaf(node.args[0]) in builtins | {"importlib", "sys"}
                    and (name is None or name in _EVALUATORS)):
                out.append(Finding(node.lineno, "getattr", dotted(node.func),
                                   "reaches a module by other than an import"))
        elif isinstance(node, ast.Compare) and len(node.ops) == 1 and isinstance(node.ops[0], (ast.In, ast.NotIn)):
            fine.add(node.comparators[0])       # whether a module is loaded, not the module
        elif isinstance(node, (ast.Subscript, ast.Call)):
            table, _key = _loaded(node)
            # Putting a module under a name, or dropping one, takes none out;
            # what is put is followed like any other value.
            if table is not None and (_loaded_path(node) is not None
                                      or isinstance(getattr(node, "ctx", None), (ast.Store, ast.Del))):
                fine.add(table)
    for node in nodes:
        leaf = _leaf(node)
        if node in fine:
            continue
        if leaf in _IMPORTERS:
            out.append(Finding(node.lineno, leaf, dotted(node), "an importing function is handed on"))
        elif leaf in _LOADERS or _is_table(node):
            out.append(Finding(node.lineno, leaf, dotted(node), "reaches a module by other than an import"))
        elif leaf in _EVALUATORS and (isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load)
                                      or _leaf(getattr(node, "value", None)) in builtins):
            out.append(Finding(node.lineno, leaf, dotted(node), "evaluates code the file does not show"))
        elif isinstance(node, ast.Name) and node.id in builtins and isinstance(node.ctx, ast.Load) \
                and node not in read_from:
            out.append(Finding(node.lineno, leaf, leaf, "every built-in function is handed on"))
        elif isinstance(node, ast.ImportFrom):
            for alias in node.names:
                name = alias.name
                if name in _LOADERS or (node.module == "sys" and name == "modules") or (
                        node.module == "builtins" and name in _EVALUATORS) or (
                        name in _IMPORTERS and alias.asname):
                    out.append(Finding(node.lineno, name, f"{node.module or ''}.{name}",
                                       "reaches a module by other than an import"))
    return sorted(set(out))


def _parse(content: str):
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")     # a file's own (an odd escape), not this run's
        return ast.parse(content)


def _summarise(content: str, content_hash: str) -> Summary:
    try:
        tree = _parse(content)
    except (SyntaxError, ValueError, RecursionError, MemoryError) as e:
        return Summary(content_hash, unparsed=type(e).__name__)
    imports: list = []
    taken: set = set()
    names: set = set()
    star = False
    nodes = list(ast.walk(tree))
    for node in nodes:
        if isinstance(node, ast.Import):
            imports += [Imported(0, tuple(a.name.split(".")), False) for a in node.names]
        elif isinstance(node, ast.ImportFrom):
            base = tuple(node.module.split(".")) if node.module else ()
            for a in node.names:
                star = star or a.name == "*"
                taken.add(a.name)
                imports.append(Imported(node.level, base + (a.name,), True))
        elif isinstance(node, ast.Attribute):
            taken.add(node.attr)
        elif isinstance(node, ast.Name):
            names.add(node.id)
        elif isinstance(node, (ast.Call, ast.Subscript)):
            path = _literal_path(node) if isinstance(node, ast.Call) and _leaf(node.func) in _IMPORTERS \
                else _loaded_path(node)
            if path:
                imports.append(Imported(0, path, False))
    return Summary(content_hash, tuple(dict.fromkeys(imports)), frozenset(taken), frozenset(names), star,
                   tuple(_computed(nodes)), functions=frozenset(
                       n.name for n in nodes if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))))


# Summaries of files read in this process, by content: a run evaluates one
# witness more than once, and several witnesses read one scope.
_SUMMARIES: "OrderedDict[str, Summary]" = OrderedDict()
_SUMMARIES_MAX = 20000


def summary_of(content: str) -> Summary:
    key = hash_of(content)
    found = _SUMMARIES.get(key)
    if found is None:
        found = _summarise(content, key)
        _SUMMARIES[key] = found
        while len(_SUMMARIES) > _SUMMARIES_MAX:
            _SUMMARIES.popitem(last=False)
    return found


def _components(rel: str) -> tuple:
    """A file's module path: ``a/b/c.py`` and ``a/b/c/__init__.py`` alike."""
    parts = os.path.splitext(rel)[0].split("/")
    return tuple(parts[:-1] if parts[-1] == "__init__" and len(parts) > 1 else parts)


def _runs(path: tuple) -> set:
    return {path[i:j] for i in range(len(path)) for j in range(i + 1, len(path) + 1)}


# ---------------------------------------------------------------------------
# One file
# ---------------------------------------------------------------------------

@dataclass
class FileTrace:
    """What one file does with the library's objects, for one sink."""

    held: dict = field(default_factory=dict)         # name -> kind
    exported: dict = field(default_factory=dict)     # those bound where another file can take them
    sites: list = field(default_factory=list)        # calls of the sink
    unbound: list = field(default_factory=list)      # those whose first argument may be the object
    related: list = field(default_factory=list)      # other calls on what the library gave
    escapes: list = field(default_factory=list)      # Findings
    imported_at: list = field(default_factory=list)  # lines the library is imported on


class _Reader:
    """Reads one tree for one sink, given what other files export."""

    def __init__(self, tree, parents: dict, sink: LibrarySink, exports: dict, carried: set,
                 carrier_paths: set, star: bool, features: frozenset, functions: frozenset = frozenset()) -> None:
        self.features = features
        self.functions = functions      # every function and class the scope defines, by name
        self.given: set = set()         # values handed to the library, as written
        self.tree, self.parents, self.sink = tree, parents, sink
        self.exports, self.carried, self.carrier_paths, self.star = exports, carried, carrier_paths, star
        self.out = FileTrace()
        self.kinds: dict = {}
        self.found: set = set()

    # -- names ------------------------------------------------------------
    def _level(self, node) -> str:
        """Where a statement binds: ``module``, ``class`` or ``function``."""
        parent = self.parents.get(node)
        while parent is not None:
            if isinstance(parent, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                return "function"
            if isinstance(parent, ast.ClassDef):
                return "class"
            parent = self.parents.get(parent)
        return "module"

    def _bind(self, name: str, kind: str, node) -> bool:
        held = self.out.held
        before = held.get(name)
        if before is not None and before != kind:
            if not _alike(before, kind):
                self._escape(node, name, name, _UNLIKE)
            kind = _wider(before, kind)
        held[name] = kind
        level = self._level(node)
        if level == "class" and kind in _HELD:
            self._escape(node, name, name, "bound in a class body, so any instance holds it")
        if level == "module" or name in self.globals:
            self.out.exported[name] = kind
        return before != kind

    def _escape(self, node, name: str, path: str, note: str) -> None:
        self.found.add(Finding(node.lineno, name, path, note))

    def _library_name(self, name: str, node, path: str) -> str:
        """What a name taken from the library's module holds."""
        sink = self.sink
        if name == sink.callee:
            return METHOD
        if name in sink.access:
            return TYPE
        if name in sink.no_access:
            return OTHER
        self._escape(node, name, path, f"a name of {sink.library} the declaration does not list")
        return ACCESS

    def _import(self, node) -> bool:
        library, grew = self.sink.library, False
        for alias in node.names:
            if isinstance(node, ast.Import):
                parts = tuple(alias.name.split("."))
                bound = alias.asname or parts[0]
                if library in parts:
                    self.out.imported_at.append(node.lineno)
                if library in parts and (alias.asname or parts[0] == library):
                    kind = LIBRARY
                elif (parts if alias.asname else parts[:1]) in self.carrier_paths:
                    kind = CARRIER
                else:
                    continue
                grew |= self._bind(bound, kind, node)
                continue
            parts = tuple(node.module.split(".")) if node.module else ()
            bound = alias.asname or alias.name
            if library in parts:
                self.out.imported_at.append(node.lineno)
                if alias.name == "*":
                    self._escape(node, "*", f"{node.module}.*", f"imports every name of {library}")
                    continue
                kind = self._library_name(alias.name, node, f"{node.module}.{alias.name}")
            elif alias.name == library:
                self.out.imported_at.append(node.lineno)
                kind = LIBRARY
            elif alias.name in self.exports:
                kind = self.exports[alias.name]
            elif parts + (alias.name,) in self.carrier_paths or alias.name in self.carried:
                kind = CARRIER
            else:
                continue
            grew |= self._bind(bound, kind, node)
        return grew

    # -- expressions --------------------------------------------------------
    def kind(self, node) -> Optional[str]:
        """What an expression holds. Memoised per pass over the file."""
        if node in self.kinds:
            return self.kinds[node]
        self.kinds[node] = found = self._kind(node)
        return found

    def _kind(self, node) -> Optional[str]:
        sink = self.sink
        if isinstance(node, ast.Name):
            if not isinstance(node.ctx, ast.Load):
                return None
            return self.out.held.get(node.id) or (self.exports.get(node.id) if self.star else None)
        if isinstance(node, ast.Await):
            return self.kind(node.value)
        loaded = _loaded_path(node)
        if loaded is not None:
            if sink.library in loaded:
                return LIBRARY
            own = not loaded and any(k in _HELD or k == CARRIER for k in self.out.exported.values())
            return CARRIER if own or loaded in self.carrier_paths else None
        if isinstance(node, ast.Call):
            inner = self.kind(node.func)
            if inner in (LIBRARY, ACCESS, TYPE):
                return ACCESS
            if inner == OTHER:
                return OTHER
            if _leaf(node.func) in _IMPORTERS:
                path = _literal_path(node) or ()
                if sink.library in path:
                    return LIBRARY
                return CARRIER if path in self.carrier_paths else None
            return None
        if not isinstance(node, ast.Attribute):
            return None
        base, name = self.kind(node.value), node.attr
        if base is None:
            return LIBRARY if name == sink.library else self.exports.get(name)
        if base in _METHODS:
            self._escape(node, name, dotted(node), "reads an attribute of the sink instead of calling it")
            return ACCESS
        if name.startswith("__") and name.endswith("__") and base != OTHER:
            self._escape(node, name, dotted(node), "reaches into the object by a special name")
            return ACCESS if base != CARRIER else None
        if base == LIBRARY:
            return self._library_name(name, node, dotted(node))
        if base in (ACCESS, TYPE):
            if name == sink.callee:
                return METHOD if base == ACCESS else UNBOUND
            # The name may also be a file's own, one that holds the library
            # or something of it.
            return LIBRARY if name == sink.library else self.exports.get(name, base)
        if base == OTHER:
            if name == sink.callee:
                self._escape(node, name, dotted(node),
                             "the sink is reached through a name declared to give no access")
            return OTHER
        # A module that holds one: its exported names, and modules below it.
        if name == sink.library:
            return LIBRARY
        if name in self.exports:
            return self.exports[name]
        return CARRIER if (name,) in self.carrier_paths or name in self.carried else None

    # -- what the library is given ---------------------------------------------
    def _hand(self, call) -> bool:
        """The library may call a function it is given with its own object,
        and may put the object in any other value. Whether a name was new."""
        grew = False
        for given in [*call.args, *(k.value for k in call.keywords)]:
            for node in ast.walk(given):
                if isinstance(node, ast.Lambda):
                    a = node.args
                    for arg in [*a.posonlyargs, *a.args, *a.kwonlyargs, a.vararg, a.kwarg]:
                        if arg is not None:
                            grew |= self._bind(arg.arg, ACCESS, arg)
                elif isinstance(node, (ast.Name, ast.Attribute)):
                    parent = self.parents.get(node)
                    if isinstance(parent, ast.Attribute) or (isinstance(parent, ast.Call) and parent.func is node):
                        continue
                    if _leaf(node) in self.functions:
                        self._escape(node, _leaf(node), dotted(node),
                                     f"a function is handed to {self.sink.library}, which may call it with its object")
                    elif dotted(node) not in self.given:
                        self.given.add(dotted(node))
                        grew = True
        return grew

    def _on_a_given_value(self, call) -> bool:
        """The sink's name called on a value the library was given, or on
        anything read out of one."""
        node = call.func
        if not isinstance(node, ast.Attribute) or node.attr != self.sink.callee:
            return False
        while isinstance(node, (ast.Attribute, ast.Subscript, ast.Call, ast.Await)):
            node = node.func if isinstance(node, ast.Call) else node.value
            if isinstance(node, (ast.Name, ast.Attribute)) and dotted(node) in self.given:
                return True
        return False

    # -- the pass -------------------------------------------------------------
    def read(self) -> FileTrace:
        self.globals = {n for node in ast.walk(self.tree) if isinstance(node, ast.Global) for n in node.names}
        nodes = list(ast.walk(self.tree))
        imports = [n for n in nodes if isinstance(n, (ast.Import, ast.ImportFrom))]
        rebindings = [n for n in nodes if isinstance(n, (ast.Assign, ast.AnnAssign, ast.withitem))
                      and FEATURE_REBINDINGS not in self.features]
        calls = [n for n in nodes if isinstance(n, ast.Call)]
        # Names first, to a fixed point: a rebinding may be written above
        # what it rebinds. Each round binds a new name or ends, and a name's
        # kind only ever widens, so the rounds are bounded by the names.
        grew = True
        while grew:
            grew = False
            self.kinds = {}
            for node in imports:
                grew |= self._import(node)
            for node in rebindings:
                value, targets = self._rebinding(node)
                kind = self.kind(value) if value is not None else None
                if kind is None or not targets:
                    continue
                for target in targets:
                    grew |= self._bind(target.id, kind, target)
            if FEATURE_HANDED not in self.features:
                for node in calls:
                    if self.kind(node.func) in _HELD:
                        grew |= self._hand(node)
        self.kinds = {}
        for node in nodes:
            if isinstance(node, (ast.Name, ast.Attribute, ast.Call, ast.Await, ast.Subscript)):
                kind = self.kind(node)
                if (kind in _HELD or kind == CARRIER) and FEATURE_PLACES not in self.features:
                    self._place(node, kind)
                if isinstance(node, ast.Call):
                    called = self.kind(node.func)
                    if called in _METHODS:
                        self.out.sites.append(node)
                        if called == UNBOUND:
                            self.out.unbound.append(node)
                    elif called is None and self._on_a_given_value(node):
                        self.out.sites.append(node)
                    elif called in _HELD and _leaf(node.func) not in self.sink.access:
                        self.out.related.append(node)
        if self.out.held:
            self._namespaces(nodes)
        self.out.escapes = sorted(self.found)
        self.out.imported_at = sorted(set(self.out.imported_at))
        return self.out

    @staticmethod
    def _rebinding(node) -> tuple:
        """``(value, [Name targets])`` where every target is a plain name."""
        if isinstance(node, ast.withitem):
            value, targets = node.context_expr, [node.optional_vars] if node.optional_vars else []
        elif isinstance(node, ast.AnnAssign):
            value, targets = node.value, [node.target]
        else:
            value, targets = node.value, node.targets
        return value, targets if all(isinstance(t, ast.Name) for t in targets) else []

    def _place(self, node, kind: str) -> None:
        """Whether an expression that holds the object stands where the run
        can follow it. Anywhere else, the object leaves the names."""
        parent = self.parents.get(node)
        if isinstance(parent, ast.Attribute) or isinstance(parent, ast.Await):
            return
        if isinstance(parent, ast.Call) and parent.func is node:
            return
        if isinstance(parent, (ast.Assign, ast.AnnAssign)) and parent.value is node and self._rebinding(parent)[1]:
            return
        if isinstance(parent, ast.withitem) and parent.context_expr is node and (
                parent.optional_vars is None or self._rebinding(parent)[1]):
            return
        if isinstance(parent, ast.Expr):
            return
        # Asked whether it is there at all, and nothing more.
        if isinstance(parent, (ast.If, ast.While, ast.Assert, ast.IfExp)) and parent.test is node:
            return
        if isinstance(parent, ast.UnaryOp) and isinstance(parent.op, ast.Not):
            return
        if isinstance(parent, ast.Compare) and parent.left is node and len(parent.ops) == 1 \
                and isinstance(parent.ops[0], (ast.Is, ast.IsNot)) \
                and isinstance(parent.comparators[0], ast.Constant):
            return
        method = f"{self.sink.library}'s {self.sink.callee}"
        what = {METHOD: method, UNBOUND: method, CARRIER: f"a module that holds {self.sink.library}"
                }.get(kind, f"what {self.sink.library} gave")
        self._escape(node, _leaf(node) or _leaf(getattr(node, "func", None)), dotted(node),
                     f"{what} leaves the names the run follows ({_position(parent, node)})")

    def _namespaces(self, nodes: list) -> None:
        for node in nodes:
            if isinstance(node, ast.Name) and node.id in _NAMESPACES and isinstance(node.ctx, ast.Load):
                parent = self.parents.get(node)
                if node.id == "vars" and isinstance(parent, ast.Call) and parent.func is node and parent.args:
                    continue    # another object's names; one that holds the library is an argument here
                self._escape(node, node.id, node.id, "hands on every name of a file that holds the library's object")


def _position(parent, node) -> str:
    if isinstance(parent, (ast.Call, ast.keyword, ast.Starred)):
        return "passed as an argument"
    if isinstance(parent, (ast.Return, ast.Yield, ast.YieldFrom)):
        return "returned"
    if isinstance(parent, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
        return "stored in something other than a name"
    if isinstance(parent, ast.ClassDef):
        return "a class is built on it"
    if isinstance(parent, (ast.List, ast.Tuple, ast.Set, ast.Dict)):
        return "put in a container"
    if isinstance(parent, ast.arg):
        return "an annotation"
    return f"in a {type(parent).__name__}"


# ---------------------------------------------------------------------------
# The scope, and the files outside it that it is joined to
# ---------------------------------------------------------------------------

class LibraryTrace:
    """Every place in a scope a set of library sinks is called from."""

    def __init__(self, root: Path, files: list, sinks: list, features: frozenset = frozenset()) -> None:
        self.root, self.sinks, self.features = root, sinks, features
        self.held_size = 0
        self.quoted: tuple = ()         # the files a refusal says something of
        self.contents = {rel: content for rel, _language, content in files}
        self.summaries = {rel: summary_of(content) for rel, content in self.contents.items()}
        self.functions = frozenset().union(*(s.functions for s in self.summaries.values()))
        self.trees: dict = {}
        self.traces: dict = {}         # (sink key, rel) -> FileTrace
        self.exports: dict = {s.key: {} for s in sinks}
        self.problem = next((f"unparsed: {rel} ({s.unparsed})" for rel, s in self.summaries.items()
                             if s.unparsed), "")
        self.joined: dict = {}          # rel -> Summary, files outside the scope
        self.needed: set = set()        # those of them the scope imports, itself or through others
        if not self.problem:
            self._join()
        if not self.problem:
            for sink in sinks:
                self._trace(sink)
        if not self.problem:
            self._outside()

    # -- files outside the scope ------------------------------------------------
    def _join(self) -> None:
        """The repository's other files joined to the scope by imports, either
        way, through any number of them."""
        from ..file_access import refusal, repository_files, repository_root
        from . import SCOPE_MAX_FILE_SIZE

        # The whole repository, wherever in it the run was started; every
        # path here is from where it was, so one above it starts with "..".
        top = repository_root(self.root)
        others: dict = {}
        for named in sorted(set(repository_files(top))):
            path = top / named
            rel = Path(os.path.relpath(path, self.root)).as_posix()
            if not named.endswith((".py", ".pyw")) or rel in self.contents:
                continue
            if refusal(top, named, SCOPE_MAX_FILE_SIZE):
                others[rel] = Summary("", unparsed="not readable")
                continue
            try:
                others[rel] = summary_of(path.read_text(encoding="utf-8", errors="replace"))
            except OSError:
                others[rel] = Summary("", unparsed="not readable")
        if not others:
            return
        every = {**self.summaries, **others}
        by_leaf: dict = {}
        for rel in every:
            path = _components(rel)
            by_leaf.setdefault(path[-1], []).append((path, rel))
        imported: dict = {rel: set() for rel in every}
        neighbours: dict = {rel: set() for rel in every}
        for rel, summary in every.items():
            for target in {t for i in summary.imports for t in _resolve(rel, i, by_leaf)}:
                if target != rel:
                    imported[rel].add(target)
                    neighbours[rel].add(target)
                    neighbours[target].add(rel)
        joined, self.needed = self._reached(neighbours), self._reached(imported) - set(self.contents)
        self.joined = {rel: others[rel] for rel in sorted(joined) if rel in others}

    def _reached(self, steps: dict) -> set:
        seen, waiting = set(self.contents), list(self.contents)
        while waiting:
            fresh = steps[waiting.pop()] - seen
            seen |= fresh
            waiting += fresh
        return seen

    def _outside(self) -> None:
        """Refuse where a joined file can hold the object: the run judges the
        scope's calls alone. A name computed when it runs refuses a file the
        scope runs; one that only calls into the scope (a test, a script) can
        load anything whether or not it imports from it, and every report
        says so."""
        for rel, summary in self.joined.items():
            why = ""
            if summary.unparsed:
                why = f"cannot be read ({summary.unparsed})"
            elif summary.computed and rel in self.needed:
                first = summary.computed[0]
                why = f"line {first.line} {first.note} ({first.path})"
            else:
                for sink in self.sinks:
                    if self._relevant(sink, summary, carriers=False):
                        why = f"uses {sink.library}, or a name in scope that holds it"
                        break
            if why:
                self.problem = (f"{rel} is outside the scope, is joined to it by imports, and {why}; "
                                f"add it to the scope")
                self.quoted = (rel,)
                return

    # -- tracing ----------------------------------------------------------------
    def tree(self, rel: str) -> Optional[tuple]:
        """``(tree, parents)`` of a scope's file, kept; ``None``, and the
        problem said, once the files kept are more than a run can hold."""
        from . import SCOPE_MAX_TOTAL_SIZE

        found = self.trees.get(rel)
        if found is None:
            self.held_size += len(self.contents[rel].encode("utf-8", "replace"))
            if self.held_size > SCOPE_MAX_TOTAL_SIZE:
                self.problem = (f"the files that hold what the library gave, or name a constructor or a wrapper, "
                                f"come to more than {SCOPE_MAX_TOTAL_SIZE} bytes; narrow the scope")
                return None
            tree = _parse(self.contents[rel])
            parents = {child: parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)}
            found = self.trees[rel] = (tree, parents)
        return found

    def _relevant(self, sink: LibrarySink, summary: Summary, *, carriers: bool = True,
                  paths: frozenset = frozenset(), carried: frozenset = frozenset()) -> bool:
        library, exports = sink.library, self.exports[sink.key]
        if library in summary.taken or any(library in i.parts for i in summary.imports):
            return True
        if not summary.taken.isdisjoint(exports) or (
                summary.star and not summary.names.isdisjoint(exports)):
            return True
        return carriers and any(
            i.parts in paths or (not i.is_from and i.parts[:1] in paths) or (i.is_from and i.parts[-1] in carried)
            for i in summary.imports)

    def _trace(self, sink: LibrarySink) -> None:
        paths: set = set()
        carried: set = set()
        unlike: dict = {}       # file -> names another file binds to something else of the library
        for _round in range(MAX_ROUNDS):
            exports = self.exports[sink.key]
            grown = dict(exports)
            exporting: set = set()
            now_carried: set = set()
            for rel, summary in self.summaries.items():
                if not self._relevant(sink, summary, paths=paths, carried=carried):
                    continue
                held = self.tree(rel)
                if held is None:
                    return
                trace = _Reader(*held, sink, exports, carried, paths, summary.star, self.features,
                                self.functions).read()
                self.traces[(sink.key, rel)] = trace
                for name, kind in trace.exported.items() if FEATURE_EXPORTS not in self.features else ():
                    if kind == CARRIER:
                        now_carried.add(name)
                    elif kind in _HELD:
                        exporting |= _runs(_components(rel))
                        before = grown.get(name)
                        if before is not None and before != kind:
                            if not _alike(before, kind):
                                unlike.setdefault(rel, set()).add(name)
                            kind = _wider(before, kind)
                        grown[name] = kind
            if grown == exports and exporting <= paths and now_carried <= carried:
                for rel, names in unlike.items():
                    # A name is followed by itself from file to file, so two
                    # files' own names are one name here.
                    self.traces[(sink.key, rel)].escapes += [Finding(1, n, n, _UNLIKE) for n in sorted(names)]
                return
            self.exports[sink.key] = grown
            paths |= exporting
            carried |= now_carried
        self.problem = (f"what {sink.library} gives is handed from file to file more than {MAX_ROUNDS} "
                        f"times, so the run did not find every place that holds it; narrow the scope")

    # -- what the engine reads ----------------------------------------------------
    def files_naming(self, names: set) -> set:
        """The scope's files that name any of ``names`` at all."""
        return {rel for rel, s in self.summaries.items()
                if not s.taken.isdisjoint(names) or not s.names.isdisjoint(names)}

    def files_holding(self) -> set:
        return {rel for (_key, rel), trace in self.traces.items()
                if trace.held or trace.sites or trace.escapes or trace.related}

    def findings(self) -> dict:
        """``{file: [Finding]}``: every place the run cannot follow."""
        out: dict = {}
        for (_key, rel), trace in self.traces.items():
            out.setdefault(rel, set()).update(trace.escapes)
        if FEATURE_COMPUTED not in self.features:
            for rel, summary in self.summaries.items():
                out.setdefault(rel, set()).update(summary.computed)
        return {rel: sorted(found) for rel, found in sorted(out.items()) if found}

    def importing(self, key: str) -> list:
        """Where the scope imports a sink's library."""
        return [f"{rel}:{line}" for (of, rel), trace in sorted(self.traces.items(), key=lambda kv: kv[0])
                if of == key for line in trace.imported_at]


def _resolve(rel: str, imported: Imported, by_leaf: dict) -> set:
    """The repository's files an import may name. An absolute path may start
    at any directory, so every file whose path ends with it is one."""
    parts = tuple(p for p in imported.parts if p != "*")
    if imported.level:
        here = tuple(rel.split("/")[:-1])
        up = imported.level - 1
        if up > len(here):
            return set()
        base = here[:len(here) - up] if up else here
        wanted = [base + parts, base + parts[:-1]] if parts else [base]
        exact = True
    else:
        # ``import a.b.c`` runs a, a.b and a.b.c.
        wanted = [parts[:n] for n in range(1, len(parts) + 1)]
        exact = False
    found: set = set()
    for path in wanted:
        if path:
            for candidate, target in by_leaf.get(path[-1], ()):
                if candidate == path or (not exact and candidate[-len(path):] == path):
                    found.add(target)
    return found
