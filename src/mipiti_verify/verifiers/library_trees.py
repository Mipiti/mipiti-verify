"""What one file does with a named library's objects, read off a tree-sitter
tree: ``library_trace``'s reader for every language but Python.

The rule is the one ``formal/LibraryTrace.tla`` states, and no type is
resolved to apply it. A name holds the object where its value does, or where
the type written for it is a name of the library. From each place such a name
stands, the reader climbs the tree for as long as the expression still holds
the object: through a member, a call's result, a wrapper that yields the same
object. It ends at a call of the sink, at another plain name (which then
holds the object too), or where the value is dropped.

Everything else is a violation. The table of a language only ever says where
the object may stand, so a construct the table leaves out is a false alarm
and never a call nobody looked at.
"""

from __future__ import annotations

from typing import Iterator, NamedTuple, Optional

import re2

from ..languages import calls as C
from ..languages.definitions import node_text
from .library_trace import (
    _METHODS,
    ACCESS,
    LIBRARY,
    METHOD,
    OTHER,
    TYPE,
    UNBOUND,
    FileTrace,
    Finding,
    LibrarySink,
    _alike,
    _UNLIKE,
    _wider,
)


class Bind(NamedTuple):
    """A node that gives a name a value or a type: the fields of each. A
    field named ``""`` is the last named child that is none of the others."""

    name: str
    type: str = ""
    value: str = ""


class Places(NamedTuple):
    """Where the object may stand in one language."""

    members: dict           # node type -> (object field, member field)
    same: frozenset         # nodes that yield the object they hold
    typed: frozenset        # nodes that wrap a type and add nothing to it
    binds: dict             # node type -> Bind
    dropped: frozenset      # nodes that take a value and do nothing with it
    nulls: frozenset        # literals the object may be compared with
    literals: dict          # node type -> field of the constructed type
    strings: frozenset      # nodes that hold a string's own text


def _places(members=None, same=(), typed=(), binds=None, dropped=("expression_statement",), nulls=(),
            literals=None, strings=()) -> Places:
    return Places(members or {}, frozenset(same), frozenset(typed), binds or {}, frozenset(dropped),
                  frozenset(nulls), literals or {}, frozenset(strings))


_JS = _places(
    members={"member_expression": ("object", "property"), "nested_type_identifier": ("module", "name"),
             "nested_identifier": ("object", "property")},
    same=("parenthesized_expression", "await_expression", "non_null_expression", "as_expression",
          "satisfies_expression"),
    typed=("type_annotation",),
    binds={"variable_declarator": Bind("name", "type", "value"),
           "assignment_expression": Bind("left", "", "right"),
           "public_field_definition": Bind("name", "type", "value"),
           "field_definition": Bind("property", "", "value"),
           "required_parameter": Bind("pattern", "type", "value"),
           "optional_parameter": Bind("pattern", "type", "value")},
    nulls=("null", "undefined"), strings=("string_fragment",))

PLACES: dict[str, Places] = {
    "javascript": _JS, "typescript": _JS, "tsx": _JS,
    "go": _places(
        members={"selector_expression": ("operand", "field"), "qualified_type": ("package", "name")},
        same=("parenthesized_expression", "unary_expression"),
        typed=("pointer_type", "parenthesized_type"),
        binds={"short_var_declaration": Bind("left", "", "right"), "assignment_statement": Bind("left", "", "right"),
               "var_spec": Bind("name", "type", "value"), "parameter_declaration": Bind("name", "type"),
               "field_declaration": Bind("name", "type")},
        dropped=("expression_statement", "go_statement", "defer_statement"), nulls=("nil",),
        literals={"composite_literal": "type"}, strings=("interpreted_string_literal_content",
                                                          "raw_string_literal_content")),
    "rust": _places(
        members={"field_expression": ("value", "field"), "scoped_identifier": ("path", "name"),
                 "scoped_type_identifier": ("path", "name")},
        same=("parenthesized_expression", "reference_expression", "try_expression", "await_expression",
              "unary_expression"),
        typed=("reference_type",),
        binds={"let_declaration": Bind("pattern", "type", "value"),
               "assignment_expression": Bind("left", "", "right"),
               "parameter": Bind("pattern", "type"), "field_declaration": Bind("name", "type"),
               "static_item": Bind("name", "type", "value"), "const_item": Bind("name", "type", "value")},
        literals={"struct_expression": "name"}, strings=("string_content",)),
    "java": _places(
        members={"field_access": ("object", "field"), "method_invocation": ("object", "name"),
                 "scoped_identifier": ("scope", "name"), "scoped_type_identifier": ("", "")},
        same=("parenthesized_expression", "cast_expression"),
        binds={"variable_declarator": Bind("name", "", "value"),
               "assignment_expression": Bind("left", "", "right"),
               "local_variable_declaration": Bind("declarator", "type"),
               "field_declaration": Bind("declarator", "type"),
               "formal_parameter": Bind("name", "type"), "resource": Bind("name", "type", "value")},
        nulls=("null_literal",), strings=("string_fragment",)),
    "csharp": _places(
        members={"member_access_expression": ("expression", "name"), "qualified_name": ("qualifier", "name"),
                 "conditional_access_expression": ("condition", "")},
        same=("parenthesized_expression", "cast_expression", "await_expression", "postfix_unary_expression",
              "as_expression"),
        typed=("nullable_type",),
        binds={"variable_declarator": Bind("name", "", "*"),
               "assignment_expression": Bind("left", "", "right"),
               "variable_declaration": Bind("variable_declarator", "type"),
               "parameter": Bind("name", "type"), "property_declaration": Bind("name", "type", "value")},
        dropped=("expression_statement", "using_statement"), nulls=("null_literal", "constant_pattern"),
        strings=("string_literal_content",)),
    "php": _places(
        members={"member_access_expression": ("object", "name"),
                 "nullsafe_member_access_expression": ("object", "name"),
                 "member_call_expression": ("object", "name"),
                 "nullsafe_member_call_expression": ("object", "name"),
                 "scoped_call_expression": ("scope", "name"),
                 "class_constant_access_expression": ("", ""), "qualified_name": ("prefix", "")},
        same=("parenthesized_expression", "clone_expression", "variable_name"),
        typed=("named_type", "optional_type", "namespace_name"),
        binds={"assignment_expression": Bind("left", "", "right"),
               "property_declaration": Bind("property_element", "type"),
               "property_element": Bind("name", "", "default_value"),
               "simple_parameter": Bind("name", "type"),
               "property_promotion_parameter": Bind("name", "type")},
        nulls=("null",), strings=("string_content",)),
    "ruby": _places(
        members={"call": ("receiver", "method"), "scope_resolution": ("scope", "name")},
        same=("parenthesized_statements",),
        binds={"assignment": Bind("left", "", "right"), "operator_assignment": Bind("left", "", "right")},
        nulls=("nil",), strings=("string_content",)),
    "kotlin": _places(
        members={"navigation_expression": ("", ""), "directly_assignable_expression": ("", "")},
        same=("parenthesized_expression", "postfix_expression", "as_expression"),
        typed=("user_type", "nullable_type"),
        binds={"property_declaration": Bind("variable_declaration", "", "*"),
               "variable_declaration": Bind("simple_identifier", "user_type"),
               "assignment": Bind("directly_assignable_expression", "", "*"),
               "parameter": Bind("simple_identifier", "user_type"),
               "class_parameter": Bind("simple_identifier", "user_type")},
        nulls=("null_literal",), strings=("string_content",)),
    "swift": _places(
        members={"navigation_expression": ("target", "")},
        same=("parenthesized_expression", "postfix_expression", "as_expression", "try_expression",
              "await_expression", "directly_assignable_expression"),
        typed=("user_type", "optional_type", "type_annotation"),
        binds={"property_declaration": Bind("name", "type_annotation", "value"),
               "assignment": Bind("target", "", "result"),
               "parameter": Bind("simple_identifier", "user_type")},
        nulls=("nil",), strings=("line_str_text", "multi_line_str_text")),
    "cpp": _places(
        members={"field_expression": ("argument", "field"), "qualified_identifier": ("scope", "name")},
        same=("parenthesized_expression", "pointer_expression", "cast_expression"),
        binds={"init_declarator": Bind("declarator", "", "value"),
               "assignment_expression": Bind("left", "", "right"),
               "declaration": Bind("declarator", "type"), "field_declaration": Bind("declarator", "type",
                                                                                      "default_value"),
               "parameter_declaration": Bind("declarator", "type")},
        nulls=("null",), strings=("string_content",)),
}

# Nodes that only wrap the name they give a value to.
_NAMING = frozenset({"property_element", "variable_declaration", "directly_assignable_expression", "pattern"})
# Members every object of a language has that hand it, or a method of it, to
# something the reader does not follow.
_BUILT_IN = {
    "javascript": frozenset({"constructor", "__proto__", "__defineGetter__", "__lookupGetter__"}),
    "java": frozenset({"getClass"}), "csharp": frozenset({"GetType"}),
    "kotlin": frozenset({"let", "run", "apply", "also", "takeIf", "takeUnless", "use", "runCatching", "javaClass"}),
    "ruby": frozenset({"send", "public_send", "__send__", "method", "public_method", "instance_eval",
                       "instance_exec", "tap", "then", "yield_self", "itself", "dup", "clone", "class",
                       "singleton_class", "define_singleton_method", "to_proc", "extend"}),
}
_BUILT_IN["typescript"] = _BUILT_IN["tsx"] = _BUILT_IN["javascript"]
# A member's name where the source computes it.
_COMPUTED_NAMES = frozenset({"variable_name", "encapsed_string", "string", "string_content", "binary_expression",
                             "member_access_expression", "dynamic_variable_name"})
# Text the grammar leaves unread.
_UNREAD = frozenset({"preproc_arg"})
_WORDS = re2.compile(r"[A-Za-z_][A-Za-z0-9_]*")
# Functions, where the grammar gives their parts no field names.
_FUNCTIONS = frozenset({"function_declaration", "lambda_literal", "init_declaration", "secondary_constructor",
                        "anonymous_function"})
# Statements listed with nothing around each: the last may be what the
# function or the block gives, and any other is dropped.
_LISTS = frozenset({"body_statement", "statements", "then", "else", "do", "begin", "block_body"})
_COMPARISONS = frozenset({"binary_expression", "is_pattern_expression", "equality_expression"})


def _named(node) -> list:
    return C.named_children(node)


def _leaf_text(node) -> str:
    return node_text(node).strip().lstrip("$@")


def leaves(node) -> Iterator:
    """Every named node with no named child, in document order."""
    waiting = [node]
    while waiting:
        one = waiting.pop()
        kids = _named(one)
        if not kids:
            if one.is_named:
                yield one
            continue
        waiting.extend(reversed(kids))


class TreeReader:
    """Reads one tree for one sink, given the names other files export."""

    def __init__(self, language: str, root, sink: LibrarySink, imported: dict, exports: dict) -> None:
        self.places = PLACES[language]
        self.built_in = _BUILT_IN.get(language, frozenset())
        self.table = C.table_for(language)
        self.root, self.sink = root, sink
        self.imported, self.exports = imported, exports     # name -> kind, bound by this file's imports
        self.out = FileTrace()
        self.found: set = set()
        self.sites: dict = {}
        self.unbound: dict = {}
        self.related: dict = {}

    # -- names ----------------------------------------------------------------
    def _escape(self, node, note: str) -> None:
        self.found.add(Finding(C.line_of(node), C.leaf_name(node, self.table) or _leaf_text(node)[:80],
                               C.path_name(node, self.table)[:200], note))

    def _bind(self, target, kind: str) -> None:
        """Give what ``target`` writes the object: a plain name, or a member
        by its name, which any file may read."""
        while self._member(target) is None and (
                target.type in self.places.same | self.places.typed | _NAMING or (
                    target.type.endswith("_declarator") and target.type not in (
                        "structured_binding_declarator", "function_declarator"))):
            inner = C.field(target, "name", "declarator", "bound_identifier") or next(iter(_named(target)), None)
            if inner is None:
                break
            target = inner
        member = self._member(target)
        if member is not None:
            name, exported = _leaf_text(member[1]), True
        elif not _named(target):
            name, exported = _leaf_text(target), not self._local(target)
        else:
            self._escape(target, f"what {self.sink.library} gave is stored in something other than a name")
            return
        if name in ("", "_"):
            return
        before = self.out.held.get(name)
        if before is not None and before != kind:
            if not _alike(before, kind):
                self._escape(target, _UNLIKE)
            kind = _wider(before, kind)
        self.out.held[name] = kind
        if exported:
            self.out.exported[name] = kind

    def _local(self, node) -> bool:
        """Whether a name written at ``node`` ends with a function's body."""
        parent = node.parent
        plain = "navigation_expression" in self.places.members      # Kotlin, Swift: a local is a property too
        while parent is not None:
            if parent.type in ("field_declaration", "public_field_definition", "field_definition", "class_body",
                               "property_promotion_parameter", "record_declaration") or (
                                   parent.type == "property_declaration" and not plain):
                return False
            if plain and parent.type in _FUNCTIONS:
                return True
            if parent.type == "required_parameter" and any(
                    c.type in ("accessibility_modifier", "override_modifier", "readonly") for c in parent.children):
                return False
            if C.field(parent, "body") is not None and C.field(parent, "parameters", "parameter") is not None:
                return True
            parent = parent.parent
        return False

    # -- the shape of a node ----------------------------------------------------
    def _member(self, node) -> Optional[tuple]:
        """``(object node, member's name node)`` where ``node`` reads one."""
        fields = self.places.members.get(node.type)
        if fields is None:
            return None
        of, name = (C.field(node, f) if f else None for f in fields)
        kids = _named(node)
        if of is None and fields[0]:
            return None         # a call or a member of the file's own
        of = of if of is not None else kids[0]
        if name is None:
            name = kids[-1]
            while _named(name):     # C#'s ``?.``: the member is a node below
                name = _named(name)[0]
        return (of, name) if of.id != name.id else None

    def _is_call(self, node) -> bool:
        return node.type in self.table.calls or node.type in self.table.constructors

    # -- climbing -----------------------------------------------------------------
    def _taken(self, kind: str, name: str, node) -> str:
        """What a member read off something that holds ``kind`` holds."""
        sink = self.sink
        if kind == LIBRARY:
            if name == sink.callee:
                return METHOD
            if name in sink.access:
                return TYPE
            if name in sink.no_access:
                return OTHER
            self._escape(node, f"a name of {sink.library} the declaration does not list")
            return ACCESS
        if kind in _METHODS:
            self._escape(node, "reads a member of the sink instead of calling it")
            return OTHER
        if name == sink.callee:
            return METHOD if kind == ACCESS else UNBOUND
        return ACCESS

    def _climb(self, node, kind: str) -> None:
        places = self.places
        while node.parent is not None:
            parent = node.parent
            if kind == OTHER:
                member = self._member(parent)
                if member is not None and member[0].id == node.id and _leaf_text(member[1]) == self.sink.callee:
                    self._escape(parent, "the sink is reached through a name declared to give no access")
                return
            member = self._member(parent)
            if member is not None and member[0].id == node.id:
                if member[1].type in _COMPUTED_NAMES:
                    self._escape(parent, f"a member of what {self.sink.library} gave is named when the program runs")
                    return
                if _leaf_text(member[1]) in self.built_in and kind != LIBRARY:
                    self._escape(parent, f"{self._what(kind)} is handed on by {_leaf_text(member[1])}")
                    return
                kind = self._taken(kind, _leaf_text(member[1]), parent)
                if self._is_call(parent):
                    if kind in _METHODS:
                        self._site(parent, kind)
                        return
                    self.related[parent.id] = parent
                    kind = OTHER if kind == OTHER else ACCESS
            elif self._is_call(parent) and self._callee_is(parent, node):
                if kind in _METHODS:
                    self._site(parent, kind)
                    return
                if kind != TYPE:
                    self.related[parent.id] = parent
                kind = ACCESS
            elif parent.type in places.literals and self._is_field(parent, places.literals[parent.type], node):
                kind = ACCESS
            elif parent.type in places.same or (
                    parent.type == "expression_list" and self._sole_value(parent)):
                kind = ACCESS if kind == TYPE and parent.type in ("cast_expression", "as_expression") else kind
            elif parent.type in places.typed and kind in (TYPE, LIBRARY):
                pass
            elif self._bound(parent, node, kind):
                return
            elif self._dropped(parent, node) or self._only_asked(parent, node):
                return
            else:
                self._escape(node, f"{self._what(kind)} leaves the names the run follows (in a {parent.type})")
                return
            node = parent

    def _what(self, kind: str) -> str:
        sink = self.sink
        return f"{sink.library}'s {sink.callee}" if kind in _METHODS else f"what {sink.library} gave"

    def _callee_is(self, call, node) -> bool:
        callee = C.callee_of(call, self.table)
        return callee is not None and callee.id == node.id

    @staticmethod
    def _part(parent, name: str):
        """The child in the field ``name``, or the first of that type."""
        return C.field(parent, name) or next((c for c in parent.children if c.type == name), None)

    def _is_field(self, parent, name: str, node) -> bool:
        found = self._part(parent, name)
        return found is not None and found.id == node.id

    def _dropped(self, parent, node) -> bool:
        """Whether ``parent`` takes the value and does nothing with it."""
        if parent.type in self.places.dropped or parent.type in ("program", "source_file"):
            return True
        return parent.type in _LISTS and _named(parent)[-1].id != node.id

    def _sole_value(self, listed) -> bool:
        """An expression list that is the right side of a binding of one."""
        return len(_named(listed)) == 1 and listed.parent is not None and listed.parent.type in self.places.binds

    def _site(self, call, kind: str) -> None:
        self.sites[call.id] = call
        if kind == UNBOUND:
            self.unbound[call.id] = call

    def _bound(self, parent, node, kind: str) -> bool:
        """Whether ``parent`` gives a name the object ``node`` holds, and if
        so the name is bound."""
        bind = self.places.binds.get(parent.type)
        if bind is None:
            return False
        if bind.type and self._is_field(parent, bind.type, node):
            if kind != TYPE:
                return False
            names = [c for i, c in enumerate(parent.children)
                     if parent.field_name_for_child(i) == bind.name or c.type == bind.name]
            for name in names:
                self._bind(name, ACCESS)
            return bool(names)
        target = self._part(parent, bind.name)
        if target is not None and target.id == node.id:
            return True         # written over, not read
        value = C.field(parent, bind.value) if bind.value and bind.value != "*" else None
        if bind.value == "*":
            value = _named(parent)[-1]
        if value is None or value.id != node.id or target is None:
            return False
        if target.type == "expression_list":
            for one in _named(target):
                self._bind(one, kind)
        else:
            self._bind(target, kind)
        return True

    def _only_asked(self, parent, node) -> bool:
        """Compared with nothing: asked whether it is there, and no more."""
        if parent.type not in _COMPARISONS:
            return False
        kids = _named(parent)
        operators = {node_text(c) for c in parent.children if not c.is_named}
        return len(kids) == 2 and operators <= {"==", "!=", "===", "!==", "is"} and any(
            k.id != node.id and k.type in self.places.nulls for k in kids)

    # -- the pass -------------------------------------------------------------------
    def _declares(self, leaf) -> bool:
        """Whether a name is written there to be bound or labelled, not read."""
        node, parent = leaf, leaf.parent
        while parent is not None and (parent.type.endswith("_declarator") or parent.type in (
                "variable_name", "expression_list", "pattern")):
            bind = self.places.binds.get(parent.type)
            if bind is not None:
                break
            node, parent = parent, parent.parent
        if parent is None:
            return False
        bind = self.places.binds.get(parent.type)
        if bind is not None and self._is_field(parent, bind.name, node):
            return self._member(node) is None
        if parent.type in ("pair", "keyed_element", "labeled_statement"):
            return self._is_field(parent, "key", node) or parent.type == "labeled_statement"
        return C.field(parent, "body") is not None and self._is_field(parent, "name", node)

    def _start(self, leaf) -> None:
        name = _leaf_text(leaf)
        held, sink = self.out.held, self.sink
        if C.is_import_context(leaf, self.table):
            return
        if leaf.type in self.places.strings:
            if sink.library in name.replace("\\", "/").replace(".", "/").replace("@", "/").split("/"):
                self._escape(leaf, f"names {sink.library} in a string the run does not follow")
            return
        if leaf.type in _UNREAD:
            if not {sink.library, sink.callee, *held, *self.exports}.isdisjoint(_WORDS.findall(name)):
                self._escape(leaf, f"a macro's body names something of {sink.library}")
            return
        parent = leaf.parent
        while parent is not None and parent.type in ("navigation_suffix", "member_binding_expression"):
            parent = parent.parent
        member = self._member(parent) if parent is not None else None
        if member is not None and member[1].id == leaf.id:
            # The object half is climbed from where its own name stands.
            if name == sink.library:
                self._climb(parent, LIBRARY)
            elif name in self.exports or name in self.out.exported:
                # Called, it may be what reads the member (a record's own).
                self._climb(parent, self.exports.get(name) or self.out.exported[name])
            return
        if self._declares(leaf):
            return
        if name in held:
            self._climb(leaf, held[name])
        elif name == sink.library:
            self._climb(leaf, LIBRARY)
        elif name in self.exports:
            self._climb(leaf, self.exports[name])

    def read(self) -> FileTrace:
        self.out.held.update(self.imported)
        every = list(leaves(self.root))
        # A name only ever comes to hold more, so the passes are bounded by
        # the file's names.
        while True:
            before = dict(self.out.held), dict(self.out.exported)
            self.found, self.sites, self.unbound, self.related = set(), {}, {}, {}
            for leaf in every:
                self._start(leaf)
            if (self.out.held, self.out.exported) == before:
                break
        self.out.sites = list(self.sites.values())
        self.out.unbound = list(self.unbound.values())
        self.out.related = list(self.related.values())
        self.out.escapes = sorted(self.found)
        return self.out
