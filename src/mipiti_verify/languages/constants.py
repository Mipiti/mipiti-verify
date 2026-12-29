"""Which value a name read in one place can only be.

A name handed to a sink stands for the value written where it is declared, and
only where all of this holds:

* the file declares it once and does nothing to it but read it
  (:mod:`mipiti_verify.languages.uses`);
* the language lets nothing give it another value: a constant, or a local name
  that every statement before the use has gone through;
* nothing around the use may supply a name of its own that the file does not
  show: a class with a base, a type others extend, a block run on another
  value.

What cannot be shown is not a constant. The rule is ``formal/KeptNames.tla``.
Hardware descriptions, whose parameters are constants by construction, are
read by :func:`calls.constant_bindings`.
"""

from __future__ import annotations

import re
from typing import NamedTuple, Optional

from . import calls as C
from . import uses
from .definitions import walk

_SCRIPTS = frozenset({"javascript", "typescript", "tsx"})
_C = frozenset({"c", "cpp"})

#: What a declaration is written in, between its name and the place it stands.
_PARTS = frozenset({
    "export_statement", "lexical_declaration", "variable_declaration", "variable_declarator", "const_declaration",
    "var_declaration", "const_spec", "var_spec", "const_item", "static_item", "let_declaration", "const_element",
    "field_declaration", "property_declaration", "assignment", "assignment_expression", "short_var_declaration",
    "init_declarator", "declaration", "preproc_def", "local_variable_declaration", "local_declaration_statement",
    "expression_statement", "linkage_specification"})
_FILES = frozenset({"program", "source_file", "translation_unit", "compilation_unit"})
#: Statements run one after another.
_SEQUENCES = _FILES | frozenset({"statement_block", "block", "statement_list", "compound_statement", "body_statement",
                                 "statements", "then", "else", "block_body"})

_TYPES = {
    "java": frozenset({"class_declaration", "interface_declaration", "enum_declaration", "record_declaration",
                       "annotation_type_declaration"}),
    "csharp": frozenset({"class_declaration", "struct_declaration", "record_declaration", "interface_declaration",
                         "enum_declaration", "record_struct_declaration"}),
    "kotlin": frozenset({"class_declaration", "object_declaration", "companion_object", "object_literal", "class_body",
                         "enum_class_body", "lambda_literal", "annotated_lambda", "anonymous_function"}),
    "swift": frozenset({"class_declaration", "protocol_declaration", "class_body", "enum_class_body"}),
    "ruby": frozenset({"class", "module", "singleton_class"}),
    "c": frozenset({"struct_specifier", "union_specifier"}),
    "cpp": frozenset({"class_specifier", "struct_specifier", "union_specifier"}),
}
_BASES = frozenset({"superclass", "super_interfaces", "extends_interfaces", "base_list", "base_class_clause"})
#: Macros of Rust's own library, which declare nothing where they are written.
_PLAIN_MACROS = frozenset({
    "print", "println", "eprint", "eprintln", "format", "write", "writeln", "panic", "assert", "assert_eq",
    "assert_ne", "debug_assert", "debug_assert_eq", "debug_assert_ne", "vec", "matches", "todo", "unimplemented",
    "unreachable", "dbg", "concat", "stringify", "env", "include_str"})
_RUBY_TEXT = frozenset({"eval", "class_eval", "module_eval", "instance_eval", "binding"})
_RUBY_NAMES = frozenset({"const_set", "remove_const", "send", "__send__", "public_send"})
_PHP_NAMES = frozenset({"extract", "parse_str", "eval"})
#: The body of a macro that is one text, one character or one number.
_WHOLE_LITERAL = re.compile(r'"(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)+\'|-?(?:0[xX][0-9A-Fa-f]+|[0-9]+(?:\.[0-9]+)?)[uUlLfF]*')
_SWIFT_PLAIN = frozenset({"static", "class", "private", "fileprivate", "internal", "public", "package", "open",
                          "final"})


class Given(NamedTuple):
    """One statement that gives a name its value."""

    node: object    # the declarator or the assignment
    name: object
    value: object


def _modifiers(node) -> set:
    """The words before a declaration, and ``@`` where one is an annotation."""
    out: set = set()
    for c in node.children:
        if c.type in ("modifiers", "modifier", "storage_class_specifier", "type_qualifier", "property_modifier"):
            out |= set(C.text(c).split())
            if "annotation" in c.type or any("annotation" in m.type or m.type == "attribute" for m in walk(c)):
                out.add("@")
        elif not c.is_named:
            out.add(C.text(c).strip())
    return out


class Constants:
    """The names of one file that keep the value written for them."""

    def __init__(self, root, table: C.CallTable, language: str) -> None:
        self.root, self.table, self.language = root, table, language
        self.counts = C.binding_counts(root, table)
        self.elsewhere: set = set()     # names other files of the scope may change
        self._written: dict = {}
        self._given: dict = {}
        self._kept: dict = {}
        self.set_by_name: set = set()   # names the file changes by writing them as text
        self.dynamic = False            # the file binds names it does not show
        self._read()

    # -- the file, read once ------------------------------------------------
    def _read(self) -> None:
        t, language = self.table, self.language
        for n in walk(self.root):
            if n.type in t.identifiers and not any(c.is_named for c in n.children):
                self._written.setdefault(C.text(n).strip(), []).append(n)
            if n.type in t.declarations or n.type in t.constants or n.type in t.assignments:
                found = C.declaration_of(n, t)
                if found is None and n.type in ("assignment_expression", "short_var_declaration"):
                    pair = C.assignment_of(n, t)
                    found = (pair[0], pair[1][0]) if pair and len(pair[1]) == 1 else None
                    if found is not None and found[1].type == "expression_list":
                        kids = C.named_children(found[1])
                        found = (found[0], kids[0]) if len(kids) == 1 else None
                if found is not None:
                    self._given.setdefault(C.leaf_name(found[0], t), {})[
                        (found[0].start_byte, found[1].end_byte)] = Given(n, *found)
            self.dynamic = self.dynamic or self._hides(n)

    def _hides(self, n) -> bool:
        """Whether a place may bind a name it does not show."""
        if self.language in _SCRIPTS:
            return n.type == "with_statement" or n.type == "identifier" and C.text(n) == "eval"
        if self.language == "ruby":
            if n.type == "identifier" and C.text(n) == "binding":
                return True
            if n.type != "call":
                return False
            leaf = C.text(C.field(n, "method")) if C.field(n, "method") is not None else ""
            given = C.arguments_of(n, self.table)
            if leaf in _RUBY_TEXT:
                return leaf == "binding" or bool(given)
            if leaf in ("const_set", "remove_const") and given:
                self.set_by_name.add(C.text(given[0].node).strip(":\"'"))
            return leaf in _RUBY_NAMES and bool(given) and (
                given[0].node.type not in self.table.literals
                or C.text(given[0].node).strip(":\"'") in _RUBY_TEXT | _RUBY_NAMES)
        if self.language == "php":
            if n.type in ("dynamic_variable_name", "include_expression", "include_once_expression",
                          "require_expression", "require_once_expression"):
                return n.type == "dynamic_variable_name" or self._in_function(n)
            if n.type != "function_call_expression":
                return False
            leaf = C.leaf_name(C.callee_of(n, self.table), self.table).lower()
            if leaf == "define":        # whichever runs first gives the value
                given = C.arguments_of(n, self.table)
                shown = given and given[0].node.type in self.table.literals and not any(
                    c.type in self.table.substitutions for c in walk(given[0].node))
                self.set_by_name.add(C.text(given[0].node).strip("\"'").split("\\")[-1] if shown else "*")
            return leaf in _PHP_NAMES
        return False

    def _in_function(self, node) -> bool:
        kinds = C.function_types(self.language)
        while node is not None and node.type not in kinds:
            node = node.parent
        return node is not None

    def changed_for_others(self) -> set:
        """Names this file may give another value in the files beside it."""
        out: set = set(self.set_by_name)
        if self.language == "ruby":
            for name, places in self._given.items():
                for found in places.values():
                    if found.name.type == "scope_resolution":
                        out.add(name)
                    elif found.name.type == "constant":
                        out.add((self._named(self._scope(found.node)), name))
        return out

    def _named(self, scope) -> str:
        return C.leaf_name(C.field(scope, "name"), self.table) if scope is not None and scope.id != self.root.id \
            else ""

    # -- a name -------------------------------------------------------------
    def _keeps(self, name: str) -> Optional[Given]:
        """The one statement that gives ``name`` its value, where the file
        does nothing to the name after it but read it."""
        if name not in self._kept:
            places = self._given.get(name, {})
            found = next(iter(places.values())) if len(places) == 1 and self.counts.get(name, 0) == 1 else None
            if found is not None and not self._names_one(found, name):
                found = None
            if found is not None:
                for n in self._written.get(name, ()):
                    if found.name.start_byte <= n.start_byte < found.name.end_byte:
                        continue
                    if uses.use_of(n, self.table, self.language) != uses.READ:
                        found = None
                        break
            self._kept[name] = found
        return self._kept[name]

    def _names_one(self, found: Given, name: str) -> bool:
        """Whether a declaration names one thing, which is given the whole
        value, rather than taking the value apart."""
        if any(c.type in ("multi_variable_declaration", "mutable_specifier") for c in found.node.children):
            return False
        named = found.name
        while self.language in _C and named.type in ("pointer_declarator", "array_declarator"):
            named = C.field(named, "declarator")
        return C.text(named).strip().lstrip("$") == name

    def _scope(self, node):
        """The file or the type a declaration stands in, or ``None`` where it
        stands in neither (a function, a condition)."""
        inner = node
        while inner.type in _PARTS and inner.parent is not None:
            inner = inner.parent
            if inner.type == "declaration_list" and inner.parent.type == "linkage_specification":
                inner = inner.parent
        if inner.type in _FILES:
            return inner
        holder = inner.parent
        if holder is None or inner.type not in ("class_body", "declaration_list", "body_statement",
                                                "compound_statement"):
            return None
        if holder.type in _TYPES.get(self.language, ()) or holder.type == "namespace_definition":
            return holder
        return None

    def _supplies(self, node) -> bool:
        """Whether something around a use may supply a name the file does not
        show."""
        kind, language = node.type, self.language
        if language in _SCRIPTS:
            return kind in ("internal_module", "module")    # another file may add to it
        if language in ("java", "csharp"):
            if kind == "class_body":
                return node.parent.type not in _TYPES["java"]       # a class with no name, on some base
            return kind in _TYPES[language] and (
                any(c.type in _BASES for c in node.children) or "partial" in _modifiers(node))
        if language == "kotlin":
            before = node.prev_named_sibling if kind == "function_declaration" else None
            return kind in _TYPES["kotlin"] or any(c.type == "receiver_type" for c in node.children) \
                or before is not None and C.text(before).startswith("context") or "context(" in C.text(node)[:200]
        if language in ("swift", "ruby"):
            return kind in _TYPES[language]
        if language == "rust":
            if kind == "mod_item":
                return True
            return kind == "block" and any(self._brings(c) for c in C.named_children(node))
        if language in _C:
            if kind == "namespace_definition":
                return True
            if kind in _TYPES[language]:
                return any(c.type in _BASES for c in node.children)
            return kind == "function_definition" and self._member_of_unseen(node)
        if language == "php":
            return kind == "namespace_definition"
        return False

    def _brings(self, statement) -> bool:
        if statement.type == "expression_statement" and C.named_children(statement):
            statement = C.named_children(statement)[0]
        if statement.type == "macro_invocation":
            return C.leaf_name(C.callee_of(statement, self.table), self.table) not in _PLAIN_MACROS
        return statement.type == "use_declaration" and any(n.type == "use_wildcard" for n in walk(statement))

    def _member_of_unseen(self, function) -> bool:
        """Whether a function written outside its class belongs to one whose
        members this file does not show."""
        named = C.field(function, "declarator")
        while named is not None and named.type != "function_declarator":
            named = C.field(named, "declarator")
        named = C.field(named, "declarator") if named is not None else None
        if named is None or named.type != "qualified_identifier":
            return False
        inside = C.field(named, "scope")
        if C.field(named, "name") is None or C.field(named, "name").type == "qualified_identifier" or inside is None:
            return True
        held = [n for n in walk(self.root) if n.type in _TYPES["cpp"] and C.field(n, "body") is not None
                and C.leaf_name(C.field(n, "name"), self.table) == C.leaf_name(inside, self.table)]
        return len(held) != 1 or self._supplies(held[0])

    def _reaches(self, use, scope) -> bool:
        """Whether nothing between a use and the scope of a declaration may
        supply the name instead."""
        node = use.parent
        while node is not None and node.id != scope.id:
            own = node.type == "class_body" and node.parent.id == scope.id
            if not own and self._supplies(node):
                return False
            node = node.parent
        return node is not None

    # -- what cannot be given another value -----------------------------------
    def _fixed(self, found: Given, scope) -> bool:
        node, language = found.node, self.language
        statement = node
        while statement.parent is not None and statement.parent.type in _PARTS \
                and statement.parent.type != "export_statement":
            statement = statement.parent
        words = _modifiers(statement)
        if language in _SCRIPTS:
            return statement.type == "lexical_declaration" and "const" in words
        if language == "go":
            return node.type == "const_spec"
        if language == "rust":
            return node.type in ("const_item", "static_item") and not any(
                c.type == "mutable_specifier" for c in node.children)
        if language == "java":
            return statement.type == "field_declaration" and "final" in words
        if language == "csharp":
            return statement.type == "field_declaration" and (
                "const" in words or "readonly" in words and "partial" not in _modifiers(scope))
        if language == "kotlin":
            return "const" in words
        if language == "swift":
            pattern = next((c for c in statement.children if c.type == "value_binding_pattern"), None)
            return pattern is not None and C.text(pattern).split()[-1:] == ["let"] \
                and {w for w in words if w} <= _SWIFT_PLAIN | {"="}
        if language == "php":
            return node.type == "const_element" and scope.type in ("program", "namespace_definition") \
                and sum(n.type == "namespace_definition" for n in walk(self.root)) <= (
                    1 if scope.type == "program" else 1_000)
        if language == "ruby":
            return node.type == "assignment" and found.name.type == "constant"
        return language in _C and self._fixed_in_c(found, words)

    def _fixed_in_c(self, found: Given, words: set) -> bool:
        name = C.leaf_name(found.name, self.table)
        for n in walk(self.root):
            if n.type == "preproc_include" and n.start_byte > found.node.start_byte:
                return False        # it may define the name as something else
            if n.type == "preproc_call" and name in re.findall(r"\w+", C.text(n)):
                return False
        if found.node.type == "preproc_def":
            return True
        for n in self._written.get(name, ()):
            while n is not None and n.type not in ("argument_list", "function_definition", "declaration"):
                if n.type == "cast_expression":
                    return False
                n = n.parent
            call = n.parent if n is not None and n.type == "argument_list" else None
            if call is not None and "_cast" in C.text(C.field(call, "function")):
                return False
        if "constexpr" in words:
            return True
        declarator = found.name
        if declarator.type == "pointer_declarator":
            return "const" in words and "static" in words or any(
                c.type == "type_qualifier" and C.text(c) == "const" for c in declarator.children)
        return "const" in words and declarator.type in ("identifier", "array_declarator")

    def _same_side(self, found: Given, use, scope) -> bool:
        """In Swift a member of the type and a member of its values are read by
        the same word, each from its own side."""
        if self.language != "swift" or scope.type in _FILES:
            return True
        member = use
        while member.parent is not None and member.parent.type != "class_body":
            member = member.parent
        return member.type == "function_declaration" and bool({"static", "class"} & _modifiers(member)) \
            == bool({"static", "class"} & _modifiers(found.node))

    def _whole(self, value) -> bool:
        """Whether a written value is one nothing changes in place."""
        value = C._unwrap(value, self.table)
        if self.language != "ruby":
            return C.classify_value(value, self.table, C.nothing_known, {}).form == C.FORM_LITERAL
        if value.type in ("integer", "float", "true", "false", "nil", "simple_symbol"):
            return True
        if value.type == "call" and C.text(C.field(value, "method") or value) == "freeze" \
                and not C.arguments_of(value, self.table):
            value = C.field(value, "receiver")
        elif not self._frozen_file():
            return False
        return value is not None and value.type == "string" and not any(
            n.type in self.table.substitutions for n in walk(value))

    def _frozen_file(self) -> bool:
        for n in self.root.children:
            if n.type != "comment":
                return False
            if C.text(n).lstrip("#").replace("-*-", "").strip().lower().replace("-", "_") \
                    == "frozen_string_literal: true":
                return True
        return False

    def _defined(self, use, name: str) -> Optional[Given]:
        """The constant ``use`` reads, whatever its value."""
        found = self._keeps(name)
        if found is None or self.dynamic or (self.elsewhere | self.set_by_name) & {name, "*"}:
            return None
        if self.language == "php" and use.type != "name":
            return None                 # a variable of that name
        scope = self._scope(found.node)
        if scope is None or (self._named(scope), name) in self.elsewhere or not self._fixed(found, scope):
            return None
        return found if self._reaches(use, scope) and self._same_side(found, use, scope) else None

    def constant(self, use) -> Optional[C.Form]:
        """The form of a name that can only be a literal written in the file."""
        name = C.leaf_name(use, self.table)
        found = self._defined(use, name)
        if found is None:
            return None
        if found.node.type == "preproc_def":
            if not _WHOLE_LITERAL.fullmatch(C.text(found.value).strip()):
                return None
        elif not self._whole(found.value):
            return None
        return C.Form(C.FORM_NAMED_CONSTANT, f"'{name}' is bound once to a literal", "")

    # -- a value made here -------------------------------------------------------
    def construction(self, use, constructors: set, sinks: set) -> bool:
        """Whether a name can only be what one of ``constructors`` made."""
        name, t = C.leaf_name(use, self.table), self.table
        found = self._keeps(name)
        if found is None or self.dynamic:
            return False
        value = C._unwrap(found.value, t)
        if value.type not in t.calls and value.type not in t.constructors:
            return False
        callee = C.callee_of(value, t)
        if not {C.leaf_name(callee, t), C.called_path(value, callee, t)} & constructors:
            return False
        if self.language in _C | {"php"} and not all(self._only_given(n, found, sinks)
                                                     for n in self._written.get(name, ())):
            return False
        return self._gone_through(use, found) or \
            self.language not in _C and self._defined(use, name) is not None

    def _only_given(self, name, found: Given, sinks: set) -> bool:
        """Where a call may take a name rather than its value, whether this
        place only declares it, reads from it or hands it to a sink."""
        if found.name.start_byte <= name.start_byte < found.name.end_byte:
            return True
        node = name
        while node.parent is not None and node.parent.type in ("variable_name", "argument", "parenthesized_expression"):
            node = node.parent
        around = node.parent
        if around.type in self.table.argument_lists and around.parent.type in self.table.calls:
            return C.leaf_name(C.callee_of(around.parent, self.table), self.table) in sinks
        return around.type in self.table.calls and any(
            c.id == node.id for c in (C.field(around, "object"),) if c is not None)

    def _gone_through(self, use, found: Given) -> bool:
        """Whether a name of the function's own was given its value by a
        statement that always runs before ``use``."""
        declares = found.node.type in self.table.declarations or found.node.type == "short_var_declaration" \
            or self.language == "ruby" and found.node.type == "assignment" and found.name.type == "identifier" \
            or self.language == "php" and found.node.type == "assignment_expression"
        if not declares or not self._in_function(found.node):
            return False
        inner = found.node
        while inner.parent is not None and inner.type in _PARTS and inner.type not in _SEQUENCES:
            inner = inner.parent
        if inner.type not in _SEQUENCES or found.node.end_byte > use.start_byte:
            return False
        # Functions that see none of the names around them.
        own = C.function_types(self.language) | {"anonymous_function", "anonymous_function_creation_expression"} \
            if self.language in ("php", "ruby") else frozenset()
        node = use.parent
        while node is not None and node.id != inner.id:
            if self._supplies(node) or node.type in own:
                return False
            node = node.parent
        return node is not None
