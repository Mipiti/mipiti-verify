"""Whether a name keeps the value it was given, in one file.

A function that is read, the check it makes and a constant handed to a sink
are each known by a name. What is read of them is worth nothing where the file
may give that name another value. So every place a file writes the name is
looked at, and each must be one of the uses listed here: read, called, handed
over, or the place that declares it. A use that is not listed counts as one
that changes the name: nothing here lists the ways to change one.

The rule is ``formal/KeptNames.tla``. Python is read by its own ``ast``, every
other language by its tree-sitter grammar.
"""

from __future__ import annotations

import ast
import re
from typing import Iterator, NamedTuple

from .definitions import _TS_GRAMMARS, node_text, walk

READ, DECLARED, STORED, UNKNOWN = "read", "declared", "stored", "unknown"

CHANGED = "may be given another value here"


class Names(NamedTuple):
    """The names to keep, by how each may be given another value."""

    bare: frozenset     # names of the file's own: a function, a class, an import
    members: frozenset  # names read from a value: a method, a field

    @property
    def all(self) -> frozenset:
        return self.bare | self.members


def _field(parent, child) -> str:
    for i, c in enumerate(parent.children):
        if c.id == child.id:
            return parent.field_name_for_child(i) or ""
    return ""


def _kids(node) -> list:
    return [c for c in node.children if c.is_named and "comment" not in c.type]


# -- what a place around a name does with it ---------------------------------

#: What is read from a value, or a value with something read from it.
_MEMBERS = frozenset({
    "member_expression", "selector_expression", "field_access", "field_expression", "member_access_expression",
    "nullsafe_member_access_expression", "navigation_expression", "scoped_identifier", "scoped_type_identifier",
    "qualified_identifier", "scope_resolution", "class_constant_access_expression",
    "scoped_property_access_expression", "qualified_name", "qualified_type", "nested_type_identifier",
    "member_binding_expression", "conditional_access_expression", "method_reference", "nested_identifier"})
_INDEXES = frozenset({"subscript_expression", "index_expression", "array_access", "element_access_expression",
                      "element_reference", "indexing_expression"})
#: Around one value or one target, which it is.
_AROUND = frozenset({
    "parenthesized_expression", "as_expression", "satisfies_expression", "non_null_expression", "expression_list",
    "parenthesized_statements", "postfix_expression", "variable_name", "directly_assignable_expression",
    "navigation_suffix", "callable_reference", "generic_function", "generic_name", "expression"})
_PATTERNS = frozenset({
    "array_pattern", "object_pattern", "pair_pattern", "rest_pattern", "assignment_pattern", "splat_parameter",
    "object_assignment_pattern", "tuple_pattern", "list_literal", "left_assignment_list", "mut_pattern",
    "destructured_left_assignment", "rest_assignment", "tuple_struct_pattern", "struct_pattern", "field_pattern",
    "multi_variable_declaration", "variable_declaration", "pattern", "ref_pattern", "slice_pattern",
    "reference_pattern", "match_pattern", "or_pattern", "tuple_expression", "array_creation_expression",
    "array_element_initializer", "by_ref"})
_LISTED = frozenset({"tuple_expression", "array_creation_expression", "array_element_initializer"})
_STORES = frozenset({
    "assignment_expression", "augmented_assignment_expression", "assignment_statement", "assignment",
    "operator_assignment", "compound_assignment_expr", "reference_assignment_expression"})
_DECLARES = frozenset({
    "variable_declarator", "var_spec", "const_spec", "let_declaration", "property_declaration", "const_item",
    "static_item", "short_var_declaration", "init_declarator", "const_element", "public_field_definition",
    "field_definition", "field_declaration", "property_element", "let_condition", "enum_variant", "enum_entry",
    "enum_constant", "enum_member_declaration", "property_signature", "type_parameter", "type_spec", "type_alias",
    "type_alias_declaration", "resource", "preproc_def", "array_declarator", "pointer_declarator", "declaration",
    "reference_declarator", "static_variable_declaration", "event_field_declaration", "labeled_statement"})
_CAUGHT = frozenset({"catch_clause", "catch_block", "catch_formal_parameter", "catch_declaration",
                     "exception_variable", "match_arm", "closure_parameters", "lambda_parameters",
                     "lambda_parameter", "implicit_parameter", "inferred_parameters", "class_parameter"})
_LOOPS = frozenset({"for_in_statement", "for_statement", "enhanced_for_statement", "foreach_statement", "for",
                    "for_expression", "range_clause", "for_range_loop"})
_IMPORTS = frozenset({
    "import_specifier", "namespace_import", "import_clause", "import_spec", "import_declaration", "import_header",
    "import_statement", "use_declaration", "use_as_clause", "use_list", "scoped_use_list", "using_directive",
    "namespace_use_clause", "namespace_use_declaration", "namespace_use_group", "import_alias", "package_clause",
    "package_header", "package_declaration", "namespace_definition", "namespace_declaration", "namespace_name",
    "file_scoped_namespace_declaration", "using_declaration"})
_OTHER_DEFINITIONS = frozenset({
    "function_signature", "method_signature", "abstract_method_signature", "function_signature_item",
    "protocol_function_declaration", "method_elem", "interface_declaration", "enum_declaration", "enum_item",
    "struct_item", "trait_item", "trait_declaration", "module", "class", "object_declaration", "mod_item",
    "class_declaration", "class_specifier", "struct_specifier", "function_declarator", "local_function_statement",
    "abstract_class_declaration", "record_declaration", "struct_declaration", "constructor_declaration",
    "generator_function", "function_expression", "function", "delegate_declaration", "annotation_type_declaration"})
#: A sign before a value that leaves the value as it is.
_PLAIN_SIGNS = frozenset({"!", "not", "-", "+", "~", "^", "typeof", "void", "defined?", "<-"})
_UNARY = frozenset({"unary_expression", "prefix_unary_expression", "unary_op_expression", "prefix_expression",
                    "unary", "pointer_expression", "reference_expression", "not_operator"})
#: Where a value is only read, whatever part of it the name is.
_READS = frozenset({
    "return_statement", "return_expression", "return", "jump_expression", "control_transfer_statement",
    "throw_statement", "throw_expression", "expression_statement", "binary_expression", "binary",
    "equality_expression", "comparison_expression", "conjunction_expression", "disjunction_expression",
    "additive_expression", "multiplicative_expression", "elvis_expression", "nil_coalescing_expression",
    "infix_expression", "ternary_expression", "conditional_expression", "conditional", "await_expression",
    "try_expression", "spread_element", "spread_expression", "template_substitution", "interpolation",
    "interpolated_expression", "interpolated_identifier", "array", "object", "pair", "hash", "array_expression",
    "array_literal", "dictionary_literal", "hash_key_symbol", "keyed_element", "literal_element", "literal_value",
    "field_initializer", "shorthand_field_initializer", "initializer_expression", "array_initializer",
    "if_statement", "if_expression", "if", "if_modifier", "unless", "unless_modifier", "guard_statement",
    "while_statement", "while_expression", "while", "do_statement", "condition_clause", "switch_statement",
    "switch_expression", "switch_case", "when_expression", "when_subject", "when_condition", "when_entry",
    "match_expression", "case", "when", "case_statement", "arrow_function", "lambda_expression",
    "lambda_literal", "closure_expression", "statement_block", "block", "statements", "statement_list",
    "body_statement", "function_body", "control_structure_body", "then", "program", "source_file",
    "compilation_unit", "translation_unit", "export_specifier", "export_statement", "export_clause",
    "jsx_expression", "jsx_opening_element", "jsx_closing_element", "jsx_self_closing_element", "jsx_attribute",
    "go_statement", "defer_statement", "decorator", "annotation", "marker_annotation", "attribute", "is_expression",
    "is_pattern_expression", "instanceof_expression", "constant_pattern", "superclass", "class_heritage",
    "extends_clause", "implements_clause", "base_list", "base_clause", "super_interfaces", "impl_item",
    "delegation_specifier", "inheritance_specifier", "constructor_invocation", "user_type", "nullable_type",
    "optional_type", "generic_type", "type_arguments", "type_argument_list", "type_annotation", "union_type",
    "array_type", "pointer_type", "reference_type", "slice_type", "map_type", "named_type", "type_query",
    "composite_literal", "struct_expression", "typeof_expression", "echo_statement", "range_expression",
    "begin", "else", "elsif", "ensure", "rescue", "exceptions", "method_parameters", "sequence_expression",
    "type_list", "catch_type", "constraint", "type_bound", "constrained_type_parameter", "yield_expression"})
#: Fields that hold what is read, whatever they are part of.
_READ_FIELDS = frozenset({"value", "right", "default_value", "type", "return_type", "returns", "body", "condition",
                          "consequence", "alternative", "arguments", "key", "collection", "object", "result"})


def use_of(name, table, language: str) -> str:
    """What the place a name is written at does with it."""
    grammar = _TS_GRAMMARS[language]
    defines = grammar.functions | grammar.methods | grammar.classes | _OTHER_DEFINITIONS
    inner, parent, referred = name, name.parent, False
    while parent is not None:
        kind, at = parent.type, _field(parent, inner)
        kids = _kids(parent)
        first = bool(kids) and kids[0].id == inner.id
        if kind in defines and at in ("name", "declarator", "") and inner.id == name.id:
            return DECLARED
        if kind in table.calls or kind in table.constructors or kind in table.macros:
            if referred and first and len(kids) > 1:
                return UNKNOWN
            return STORED if _is_target(parent, inner) else READ
        if kind in table.argument_lists or kind in table.argument_wrappers:
            if kind == "token_tree":
                return _in_tokens(parent, inner)
            if any(node_text(c) in ("ref", "out", "&", "inout") for c in parent.children if not c.is_named):
                return STORED
            return READ
        if kind in _STORES:
            return STORED if at in ("left", "target") or not at and first else READ
        if kind in _DECLARES:
            return READ if at in _READ_FIELDS or not at and not first and kind not in (
                "field_declaration", "property_declaration", "short_var_declaration", "declaration") else DECLARED
        if kind in _LOOPS:
            if at in ("right", "value", "body", "condition", "collection"):
                return READ
            new = any(node_text(c) in ("let", "const", "var", ":=") for c in parent.children)
            return DECLARED if new or language in ("java", "csharp", "kotlin", "swift", "rust") else STORED
        if kind in table.parameters or kind in _CAUGHT or kind.endswith("parameter"):
            return READ if at in ("value", "default_value", "type", "body") else DECLARED
        if kind in _IMPORTS or kind in table.imports or kind in table.aliases:
            return DECLARED
        if kind == "alias":
            return DECLARED if at == "alias" and not first else STORED if first else READ
        if kind in _MEMBERS or kind in _INDEXES:
            if referred:
                return UNKNOWN          # a reference to it may be set through
            if first and len(kids) > 1 or kind in _INDEXES:
                return READ
        elif kind in _UNARY:
            signs = [node_text(c) for c in parent.children if not c.is_named] or [node_text(kids[0])]
            if any(s in ("*",) for s in signs):
                pass                    # what it points at: the place around decides
            elif language == "rust" and "&" in signs and not any(node_text(c) == "mut" for c in parent.children):
                pass
            elif all(s in _PLAIN_SIGNS for s in signs):
                return READ
            else:
                return STORED
        elif kind in _LISTED and not _in_target(parent):
            return READ
        elif kind in _PATTERNS:
            if kind in ("assignment_pattern", "object_assignment_pattern") and at == "right" \
                    or kind == "pair_pattern" and at == "key":
                return READ
        elif kind == "callable_reference":
            referred = True
        elif kind not in _AROUND:
            return READ if kind in _READS else UNKNOWN
        inner, parent = parent, parent.parent
    return READ


def _is_target(node, _inner) -> bool:
    """Whether a call written as ``a.name`` is what is stored into."""
    holder = node.parent
    if holder is None or holder.type not in _STORES and holder.type not in _PATTERNS:
        return False
    return _in_target(node)


def _in_target(node) -> bool:
    inner, parent = node, node.parent
    while parent is not None and (parent.type in _PATTERNS or parent.type in _AROUND):
        inner, parent = parent, parent.parent
    if parent is None:
        return False
    if parent.type in _LOOPS:
        return _field(parent, inner) in ("left", "pattern") or \
            parent.type == "foreach_statement" and _kids(parent)[0].id != inner.id
    return parent.type in _STORES and (_field(parent, inner) in ("left", "target") or _kids(parent)[0].id == inner.id)


def _in_tokens(tree, token) -> str:
    """A name handed to a macro, whose text nothing has parsed."""
    texts = [node_text(c) for c in tree.children]
    at = next(i for i, c in enumerate(tree.children) if c.id == token.id)
    before, after = texts[at - 1] if at else "", texts[at + 1] if at + 1 < len(texts) else ""
    return STORED if before in ("mut", "let") or after == "=" or after.endswith("=") and after not in (
        "==", "!=", "<=", ">=") else READ


_TEXT = re.compile(r"[\w$!?]+")


def _is_text(node, table) -> bool:
    return (node.type in table.literals or node.type in table.templates) and node_text(node)[-1:] in "\"'`" \
        or node.type in ("simple_symbol", "bare_symbol", "bare_string", "delimited_symbol")


def _text_names(node, names) -> str:
    """The one of ``names`` a piece of text is, or ends a path with."""
    parts = _TEXT.findall(node_text(node))
    return parts[-1] if parts and parts[-1] in names else ""


# -- JavaScript and TypeScript -----------------------------------------------

_SCRIPTS = frozenset({"javascript", "typescript", "tsx"})
#: Functions that store into the members of what they are given.
_STORING = frozenset({"assign", "defineProperty", "defineProperties", "setPrototypeOf", "deleteProperty",
                      "__defineGetter__", "__defineSetter__", "extend", "merge", "mixin"})
_WHOLE = frozenset({"Object", "Reflect"})


def _script_changes(root, table, names: Names) -> Iterator[tuple]:
    kept = names.members
    module = any(n.type in ("import_statement", "export_statement") for n in root.children)
    fresh = _fresh(root)

    def is_fresh(node) -> bool:
        return node is not None and (node.type in ("object", "array") or node.type == "identifier"
                                     and node_text(node) in fresh)

    for n in walk(root):
        if n.type == "with_statement":
            yield n, "names are read from a value"
        elif n.type == "call_expression":
            callee = n.child_by_field_name("function")
            leaf = node_text(callee.child_by_field_name("property") or callee) if callee is not None else ""
            given = _kids(n.child_by_field_name("arguments")) if n.child_by_field_name("arguments") is not None else []
            if leaf == "constructor" or leaf in ("setTimeout", "setInterval", "execScript") and given \
                    and (_is_text(given[0], table) or given[0].type == "binary_expression"):
                yield n, "text is run as code"
            elif leaf in _STORING and (kept or not module) and not (given and is_fresh(given[0])):
                yield n, "a function stores into the members of what it is given"
            elif leaf == "set" and node_text(callee).startswith("Reflect") and (kept or not module):
                yield n, "a function stores into the members of what it is given"
        elif n.type in ("identifier", "property_identifier") and (node_text(n) == "eval" or node_text(
                n) == "Function" and n.parent.type != "binary_expression"):
            yield n, "text is run as code"
        elif n.type == "subscript_expression" and _in_target(n) and (kept or not module):
            key = n.child_by_field_name("index")
            if not is_fresh(n.child_by_field_name("object")) and not (
                    _is_text(key, table) and not any(c.type in table.substitutions for c in walk(key))
                    and not _text_names(key, names.all) or key.type == "number"):
                yield n, "a member is stored into under a name computed when the code runs"
        elif kept and n.type == "method_definition" and node_text(n.child_by_field_name("name")) == "constructor":
            if any(r.type == "return_statement" and _kids(r) for r in walk(n)):
                yield n, "a constructor gives another value than the one it makes"
        elif not kept or n.type not in ("identifier", "property_identifier"):
            continue
        elif node_text(n) == "Proxy":
            yield n, "a value may stand before another and answer for its members"
        elif node_text(n) in ("prototype", "__proto__"):
            around = n.parent.parent
            if n.parent.type != "member_expression" or around.type != "member_expression" \
                    or around.child_by_field_name("object").id != n.parent.id:
                yield n, "what a class's values share is handed on"
        elif node_text(n) in _WHOLE and n.parent.type not in ("member_expression", "binary_expression") \
                and n.type == "identifier":
            yield n, f"'{node_text(n)}' is handed on"


def _fresh(root) -> set:
    """Names of a constant given a value written where it is declared, in a
    file that gives nothing else that name."""
    given: dict = {}
    for n in walk(root):
        if n.type in ("variable_declarator", "required_parameter", "optional_parameter") \
                or n.type in ("identifier", "shorthand_property_identifier_pattern") and n.parent.type in (
                    "formal_parameters", "arrow_function", "array_pattern", "object_pattern", "rest_pattern",
                    "assignment_expression", "for_in_statement", "catch_clause", "function_declaration",
                    "class_declaration", "import_specifier", "import_clause", "pair_pattern"):
            named = n.child_by_field_name("name") or n.child_by_field_name("pattern") or n
            value = n.child_by_field_name("value")
            if n.type == "identifier" and n.parent.type == "arrow_function" \
                    and _field(n.parent, n) != "parameter":
                continue
            given.setdefault(node_text(named), []).append(
                value is not None and n.type == "variable_declarator" and value.type in ("object", "array")
                and n.parent.type == "lexical_declaration" and node_text(n.parent).startswith("const"))
    return {name for name, all_ in given.items() if all_ == [True]}


# -- Ruby --------------------------------------------------------------------

#: Methods that run text or a block as if it were written somewhere else, or
#: put other methods before a class's own.
_RUBY_REWRITES = frozenset({"eval", "class_eval", "module_eval", "instance_eval", "class_exec", "module_exec",
                            "instance_exec", "prepend", "refine", "using"})
#: Methods given the name of what they change or call.
_RUBY_BY_NAME = frozenset({"define_method", "define_singleton_method", "alias_method", "remove_method",
                           "undef_method", "const_set", "remove_const", "send", "__send__", "public_send",
                           "instance_variable_set", "class_variable_set"})
_RUBY_SHOWS = frozenset({"private", "public", "protected", "module_function", "private_class_method",
                         "public_class_method", "private_constant"})


def _ruby_changes(root, table) -> Iterator[tuple]:
    for n in walk(root):
        if n.type == "identifier" and node_text(n) == "using" and n.parent.type in ("program", "body_statement"):
            yield n, "it may put another function in place of one written"
        if n.type != "call":
            continue
        named = n.child_by_field_name("method")
        leaf = node_text(named) if named is not None else ""
        held = n.child_by_field_name("arguments")
        given = _kids(held) if held is not None else []
        if leaf in _RUBY_REWRITES:
            yield n, f"'{leaf}' may put another function in place of one written"
        elif leaf in _RUBY_BY_NAME:
            text = node_text(given[0]).strip(":\"'") if given else ""
            shown = given and _is_text(given[0], table) and not any(
                c.type in table.substitutions for c in walk(given[0]))
            if not shown or text in _RUBY_REWRITES | _RUBY_BY_NAME:
                yield n, f"'{leaf}' is given a name computed when the code runs"
        elif leaf == "extend" and n.child_by_field_name("receiver") is not None:
            yield n, "'extend' may put another function in place of one written"


def changes(root, table, language: str, names: Names) -> Iterator[tuple]:
    """``(line, why)`` for every place that may give one of ``names`` another
    value."""
    def fold(value: str) -> str:
        return value.lower() if table.folds else value

    wanted = {fold(n) for n in names.all}
    for n in walk(root):
        if any(c.is_named for c in n.children) and n.type not in table.identifiers:
            if not _is_text(n, table):
                continue
        if _is_text(n, table):
            name, holder = _text_names(n, names.all), n.parent
            while holder is not None and (holder.type in _AROUND or holder.type in ("string", "argument",
                                                                                    "value_argument")):
                holder = holder.parent
            if not name or holder is None:
                continue
            if holder.type in table.argument_lists:
                call = holder.parent
                if call.type == "call_suffix":
                    call = call.parent
                named = call.child_by_field_name("method") if language == "ruby" else None
                if named is None or node_text(named) not in _RUBY_SHOWS:
                    yield _line(n), f"'{name}' is handed over as text, and {CHANGED}"
            elif holder.type in _INDEXES and _in_target(holder):
                yield _line(n), f"'{name}' {CHANGED}"
            continue
        text = node_text(n).strip().lstrip("$").strip("`@")
        if fold(text) not in wanted or n.type == "variable_name" or "comment" in n.type:
            continue
        if n.type in ("string_fragment", "string_content", "line_str_text", "jsx_text", "escape_sequence"):
            continue
        use = use_of(n, table, language)
        if use in (STORED, UNKNOWN) and not (text not in names.members and _under_its_own_name(n, text)):
            yield _line(n), f"'{text}' {CHANGED}"
    more = _script_changes(root, table, names) if language in _SCRIPTS else \
        _ruby_changes(root, table) if language == "ruby" else ()
    for n, why in more:
        yield _line(n), why


#: Words read as a value of the language's own, which a file may still declare.
_WORDS = {"go": frozenset({"nil", "true", "false"}), "rust": frozenset({"None", "Ok", "Err"}),
          **{language: frozenset({"undefined"}) for language in _SCRIPTS}}


#: Functions and macros of the language's own that refuse, which a file may declare too.
_REFUSALS = {"go": frozenset({"panic"}), "rust": frozenset({"panic", "unreachable"}),
             "ruby": frozenset({"raise", "fail"})}
#: The classes of what Ruby writes as a literal, and what those classes are made from.
_RUBY_CORE = frozenset({"BasicObject", "Object", "Kernel", "Comparable", "Enumerable", "Module", "Class", "TrueClass",
                        "FalseClass", "NilClass", "Numeric", "Integer", "Float", "Rational", "Complex", "String",
                        "Symbol", "Array", "Hash"})
_RUBY_DEFINES = frozenset({"define_method", "define_singleton_method", "alias_method"})
#: Kotlin's names for the operators that are read.
_KOTLIN_OPERATORS = frozenset({"not", "plus", "compareTo", "unaryMinus", "unaryPlus"})


def meanings_changed(root, language: str, table, refusals: bool = False) -> Iterator:
    """Every place that gives a word or an operator of the language another
    meaning, and with ``refusals`` a function of its own that refuses."""
    words = _WORDS.get(language, frozenset())
    if refusals:
        words |= _REFUSALS.get(language, frozenset())
    yield from _operators_given_anew(root, language)
    if language == "ruby":
        yield from _ruby_names_given_anew(root, table, words)
    else:
        yield from _words_given_anew(root, language, table, words)


def _ruby_names_given_anew(root, table, words: frozenset) -> Iterator:
    for n in walk(root):
        if n.type in ("simple_symbol", "string") and node_text(n).strip(":\"'") in words:
            if n.parent.type == "argument_list":
                yield n                 # it may name the function another is made as
        elif n.type == "identifier" and node_text(n) in words and use_of(n, table, "ruby") != READ:
            yield n


def _operators_given_anew(root, language: str) -> Iterator:
    """Every operator the file defines for values that are not of a type it
    declares itself: they may be those a literal or a check's answer is of."""
    if language not in ("ruby", "swift", "kotlin"):
        return
    nodes = list(walk(root))
    declared = {node_text(name) for n in nodes if n.type == "class_declaration"
                for name in n.children if name.type == "type_identifier"}
    for n in nodes:
        if language == "ruby":
            if n.type == "method" and any(c.type == "operator" for c in n.children) and not _of_own_class(n):
                yield n
            elif n.type == "alias" and any(c.type == "operator" for c in walk(n)) and not _of_own_class(n):
                yield n
            elif n.type == "argument_list" and _defines_operator(n):
                yield n
        elif n.type != "function_declaration":
            if language == "kotlin" and n.type == "import_header" \
                    and re.split(r"[.\s]+", node_text(n).strip())[-1] in _KOTLIN_OPERATORS:
                yield n
        elif language == "swift":
            if any(c.type == "simple_identifier" for c in n.children):
                continue
            taken = {node_text(k) for c in n.children if c.type == "parameter" for k in _kids(c)[-1:]}
            if not taken & (declared | ({"Self"} if _in_declared(n, declared) else set())):
                yield n
        elif any(c.type == "receiver_type" for c in n.children):
            name = next((node_text(c) for c in n.children if c.type == "simple_identifier"), "")
            given = next(node_text(c) for c in n.children if c.type == "receiver_type")
            if name in _KOTLIN_OPERATORS and given.strip("?() ").split("<")[0] not in declared:
                yield n


def _of_own_class(node) -> bool:
    """Whether a Ruby method is one of a class that no literal is of."""
    holder = node.parent
    while holder is not None and holder.type in ("body_statement", "begin", "if", "unless", "then", "else"):
        holder = holder.parent
    return holder is not None and holder.type == "class" \
        and node_text(holder.child_by_field_name("name")).split("::")[-1] not in _RUBY_CORE


def _defines_operator(arguments) -> bool:
    called = node_text(arguments.parent.child_by_field_name("method"))
    given = [node_text(c).strip(":\"'") for c in _kids(arguments)]
    return (called in _RUBY_DEFINES or any(g in _RUBY_DEFINES for g in given)) \
        and any(g and not re.search(r"\w", g) for g in given)


def _in_declared(node, declared: set) -> bool:
    """Whether a Swift function is in a type the file declares, or adds to one."""
    while node is not None and node.type != "class_declaration":
        node = node.parent
    return node is not None and any(
        c.type in ("type_identifier", "user_type") and node_text(c) in declared for c in node.children[:4])


def _words_given_anew(root, language: str, table, words: frozenset) -> Iterator:
    opened = language == "rust" and any(n.type == "use_wildcard" for n in walk(root))
    for n in walk(root) if words else ():
        # A member, a label, a piece of text and a type are no value of the word.
        if n.children or node_text(n) not in words or n.type in (
                "field_identifier", "property_identifier", "label_name", "statement_identifier", "string_fragment",
                "interpreted_string_literal_content", "raw_string_literal_content", "jsx_text") \
                or n.parent.type == "literal_type":
            continue
        if language == "rust":
            # A pattern may name it, and an enum's own is another only once opened.
            above = n.parent
            if above.type == "enum_variant" and opened or above.type in ("const_item", "static_item") \
                    and _field(above, n) == "name" or above.type == "macro_definition" \
                    or _is_within(n, "use_declaration") and not _is_the_language_s_own(n):
                yield n
        elif language == "go" and n.type not in words and node_text(n) != "panic" or use_of(n, table, language) != READ:
            yield n


def _is_the_language_s_own(name) -> bool:
    """``use std::panic;``: what the word already is."""
    kept = name.parent.type != "use_as_clause"
    while name.type != "use_declaration":
        name = name.parent
    return kept and re.match(r"use\s+(std|core)::", node_text(name)) is not None


def _is_within(node, kind: str) -> bool:
    while node is not None and node.type != kind:
        node = node.parent
    return node is not None


def _under_its_own_name(name, text: str) -> bool:
    """``module.exports.f = f``: a member is given the function of that name."""
    holder = name.parent
    around = holder.parent if holder is not None else None
    return around is not None and holder.type == "member_expression" and around.type == "assignment_expression" \
        and _field(around, holder) == "left" and node_text(around.child_by_field_name("right")) == text


def stores(root, table, language: str, names) -> dict:
    """How many places store into each of ``names``."""
    out: dict = {}
    for n in walk(root):
        if n.type in table.identifiers or n.type in ("instance_variable", "class_variable", "global_variable"):
            text = node_text(n).lstrip("$")
            if text in names and use_of(n, table, language) in (STORED, UNKNOWN):
                out[text] = out.get(text, 0) + 1
    return out


def _line(node) -> int:
    return node.start_point[0] + 1


# -- Python ------------------------------------------------------------------

_PY_TABLES = frozenset({"vars", "globals", "locals", "__dict__", "__globals__", "f_globals", "f_locals",
                        "__builtins__"})
_PY_SETTERS = frozenset({"setattr", "delattr", "__setattr__", "__delattr__"})
#: Members that decide which code a class or a function runs.
_PY_INSIDES = frozenset({"__class__", "__bases__", "__code__", "__wrapped__", "__getattribute__", "__defaults__",
                         "__kwdefaults__", "__dict__", "__call__", "__get__"})
#: Functions given the name of a member to read.
_PY_READERS = frozenset({"getattr", "attrgetter", "methodcaller", "import_string"})


def python_changes(tree, parents: dict, names: Names) -> Iterator[tuple]:
    """As :func:`changes`, for a Python file. A bare name stored into is the
    caller's to judge, since which name that is depends on its scope."""
    for n in ast.walk(tree):
        line = getattr(n, "lineno", 0)
        if isinstance(n, ast.Attribute) and not isinstance(n.ctx, ast.Load):
            if n.attr in names.all:
                yield line, f"'{n.attr}' {CHANGED}"
            elif n.attr in _PY_INSIDES:
                yield line, f"'{n.attr}' decides what a function runs, and {CHANGED}"
        elif isinstance(n, ast.Constant) and isinstance(n.value, str) and isinstance(
                parents.get(n), (ast.Call, ast.keyword)):
            name = _TEXT.findall(n.value)[-1:]
            if name and name[0] in names.all and n.value.strip().endswith(name[0]) and not re.search(r"\s", n.value):
                yield line, f"'{name[0]}' is handed over as text, and {CHANGED}"
            call = parents[n]
            if isinstance(call, ast.Call) and ast.unparse(call.func).split(".")[-1] in _PY_READERS \
                    and n.value.split(".")[-1] in _PY_TABLES | _PY_SETTERS | _PY_INSIDES | {"exec", "eval", "modules"}:
                yield line, f"'{n.value}' is read by its name, and may change what a function runs"
        elif isinstance(n, ast.Name) and n.id == "builtins" and isinstance(parents.get(n), (ast.Call, ast.Assign)):
            yield line, "the functions of the language itself are handed on"
        elif isinstance(n, ast.ImportFrom) and n.module in ("sys", "builtins") and any(
                a.name in ("modules", "_getframe", "exec", "eval", "setattr", "*") for a in n.names):
            yield line, "an import brings what may change a function under another name"
        if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load) and n.id in ("exec", "eval"):
            yield line, f"'{n.id}' runs text as code"
        leaf = n.id if isinstance(n, ast.Name) else n.attr if isinstance(n, ast.Attribute) else ""
        if leaf in _PY_SETTERS and isinstance(n.ctx, ast.Load):
            call = parents.get(n)
            texts = [a for a in call.args if isinstance(a, ast.Constant) and isinstance(a.value, str)] \
                if isinstance(call, ast.Call) and call.func is n else []
            if not texts:
                yield line, f"'{leaf}' stores under a name computed when the code runs"
        elif (leaf in _PY_TABLES or isinstance(n, ast.Attribute) and ast.unparse(n) == "sys.modules") \
                and isinstance(n.ctx, ast.Load) and not _only_looked_in(n, parents, names):
            yield line, f"'{leaf}' gives the names of the file to be stored into"


def _only_looked_in(node, parents: dict, names: Names) -> bool:
    """Whether a table of names is only asked for an entry, or for its keys."""
    table, parent = node, parents.get(node)
    if isinstance(node, ast.Name) and node.id != "__builtins__":
        if not (isinstance(parent, ast.Call) and parent.func is node):
            return False
        table, parent = parent, parents.get(parent)
    if isinstance(parent, ast.Subscript) and parent.value is table:
        return isinstance(parent.ctx, ast.Load) or isinstance(parent.slice, ast.Constant) \
            and parent.slice.value not in names.all
    if isinstance(parent, ast.Compare):
        return parent.left is not table
    return isinstance(parent, ast.Attribute) and parent.attr in ("get", "keys", "values", "items", "copy")
