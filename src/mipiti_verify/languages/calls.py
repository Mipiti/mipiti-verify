"""Where a value reaches a sink, per grammar: call, construction, assignment
and instantiation sites, their arguments, and what an argument IS.

The sink engine (``verifiers.sound``) asks one question of a parse tree in
any language: at every site where a value is handed to a named sink, what
is the static form of that value? This module answers it for every
tree-sitter grammar the package knows, as DATA: one :class:`CallTable`
per grammar names the node types that are calls, constructions, macros,
assignments and (for hardware description languages) module or component
instantiations; the node types that are literals, templates and
concatenations; where a callee, an argument, an assignment target or a
port connection lives. The functions below read a tree through a table,
so a new language is a new table and a new property is new parameters,
never new code.

A grammar is tabled for Verilog, SystemVerilog and VHDL exactly as for a
software language: a blocking or non-blocking assignment to a named
target is an ``assign`` sink, a module or component instantiation is an
``instantiate`` sink whose port connections are its arguments, and a
``parameter`` / ``localparam`` / ``constant`` is a named constant.

Everything here is over-approximate in the sound direction: a name is
matched on any receiver, a site the table cannot read is reported rather
than dropped, and a form the vocabulary does not name is not safe.
"""

from __future__ import annotations

import re
from typing import Iterator, NamedTuple, Optional

from .definitions import _TS_GRAMMARS, node_text as text, walk

# The static forms the safe-form vocabulary names, plus the two outcomes a
# form can have outside it. ``constructed`` carries the boundary type it
# was built through (``constructed:<T>``) when reported.
#
# ``parameter_binding`` is never read off a node type: it is the engine's
# name for a data structure written at the site whose every element is
# itself a form the assertion admits, and it is decided from those elements
# rather than from the position the value sits in. See
# :meth:`SinkEngine.run` in ``verifiers.sound``.
FORM_LITERAL = "literal"
FORM_NAMED_CONSTANT = "named_constant"
FORM_LITERAL_CONCAT = "literal_concat"
FORM_PARAMETER_BINDING = "parameter_binding"
FORM_CONSTRUCTED = "constructed"
FORM_VIOLATION = "violation"
FORM_UNCLASSIFIABLE = "unclassifiable"

SAFE_FORMS = (FORM_LITERAL, FORM_NAMED_CONSTANT, FORM_LITERAL_CONCAT, FORM_PARAMETER_BINDING)

# The kinds of site a sink can be declared as.
KIND_CALL = "call"
KIND_CONSTRUCTOR = "constructor"
KIND_MACRO = "macro"
KIND_ASSIGN = "assign"
KIND_INSTANTIATE = "instantiate"
SINK_KINDS = (KIND_CALL, KIND_CONSTRUCTOR, KIND_MACRO, KIND_ASSIGN, KIND_INSTANTIATE)


# In an ``escapes`` table, for a function that reaches any name whatever it is
# given.
ANY_ARGUMENT = -1

_ESCAPED_LETTER = re.compile(r"\\(?:x([0-9A-Fa-f]{2})|u\{([0-9A-Fa-f]{1,6})\}|u([0-9A-Fa-f]{4})|U([0-9A-Fa-f]{8})|([0-7]{3}))")


def _letter(found) -> str:
    code = int(found.group(5), 8) if found.group(5) else int(next(g for g in found.groups() if g), 16)
    return chr(code) if code <= 0x10FFFF else found.group(0)


def named_in(value: str, names, fold: bool = False) -> str:
    """The one of ``names`` a piece of text is: alone, or the last part of a
    path (``mod.name``, ``Type::name``, ``Type#name``), letters written as
    their codes read. ``""`` for any other text."""
    if len(value) > 400:
        return ""
    if "\\" in value:
        value = _ESCAPED_LETTER.sub(_letter, value)
    last = re.split(r"[.:#/>]", value.strip())[-1]
    if fold:
        return next((n for n in names if n.lower() == last.lower()), "")
    return last if last in names else ""


class Form(NamedTuple):
    """The classification of one guarded value."""

    form: str        # one of the FORM_* names
    reason: str      # what was seen, for the reader
    boundary: str    # the boundary type a ``constructed`` value was built through
    # Whether the value is a data structure written at the site -- an array,
    # list, tuple, map or dictionary literal. A data structure carries its
    # elements, and an element of it reaches the sink as surely as the
    # structure does, so being one is never on its own a reason to admit
    # the value: it only says the elements below are the values to judge.
    aggregate: bool = False
    # The static form of each element the structure was written with, in
    # source order, for an aggregate; empty for every other value. An
    # aggregate this build read no element of is empty here too, so the
    # engine treats "no element" as nothing established rather than as
    # nothing to worry about.
    elements: tuple = ()


class CallTable(NamedTuple):
    """Node types and fields the engine reads for one grammar."""

    calls: frozenset               # call node types
    callee_fields: tuple           # fields that hold the callee, in order tried
    constructors: frozenset        # construction node types (``new T(...)``)
    constructor_fields: tuple      # fields that hold the constructed type
    macros: frozenset              # macro invocation node types
    macro_fields: tuple            # fields that hold the macro name
    macro_definitions: frozenset   # macro definition node types (a body naming a sink)
    argument_lists: frozenset      # node types that list a site's arguments
    argument_wrappers: frozenset   # per-argument wrapper node types
    argument_name_fields: tuple    # fields on a wrapper that name a keyword argument
    assignments: frozenset         # assignment node types
    assignment_fields: tuple       # (target field, value field) pairs tried in order
    declarations: frozenset        # declarator node types (``name = value`` bindings)
    declaration_fields: tuple      # (name field, value field) pairs
    instantiations: frozenset      # HDL instantiation node types
    literals: frozenset            # literal node types
    templates: frozenset           # string node types that may carry substitutions
    substitutions: frozenset       # substitution node types inside a template
    concatenations: frozenset      # binary / concatenation node types
    concat_operators: frozenset    # operator tokens that concatenate
    aggregates: frozenset          # array / list / map / tuple literal node types
    identifiers: frozenset         # identifier node types
    imports: frozenset             # import / use node types (names there are bindings, not escapes)
    aliases: frozenset             # import-alias node types: (source field, alias field) below
    alias_fields: tuple
    constants: frozenset           # declaration node types that may bind a named constant
    parameters: frozenset          # parameter list node types under a definition
    escapes: dict                  # callee leaf -> index of the argument that must be a literal
    variable_callee: frozenset     # callee node types that are a variable (a call through a value)
    hdl: bool
    computed: dict = {}            # node type -> field holding a member's name as a value (``v[n]``)
    folds: bool = False            # the language reads callee names in any case as one
    bare: frozenset = frozenset()  # names in ``escapes`` that look nothing up when given no argument
    callbacks: dict = {}           # callee leaf -> places (from the end if negative) of a function it will call


def _t(
    calls=(), callee_fields=("function", "name", "method", "procedure", "constructor", "macro"),
    constructors=(), constructor_fields=("type", "constructor", "name"),
    macros=(), macro_fields=("macro", "name"), macro_definitions=(),
    argument_lists=(), argument_wrappers=(), argument_name_fields=("name",),
    assignments=(), assignment_fields=(("left", "right"), ("target", "value"), ("target", "result")),
    declarations=(), declaration_fields=(("name", "value"), ("pattern", "value"), ("declarator", "value")),
    instantiations=(), literals=(), templates=(), substitutions=(),
    concatenations=(), concat_operators=("+",), aggregates=(), identifiers=(), imports=(), aliases=(),
    alias_fields=(("name", "alias"), ("path", "alias")), constants=(),
    parameters=(), escapes=None, variable_callee=(), hdl=False,
    computed=None, folds=False, bare=(), callbacks=None,
) -> CallTable:
    return CallTable(
        frozenset(calls), tuple(callee_fields), frozenset(constructors), tuple(constructor_fields),
        frozenset(macros), tuple(macro_fields), frozenset(macro_definitions),
        frozenset(argument_lists), frozenset(argument_wrappers), tuple(argument_name_fields),
        frozenset(assignments), tuple(assignment_fields), frozenset(declarations),
        tuple(declaration_fields), frozenset(instantiations), frozenset(literals),
        frozenset(templates), frozenset(substitutions), frozenset(concatenations),
        frozenset(concat_operators), frozenset(aggregates),
        frozenset(identifiers), frozenset(imports), frozenset(aliases),
        tuple(alias_fields), frozenset(constants),
        frozenset(parameters), dict(escapes or {}), frozenset(variable_callee), hdl,
        dict(computed or {}), folds, frozenset(bare), dict(callbacks or {}),
    )


# PHP's own functions that call what they are given, by name or not.
_PHP_CALLBACKS = {
    "array_map": (0,), "array_filter": (1,), "array_walk": (1,), "array_walk_recursive": (1,), "array_reduce": (1,),
    "array_find": (1,), "array_find_key": (1,), "array_any": (1,), "array_all": (1,), "usort": (1,), "uasort": (1,),
    "uksort": (1,), "preg_replace_callback": (1,), "preg_replace_callback_array": (0,),
    "mb_ereg_replace_callback": (1,), "iterator_apply": (1,), "register_shutdown_function": (0,),
    "register_tick_function": (0,), "header_register_callback": (0,), "set_error_handler": (0,),
    "set_exception_handler": (0,), "spl_autoload_register": (0,), "forward_static_call": (0,),
    "forward_static_call_array": (0,), "fromcallable": (0,), "ob_start": (0,),
    "array_udiff": (-1,), "array_udiff_assoc": (-1,), "array_diff_uassoc": (-1,), "array_diff_ukey": (-1,),
    "array_uintersect": (-1,), "array_uintersect_assoc": (-1,), "array_intersect_uassoc": (-1,),
    "array_intersect_ukey": (-1,), "array_udiff_uassoc": (-1, -2), "array_uintersect_uassoc": (-1, -2),
    "curl_setopt": (2,), "sqlitecreatefunction": (1,), "createfunction": (1,), "createaggregate": (1, 2),
    "session_set_save_handler": tuple(range(9)), "pcntl_signal": (1,), "xml_set_element_handler": (1, 2),
    "xml_set_character_data_handler": (1,), "xml_set_default_handler": (1,), "stream_wrapper_register": (1,)}


_JS_TABLE = _t(
    calls=("call_expression",),
    constructors=("new_expression",),
    argument_lists=("arguments",),
    assignments=("assignment_expression", "augmented_assignment_expression"),
    declarations=("variable_declarator",),
    literals=("string", "number", "true", "false", "null", "undefined", "regex"),
    templates=("template_string", "string"),
    substitutions=("template_substitution",),
    concatenations=("binary_expression",),
    aggregates=("array", "object"),
    identifiers=("identifier", "property_identifier", "shorthand_property_identifier",
                 "private_property_identifier"),
    imports=("import_statement",),
    aliases=("import_specifier", "namespace_import"),
    constants=("lexical_declaration",),
    parameters=("formal_parameters",),
    escapes={"eval": 0, "Function": 0},
    computed={"subscript_expression": "index", "computed_property_name": ""},
)

_TS_TABLES: dict[str, CallTable] = {
    "javascript": _JS_TABLE,
    "typescript": _JS_TABLE,
    "tsx": _JS_TABLE,
    "go": _t(
        calls=("call_expression",),
        argument_lists=("argument_list",),
        assignments=("assignment_statement", "short_var_declaration"),
        declarations=("var_spec", "const_spec"),
        literals=("interpreted_string_literal", "raw_string_literal", "int_literal", "float_literal",
                  "rune_literal", "imaginary_literal", "true", "false", "nil"),
        concatenations=("binary_expression",),
        aggregates=("composite_literal",),
        identifiers=("identifier", "field_identifier", "package_identifier", "type_identifier"),
        imports=("import_declaration",),
        aliases=("import_spec",),
        alias_fields=(("path", "name"),),
        constants=("const_spec",),
        parameters=("parameter_list",),
        escapes={"MethodByName": 0, "FieldByName": 0, "Method": ANY_ARGUMENT, "Lookup": 0},
        bare=("Method",),
    ),
    "rust": _t(
        calls=("call_expression",),
        macros=("macro_invocation",),
        argument_lists=("arguments", "token_tree"),
        assignments=("assignment_expression", "compound_assignment_expr"),
        declarations=("let_declaration",),
        literals=("string_literal", "raw_string_literal", "integer_literal", "float_literal",
                  "boolean_literal", "char_literal"),
        concatenations=("binary_expression",),
        aggregates=("array_expression", "tuple_expression"),
        identifiers=("identifier", "field_identifier", "type_identifier"),
        imports=("use_declaration",),
        aliases=("use_as_clause",),
        constants=("const_item", "static_item"),
        parameters=("parameters",),
        escapes={},
    ),
    "java": _t(
        calls=("method_invocation",),
        constructors=("object_creation_expression",),
        argument_lists=("argument_list",),
        assignments=("assignment_expression",),
        declarations=("variable_declarator",),
        literals=("string_literal", "text_block", "decimal_integer_literal", "hex_integer_literal",
                  "octal_integer_literal", "binary_integer_literal", "decimal_floating_point_literal",
                  "hex_floating_point_literal", "character_literal", "true", "false", "null_literal"),
        concatenations=("binary_expression",),
        aggregates=("array_creation_expression", "array_initializer"),
        identifiers=("identifier", "type_identifier"),
        imports=("import_declaration",),
        constants=("field_declaration",),
        parameters=("formal_parameters",),
        escapes={"forName": 0, "getMethod": 0, "getDeclaredMethod": 0, "loadClass": 0, "invoke": 0,
                 "getMethods": ANY_ARGUMENT, "getDeclaredMethods": ANY_ARGUMENT, "getField": 0,
                 "getDeclaredField": 0, "getFields": ANY_ARGUMENT, "getDeclaredFields": ANY_ARGUMENT,
                 "findVirtual": 1, "findStatic": 1, "findSpecial": 1},
    ),
    "kotlin": _t(
        calls=("call_expression",),
        callee_fields=(),
        argument_lists=("value_arguments",),
        argument_wrappers=("value_argument",),
        assignments=("assignment",),
        declarations=("property_declaration",),
        literals=("string_literal", "integer_literal", "long_literal", "real_literal", "hex_literal",
                  "bin_literal", "boolean_literal", "character_literal", "null_literal",
                  "unsigned_literal"),
        templates=("string_literal",),
        substitutions=("interpolated_identifier", "interpolated_expression"),
        concatenations=("additive_expression",),
        identifiers=("simple_identifier", "type_identifier"),
        imports=("import_header",),
        aliases=("import_header",),
        alias_fields=(),
        constants=("property_declaration",),
        parameters=("function_value_parameters",),
        escapes={"forName": 0, "getMethod": 0, "getDeclaredMethod": 0, "invoke": 0,
                 "getMethods": ANY_ARGUMENT, "getDeclaredMethods": ANY_ARGUMENT, "callBy": ANY_ARGUMENT,
                 "findVirtual": 1, "findStatic": 1, "findSpecial": 1},
    ),
    "c": _t(
        calls=("call_expression",),
        macro_definitions=("preproc_def", "preproc_function_def"),
        argument_lists=("argument_list",),
        assignments=("assignment_expression",),
        declarations=("init_declarator",),
        literals=("string_literal", "concatenated_string", "number_literal", "char_literal",
                  "true", "false", "null"),
        identifiers=("identifier", "field_identifier", "type_identifier"),
        imports=("preproc_include",),
        constants=("declaration", "preproc_def"),
        parameters=("parameter_list",),
        escapes={"dlsym": 1},
    ),
    "cpp": _t(
        calls=("call_expression",),
        constructors=("new_expression",),
        macro_definitions=("preproc_def", "preproc_function_def"),
        argument_lists=("argument_list", "initializer_list"),
        assignments=("assignment_expression",),
        declarations=("init_declarator",),
        literals=("string_literal", "concatenated_string", "raw_string_literal", "number_literal",
                  "char_literal", "user_defined_literal", "true", "false", "null", "nullptr"),
        concatenations=("binary_expression",),
        identifiers=("identifier", "field_identifier", "type_identifier", "namespace_identifier"),
        imports=("preproc_include", "using_declaration"),
        constants=("declaration", "preproc_def"),
        parameters=("parameter_list",),
        escapes={"dlsym": 1},
    ),
    "csharp": _t(
        calls=("invocation_expression",),
        constructors=("object_creation_expression",),
        argument_lists=("argument_list",),
        argument_wrappers=("argument",),
        assignments=("assignment_expression",),
        declarations=("variable_declarator",),
        literals=("string_literal", "verbatim_string_literal", "raw_string_literal", "integer_literal",
                  "real_literal", "character_literal", "boolean_literal", "null_literal"),
        templates=("interpolated_string_expression",),
        substitutions=("interpolation",),
        concatenations=("binary_expression",),
        aggregates=("implicit_array_creation_expression", "array_creation_expression",
                    "initializer_expression", "collection_expression"),
        identifiers=("identifier",),
        imports=("using_directive",),
        aliases=("using_directive",),
        alias_fields=(),
        constants=("field_declaration",),
        parameters=("parameter_list",),
        escapes={"GetType": 0, "Load": 0, "GetMethod": 0, "Invoke": 0, "GetMethods": ANY_ARGUMENT,
                 "GetMembers": ANY_ARGUMENT, "GetMember": 0, "GetRuntimeMethod": 0,
                 "GetProperty": 0, "GetField": 0, "GetProperties": ANY_ARGUMENT, "GetFields": ANY_ARGUMENT,
                 "GetRuntimeMethods": ANY_ARGUMENT, "InvokeMember": 0, "DynamicInvoke": ANY_ARGUMENT},
    ),
    "ruby": _t(
        calls=("call", "command_call"),
        argument_lists=("argument_list",),
        assignments=("assignment", "operator_assignment"),
        declarations=(),
        literals=("string", "integer", "float", "true", "false", "nil", "simple_symbol", "symbol",
                  "heredoc_beginning", "character"),
        templates=("string", "heredoc_body"),
        substitutions=("interpolation",),
        concatenations=("binary",),
        aggregates=("array", "hash"),
        identifiers=("identifier", "constant"),
        imports=(),
        constants=("assignment",),
        parameters=("method_parameters", "parameters", "block_parameters"),
        escapes={"eval": 0, "instance_eval": 0, "class_eval": 0, "module_eval": 0, "send": 0,
                 "public_send": 0, "const_get": 0, "instance_variable_get": 0,
                 "instance_variable_set": 0, "__send__": 0,
                 "method": 0, "public_method": 0, "singleton_method": 0, "instance_method": 0,
                 "public_instance_method": 0, "alias_method": 1},
        # ``request.method`` reads a value of that name.
        bare=("method", "send"),
        callbacks={"try": (0,), "try!": (0,), "inject": (-1,), "reduce": (-1,)},
    ),
    "php": _t(
        calls=("function_call_expression", "member_call_expression", "scoped_call_expression",
               "nullsafe_member_call_expression"),
        constructors=("object_creation_expression",),
        argument_lists=("arguments",),
        argument_wrappers=("argument",),
        assignments=("assignment_expression", "augmented_assignment_expression",
                     "reference_assignment_expression"),
        declarations=(),
        literals=("string", "encapsed_string", "integer", "float", "boolean", "null", "heredoc",
                  "nowdoc"),
        templates=("encapsed_string", "heredoc"),
        substitutions=("variable_name", "member_access_expression", "subscript_expression",
                       "encapsed_string_interpolation"),
        concatenations=("binary_expression",),
        concat_operators=(".", "+"),
        aggregates=("array_creation_expression",),
        identifiers=("name", "variable_name"),
        imports=("namespace_use_declaration",),
        aliases=("namespace_use_clause",),
        alias_fields=(),
        constants=("const_element",),
        parameters=("formal_parameters",),
        escapes={"eval": 0, "call_user_func": 0, "call_user_func_array": 0, "create_function": 1},
        variable_callee=("variable_name", "member_access_expression", "subscript_expression",
                         "binary_expression", "array_creation_expression", "parenthesized_expression",
                         "encapsed_string", "dynamic_variable_name"),
        folds=True,
        callbacks=_PHP_CALLBACKS,
    ),
    "swift": _t(
        calls=("call_expression",),
        callee_fields=(),
        argument_lists=("value_arguments",),
        argument_wrappers=("value_argument",),
        assignments=("assignment",),
        declarations=("property_declaration",),
        literals=("line_string_literal", "multi_line_string_literal", "raw_string_literal",
                  "integer_literal", "real_literal", "hex_literal", "oct_literal", "bin_literal",
                  "boolean_literal", "nil"),
        templates=("line_string_literal", "multi_line_string_literal"),
        substitutions=("interpolated_expression",),
        concatenations=("additive_expression",),
        aggregates=("array_literal", "dictionary_literal"),
        identifiers=("simple_identifier", "type_identifier"),
        imports=("import_declaration",),
        constants=("property_declaration",),
        parameters=("parameter",),
        escapes={"NSClassFromString": 0, "NSSelectorFromString": 0, "perform": 0},
    ),
    "verilog": _t(
        calls=("tf_call", "system_tf_call", "method_call", "method_call_body"),
        callee_fields=(),
        argument_lists=("list_of_arguments", "list_of_arguments_parent"),
        assignments=("nonblocking_assignment", "operator_assignment", "net_assignment",
                     "variable_decl_assignment", "net_decl_assignment", "continuous_assign"),
        instantiations=("module_instantiation",),
        literals=("primary_literal", "integral_number", "decimal_number", "binary_number", "hex_number",
                  "octal_number", "string_literal", "unsigned_number", "real_number",
                  "unbased_unsized_literal", "time_literal", "constant_primary"),
        concatenations=("concatenation", "constant_concatenation", "expression"),
        concat_operators=("+", "|", "&", "^", "-", "*", "/", "%", ">>", "<<", "&&", "||"),
        identifiers=("simple_identifier", "hierarchical_identifier", "system_tf_identifier",
                     "parameter_identifier", "port_identifier", "variable_identifier",
                     "net_identifier", "hierarchical_variable_identifier", "hierarchical_net_identifier"),
        imports=("package_import_declaration", "package_import_item"),
        constants=("param_assignment", "specparam_assignment"),
        parameters=("tf_port_list", "tf_port_item"),
        escapes={"$system": 0, "$readmemh": 0, "$readmemb": 0, "$fopen": 0, "$sdf_annotate": 0},
        hdl=True,
    ),
    "vhdl": _t(
        calls=("procedure_call_statement", "function_call", "ambiguous_name"),
        callee_fields=("procedure", "function", "prefix"),
        argument_lists=("association_list", "expression_list"),
        argument_wrappers=("positional_association_element", "named_association_element"),
        argument_name_fields=("formal_part",),
        assignments=("simple_waveform_assignment", "simple_concurrent_signal_assignment",
                     "simple_variable_assignment", "conditional_waveform_assignment",
                     "conditional_concurrent_signal_assignment", "selected_waveform_assignment",
                     "selected_concurrent_signal_assignment", "conditional_variable_assignment",
                     "selected_variable_assignment", "simple_force_assignment"),
        instantiations=("component_instantiation_statement",),
        literals=("string_literal", "character_literal", "bit_string_literal", "integer_decimal",
                  "real_decimal", "based_literal", "based_integer", "physical_literal", "null"),
        concatenations=("simple_expression", "expression", "term", "factor", "relation"),
        concat_operators=("&", "+", "-", "*", "/", "mod", "rem", "and", "or", "xor", "not"),
        identifiers=("identifier", "simple_name", "selected_name"),
        imports=("use_clause", "library_clause", "context_clause"),
        constants=("constant_declaration",),
        parameters=("parameter_list", "interface_list"),
        escapes={},
        hdl=True,
        folds=True,
    ),
}
_TS_TABLES["systemverilog"] = _TS_TABLES["verilog"]


def table_for(language: str) -> Optional[CallTable]:
    """The call table for a language, or ``None`` when none is tabled."""
    return _TS_TABLES.get(language)


def tabled_languages() -> tuple:
    return tuple(sorted(_TS_TABLES))


# ---------------------------------------------------------------------------
# Reading nodes
#
# A parse-tree node is a value, not a stable object: two reads of the same
# node compare equal but are not the same object, so nodes here are compared
# by ``.id`` and never by identity.
# ---------------------------------------------------------------------------

_PUNCTUATION = frozenset({"(", ")", ",", ";", ".", "->", "::", "=>", "=", ":=", "<=", "{", "}", "[", "]",
                          "#", "!", "$", "new", "map", "port", "generic"})
_WRAPPERS = frozenset({"parenthesized_expression", "argument", "value_argument", "expression",
                       "primary", "mintypmax_expression", "param_expression", "constant_expression",
                       "constant_primary", "constant_param_expression", "constant_mintypmax_expression",
                       "waveform_element", "positional_association_element", "actual_part",
                       "actual_designator", "expression_statement", "expression_list", "cast_expression",
                       "as_expression", "non_null_expression", "unary_expression", "prefix_expression",
                       "reference_expression", "await_expression", "spread_element", "argument_list"})


def named_children(node) -> list:
    return [c for c in node.children if c.is_named and c.type not in ("comment", "line_comment",
                                                                        "block_comment")]


def field(node, *names):
    """The first of ``names`` that is a field on ``node``, or ``None``."""
    for name in names:
        try:
            found = node.child_by_field_name(name)
        except Exception:  # noqa: BLE001
            found = None
        if found is not None:
            return found
    return None


# What a name expression carries beside the names on its path: what is handed
# to a call on it, the types it is given, the index it is read at.
_BESIDE_NAMES = frozenset({
    "arguments", "argument_list", "value_arguments", "call_suffix", "bracketed_argument_list",
    "type_arguments", "type_argument_list", "template_argument_list", "indexing_suffix",
    "select", "bit_select", "constant_select", "constant_bit_select", "packed_dimension",
    "unpacked_dimension", "variable_dimension", "type_annotation", "do_block", "block"})
# Read at an index: the value is the first child, and the index names nothing.
_READ_AT = frozenset({"subscript_expression", "index_expression", "array_access", "ambiguous_name",
                      "element_access_expression", "element_reference", "array_declarator"})


def _names(node, table: CallTable, last_first: bool) -> Iterator:
    """The identifiers on the path an expression names, in the order they are
    written or the reverse of it."""
    stack = [node]
    while stack:
        n = stack.pop()
        kids = [c for c in n.children if c.is_named]
        if not kids:
            if n.type in table.identifiers:
                yield n
            continue
        if n.type in _READ_AT:
            kids = kids[:1]
        kids = [c for c in kids if c.type not in _BESIDE_NAMES and c.type not in table.argument_lists
                and c.type not in table.parameters]
        stack.extend(kids if last_first else reversed(kids))


# Names an object, a class or the whole program holds, marked as such.
_HELD_NAMES = frozenset({"instance_variable", "class_variable", "global_variable"})


def leaf_node(node, table: CallTable):
    """The identifier that is the last name a callee / target / type
    expression is written with, or ``None``."""
    return None if node is None else next(_names(node, table, True), None)


def leaf_name(node, table: CallTable) -> str:
    """The last name a callee / target / type expression is written with.

    ``a.b.c`` names ``c``; ``Sink::new`` names ``new``; ``obj->run`` names
    ``run``; ``make(x)[i].run<T>`` names ``run``: a receiver of any shape,
    what it is given and the types beside a name leave the leaf untouched.
    """
    if node is None:
        return ""
    found = leaf_node(node, table)
    if found is not None:
        return text(found).strip()
    if node.type in table.identifiers:
        return text(node).strip()
    if node.type in _HELD_NAMES:
        return text(node).strip().lstrip("@$")
    return ""


def called_path(node, callee, table: CallTable) -> str:
    """The dotted path of what a call calls, with the receiver a grammar
    keeps beside the callee rather than in it."""
    path = path_name(callee, table)
    receiver = field(node, "object", "scope", "receiver")
    if callee is None or receiver is None or receiver.start_byte <= callee.start_byte < receiver.end_byte:
        return path
    before = path_name(receiver, table)
    return f"{before}.{path}" if before else path


def is_read_from(node) -> bool:
    """Whether a name is written before others on its path (``name.other``)."""
    parent = node.parent
    kids = named_children(parent)
    return len(kids) > 1 and kids[0].id == node.id and (
        parent.type in _MEMBER or parent.type in (
            "navigation_expression", "scoped_identifier", "scoped_type_identifier", "qualified_identifier",
            "namespace_name", "qualified_name", "scope_resolution", "method_invocation", "call",
            "member_call_expression", "scoped_call_expression"))


# A target that stores into several places at once.
_SEVERAL = frozenset({"array_pattern", "object_pattern", "pair_pattern", "assignment_pattern",
                      "object_assignment_pattern", "rest_pattern", "expression_list", "tuple_expression",
                      "argument", "parenthesized_expression", "list_literal", "array_creation_expression",
                      "array_element_initializer", "left_assignment_list", "destructured_left_assignment",
                      "rest_assignment", "aggregate", "positional_element_association",
                      "named_element_association", "expression", "net_lvalue", "variable_lvalue"})


def stored_targets(target) -> list:
    """Every place an assignment's target stores into: the target itself, or
    each place it takes a value apart into."""
    out: list = []
    stack = [target]
    while stack:
        n = stack.pop()
        kids = named_children(n)
        if n.type in _SEVERAL and kids:
            stack.extend(reversed(kids))
        else:
            out.append(n)
    # A place read at an index is one place, whatever it is split into.
    return out if len(out) > 1 else [target]


def path_name(node, table: CallTable) -> str:
    """The dotted path a callee / target names, receivers included, with
    every separator folded to ``.`` (``Sink::new`` -> ``Sink.new``)."""
    if node is None:
        return ""
    parts = [text(n).strip() for n in _names(node, table, False)]
    parts = [p for p in parts if p]
    if not parts:
        raw = text(node).strip()
        for sep in ("::", "->", "?."):
            raw = raw.replace(sep, ".")
        return raw
    return ".".join(parts)


def callee_of(node, table: CallTable):
    """The callee node of a call, construction or macro node."""
    if node.type in table.constructors:
        found = field(node, *table.constructor_fields)
        if found is not None:
            return found
        for child in named_children(node):
            if child.type not in table.argument_lists:
                return child
        return None
    if node.type in table.macros:
        found = field(node, *table.macro_fields)
        if found is not None:
            return found
    found = field(node, *table.callee_fields) if table.callee_fields else None
    if found is not None:
        return found
    # Grammars without a callee field (Kotlin, Swift, the HDLs): the callee is
    # the first named child that is not the argument list.
    for child in named_children(node):
        if child.type in table.argument_lists or child.type in ("call_suffix",):
            continue
        return child
    return None


class Argument(NamedTuple):
    index: int           # 0-based position among the site's arguments
    name: str            # keyword / port name, "" for a positional argument
    node: object         # the value node
    spread: bool = False  # unpacked: it fills this position and any after it


# An argument that stands for any number of them.
_SPREADS = frozenset({"spread_element", "spread_expression", "splat_argument", "hash_splat_argument",
                      "variadic_unpacking", "variadic_argument", "parameter_pack_expansion"})


def _is_spread(node) -> bool:
    if node.type in _SPREADS:
        return True
    kids = named_children(node)
    return len(kids) == 1 and kids[0].type in _SPREADS and node.type in _WRAPPERS


def _unwrap(node, table: CallTable):
    """Strip transparent wrappers (parentheses, expression shells) down to
    the node that carries the value's form."""
    seen = 0
    while node is not None and seen < 12:
        seen += 1
        if node.type in table.literals or node.type in table.templates:
            return node
        kids = named_children(node)
        if node.type in _WRAPPERS and len(kids) == 1:
            node = kids[0]
            continue
        return node
    return node


def _is_listed_value(node, table: CallTable) -> bool:
    """Whether a braced list is one of the values a call is given rather than
    the list of them (``f(a, {b, c})``)."""
    return node.type == "initializer_list" and node.parent is not None \
        and node.parent.type in table.argument_lists


def arguments_of(node, table: CallTable) -> list:
    """The arguments a call, construction, macro or instantiation hands over,
    in order, each with its keyword or port name when it carries one."""
    lists = []
    for n in walk(node):
        if n.id == node.id:
            continue
        if n.type in table.argument_lists or n.type == "call_suffix":
            if n.type == "call_suffix" or _is_listed_value(n, table):
                continue
            # Only the site's own argument list: not one nested in an argument.
            parent = n.parent
            own = False
            while parent is not None:
                if parent.id == node.id:
                    own = True
                    break
                if parent.type in table.calls or parent.type in table.constructors or \
                        parent.type in table.macros or parent.type in table.instantiations:
                    break
                parent = parent.parent
            if own:
                lists.append(n)
    if not lists and node.type in table.macros:
        lists = [c for c in named_children(node) if c.type == "token_tree"]
    out: list = []
    index = 0
    given = field(node, "arguments")
    if given is not None and given.type in table.templates:
        # A tagged template hands over its text, then each value in it.
        out.append(Argument(0, "", given))
        return out + [Argument(i, "", n) for i, n in enumerate(
            (n for n in given.children if n.type in table.substitutions), 1)]
    if node.type in table.macros:
        for lst in lists[:1]:
            group: list = []
            for child in [*lst.children[1:-1], None]:
                if child is None or text(child) == ",":
                    if group:
                        # Several tokens are an expression nothing has parsed.
                        out.append(Argument(index, "", _unwrap(group[0], table), len(group) > 1))
                        index += 1
                    group = []
                else:
                    group.append(child)
        return out
    for lst in lists:
        for child in named_children(lst):
            if child.type in table.argument_lists and not _is_listed_value(child, table):
                continue
            name = ""
            value = child
            if child.type in table.argument_wrappers:
                named = field(child, *table.argument_name_fields)
                kids = named_children(child)
                if named is not None:
                    name = text(named).strip()
                    value = field(child, "value", "actual_part") or (kids[-1] if kids else child)
                elif len(kids) >= 2 and any(t.type in ("=", ":", "=>") for t in child.children) \
                        and kids[0].type in table.identifiers:
                    name = text(kids[0]).strip()
                    value = kids[-1]
                else:
                    value = field(child, "value", "actual_part") or (kids[0] if kids else child)
            elif child.type in ("named_port_connection", "named_parameter_assignment", "named_argument"):
                kids = named_children(child)
                if kids:
                    name = text(kids[0]).strip()
                    value = kids[-1] if len(kids) > 1 else child
            elif child.type in ("keyword_argument", "pair"):
                kids = named_children(child)
                if len(kids) >= 2:
                    name = text(kids[0]).strip()
                    value = kids[-1]
            if child.type == "hash_splat_argument":
                name = "**"
            out.append(Argument(index, name, _unwrap(value, table), _is_spread(child)))
            index += 1
    return out


def assignment_of(node, table: CallTable):
    """``(target node, value nodes)`` for an assignment node, else ``None``."""
    for target_field, value_field in table.assignment_fields:
        target = field(node, target_field)
        value = field(node, value_field)
        if target is not None and value is not None:
            return target, [value]
    kids = named_children(node)
    if table.hdl:
        if node.type == "continuous_assign":
            targets: list = []
            for n in walk(node):
                if n.type == "net_assignment":
                    inner = assignment_of(n, table)
                    if inner:
                        targets.append(inner)
            return targets[0] if targets else None
        if node.type == "operator_assignment":
            values = [c for c in kids if c.type not in ("variable_lvalue", "assignment_operator")]
            return (kids[0], values) if kids and values else None
        lvalue = next((c for c in kids if c.type.endswith("lvalue")), None)
        values = [] if lvalue is None else [
            c for c in kids if c.id != lvalue.id and c.type not in ("assignment_operator",)]
        if lvalue is not None and values:
            if node.type in ("variable_decl_assignment", "net_decl_assignment"):
                return None
            return lvalue, values
        if node.type in ("variable_decl_assignment", "net_decl_assignment") and len(kids) >= 2:
            return kids[0], kids[1:]
        # VHDL: target field plus waveforms
        target = field(node, "target")
        if target is not None:
            values = [n for n in walk(node) if n.type == "expression" and n.id != target.id]
            return (target, values) if values else None
        return None
    if len(kids) >= 2:
        return kids[0], [kids[-1]]
    return None


def declaration_of(node, table: CallTable):
    """``(name node, value node)`` for a declarator node, else ``None``."""
    for name_field, value_field in table.declaration_fields:
        name = field(node, name_field)
        value = field(node, value_field)
        if name is not None and value is not None:
            return name, value
    kids = named_children(node)
    if node.type == "property_declaration":  # Kotlin / Swift
        name = None
        for n in walk(node):
            if n.type in ("variable_declaration", "pattern"):
                ident = next((c for c in walk(n) if c.type in table.identifiers), None)
                if ident is not None:
                    name = ident
                    break
        value = kids[-1] if kids else None
        if name is not None and value is not None and value.id != name.id and \
                value.type not in ("modifiers", "binding_pattern_kind", "variable_declaration",
                                   "value_binding_pattern", "pattern", "type_annotation"):
            return name, value
        return None
    if node.type in ("const_spec", "var_spec"):
        name = field(node, "name")
        value = field(node, "value")
        if name is not None and value is not None:
            inner = named_children(value)
            return name, (inner[0] if value.type == "expression_list" and inner else value)
        return None
    if node.type == "variable_declarator" and len(kids) >= 2:
        return kids[0], kids[-1]
    if node.type == "const_element" and len(kids) >= 2:
        return kids[0], kids[-1]
    if node.type in ("param_assignment", "specparam_assignment") and kids:
        return kids[0], (kids[-1] if len(kids) > 1 else kids[0])
    if node.type == "constant_declaration":
        names = [n for n in walk(node) if n.type == "identifier"]
        value = next((c for c in kids if c.type in ("default_expression", "expression")), None)
        if names:
            return names[0], (value if value is not None else names[0])
        return None
    if node.type == "preproc_def":
        name = field(node, "name")
        value = field(node, "value")
        if name is not None and value is not None:
            return name, value
        return None
    if node.type == "declaration":  # C / C++: const T x = value;
        for n in walk(node):
            if n.type == "init_declarator":
                return declaration_of(n, table)
        return None
    if node.type == "field_declaration":  # Java / C#
        for n in walk(node):
            if n.type == "variable_declarator":
                return declaration_of(n, table)
        return None
    if node.type == "let_declaration":
        pattern = field(node, "pattern")
        value = field(node, "value")
        if pattern is not None and value is not None:
            return pattern, value
        return None
    if node.type == "init_declarator" and len(kids) >= 2:
        return kids[0], kids[-1]
    if node.type == "assignment" and len(kids) >= 2:  # Ruby constants
        return kids[0], kids[-1]
    return None


def instantiation_of(node, table: CallTable):
    """``(type node, [Argument])`` for an HDL instantiation, else ``None``."""
    if node.type == "module_instantiation":
        type_node = field(node, "instance_type")
        if type_node is None:
            type_node = next((c for c in named_children(node) if c.type in table.identifiers), None)
        args: list = []
        index = 0
        for n in walk(node):
            if n.type == "list_of_port_connections":
                for conn in named_children(n):
                    kids = named_children(conn)
                    if conn.type == "named_port_connection":
                        name = text(kids[0]).strip() if kids else ""
                        value = field(conn, "connection") or (kids[-1] if len(kids) > 1 else None)
                    else:
                        name = ""
                        value = kids[0] if kids else None
                    if value is not None:
                        args.append(Argument(index, name, _unwrap(value, table)))
                    index += 1
        return type_node, args
    if node.type == "component_instantiation_statement":
        type_node = None
        for n in walk(node):
            if n.type in ("component_instantiation", "entity_instantiation", "configuration_instantiation"):
                type_node = field(n, "component", "entity", "configuration")
                if type_node is None:
                    type_node = next((c for c in named_children(n) if c.type in table.identifiers), None)
                break
        args: list = []
        index = 0
        for n in walk(node):
            if n.type == "port_map_aspect":
                for lst in walk(n):
                    if lst.type != "association_list":
                        continue
                    for elem in named_children(lst):
                        kids = named_children(elem)
                        formal = field(elem, "formal_part")
                        actual = field(elem, "actual_part")
                        name = text(formal).strip() if formal is not None else ""
                        value = actual if actual is not None else (kids[-1] if kids else None)
                        if value is not None:
                            args.append(Argument(index, name, _unwrap(value, table)))
                        index += 1
        return type_node, args
    return None


_CONSTRUCTOR_NAMES = frozenset({"constructor", "__construct", "initialize"})


#: A function written as a value, under each name a grammar has for one.
_FUNCTION_VALUES = frozenset({"lambda_literal", "lambda_expression", "func_literal", "closure_expression"})


def function_types(language: str) -> frozenset:
    """The node types of a function of any sort."""
    grammar = _TS_GRAMMARS.get(language)
    if grammar is None:
        return frozenset()
    kinds = grammar.functions | grammar.methods | grammar.value_functions | _FUNCTION_VALUES | {"init_declaration"}
    return kinds | {"class_constructor_declaration"} if language in ("verilog", "systemverilog") else kinds


def definition_nodes(root, language: str) -> Iterator:
    """Every function / task / procedure definition node in a tree, with
    the name it declares and its parameter names (over-approximate: every
    identifier under the parameter list, types included)."""
    from .definitions import _node_name

    grammar = _TS_GRAMMARS.get(language)
    table = _TS_TABLES.get(language)
    if grammar is None or table is None:
        return
    kinds = function_types(language)
    for node in walk(root):
        if node.type not in kinds:
            continue
        holder = node.parent
        if node.type not in grammar.value_functions and node.type not in _FUNCTION_VALUES:
            name = _node_name(node, language)
            if name in _CONSTRUCTOR_NAMES or node.type == "init_declaration":
                # Called by constructing its class, so known by the class's name.
                while holder is not None and holder.type not in grammar.classes:
                    holder = holder.parent
                name = _node_name(holder, language) if holder is not None else name
        else:
            # A function written as a value: known by the name it is bound to.
            while holder is not None and holder.type in _WRAPPERS:
                holder = holder.parent
            found = None
            if holder is not None and holder.type in table.assignments:
                found = assignment_of(holder, table)
            elif holder is not None and holder.type in table.declarations:
                found = declaration_of(holder, table)
            key = field(holder, "name", "key", "property") if holder is not None else None
            name = leaf_name(found[0] if found else key, table)
        params: set = set()
        for n in walk(node):
            if n.type in table.parameters:
                for ident in walk(n):
                    if ident.type in table.identifiers and not any(c.is_named for c in ident.children):
                        params.add(text(ident).strip())
        if not params and language in ("kotlin", "swift"):
            for n in walk(node):
                if n.type in ("parameter", "function_value_parameter", "lambda_parameters",
                              "lambda_parameter", "lambda_function_type_parameters"):
                    for ident in walk(n):
                        if ident.type in table.identifiers:
                            params.add(text(ident).strip())
        yield node, name, params


def mentions(node, names: set, table: CallTable) -> bool:
    """Whether an expression names any of ``names`` (a parameter of the
    enclosing definition, say)."""
    if node is None or not names:
        return False
    for n in walk(node):
        if n.type in table.identifiers and text(n).strip() in names:
            return True
    return False


_TEXT_TYPES = frozenset({"bare_string", "bare_symbol", "delimited_symbol", "simple_symbol"})
_TEXT_START = re.compile(r"^[A-Za-z@$:%]{0,3}#*(?=[\"'`])")
_CODE_IN_NAME = re.compile(r"\\u")


def text_naming(node, table: CallTable, names, marks: str = "") -> str:
    """The one of ``names`` a piece of text written in the source is, or
    ``""``. ``marks``: characters the language writes around a member's name
    in text."""
    if node.type not in _TEXT_TYPES and not (
            (node.type in table.literals or node.type in table.templates) and text(node)[-1:] in "\"'`#"):
        return ""
    return named_in(_TEXT_START.sub("", text(node).strip()).strip("\"'`#:" + marks), names, table.folds)


# What the JavaScript and TypeScript grammars reject though the language takes
# it: a module named where a type stands, and an ampersand in a page's text.
_RESPELLED = frozenset({"javascript", "typescript", "tsx"})
_MODULE_NAMED = re.compile(r"""\bimport\(\s*(["'])[\w./@~:#-]+\1\s*(?:,\s*)?\)""")
_LONE_AMPERSAND = re.compile(r"(?<!&)&(?![&=])")


def respelled(content: str, language: str) -> str:
    """``content`` with what its grammar rejects written another way, as long
    and on the same lines. A module named by a text becomes a name, and a
    lone ``&`` a ``|``, which stands wherever it does: neither holds a call or
    a name of its own, so the calls and names read are the ones written."""
    if language not in _RESPELLED:
        return content
    named = _MODULE_NAMED.sub(
        lambda m: "_" * len("import(") + re.sub(r"[^\n]", " ", m.group()[len("import("):]), content)
    return _LONE_AMPERSAND.sub("|", named)


def _numbers(root, table: CallTable) -> set:
    """Names that hold a number whenever they are read: every statement that
    binds one gives it a number. As an index, such a name picks an element
    and never a member by its name."""
    counts = binding_counts(root, table)
    stored: dict = {}
    for node in walk(root):
        if node.type in table.declarations or node.type in table.assignments:
            found = declaration_of(node, table) if node.type in table.declarations else None
            if found is None and node.type in table.assignments:
                pair = assignment_of(node, table)
                found = (pair[0], pair[1][0]) if pair and pair[1] else None
            if found is not None and found[0].type in table.identifiers:
                stored.setdefault(text(found[0]).strip(), []).append((node, found[1]))
    known: set = set()
    grew = True
    while grew:
        grew = False
        for name, places in stored.items():
            if name not in known and len(places) == counts.get(name, 0) and any(
                    n.type in table.declarations for n, _v in places) and all(
                        _is_number(v, table, known) for _n, v in places):
                known.add(name)
                grew = True
    return known


def _is_number(node, table: CallTable, known: set) -> bool:
    node = _unwrap(node, table)
    if node.type in ("number", "update_expression"):
        return True
    if node.type in table.identifiers:
        return text(node).strip() in known
    if node.type not in table.concatenations:
        return False
    operators = [text(c).strip() for c in node.children if not c.is_named]
    if operators and all(op in ("-", "*", "/", "%", "**", "<<", ">>", ">>>", "&", "|", "^") for op in operators):
        return True         # these give a number whatever they are given
    return operators == ["+"] and all(_is_number(c, table, known) for c in named_children(node))


# What a member read by a computed name may be handed to and still not be
# called: a comparison, a test, a store into it, another member of it.
_TESTS = frozenset({"===", "!==", "==", "!=", "<", ">", "<=", ">=", "in", "instanceof",
                    "-", "*", "/", "%", "**", "<<", ">>", ">>>", "&", "|", "^"})
_CALLS_IT = frozenset({"call", "apply", "bind"})
# Expressions whose value is one of those written in them.
_PASSED_ON = frozenset({"parenthesized_expression", "as_expression", "satisfies_expression",
                        "non_null_expression"})
_EITHER = frozenset({"||", "&&", "??"})
# What a page's own element is given and only shows.
_SHOWN = re.compile(r"(?:className|id|title|alt|key)$|(?:aria|data)-")
# What a written table may be made of for every value in it to be shown.
_WRITTEN_VALUES = frozenset({"object", "array", "pair", "string", "string_fragment", "escape_sequence",
                             "number", "true", "false", "null", "property_identifier", "comment",
                             "as_expression", "unary_expression"})
_READS_OF_TABLE = frozenset({"Object.keys", "Object.values", "Object.entries"})


class _Lookups:
    """What becomes of a member looked up by a computed name in one file."""

    def __init__(self, root, table: CallTable) -> None:
        self.root, self.table = root, table
        self._uses: dict | None = None
        self._counts: dict = {}
        self._judged: dict = {}

    def harmless(self, node) -> bool:
        """Whether the member ``node`` takes is no function of the scope's, or
        is one that nothing calls or hands on."""
        return self._written(field(node, "object")) or self._only_read(node)

    def _uses_of(self, name: str) -> list:
        """Every place the file writes ``name`` as a name of its own."""
        if self._uses is None:
            self._uses = {}
            for node in walk(self.root):
                if node.type != "property_identifier" and not any(c.is_named for c in node.children) \
                        and _NAME_ALONE.fullmatch(text(node)):
                    self._uses.setdefault(text(node), []).append(node)
            self._counts = binding_counts(self.root, self.table)
        return self._uses.get(name, [])

    def _declared(self, name: str):
        """``(name node, value)`` of a constant of the file's own that is
        bound once and not exported, or ``None``."""
        for use in self._uses_of(name):
            holder = use.parent
            if holder is not None and holder.type == "variable_declarator" and _same(field(holder, "name"), use):
                kept = holder.parent
                if self._counts.get(name) == 1 and kept.type == "lexical_declaration" \
                        and text(kept).startswith("const") \
                        and (kept.parent is None or kept.parent.type != "export_statement"):
                    return use, field(holder, "value")
        return None

    def _written(self, node) -> bool:
        """Whether ``node`` is a constant table with every value written in it,
        which the file only reads."""
        if node is None or node.type != "identifier":
            return False
        name = text(node)
        if name not in self._judged:
            self._judged[name] = False
            found = self._declared(name)
            self._judged[name] = found is not None and found[1] is not None and self._shown(found[1]) and all(
                _same(use, found[0]) or self._read_of_table(use) for use in self._uses_of(name))
        return self._judged[name]

    @staticmethod
    def _shown(value) -> bool:
        if value.type == "as_expression":
            value = value.children[0]
        return value.type in ("object", "array") and all(
            n.type in _WRITTEN_VALUES for n in walk(value) if n.is_named)

    def _read_of_table(self, use) -> bool:
        parent = use.parent
        if parent.type in ("member_expression", "subscript_expression") and _same(field(parent, "object"), use):
            while parent is not None and parent.type in ("member_expression", "subscript_expression"):
                if _is_stored(parent, self.table):
                    return False
                parent = parent.parent
            return True
        if parent.type == "type_query":
            return True
        call = parent.parent
        return parent.type == "arguments" and len(parent.named_children) == 1 and call.type == "call_expression" \
            and text(field(call, "function")) in _READS_OF_TABLE and not self._uses_bound("Object")

    def _uses_bound(self, name: str) -> bool:
        self._uses_of(name)
        return name in self._counts

    def _only_read(self, node) -> bool:
        """Whether the value at ``node`` is tested, shown as text or asked for
        a member, there or under the one name it is given."""
        inner, parent = node, node.parent
        while parent is not None:
            kind = parent.type
            if kind in _PASSED_ON:
                inner, parent = parent, parent.parent
                continue
            if kind == "ternary_expression":
                if _same(field(parent, "condition"), inner):
                    return True
                inner, parent = parent, parent.parent
                continue
            if kind == "binary_expression":
                signs = [text(c).strip() for c in parent.children if not c.is_named]
                if any(s in _EITHER for s in signs):
                    inner, parent = parent, parent.parent
                    continue
                return any(s in _TESTS for s in signs)
            break
        if parent is None:
            return False
        if parent.type == "member_expression":
            return _same(field(parent, "object"), inner) and text(field(parent, "property")).strip() not in _CALLS_IT
        if parent.type == "unary_expression" or parent.type == "expression_statement":
            return True
        if inner.type == "parenthesized_expression" and parent.type in (
                "if_statement", "while_statement", "do_statement"):
            return True
        if parent.type == "template_substitution":
            holder = parent.parent.parent
            return holder is None or holder.type != "call_expression"
        if parent.type == "jsx_expression":
            return self._page_shows(parent)
        if parent.type == "variable_declarator" and _same(field(parent, "value"), inner):
            return self._held(field(parent, "name"))
        return False

    def _held(self, name) -> bool:
        if name is None or name.type != "identifier":
            return False
        key = ("held", text(name))
        if key not in self._judged:
            self._judged[key] = False
            found = self._declared(text(name))
            self._judged[key] = found is not None and _same(found[0], name) and all(
                _same(use, name) or self._only_read(use) for use in self._uses_of(text(name)))
        return self._judged[key]

    @staticmethod
    def _page_shows(shown) -> bool:
        """Whether a page's own element (``div``, not a component, which may
        call what it is given) shows a value as text."""
        holder = shown.parent
        if holder.type == "jsx_attribute":
            tag = field(holder.parent, "name")
            return tag is not None and text(tag)[:1].islower() and "." not in text(tag) \
                and bool(_SHOWN.match(text(holder.children[0])))
        if holder.type != "jsx_element":
            return False
        tag = field(field(holder, "open_tag"), "name")
        return tag is not None and text(tag)[:1].islower() and "." not in text(tag)


_NAME_ALONE = re.compile(r"[A-Za-z_$][\w$]*")


def computed_members(root, table: CallTable) -> Iterator:
    """Every place a member is taken by a name the source computes."""
    if not table.computed:
        return
    numbers = None
    lookups = _Lookups(root, table)
    for node in walk(root):
        if node.type not in table.computed:
            continue
        inside = table.computed[node.type]
        index = field(node, inside) if inside else next(iter(named_children(node)), None)
        if index is None:
            continue
        index = _unwrap(index, table)
        if index.type in table.literals and not any(n.type in table.substitutions for n in walk(index)):
            continue        # text there is read by ``text_naming``
        if index.type in table.templates and not any(n.type in table.substitutions for n in walk(index)):
            continue
        parent = node.parent
        if not inside:
            if parent is not None and parent.type == "pair":
                continue    # a key an object is built with, not a member taken from one
        elif parent is not None:
            if parent.type == "assignment_expression" and _same(field(parent, "left"), node):
                continue
            if lookups.harmless(node):
                continue
        if numbers is None:
            numbers = _numbers(root, table)
        if not _is_number(index, table, numbers):
            yield node


# A function written where it is handed over, whose body is read there.
_WRITTEN_FUNCTIONS = frozenset({"anonymous_function", "anonymous_function_creation_expression", "arrow_function",
                                "lambda", "null", "nil"})


def _is_shown_text(node, table: CallTable) -> bool:
    return (node.type in table.literals or node.type in table.templates) and not any(
        n.type in table.substitutions for n in walk(node) if n.id != node.id)


def _is_shown_function(node, table: CallTable) -> bool:
    """Whether a function handed over is written there: its body, or its name
    as one piece of text, which ``text_naming`` reads."""
    node = _unwrap(node, table)
    if node.type in _WRITTEN_FUNCTIONS or _is_shown_text(node, table):
        return True
    if node.type == "array_creation_expression":
        held = named_children(node)
        return bool(held) and _is_shown_text(_unwrap(named_children(held[-1])[-1], table), table)
    # ``name(...)``: the function of that name, which the call itself shows.
    return node.type in table.calls and any(n.type == "variadic_placeholder" for n in walk(node))


def unseen_callback(node, leaf: str, table: CallTable) -> bool:
    """Whether a call hands a function it will run to one of the language's
    own, without showing which."""
    if leaf == "to_proc" and table.callbacks:
        given = field(node, "receiver")
        # A function made from a name: which one is shown by a symbol, or by
        # the call that made what is asked.
        return given is not None and given.type != "simple_symbol" and not (
            given.type in ("lambda", "call") and text(field(given, "method") or given).startswith(
                ("lambda", "proc", "method", "->")))
    places = table.callbacks.get(leaf.lower() if table.folds else leaf)
    if places is None or any(c.type in ("block", "do_block") for c in node.children):
        return False
    args = arguments_of(node, table)
    if any(a.spread for a in args):
        return True
    if any(a.name for a in args):
        return not all(_is_shown_function(a.node, table) for a in args if "call" in a.name or not a.name)
    held = [args[p] for p in places if -len(args) <= p < len(args)]
    if leaf.lower() == "preg_replace_callback_array":
        held = [e for a in held for e in named_children(a.node)] if all(
            a.node.type == "array_creation_expression" for a in held) else held
        return not all(_is_shown_function(named_children(e)[-1] if named_children(e) else e, table) for e in held)
    return not all(_is_shown_function(a.node, table) for a in held)


def functions_from_pieces(root, table: CallTable) -> Iterator:
    """Every ``[object, name]`` whose name is text put together there: in PHP
    a function anything may be handed and call."""
    for node in walk(root) if "array_map" in table.callbacks else ():
        held = named_children(node) if node.type == "array_creation_expression" else []
        if len(held) != 2:
            continue
        last = _unwrap(named_children(held[1])[-1], table) if named_children(held[1]) else held[1]
        if last.type in table.concatenations and any(text(c) == "." for c in last.children) \
                or last.type in table.templates and not _is_shown_text(last, table):
            yield node


# Functions that store into the members of what they are given.
_STORING = ("Object.assign", "Object.defineProperty", "Object.defineProperties", "Reflect.set")


def stores_by_name(root, table: CallTable, names) -> Iterator:
    """``(node, note)`` for every place that may store into one of ``names``
    without writing it as a target: its name as text (but where the text only
    reads an entry, or keys one of a structure written there), a member
    named by a computed value, a function that stores what it is given."""
    numbers = None
    for node in walk(root):
        name = text_naming(node, table, names, "@=")
        parent = node.parent
        if name:
            entry = parent is not None and (
                parent.type in ("pair", "array_element_initializer", "hash_key_symbol")
                or parent.type in _READ_AT and not _is_stored(parent, table)
                or parent.type == "binary_expression")
            if not entry and not is_import_context(node, table):
                yield node, f"the name of sink '{name}' is written as text"
        elif node.type in table.calls:
            if called_path(node, callee_of(node, table), table).endswith(_STORING):
                yield node, "a function stores into the members of what it is given"
        elif node.type in table.computed and table.computed[node.type] and _is_stored(node, table):
            index = _unwrap(field(node, table.computed[node.type]), table)
            if index.type in table.literals or index.type in table.templates and not any(
                    n.type in table.substitutions for n in walk(index)):
                continue
            if numbers is None:
                numbers = _numbers(root, table)
            if not _is_number(index, table, numbers):
                yield node, "a member named by a computed value is stored into"
        elif node.type in table.variable_callee and node.type == "member_access_expression" \
                and _is_stored(node, table) and field(node, "name") is not None \
                and field(node, "name").type not in ("name",):
            yield node, "a member named by a computed value is stored into"


def _is_stored(node, table: CallTable) -> bool:
    """Whether a place is what an assignment stores into, alone or as one of
    several."""
    inner, parent = node, node.parent
    while parent is not None and parent.type in _SEVERAL:
        inner, parent = parent, parent.parent
    if parent is None or parent.type not in table.assignments:
        return False
    pair = assignment_of(parent, table)
    return pair is not None and pair[0].id == inner.id


def _same(one, other) -> bool:
    return one is not None and one.id == other.id


def written_in_codes(root, table: CallTable) -> Iterator:
    """Identifiers with a letter written as its code: another spelling of a
    name, which nothing here compares."""
    for node in walk(root):
        if node.type in table.identifiers and _CODE_IN_NAME.search(text(node)):
            yield node


def quoted_names(root, table: CallTable, names) -> Iterator:
    """Identifiers that are one of ``names`` once the marks a language lets a
    name be quoted with are taken off: another spelling of it."""
    wanted = {n.lower() if table.folds else n for n in names}
    for node in walk(root):
        if any(c.is_named for c in node.children) or not (
                node.type in table.identifiers or node.type.startswith(("escaped_", "extended_"))):
            continue
        written = text(node).strip()
        plain = written.removeprefix("r#").strip("@`\\")
        if plain != written and (plain.lower() if table.folds else plain) in wanted:
            yield node


def is_import_context(node, table: CallTable) -> bool:
    parent = node
    while parent is not None:
        if parent.type in table.imports or parent.type in table.aliases:
            return True
        parent = parent.parent
    return False


def line_of(node) -> int:
    return node.start_point[0] + 1


# ---------------------------------------------------------------------------
# Constants and aliases
# ---------------------------------------------------------------------------

def _is_top_level(node) -> bool:
    """Whether a declaration sits at module, class or package scope rather
    than inside a function body."""
    parent = node.parent
    depth = 0
    while parent is not None and depth < 6:
        t = parent.type
        if t in ("function_body", "block", "compound_statement", "statement_list", "statements",
                 "function_statement_or_null", "seq_block", "sequence_of_statements",
                 "process_statement", "always_construct", "initial_construct",
                 "function_body_declaration", "task_body_declaration", "method_declaration",
                 "function_declaration", "function_definition", "function_item",
                 "method_definition", "arrow_function", "function_expression", "lambda_expression"):
            return False
        if t in ("program", "source_file", "translation_unit", "compilation_unit", "design_file",
                 "module_declaration", "architecture_body", "package_declaration", "package_body",
                 "class_body", "class_declaration", "declaration_list", "namespace_declaration",
                 "declarative_part", "entity_declaration", "interface_declaration",
                 "module_item", "module_or_generate_item", "package_or_generate_item_declaration"):
            return True
        parent = parent.parent
        depth += 1
    return True


# Nodes every name in which is bound by the node: a parameter, a caught
# error, a pattern a value is taken apart by. A name bound by one of these is
# another value than a constant of the same name, wherever it is read.
_BINDERS = frozenset({
    "parameter", "formal_parameter", "closure_parameters", "lambda_parameters", "lambda_parameter",
    "implicit_parameter", "catch_formal_parameter", "catch_declaration", "exception_variable",
    "structured_binding_declarator", "left_assignment_list", "multi_variable_declaration",
    "declaration_expression", "class_parameter", "identifier_list",
    "list_of_port_identifiers", "list_of_genvar_identifiers", "static_variable_declaration",
    "global_declaration"})
# The same, where only the named field of the node is bound.
_BINDER_FIELDS = {
    "arrow_function": ("parameter",), "lambda_expression": ("parameters",),
    "catch_clause": ("parameter", "name"), "instanceof_expression": ("name",),
    "for_in_statement": ("left",), "foreach_statement": ("left",), "range_clause": ("left",),
    "enhanced_for_statement": ("name",), "for_range_loop": ("declarator",),
    "for_expression": ("pattern",), "for": ("pattern",), "for_statement": ("item",),
    "let_condition": ("pattern",), "let_declaration": ("pattern",), "match_arm": ("pattern",),
    "type_switch_statement": ("alias",), "if_statement": ("bound_identifier",),
    "guard_statement": ("bound_identifier",), "while_statement": ("bound_identifier",),
    "catch_block": ("error",), "short_var_declaration": ("left",), "assignment_statement": ("left",),
    "var_spec": ("name",), "const_spec": ("name",), "assignment_expression": ("left",),
    "init_declarator": ("declarator",), "declaration": ("declarator",),
    "variable_declarator": ("name",), "property_declaration": ("name",), "resource": ("name",),
    "operator_assignment": ("left",), "augmented_assignment_expression": ("left",),
    "receive_statement": ("left",), "from_clause": ("name",), "ansi_port_declaration": ("port_name",),
    "variable_decl_assignment": ("name",), "parameter_specification": ("name",)}
# The same, where the names are the node's own children of these types.
_BINDER_CHILDREN = {
    "variable_declaration": ("simple_identifier",), "catch_block": ("simple_identifier",),
    "foreach_statement": ("variable_name", "pair", "by_ref", "list_literal"),
    "variable_decl_assignment": ("simple_identifier",), "net_decl_assignment": ("simple_identifier",),
    "genvar_initialization": ("simple_identifier",)}
# Inside a binder, what is read rather than bound: a type, a default, a size.
_READ_FIELDS = ("type", "value", "default_value", "size", "returns", "return_type", "right",
                "arguments", "index", "indices", "object", "operand", "argument")
_READ_TYPES = frozenset({
    "subtype_indication", "type_annotation", "user_type", "data_type", "data_type_or_implicit",
    "packed_dimension", "unpacked_dimension", "variable_dimension", "default_expression", "expression",
    "constant_expression", "class_type", "type_list", "catch_type", "indexing_suffix", "call_suffix",
    "bracketed_argument_list", "subscript_argument_list", "select", "select1", "bit_select",
    "constant_select", "constant_select1", "constant_bit_select"})
# An element of a value: the value is what a store changes, never its index.
_INDEXED = frozenset({"subscript_expression", "index_expression", "array_access", "ambiguous_name",
                      "element_access_expression", "element_reference"})
# A member of a value: a store changes the member and the value holding it.
_MEMBER = frozenset({"member_expression", "member_access_expression", "field_access",
                     "field_expression", "selector_expression"})


def _bound_in(node, table: CallTable) -> Iterator:
    """The identifier nodes a binder binds: every one in it that is not part
    of a type, a default value, a size or an index."""
    if node.type in table.identifiers and not any(c.is_named for c in node.children) \
            or node.type in ("shorthand_property_identifier_pattern", "hash_key_symbol"):
        yield node
        return
    if node.type in _INDEXED or node.type in _MEMBER:
        for child in named_children(node)[:1 if node.type in _INDEXED else None]:
            yield from _bound_in(child, table)
        return
    read = {found.id for name in _READ_FIELDS for found in [field(node, name)] if found is not None}
    default = False
    for child in node.children:
        if child.type in ("=", ","):
            default = child.type == "="
        elif child.is_named and not default and child.id not in read and child.type not in _READ_TYPES:
            yield from _bound_in(child, table)


def _binders(node, table: CallTable) -> Iterator:
    kind = node.type
    if kind in _BINDERS or kind in table.parameters or (
            kind.endswith("_pattern") and kind not in table.literals) or kind == "pattern":
        yield node
    for name in _BINDER_FIELDS.get(kind, ()):
        for index, child in enumerate(node.children):
            if child.is_named and node.field_name_for_child(index) == name:
                yield child
    kinds = _BINDER_CHILDREN.get(kind, ())
    if kinds:
        # A foreach reads its first child, the collection, and binds the rest.
        kids = named_children(node)
        for child in kids[1:] if kind == "foreach_statement" else kids:
            if child.type in kinds:
                yield child


def binding_counts(root, table: CallTable) -> dict:
    """How many times each name is bound in a tree (declared, assigned, a
    parameter, a loop's or a pattern's name, a caught error), so a constant is
    one bound exactly once."""
    bound: dict = {}

    def add(name: str, node) -> None:
        if name:
            bound.setdefault(name, set()).add((node.start_byte, node.end_byte))

    for node in walk(root):
        found = None
        if node.type in table.assignments:
            stored = assignment_of(node, table)
            for ident in _bound_in(stored[0], table) if stored is not None else ():
                add(text(ident).strip(), ident)
        elif node.type in table.declarations or node.type in table.constants:
            found = declaration_of(node, table)
        if found is not None:
            last = found[0]
            for n in walk(found[0]):
                if n.type in table.identifiers and not any(c.is_named for c in n.children):
                    last = n
            add(leaf_name(found[0], table), last)
        for binder in _binders(node, table):
            for ident in _bound_in(binder, table):
                add(text(ident).strip(), ident)
    return {name: len(places) for name, places in bound.items()}


def nothing_known(_node) -> Optional[Form]:
    """For :func:`classify_value`: no name stands for a value."""
    return None


def constant_bindings(root, table: CallTable) -> dict:
    """``{name: Form}`` for every parameter or constant of a hardware
    description bound once, whatever its value: it is a compile-time value by
    construction. Every other language is read by ``languages.constants``."""
    counts = binding_counts(root, table)
    out: dict = {}
    for node in walk(root):
        if node.type not in table.constants:
            continue
        found = declaration_of(node, table)
        if found is None:
            continue
        name = leaf_name(found[0], table)
        if name and counts.get(name, 0) == 1 and _is_top_level(node):
            out[name] = Form(FORM_NAMED_CONSTANT, f"'{name}' is a declared parameter / constant", "")
    return out


def renamings(root, table: CallTable) -> list:
    """``(new name, the name it is given to, shared)`` for every import under
    another name and every name bound to a bare reference. ``shared``: other
    files may use the new name, since it is bound outside any function or by
    a store that declares nothing."""
    out: list = []
    for node in walk(root):
        if node.type in table.aliases:
            pairs = []
            for source_field, alias_field in table.alias_fields:
                src = field(node, source_field)
                alias = field(node, alias_field)
                if src is not None and alias is not None:
                    pairs.append((src, alias))
            if not pairs:
                kids = named_children(node)
                if node.type == "using_directive":
                    named = field(node, "name")     # written before what it names
                    if named is not None and len(kids) >= 2:
                        pairs.append((kids[-1], named))
                elif len(kids) >= 2:
                    pairs.append((kids[0], kids[-1]))
            out += [(leaf_name(alias, table), leaf_name(src, table), True) for src, alias in pairs]
        elif node.type in table.declarations or node.type in table.assignments:
            found = declaration_of(node, table) if node.type in table.declarations else None
            stored = found is None and node.type in table.assignments
            if stored:
                pair = assignment_of(node, table)
                found = (pair[0], pair[1][0]) if pair and pair[1] else None
            if found is None:
                continue
            value = _unwrap(found[1], table)
            if value.type in table.identifiers or _is_member_reference(value, table):
                out.append((leaf_name(found[0], table), leaf_name(value, table), stored or _is_top_level(node)))
    return [(alias, source, shared) for alias, source, shared in out if alias and source and alias != source]


def close_renamings(found: list, leaves, fold: bool = False) -> dict:
    """``{new name: (the leaf it stands for, shared)}`` for every name that
    stands for one of ``leaves``, by any number of renamings. One of
    ``leaves`` that also stands for another is given too: it is both."""
    def key(name: str) -> str:
        return name.lower() if fold else name

    stands = {key(n): n for n in leaves}
    out: dict = {}
    grew = True
    while grew:         # each round names or shares one more, so the names bound the rounds
        grew = False
        for alias, source, shared in found:
            if key(source) not in stands:
                continue
            if key(alias) not in stands:
                stands[key(alias)] = stands[key(source)]
                out[alias] = (stands[key(source)], shared)
                grew = True
            elif alias not in out and key(stands[key(source)]) != key(alias) and key(stands[key(alias)]) == key(alias):
                out[alias] = (stands[key(source)], shared)
                grew = True
            elif shared and alias in out and not out[alias][1]:
                out[alias] = (out[alias][0], True)
                grew = True
    return out


# Nodes that name one thing by a path, and wrappers that name what they hold.
_REFERENCES = _MEMBER | _WRAPPERS | frozenset({
    "navigation_expression", "navigation_suffix", "scoped_identifier", "scoped_type_identifier",
    "qualified_identifier", "qualified_name", "namespace_name", "scope_resolution", "identifier",
    "callable_reference", "method_reference", "pointer_expression", "generic_function", "variable_name"})


def _is_member_reference(node, table: CallTable) -> bool:
    """Whether a node is a bare dotted reference (``mod.sink``) rather than
    a call or an operation: every named descendant is an identifier."""
    kids = named_children(node)
    if not kids:
        return node.type in table.identifiers
    if not table.hdl and node.type not in _REFERENCES:
        return False        # one of several names, or what an operation makes of them
    return all(_is_member_reference(k, table) for k in kids) and node.type not in table.calls \
        and node.type not in table.constructors and node.type not in table.literals


# ---------------------------------------------------------------------------
# Classifying a value
# ---------------------------------------------------------------------------

def classify_value(node, table: CallTable, constants, boundary: dict) -> Form:
    """The static form of a value node.

    ``constants`` gives the form of the constant a name read at one place is,
    or nothing. ``boundary`` is ``{"type": T, "constructors": {...}, "bound":
    f}`` for a typed-boundary check (empty otherwise): a call to a declared
    constructor, or a name ``f`` says can only hold what one made, is
    ``constructed:<T>``.
    """
    node = _unwrap(node, table)
    if node is None:
        return Form(FORM_UNCLASSIFIABLE, "no value", "")
    t = node.type
    if t in table.templates:
        if any(n.type in table.substitutions for n in walk(node) if n.id != node.id):
            return Form(FORM_VIOLATION, f"{t} with an expression part", "")
        return Form(FORM_LITERAL, t, "")
    if t in table.literals:
        # An HDL primary may wrap an identifier; only a literal-bearing primary is a literal.
        if table.hdl and t in ("primary_literal", "constant_primary"):
            inner = [n for n in walk(node) if n.id != node.id and n.type in table.identifiers]
            if inner:
                return _classify_identifier(inner[0], table, constants, boundary)
        return Form(FORM_LITERAL, t, "")
    if t in table.identifiers or (table.hdl and t == "hierarchical_identifier"):
        return _classify_identifier(node, table, constants, boundary)
    if t in table.concatenations:
        operators = [text(c).strip() for c in node.children if not c.is_named]
        operands = named_children(node)
        if operands and (not operators or all(op in table.concat_operators for op in operators)):
            forms = [classify_value(o, table, constants, boundary) for o in operands]
            if all(f.form in (FORM_LITERAL, FORM_NAMED_CONSTANT, FORM_LITERAL_CONCAT) for f in forms):
                if len(forms) == 1:
                    return forms[0]
                return Form(FORM_LITERAL_CONCAT, "concatenation of safe operands", "")
            bad = next(f for f in forms if f.form not in (FORM_LITERAL, FORM_NAMED_CONSTANT, FORM_LITERAL_CONCAT))
            return Form(FORM_VIOLATION, f"concatenation with an unsafe operand ({bad.reason})", "")
        if operands:
            return Form(FORM_VIOLATION, f"{t} with operator {' '.join(operators) or '?'}", "")
    if boundary and (t in table.calls or t in table.constructors):
        callee = callee_of(node, table)
        leaf = leaf_name(callee, table)
        path = called_path(node, callee, table)
        if leaf in boundary.get("constructors", set()) or path in boundary.get("constructors", set()):
            return Form(FORM_CONSTRUCTED, f"built through {path or leaf}", boundary.get("type", ""))
    if t in table.aggregates:
        # Not a safe form on its own -- it is still an unadmitted value at a
        # guarded position. What it records is that the value is a data
        # structure written here, together with the form of each element it
        # was written with: an element reaches the sink inside the structure,
        # so the engine judges the elements rather than the container.
        elements = tuple(classify_value(e, table, constants, boundary)
                         for e in named_children(node))
        return Form(FORM_VIOLATION, f"{t} expression", "", True, elements)
    return Form(FORM_VIOLATION, f"{t} expression", "")


def _classify_identifier(node, table: CallTable, constants, boundary: dict) -> Form:
    name = leaf_name(node, table)
    known = constants(node)
    if known is not None:
        return known
    if boundary and boundary["bound"](node):
        return Form(FORM_CONSTRUCTED, f"'{name}' is bound once to a construction", boundary.get("type", ""))
    return Form(FORM_VIOLATION, f"identifier '{name}' is not a named constant", "")
