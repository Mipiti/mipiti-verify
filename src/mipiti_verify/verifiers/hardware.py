"""Which values a hardware description gives a declared signal or port.

A signal is judged by its name. Every place the name is written in the files
of a scope is a use, and each use is read as one of the few things the parser
shows it to be: a read, a declaration, or a value given to it. A use that is
none of them (a ``force``, a pattern's field, an argument a task may store
into, a connection to a module no file holds) is not guessed: it fails the
check as it stands. So does a place that may reach the name without writing
it: a connection by position or by ``.*`` to a module no file holds.

A value is judged where it is given: a literal, a constant every file binds to
one, a joining of them, or what another declared signal holds, whose own uses
are all judged the same way. The rule and what it rests on are
``formal/HardwareNames.tla``.

Two texts of one file may differ, since a condition or a macro decides what a
build compiles. ``languages/preprocessor.py`` writes them out; here each piece
that may be left out must be whole statements, or the file is refused.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import Iterable, Optional

import re2

from ..languages import calls as C
from ..languages import preprocessor
from ..languages.definitions import get_parser, parser_problem
from ..languages.preprocessor import READ_ONLY_CALLS
from ..languages.source_text import Unreadable, differs, line_of
from .sound import PARSER_TREE_SITTER, ArgRecord, FileReport, _Places

# How many texts one file may stand for before it is refused.
_MAX_TEXTS = 64

# What a use of a name is.
READ = "read"           # reads the name, or names it to no effect
DECLARES = "declares"   # declares it, giving it nothing
INPUT = "input"         # declares it as what a module is given
GIVES = "gives"         # gives it a value
CONSTANT = "constant"   # declares it as a constant
UNREAD = "unread"       # may do anything to it


@dataclass(frozen=True)
class FromPort:
    """The value of a connected module's port."""
    name: str
    module: str


@dataclass
class Use:
    kind: str
    values: tuple = ()      # nodes or FromPort
    why: str = ""


_READ = Use(READ)
_DECLARES = Use(DECLARES)
_INPUT = Use(INPUT)


def _unread(why: str) -> Use:
    return Use(UNREAD, (), why)


@dataclass
class View:
    """One text a file stands for, parsed."""
    rel: str
    language: str
    text: str
    root: object
    pieces: list = field(default_factory=list)


@dataclass
class Leaf:
    """One place a name is written."""
    view: int
    node: object
    unit: int           # where the module, package or design unit around it starts, -1 for none


@dataclass(frozen=True)
class Span:
    """The part of a text a declaration is seen in."""
    view: int
    unit: int
    at: int             # where the declaration is
    start: int
    end: int
    top: bool           # whether that part is the whole unit

    def holds(self, view: int, unit: int, at: int) -> bool:
        return (view, unit) == (self.view, self.unit) and self.start <= at < self.end


@dataclass
class Module:
    view: int
    unit: int
    ports: dict         # name -> in, out, or another word for what cannot be judged
    order: Optional[list]
    stored: set         # outputs that are variables, which nothing outside drives


def _text(node) -> str:
    return node.text.decode("ascii", "replace")


def _walk(node) -> Iterable:
    stack = [node]
    while stack:
        n = stack.pop()
        yield n
        stack.extend(reversed(n.children))


def _named(node) -> list:
    return [c for c in node.children if c.is_named]


def _above(node, kinds) -> Optional[object]:
    while node is not None and node.type not in kinds:
        node = node.parent
    return node


# ---------------------------------------------------------------------------
# Reading a scope
# ---------------------------------------------------------------------------

def views_of(files: list) -> tuple:
    """``([View], problem)`` for ``files`` as ``(path, language, text)``."""
    texts: dict = {}
    for rel, language, content in files:
        try:
            texts[rel] = _in_ascii(content, language)
        except Unreadable as e:
            return [], f"unparsed: {rel} ({e})"
    known = preprocessor.Definitions()
    out: list = []
    for rel, language, _content in files:
        if language == "vhdl":
            continue
        try:
            preprocessor.collect(texts[rel], known)
        except Unreadable as e:
            return [], f"unparsed: {rel} ({e})"
    for rel, language, _content in files:
        grammar = "vhdl" if language == "vhdl" else "systemverilog"
        parser = get_parser(grammar)
        if parser is None:
            return [], (f"unparsed: {rel} (what its lines drive cannot be read: {parser_problem(grammar)}; "
                        f"or narrow the scope to the languages this install reads)")
        try:
            held = [preprocessor.read_vhdl(texts[rel])] if grammar == "vhdl" else preprocessor.read(texts[rel], known)
        except Unreadable as e:
            return [], f"unparsed: {rel} ({e})"
        seen: set = set()
        while held:
            one = held.pop(0)
            tree = parser.parse(one.text.encode("ascii"))
            if tree.root_node.has_error:
                return [], f"unparsed: {rel} (the {language} grammar reports syntax errors)"
            if any(n.type == "config_declaration" for c in tree.root_node.children for n in (c, *c.children)):
                return [], f"unparsed: {rel} (a configuration decides which module is placed under a name)"
            missing = next((p for p in one.includes if not _held(p, texts)), None)
            if missing is not None:
                return [], f"unparsed: {rel} (it includes {missing}, which the scope does not hold)"
            otherwise = differs(one.text, language, tree.root_node)
            if otherwise:
                return [], f"unparsed: {rel} ({otherwise})"
            apart = _read_apart(tree.root_node, one.text, grammar)
            if apart is not None:
                return [], (f"unparsed: {rel} (at line {line_of(one.text, apart)} where a string ends can be read "
                            f"two ways)")
            broken = _broken(tree.root_node, one)
            if broken in one.switched and len(held) < _MAX_TEXTS:
                # Part of a statement for some tools alone: both are read.
                held += one.without(broken)
                continue
            if broken is not None:
                row = one.text.count("\n", 0, broken[0]) + 1
                return [], (f"unparsed: {rel} (at line {row} a condition, a macro or an included file decides on part "
                            f"of a statement, so what a build compiles is not what the text shows)")
            if (one.text, tuple(one.pieces)) not in seen:
                seen.add((one.text, tuple(one.pieces)))
                out.append(View(rel, language, one.text, tree.root_node, one.pieces))
    return out, ""


def _in_ascii(content: str, language: str) -> str:
    """``content`` with each character beyond ASCII in its comments replaced,
    offsets kept. One anywhere else would make two texts the same."""
    if content.isascii():
        return content
    found = preprocessor.vhdl_tokens(content) if language == "vhdl" else preprocessor.tokens(content)
    for token in found:
        if token.kind not in ("comment", "line_comment") and not token.text.isascii():
            raise Unreadable(f"at line {line_of(content, token.start)} a character outside ASCII stands outside "
                             f"the comments")
    return content.encode("ascii", "replace").decode("ascii")


def _read_apart(root, text: str, grammar: str) -> Optional[int]:
    """Where the parser ends a string or a character other than the text's own
    tokens do, or ``None``."""
    try:
        found = preprocessor.vhdl_tokens(text) if grammar == "vhdl" else preprocessor.tokens(text)
    except Unreadable:
        return 0
    for token in found:
        if token.kind not in ("string", "character"):
            continue
        node = root.descendant_for_byte_range(token.start, token.end)
        while node is not None and node.start_byte == token.start and node.end_byte == token.end and (
                not _QUOTED.search(node.type)) and node.parent is not None:
            node = node.parent
        # The parser takes a string's base as part of it.
        if node is None or not _QUOTED.search(node.type) or node.end_byte != token.end or (
                text[node.start_byte:token.start].strip() and not text[node.start_byte:token.start].isalnum()):
            return token.start
    return None


def _held(path: str, texts: dict) -> bool:
    parts = [p for p in path.replace("\\", "/").split("/") if p not in ("", ".", "..")]
    return bool(parts) and any(rel.split("/")[-len(parts):] == parts for rel in texts)


# The parsers' names for a string or a character, an operator's name included.
_QUOTED = re2.compile(r"string|character|operator_symbol")
# Nodes whose children stand on their own: taking whole ones out leaves what
# the others mean as it was. In VHDL each ends where it ends itself.
_VHDL_LISTS = frozenset({"design_file", "context_clause", "declarative_part", "concurrent_statement_part",
                         "sequence_of_statements"})
_LISTS = _VHDL_LISTS | frozenset({
    "source_file", "module_declaration", "interface_declaration", "package_declaration", "program_declaration",
    "class_declaration", "generate_region", "generate_block", "seq_block", "par_block", "function_body_declaration",
    "task_body_declaration", "specify_block",
})
_CASES = {"case_statement": frozenset({"case_item"}), "case_generate_construct": frozenset({"case_generate_item"})}
_COMMA_LISTS = frozenset({
    "list_of_port_declarations", "list_of_ports", "list_of_port_connections", "tf_port_list",
    "parameter_port_list", "list_of_parameter_value_assignments",
})
_STANDS_ALONE = frozenset({
    "module_declaration", "interface_declaration", "package_declaration", "program_declaration", "class_declaration",
    "udp_declaration", "bind_directive", "module_item", "package_item", "interface_item", "class_item",
    "data_declaration", "net_declaration", "local_parameter_declaration", "parameter_declaration",
    "genvar_declaration", "function_declaration", "task_declaration", "continuous_assign", "always_construct",
    "initial_construct", "final_construct", "module_instantiation", "interface_instantiation", "gate_instantiation",
    "udp_instantiation", "program_instantiation", "checker_instantiation", "generate_region", "generate_block",
    "loop_generate_construct", "conditional_generate_construct", "concurrent_assertion_item",
    "deferred_immediate_assertion_item", "assertion_item", "parameter_override", "net_alias", "specify_block",
    "specify_item", "covergroup_declaration", "clocking_declaration", "property_declaration", "sequence_declaration",
    "let_declaration", "dpi_import_export", "timeunits_declaration", "modport_declaration", "nettype_declaration",
    "statement_or_null", "statement", "function_statement_or_null", "block_item_declaration", "tf_item_declaration",
    "package_import_declaration", "type_declaration", "specparam_declaration",
})
_SV_NAMES = frozenset({"simple_identifier", "escaped_identifier"})
# What one definition of a macro may put in another's place, wherever it is.
_ONE_VALUE = frozenset({
    "expression", "constant_expression", "mintypmax_expression", "constant_mintypmax_expression", "param_expression",
    "constant_param_expression", "primary", "constant_primary", "primary_literal", "integral_number",
    "decimal_number", "unsigned_number", "unbased_unsized_literal", "string_literal", "hierarchical_identifier",
}) | _SV_NAMES


def _broken(root, one: preprocessor.Text) -> Optional[tuple]:
    """The first piece that a build may leave out or write otherwise and the
    rest of the text leans on, as ``(start, end)``, or ``None``."""
    for held, chosen in ((one.pieces, False), (one.chosen, True)):
        for piece in held:
            if not _stands_alone(root, one.text, *piece, chosen):
                return piece
    return next(((at, at) for at in one.places if not _between(root, at)), None)


def _between(root, at: int) -> bool:
    """Whether ``at`` is between whole statements."""
    node = root
    while True:
        inner = next((c for c in node.children if c.start_byte < at < c.end_byte), None)
        if inner is None:
            return node.type in _LISTS
        node = inner


def _stands_alone(root, text: str, start: int, end: int, chosen: bool) -> bool:
    piece = text[start:end]
    if not piece.strip():
        return chosen or _between(root, start) or _in_comma_list(root, start)
    start += len(piece) - len(piece.lstrip())
    end = start + len(piece.strip())
    node = root
    while True:
        inner = next((c for c in node.children if c.start_byte <= start and end <= c.end_byte), None)
        if inner is None:
            break
        node = inner
    if (node.start_byte, node.end_byte) == (start, end) and node.parent is not None:
        if node.type in _VHDL_LISTS:
            return True                     # everything the list holds
        while node.parent.parent is not None and (node.parent.start_byte, node.parent.end_byte) == (start, end):
            if chosen and node.type in _ONE_VALUE:
                return True
            node = node.parent
        if chosen and node.type in _ONE_VALUE:
            return True
        inside, node = [node], node.parent
    else:
        inside = [c for c in node.children if start <= c.start_byte and c.end_byte <= end]
        if any(c.start_byte < end and start < c.end_byte and c not in inside for c in node.children):
            return False
    if node.type in _VHDL_LISTS:
        return all(c.is_named for c in inside)
    if node.type in _LISTS:
        return all(c.type in _STANDS_ALONE or c.type == ";" for c in inside)
    if node.type in _CASES:
        return all(c.type in _CASES[node.type] for c in inside)
    if node.type in _COMMA_LISTS and not chosen:
        return all(c.is_named or c.type == "," for c in inside)
    return False


def _in_comma_list(root, at: int) -> bool:
    node = root
    while True:
        inner = next((c for c in node.children if c.start_byte < at < c.end_byte), None)
        if inner is None:
            return node.type in _COMMA_LISTS or node.type in _CASES
        node = inner


# ---------------------------------------------------------------------------
# What both languages share
# ---------------------------------------------------------------------------

class _Reader:
    """The files of one family of languages, and what each use of a name in
    them is."""

    NAMES: frozenset = frozenset()
    UNITS: frozenset = frozenset()
    SCOPES: frozenset = frozenset()     # the parts of a unit a declaration in one is not seen outside of

    def __init__(self, views: list, sinks: set, fold: bool) -> None:
        self.views = views
        self.fold = fold
        self.sinks = sinks
        self.at: dict = {}              # name -> [Leaf]
        self.modules: dict = {}         # name -> [Module]
        self.placed: list = []          # (view, unit, node, module's name)
        self.packages: dict = {}        # name -> [(view, unit)]
        self.imports: list = []         # (Span, package, name or None)
        self.functions: dict = {}       # name -> [(Span, only takes values)]
        self.types: dict = {}           # name -> [declaration]
        self._uses: dict = {}
        self._constants: dict = {}
        self._quiet: dict = {}
        self._asking = 0
        for index, view in enumerate(views):
            self._gather(index, view)

    def name(self, node) -> str:
        text = _text(node).strip().strip("\\")
        return text.lower() if self.fold else text

    def _gather(self, index: int, view: View) -> None:
        stack = [(view.root, -1)]
        while stack:
            node, unit = stack.pop()
            if unit < 0 and node.type in self.UNITS:
                unit = node.start_byte
            if node.type in self.NAMES:
                self.at.setdefault(self.name(node), []).append(Leaf(index, node, unit))
                continue
            self._note(index, unit, node)
            stack.extend((c, unit) for c in reversed(node.children))

    def _note(self, view: int, unit: int, node) -> None:
        raise NotImplementedError

    def use(self, leaf: Leaf) -> Use:
        key = (leaf.view, leaf.node.start_byte)
        if key not in self._uses:
            self._uses[key] = self._use(leaf)
        return self._uses[key]

    def _use(self, leaf: Leaf) -> Use:
        raise NotImplementedError

    def _declaration(self, node) -> bool:
        """Whether a name's node is where a value of that name is declared."""
        raise NotImplementedError

    def _reference(self, node) -> bool:
        """Whether a name's node stands for something declared elsewhere."""
        raise NotImplementedError

    def form(self, leaf_view: int, unit: int, value) -> C.Form:
        raise NotImplementedError

    # -- modules ------------------------------------------------------------
    def port(self, module: str, port: str) -> str:
        """Which way a port goes: ``in``, ``out`` or why it is not known."""
        held = self.modules.get(module)
        if not held:
            return "missing"
        ways = {m.ports.get(port, "absent") for m in held}
        return ways.pop() if len(ways) == 1 else "unclear"

    def port_at(self, module: str, index: int) -> Optional[str]:
        held = self.modules.get(module) or []
        named = {m.order[index] if m.order is not None and index < len(m.order) else None for m in held}
        return named.pop() if len(named) == 1 else None

    # -- names --------------------------------------------------------------
    def _span(self, view: int, unit: int, node) -> Span:
        """Where what is declared at ``node`` is seen."""
        around = _above(node.parent, self.SCOPES | self.UNITS)
        if around is None:
            return Span(view, unit, node.start_byte, 0, len(self.views[view].text) + 1, unit < 0)
        return Span(view, unit, node.start_byte, around.start_byte, around.end_byte, around.type in self.UNITS)

    def _spans(self, name: str) -> list:
        """Where each value of that name is declared."""
        return [self._span(o.view, o.unit, o.node) for o in self.at.get(name, ()) if self._declaration(o.node)]

    def _exports(self, package: str, declared: list) -> bool:
        units = self.packages.get(package, ())
        return any(d.top and (d.view, d.unit) in units for d in declared)

    def _in_package(self, package: str, name: str) -> bool:
        return self._exports(package, self._spans(name))

    def constant(self, name: str) -> bool:
        """Whether ``name`` is a fixed value wherever a file declares it."""
        if name in self._constants:
            return self._constants[name]
        self._constants[name] = False       # one bound through itself is not fixed
        seen = False
        fixed = (C.FORM_LITERAL, C.FORM_NAMED_CONSTANT, C.FORM_LITERAL_CONCAT)
        for leaf in self.at.get(name, ()):
            use = self.use(leaf)
            if use.kind == CONSTANT:
                if any(self.form(leaf.view, leaf.unit, v).form not in fixed for v in use.values):
                    return False
                seen = True
            elif use.kind != READ and not (use.kind == UNREAD and self._reference(leaf.node)):
                return False
        self._constants[name] = seen
        return seen

    def _named_value(self, visible: bool, name: str) -> C.Form:
        if visible and name in self.sinks:
            return C.Form(C.FORM_DECLARED, f"'{name}' is a declared sink of its own", "")
        if visible and self.constant(name):
            return C.Form(C.FORM_NAMED_CONSTANT, f"'{name}' is a constant", "")
        return C.Form(C.FORM_VIOLATION, f"'{name}' is not a constant of the scope or another declared sink", "")

    @staticmethod
    def _together(forms: list, joined: bool, computed: bool) -> C.Form:
        """The form of what is made of ``forms``."""
        bad = next((f for f in forms if f.form == C.FORM_VIOLATION
                    or (computed and f.form == C.FORM_DECLARED)), None)
        if not forms or bad is not None:
            why = bad.reason if bad is not None else "nothing readable"
            return C.Form(C.FORM_VIOLATION, f"holds {why}" if bad is not None and bad.form == C.FORM_VIOLATION
                          else f"is computed from {why}", "")
        if any(f.form == C.FORM_DECLARED for f in forms):
            return next(f for f in forms if f.form == C.FORM_DECLARED)
        if len({f.form for f in forms}) == 1 and not joined:
            return forms[0]
        return C.Form(C.FORM_LITERAL_CONCAT, "made of fixed values alone", "")


# ---------------------------------------------------------------------------
# Verilog and SystemVerilog
# ---------------------------------------------------------------------------

# Nodes an expression goes on through.
_SV_THROUGH = frozenset({
    "expression", "constant_expression", "mintypmax_expression", "constant_mintypmax_expression", "param_expression",
    "constant_param_expression", "primary", "constant_primary", "concatenation", "constant_concatenation",
    "multiple_concatenation", "constant_multiple_concatenation", "conditional_expression", "inside_expression",
    "range_list", "value_range", "cast", "constant_cast", "casting_type", "select", "constant_select", "bit_select",
    "constant_bit_select", "indexed_range", "constant_indexed_range", "constant_range", "assignment_pattern",
    "assignment_pattern_expression", "streaming_concatenation", "stream_concatenation", "stream_expression",
    "slice_size", "cond_predicate", "expression_or_dist", "sequence_expr", "property_expr", "property_spec",
    "case_item_expression", "case_expression", "event_expression", "delay_value",
})
_SV_VALUES = frozenset({
    "expression", "constant_expression", "mintypmax_expression", "constant_mintypmax_expression", "param_expression",
    "constant_param_expression", "cond_predicate", "case_expression", "case_item_expression", "event_expression",
    "property_spec", "sequence_expr", "property_expr", "expression_or_dist", "delay_value", "constant_range",
    "value_range", "range_list",
})
# Nodes whose expressions are only read.
_SV_READERS = frozenset({
    "net_assignment", "operator_assignment", "nonblocking_assignment", "variable_assignment",
    "variable_decl_assignment", "net_decl_assignment", "param_assignment", "conditional_statement",
    "if_generate_construct", "loop_generate_construct", "case_generate_construct", "case_generate_item",
    "case_statement", "case_item", "loop_statement", "wait_statement", "delay_control", "delay2", "delay3",
    "jump_statement", "input_terminal", "enable_terminal", "ncontrol_terminal", "pcontrol_terminal",
    "named_parameter_assignment", "ordered_parameter_assignment", "enum_name_declaration", "ansi_port_declaration",
    "genvar_initialization", "packed_dimension", "unpacked_dimension", "clocking_event", "event_control",
    "assert_property_statement", "assume_property_statement", "cover_property_statement",
    "simple_immediate_assert_statement", "simple_immediate_assume_statement", "simple_immediate_cover_statement",
    "deferred_immediate_assert_statement", "deferred_immediate_assume_statement",
    "deferred_immediate_cover_statement", "case_inside_item", "repeat_range", "tf_port_item",
})
_SV_TARGETS = frozenset({"variable_lvalue", "net_lvalue", "assignment_pattern_variable_lvalue",
                         "assignment_pattern_net_lvalue"})
_SV_PLACINGS = frozenset({"module_instantiation", "interface_instantiation", "program_instantiation",
                          "checker_instantiation", "udp_instantiation"})
_SV_MODULES = frozenset({"module_declaration", "interface_declaration", "program_declaration"})
_SV_LITERALS = frozenset({"primary_literal", "integral_number", "real_number", "string_literal", "quoted_string",
                          "unbased_unsized_literal", "time_literal", "decimal_number", "unsigned_number"})


class _Verilog(_Reader):
    NAMES = _SV_NAMES
    UNITS = _SV_MODULES | {"package_declaration", "class_declaration", "checker_declaration", "udp_declaration",
                           "config_declaration"}
    SCOPES = frozenset({"generate_block", "loop_generate_construct", "seq_block", "par_block", "loop_statement",
                        "function_body_declaration", "task_body_declaration", "function_prototype", "task_prototype",
                        "struct_union_member", "covergroup_declaration", "clocking_declaration",
                        "property_declaration", "sequence_declaration", "let_declaration"})

    # -- what a scope holds -------------------------------------------------
    def _note(self, view: int, unit: int, node) -> None:
        kind = node.type
        if kind in _SV_MODULES:
            if any(c.type == "extern" for c in node.children):
                return                      # its ports alone, with what drives them in another file
            name, module = self._module(view, unit, node)
            self.modules.setdefault(name, []).append(module)
        elif kind == "package_declaration":
            self.packages.setdefault(self._first_name(node), []).append((view, unit))
        elif kind == "package_import_item":
            names = [self.name(c) for c in node.children if c.type in _SV_NAMES]
            self.imports.append((self._span(view, unit, node), names[0], names[1] if len(names) > 1 else None))
        elif kind in _SV_PLACINGS:
            name = self._first_name(node)
            for one in node.children:
                if one.type in ("hierarchical_instance", "udp_instance"):
                    self.placed.append((view, unit, one, name))
        elif kind in ("function_body_declaration", "task_body_declaration", "function_prototype", "task_prototype"):
            names = [c for c in node.children if c.type in _SV_NAMES]
            if names:
                self.functions.setdefault(self.name(names[-1]), []).append(
                    (self._span(view, unit, node), self._only_takes(node)))
        elif kind == "type_declaration":
            names = [c for c in node.children if c.type in _SV_NAMES]
            if names:
                self.types.setdefault(self.name(names[-1]), []).append(node)

    def _first_name(self, node) -> str:
        return next((self.name(c) for c in node.children if c.type in _SV_NAMES), "")

    @staticmethod
    def _only_takes(node) -> bool:
        """Whether a function or task stores into nothing it is handed."""
        return not any(n.type in ("port_direction", "tf_port_direction") and _text(n) != "input"
                       for n in _walk(node))

    def _module(self, view: int, unit: int, node) -> tuple:
        header = next((c for c in node.children if c.type.endswith("_header")), None)
        if header is None:
            return self._first_name(node), Module(view, unit, {}, None, set())
        ports: dict = {}
        order: Optional[list] = []
        stored: set = set()
        way = "inout"
        for listed in header.children:
            if listed.type not in ("list_of_port_declarations", "list_of_ports"):
                continue
            for port in _named(listed):
                names = [c for c in port.children if c.type in _SV_NAMES]
                if any(c.type == "." for c in port.children) or len(names) != 1:
                    order = None
                    for inner in _walk(port):
                        if inner.type in _SV_NAMES:
                            ports[self.name(inner)] = "renamed"
                    continue
                name = self.name(names[0])
                if port.type == "ansi_port_declaration":
                    head = next((c for c in port.children if c.type.endswith("_header")), None)
                    if head is not None:
                        said = next((_text(n) for n in _walk(head) if n.type == "port_direction"), None)
                        way = ("interface" if head.type == "interface_port_header" else
                               {"input": "in", "output": "out", None: way}.get(said, said or way))
                        if head.type == "variable_port_header" and way == "out":
                            stored.add(name)
                    ports[name] = way
                else:
                    ports.setdefault(name, "undeclared")
                if order is not None:
                    order.append(name)
            if self._in_pieces(view, listed):
                order = None
        for inner in _walk(node):
            if inner.type in ("input_declaration", "output_declaration", "inout_declaration", "ref_declaration"):
                said = {"input_declaration": "in", "output_declaration": "out"}.get(inner.type, "inout")
                for names in inner.children:
                    if names.type.startswith("list_of_"):
                        for c in names.children:
                            if c.type in _SV_NAMES:
                                name = self.name(c)
                                ports[name] = said if ports.get(name, "undeclared") == "undeclared" else "unclear"
                                if any(k.type == "variable_port_type" for k in inner.children) and said == "out":
                                    stored.add(name)
            elif inner.type == "variable_decl_assignment" and ports:
                name = self._first_name(inner)
                if ports.get(name) == "out" and self._span(view, unit, inner).start == node.start_byte:
                    stored.add(name)
        return self._first_name(header), Module(view, unit, ports, order, stored)

    def _visible(self, view: int, unit: int, node, name: str, declared: list) -> bool:
        """Whether ``name`` at ``node`` is one of the ``declared``, and nothing
        outside the scope may stand before it."""
        around = _above(node, ("class_declaration", "bind_directive"))
        if around is not None and (around.type == "bind_directive"
                                   or any(c.type == "extends" for c in around.children)):
            return False
        at = node.start_byte
        # Outside every module an import holds for what is compiled with it.
        near = [(span, package) for span, package, one in self.imports
                if one in (None, name) and (span.unit < 0 or span.holds(view, unit, at))]
        unknown = [span for span, package in near if package not in self.packages]
        for d in declared:
            if unit >= 0 and d.holds(view, unit, at) and not any(
                    self._left_out(d, at) or (span.unit == unit and span.view == view and d.start < span.start)
                    for span in unknown):
                return True
        return not unknown and any(self._exports(package, declared) for span, package in near if span.view == view)

    def _left_out(self, declared: Span, at: int) -> bool:
        """Whether a build may leave a declaration out and keep its use."""
        return any(s <= declared.at < e and not s <= at < e for s, e in self.views[declared.view].pieces)

    # -- names --------------------------------------------------------------
    def _declaration(self, node) -> bool:
        parent = node.parent
        if parent.type in ("variable_decl_assignment", "net_decl_assignment", "param_assignment",
                           "enum_name_declaration", "ansi_port_declaration"):
            return _named(parent)[0] == node or (parent.type == "ansi_port_declaration"
                                                 and node.type in _SV_NAMES)
        return parent.type in ("list_of_port_identifiers", "list_of_variable_port_identifiers")

    def _reference(self, node) -> bool:
        return node.parent.type in ("hierarchical_identifier", "constant_primary", "method_call_body",
                                    "named_parameter_assignment")

    def _package_of(self, node) -> Optional[str]:
        """The package a node's name is written in, ``""`` for none, ``None``
        for one that is not in the scope or cannot be told."""
        before = [c for c in node.parent.children if c.end_byte <= node.start_byte]
        scope = next((c for c in before if c.type == "package_scope"), None)
        if scope is None:
            return "" if not any(c.type in ("class_scope", "implicit_class_handle") for c in before) else None
        name = self._first_name(scope)
        return name if name in self.packages else None

    def _use(self, leaf: Leaf) -> Use:
        node, parent = leaf.node, leaf.node.parent
        kind = parent.type
        if kind == "hierarchical_identifier":
            return self._through_name(leaf, parent)
        if kind == "method_call_body" and parent.children[0] == node:
            return self._package_member(leaf, parent)
        if kind in _SV_TARGETS:
            return self._stored(leaf, parent)
        if kind == "constant_primary":
            return self._climb(leaf, node)
        if kind == "named_port_connection":
            return self._labelled(leaf, parent)
        if kind in ("variable_decl_assignment", "net_decl_assignment"):
            return self._declared(leaf, parent)
        if kind == "ansi_port_declaration":
            return self._ansi_port(leaf, parent)
        if kind in ("list_of_port_identifiers", "list_of_variable_port_identifiers"):
            return self._listed_port(node, parent)
        if kind == "port":
            return _DECLARES if len(parent.children) == 1 else _unread("a port that goes by another name outside")
        if kind == "param_assignment":
            outer = parent.parent.parent
            fixed = outer.type == "local_parameter_declaration" or outer.parent.type == "package_item"
            value = [c for c in _named(parent) if c != node]
            if not fixed or not value or value[-1].type.endswith("dimension"):
                return _unread("a parameter, which whoever places the module sets")
            return Use(CONSTANT, (value[-1],))
        if kind == "enum_name_declaration":
            # One without a value counts on from the one before it.
            return Use(CONSTANT, tuple(v for one in parent.parent.children if one.type == kind
                                       for v in _named(one)[1:]))
        if kind == "modport_simple_port" and len(parent.children) == 1:
            return _READ
        if kind == "variable_port_type" or kind == "data_type":
            return _unread("the name of a type")
        return _unread(_SV_WHY.get(kind, "names something other than a signal, or in a way that is not read"))

    def _through_name(self, leaf: Leaf, name) -> Use:
        """A use written as a name of one part or more."""
        parts = [c for c in name.children if c.type in _SV_NAMES]
        at = parts.index(leaf.node)
        package = self._package_of(name)
        if package is None:
            return _unread("named in a package or class the scope does not hold")
        if at:
            if at != 1 or len(parts) != 2 or package or not self._holds(leaf, parts[0]):
                return _unread("named through something that is not a module or interface of the scope, so it may be "
                               "a field, or a signal of a module nothing here shows")
        return self._climb(leaf, name)

    def _holds(self, leaf: Leaf, first) -> bool:
        """Whether ``first`` names a module or interface of the scope, placed
        or taken as a port in the unit the use stands in."""
        name = self.name(first)
        found = False
        for other in self.at.get(name, ()):
            if (other.view, other.unit) != (leaf.view, leaf.unit) or not (
                    self._declaration(other.node) or other.node.parent.type == "name_of_instance"):
                continue
            if other.node.parent.type == "name_of_instance":
                placing = _above(other.node, _SV_PLACINGS)
                held = placing is not None and self._first_name(placing) in self.modules
            elif other.node.parent.type == "ansi_port_declaration":
                head = next((c for c in other.node.parent.children if c.type.endswith("_header")), None)
                kinds = [self.name(n) for n in _walk(head) if n.type in _SV_NAMES] if head is not None else []
                held = bool(kinds) and kinds[0] in self.modules
            else:
                held = False
            if not held:
                return False
            found = True
        return found

    def _package_member(self, leaf: Leaf, body) -> Use:
        """``p::name`` where a value is read."""
        call = body.parent
        words = call.children
        if len(body.children) != 1 or len(words) != 3 or words[1].type != "::":
            return _unread("a method, or something called")
        if _text(words[0]).strip() not in self.packages and self.name(words[0]) not in self.packages:
            return _unread("named in a package or class the scope does not hold")
        node = _above(call, ("primary", "constant_primary"))
        return self._climb(leaf, node) if node is not None else _unread("something called")

    def _climb(self, leaf: Leaf, node) -> Use:
        """What the expression that holds ``node`` is for."""
        while True:
            parent = node.parent
            kind = parent.type
            if kind in _SV_TARGETS:
                if node.type in ("select", "constant_select", "bit_select", "constant_bit_select"):
                    return _READ
                if node.type in ("hierarchical_identifier",) + tuple(_SV_NAMES):
                    return self._stored(leaf, parent)
                return _unread("stored into through a streaming or another pattern")
            if kind in ("named_port_connection", "ordered_port_connection"):
                return self._connected(leaf, parent, node)
            if kind == "list_of_arguments":
                return self._argument(leaf, parent)
            if kind == "method_call":
                return _unread("a method called on it")
            if kind in _SV_READERS:
                if node.type not in _SV_VALUES:
                    return _unread(_SV_WHY.get(kind, "used in a way that is not read"))
                if kind == "ansi_port_declaration" and any(c.type == "." for c in parent.children):
                    return _unread("what a port stands for that goes by another name outside")
                if kind == "tf_port_item" and not self._only_takes(parent.parent):
                    return _unread("what a task's or function's argument may store into where none is given")
                return _READ
            if kind not in _SV_THROUGH:
                return _unread(_SV_WHY.get(kind, "used in a way that is not read"))
            node = parent

    def _stored(self, leaf: Leaf, target) -> Use:
        while target.parent.type in _SV_TARGETS:
            target = target.parent
        put = target.parent
        kind = put.type
        if kind == "operator_assignment":
            sign = next((_text(c) for c in put.children if c.type == "assignment_operator"), "")
            if sign != "=":
                return _unread(f"changed by '{sign}', from what it already holds")
        elif kind == "variable_assignment":
            if put.parent.type == "procedural_continuous_assignment":
                return _unread("forced, or held by a procedural assignment")
        elif kind not in ("nonblocking_assignment", "net_assignment", "blocking_assignment"):
            return _unread(_SV_WHY.get(kind, "stored into in a way that is not read"))
        value = _named(put)[-1]
        if value == target or value.type not in _SV_VALUES:
            return _unread("given something that is not read as a value")
        return Use(GIVES, (value,))

    # -- declarations -------------------------------------------------------
    def _declared(self, leaf: Leaf, declared) -> Use:
        node = leaf.node
        if _named(declared)[0] != node:
            return _unread("used in a declaration in a way that is not read")
        whole = _above(declared, ("data_declaration", "net_declaration", "struct_union_member", "class_property"))
        if whole is None or whole.type == "struct_union_member":
            return _unread("a field of a structure, which is filled where the whole structure is")
        if whole.parent.type == "class_property":
            return _unread("a field of a class, which is filled where an object is copied")
        if any(c.type == "net_type" and _text(c).startswith("supply") for c in whole.children):
            return _unread("a supply, which holds a value of its own")
        if any(c.type in ("random_qualifier",) for c in whole.children):
            return _unread("a random variable")
        if not self._plain_type([c for c in whole.children if not c.type.startswith("list_of_")]):
            return _unread("of a type the scope does not hold, or of a handle, which another name may stand for")
        words = declared.children
        sign = next((i for i, c in enumerate(words) if c.type == "="), None)
        if sign is None:
            return _DECLARES if all(c == node or c.type.endswith("dimension") for c in words) else _unread(
                "declared in a way that is not read")
        value = words[sign + 1]
        return Use(GIVES, (value,)) if value.type in _SV_VALUES else _unread(
            "given something that is not read as a value")

    def _plain_type(self, nodes: list, seen: frozenset = frozenset()) -> bool:
        """Whether a value of the type is held in the signal itself."""
        for node in nodes:
            stack = [node]
            while stack:
                n = stack.pop()
                if n.type in ("virtual", "event", "chandle", "class", "type_reference"):
                    return False
                if n.type.endswith("dimension") or n.type in ("struct_union_member", "enum_name_declaration",
                                                              "enum_base_type", "port_direction", "net_type"):
                    continue
                if n.type in ("class_type",) or n.type in _SV_NAMES:
                    names = [n] if n.type in _SV_NAMES else [c for c in n.children if c.type in _SV_NAMES]
                    name = self.name(names[-1])
                    made = self.types.get(name)
                    if not made or name in seen or any(c.type == "parameter_value_assignment" for c in n.children):
                        return False
                    if not all(self._plain_type([c for c in one.children if c.type != "typedef"
                                                 and c != [k for k in one.children if k.type in _SV_NAMES][-1]],
                                                seen | {name}) for one in made):
                        return False
                    continue
                stack.extend(n.children)
        return True

    def _ansi_port(self, leaf: Leaf, port) -> Use:
        node = leaf.node
        if any(c.type == "." for c in port.children):
            return _unread("a port that goes by another name outside")
        header = _above(node, _SV_MODULES)
        name = self.name(node)
        way = self.port(self._module_name(header), name) if header is not None else "unclear"
        head = next((c for c in port.children if c.type.endswith("_header")), None)
        if head is not None and not self._plain_type([head]):
            return _unread("of a type the scope does not hold, or of a handle, which another name may stand for")
        words = port.children
        sign = next((i for i, c in enumerate(words) if c.type == "="), None)
        if way == "out":
            return _DECLARES if sign is None else Use(GIVES, (words[sign + 1],))
        if way == "in":
            return _INPUT if sign is None else _unread("a port with a value of its own where nothing is connected")
        return _unread("a port that goes both ways, or whose direction is not known")

    def _module_name(self, module) -> str:
        header = next((c for c in module.children if c.type.endswith("_header")), module)
        return self._first_name(header)

    def _listed_port(self, node, listed) -> Use:
        said = listed.parent.type
        after = node.next_sibling
        if after is not None and after.type == "=":
            return Use(GIVES, (after.next_sibling,)) if said == "output_declaration" else _unread(
                "a port with a value of its own where nothing is connected")
        if not self._plain_type([c for c in listed.parent.children if not c.type.startswith("list_of_")]):
            return _unread("of a type the scope does not hold, or of a handle, which another name may stand for")
        return {"input_declaration": _INPUT, "output_declaration": _DECLARES}.get(
            said, _unread("a port that goes both ways"))

    # -- calls --------------------------------------------------------------
    def _argument(self, leaf: Leaf, arguments) -> Use:
        call = arguments.parent
        first = call.children[0]
        name = _text(first).strip()
        if name.startswith("$"):
            return _READ if name in READ_ONLY_CALLS else _unread(f"handed to {name}, which may store into it")
        package = ""
        if call.type == "method_call_body":
            words = call.parent.children
            package = self.name(words[0]) if len(words) == 3 and words[1].type == "::" else None
            if package is None or package not in self.packages:
                return _unread("handed to a method, or to a function of a package the scope does not hold")
            name = self.name(first)
        elif call.type == "tf_call":
            scoped = [c for c in call.children if c.type in ("package_scope", "hierarchical_identifier") or
                      c.type in _SV_NAMES]
            named = [c for c in _walk(scoped[-1]) if c.type in _SV_NAMES] if scoped else []
            if len(named) != 1:
                return _unread("handed to a function reached through another name")
            name = self.name(named[0])
            if scoped[0].type == "package_scope":
                package = self._first_name(scoped[0])
                if package not in self.packages:
                    return _unread("handed to a function of a package the scope does not hold")
        else:
            return _unread("handed to something that is not read")
        held = self.functions.get(name, [])
        spans = [span for span, _takes in held]
        seen = (self._exports(package, spans) if package
                else self._visible(leaf.view, leaf.unit, leaf.node, name, spans))
        if not seen or not all(takes for _span, takes in held):
            return _unread(f"handed to '{name}', which may store into it")
        return _READ

    # -- connections --------------------------------------------------------
    def _connected(self, leaf: Leaf, connection, value) -> Use:
        """A name connected to a port: read by an input, driven by an output."""
        module = self._first_name(_above(connection, _SV_PLACINGS))
        if connection.type == "named_port_connection":
            port = self._first_name(connection)
        else:
            port = self.port_at(module, _position(connection)) or ""
            if self._in_pieces(leaf.view, connection.parent):
                port = ""
        way = self.port(module, port)
        if way == "in":
            return _READ if self.quiet(module, port) else _unread(
                f"connected to '{port}' of {module}, an input driven from inside or in a way that is not read")
        if way == "out":
            return Use(GIVES, (FromPort(port, module),))
        return _unread(f"connected to '{port or 'a port'}' of {module}, whose direction the scope does not show")

    def _in_pieces(self, view: int, node) -> bool:
        """Whether a condition decides on part of ``node`` and not on all of it."""
        return any(s < node.end_byte and node.start_byte < e and not (s <= node.start_byte and node.end_byte <= e)
                   for s, e in self.views[view].pieces)

    def _drives(self, leaf: Leaf) -> bool:
        """Whether a use may put a value on the name where it stands."""
        parent = leaf.node.parent
        if parent.type == "named_port_connection":
            if any(c.type == "(" for c in parent.children):
                return False                # the placed module's own port
            name = self.name(leaf.node)
            module = self._first_name(_above(parent, _SV_PLACINGS))
            return self.port(module, name) != "in" or not self.quiet(module, name)
        if parent.type == "hierarchical_identifier" and parent.children[0] != leaf.node:
            return self._climb(leaf, parent).kind != READ
        return self.use(leaf).kind not in (READ, DECLARES)

    @staticmethod
    def _from_elsewhere(leaf: Leaf) -> bool:
        """Whether a use may reach a name of a module it does not stand in:
        by a path, or from a module bound into it."""
        parent = leaf.node.parent
        return (parent.type == "hierarchical_identifier" and parent.children[0] != leaf.node
                or _above(parent, ("bind_directive",)) is not None)

    def _wildly_driven(self, view: int, unit: int, name: str) -> bool:
        """Whether a connection by ``.*`` may drive ``name`` in a module."""
        for at_view, at_unit, one, module in self.placed:
            here = (at_view, at_unit) == (view, unit) or _above(one, ("bind_directive",)) is not None
            if not here or not any(
                    c.type == "named_port_connection" and not any(k.type in _SV_NAMES for k in c.children)
                    for c in _walk(one)):
                continue
            way = self.port(module, name)
            if way != "absent" and not (way == "in" and self.quiet(module, name)):
                return True
        return False

    def _labelled(self, leaf: Leaf, connection) -> Use:
        """The port's own name in a connection."""
        module = self._first_name(_above(connection, _SV_PLACINGS))
        given = [c for c in _named(connection) if c != leaf.node]
        port = self.name(leaf.node)
        way = self.port(module, port)
        bracketed = any(c.type == "(" for c in connection.children)
        if not bracketed:
            return _READ if way in ("in", "out") else _unread(
                f"connected to {module}, whose port's direction the scope does not show")
        if not given:
            return _READ
        return self._given(leaf, module, port, way, given[-1])

    def _given(self, leaf: Leaf, module: str, port: str, way: str, value) -> Use:
        if value.type not in _SV_VALUES:
            return _unread("connected to something that is not read as a value")
        if way == "in":
            return Use(GIVES, (value,))
        if way == "out":
            if all(port in m.stored for m in self.modules[module]):
                return _READ
            return _READ if self._undriven(leaf, value) else _unread(
                f"an output of {module} connected to something that is driven elsewhere too, or in a way that is not "
                f"read")
        form = self.form(leaf.view, leaf.unit, value).form
        if way == "missing" and form in (C.FORM_LITERAL, C.FORM_NAMED_CONSTANT, C.FORM_LITERAL_CONCAT):
            return Use(GIVES, (value,))
        return _unread(f"a port of {module}, whose direction the scope does not show")

    def _undriven(self, leaf: Leaf, value) -> bool:
        """Whether nothing but this connection drives what an output is
        connected to: a net driven from both sides holds either value."""
        name = value
        while name.type in _SV_THROUGH and len(name.children) == 1:
            name = name.children[0]
        if name.type != "hierarchical_identifier" or len(name.children) != 1:
            return False
        wanted = self.name(name.children[0])
        if wanted in self.sinks:
            return True
        here = (leaf.view, leaf.unit)
        if any(wanted in m.ports and wanted not in m.stored for held in self.modules.values() for m in held
               if (m.view, m.unit) == here):
            return False                    # what the module is placed in may drive it
        for other in self.at.get(wanted, ()):
            inside = (other.view, other.unit) == here
            if inside and other.node.start_byte == name.children[0].start_byte:
                continue
            if (inside or self._from_elsewhere(other)) and self._drives(other):
                return False
        return not self._wildly_driven(leaf.view, leaf.unit, wanted)

    def quiet(self, module: str, port: str) -> bool:
        """Whether nothing inside ``module``, or reaching into it, drives its
        input ``port``: a build lets such a net drive what is connected."""
        key = (module, port)
        if key in self._quiet:
            return self._quiet[key]
        # One that leads back to itself adds no driver. What was read on that
        # footing stands only if the first one asked of is quiet.
        first = not self._asking
        before = (dict(self._quiet), dict(self._uses)) if first else None
        self._asking += 1
        self._quiet[key] = True
        self._quiet[key] = self._nothing_drives(module, port)
        self._asking -= 1
        if first and not self._quiet[key]:
            self._quiet, self._uses = before
            self._quiet[key] = False
        return self._quiet[key]

    def _nothing_drives(self, module: str, port: str) -> bool:
        units = {(m.view, m.unit) for m in self.modules.get(module, ())}
        for leaf in self.at.get(port, ()):
            inside = (leaf.view, leaf.unit) in units
            if (inside or self._from_elsewhere(leaf)) and self._drives(leaf) and self.use(leaf).kind != INPUT:
                return False
        return not any(self._wildly_driven(view, unit, port) for view, unit in units)

    # -- values -------------------------------------------------------------
    def form(self, view: int, unit: int, value) -> C.Form:
        if isinstance(value, FromPort):
            if value.name in self.sinks:
                return C.Form(C.FORM_DECLARED, f"'{value.name}' is a declared sink of its own", "")
            return C.Form(C.FORM_VIOLATION,
                          f"what {value.module} puts on '{value.name}', which is not a declared sink", "")
        kids = _named(value)
        kind = value.type
        if kind in _SV_LITERALS:
            return C.Form(C.FORM_LITERAL, "a literal", "")
        if kind in _SV_NAMES:
            return self._value_named(view, unit, value, "")
        if kind == "hierarchical_identifier" and len(value.children) == 1:
            package = self._package_of(value)
            if package is not None:
                return self._value_named(view, unit, value.children[0], package)
        if kind in ("concatenation", "constant_concatenation", "multiple_concatenation",
                    "constant_multiple_concatenation"):
            return self._together([self.form(view, unit, k) for k in kids], True, False)
        if kind == "conditional_expression" and len(kids) >= 3:
            return self._together([self.form(view, unit, k) for k in kids[-2:]], False, False)
        if kind == "assignment_pattern":
            given = [k for k in kids if k.type in _SV_VALUES]
            return self._together([self.form(view, unit, k) for k in given], True, False)
        if kind in ("cast", "constant_cast") and len(kids) == 2 and kids[1].type in _SV_VALUES:
            return self.form(view, unit, kids[1])
        if kind in ("primary", "constant_primary"):
            called = kids[0] if len(kids) == 1 and kids[0].type == "function_subroutine_call" else None
            if called is not None:
                body = next((n for n in _walk(called) if n.type == "method_call_body"), None)
                if body is not None and len(body.children) == 1 and body.children[0].type in _SV_NAMES:
                    words = body.parent.children
                    if len(words) == 3 and words[1].type == "::" and self.name(words[0]) in self.packages:
                        return self._value_named(view, unit, body.children[0], self.name(words[0]))
            named = [k for k in kids if k.type not in ("package_scope", "select", "constant_select")]
            chosen = [n for k in kids if k.type in ("select", "constant_select") for n in _walk(k)
                      if n.type in _SV_NAMES]
            if len(named) == 1:
                form = self.form(view, unit, named[0])
                if form.form == C.FORM_NAMED_CONSTANT and not all(self._value_named(
                        view, unit, n, "").form == C.FORM_NAMED_CONSTANT for n in chosen):
                    return C.Form(C.FORM_VIOLATION, "a part of a constant that something else picks", "")
                return form
        elif kind in _SV_THROUGH:
            if len(kids) == 1:
                return self.form(view, unit, kids[0])
            operands = [k for k in kids if k.type != "unary_operator"]
            if kind in ("expression", "constant_expression") and operands and all(
                    k.type in _SV_VALUES or k.type in ("primary", "constant_primary") for k in operands):
                return self._together([self.form(view, unit, k) for k in operands], True, True)
        return C.Form(C.FORM_VIOLATION, f"{kind.replace('_', ' ')}", "")

    def _value_named(self, view: int, unit: int, node, package: str) -> C.Form:
        name = self.name(node)
        seen = (self._in_package(package, name) if package
                else self._visible(view, unit, node, name, self._spans(name)))
        return self._named_value(seen, name)


_SV_WHY = {
    "inc_or_dec_expression": "changed from what it already holds",
    "assignment_pattern": "a field of a pattern, which fills a structure",
    "assignment_pattern_key": "a field of a pattern, which fills a structure",
    "net_alias": "joined to another net",
    "output_terminal": "driven by a gate",
    "inout_terminal": "joined to a gate",
    "named_parameter_assignment": "a parameter set where a module is placed",
    "defparam_assignment": "a parameter set from elsewhere",
    "procedural_continuous_assignment": "forced, released or held by a procedural assignment",
    "tf_port_item": "what a function or task is handed",
    "variable_identifier_list": "given a random value",
    "modport_simple_port": "a port of an interface that goes by another name",
    "clocking_decl_assign": "driven through a clocking block",
    "loop_statement": "a loop's own variable",
}


def _position(connection) -> int:
    """Which connection by position this is: an empty one counts."""
    at = 0
    for c in connection.parent.children:
        if c == connection:
            return at
        at += c.type == ","
    return at


# ---------------------------------------------------------------------------
# VHDL
# ---------------------------------------------------------------------------

_VHDL_TOKEN = re2.compile(r'(?s)--[^\n]*|/\*.*?\*/|"(?:[^"\n]|"")*"|\'[^\n]\'|(\\[^\\\n]+\\|[A-Za-z]\w*)')

_VHDL_THROUGH = frozenset({
    "expression", "simple_expression", "relation", "factor", "term", "concatenation", "parenthesized_expression",
    "sign", "conditional_expression", "logical_expression", "shift_expression", "qualified_expression",
    "aggregate", "positional_element_association", "named_element_association", "expression_list",
})
_VHDL_READERS = frozenset({
    "waveform_element", "sensitivity_list", "if", "elsif", "if_statement", "case_statement", "case_generate_statement",
    "wait_statement", "assertion_statement", "report_statement", "return_statement", "while_loop", "exit_statement",
    "next_statement", "default_expression", "index_constraint", "range_constraint", "ascending_range",
    "descending_range", "if_generate", "elsif_generate", "conditional_waveforms", "alternative_conditional_waveforms",
    "selected_waveforms", "alternative_selected_waveforms", "time_expression", "string_expression", "sensitivity_clause",
    "condition_clause", "timeout_clause", "entity_designator", "concurrent_assertion_statement",
    "selected_concurrent_signal_assignment", "severity_expression",
})
_VHDL_ASSIGNMENTS = frozenset({
    "simple_concurrent_signal_assignment", "conditional_concurrent_signal_assignment",
    "selected_concurrent_signal_assignment", "simple_waveform_assignment", "conditional_waveform_assignment",
    "selected_waveform_assignment", "simple_variable_assignment", "conditional_variable_assignment",
    "selected_variable_assignment",
})
_VHDL_LITERALS = frozenset({"character_literal", "string_literal", "bit_string_literal", "integer_decimal",
                            "real_decimal", "based_integer", "based_real", "physical_literal", "null"})
# The types and functions of the standard packages that only read. One of the
# same name declared in the scope is judged as declared there.
_VHDL_STANDARD = frozenset(
    "bit bit_vector boolean character integer natural positive real string time std_logic std_ulogic std_logic_vector "
    "std_ulogic_vector unsigned signed u_unsigned u_signed resize to_integer to_unsigned to_signed "
    "to_stdlogicvector to_stdulogicvector to_bitvector to_bit to_x01 to_01 to_ux01 is_x rising_edge falling_edge "
    "shift_left shift_right rotate_left rotate_right conv_integer conv_std_logic_vector conv_unsigned conv_signed "
    "and_reduce or_reduce xor_reduce nand_reduce nor_reduce xnor_reduce to_hstring to_ostring to_string to_bstring "
    "maximum minimum std_match".split())
_VHDL_OPERATIONS = frozenset({"concatenation", "sign", "factor", "term", "simple_expression", "relation",
                              "logical_expression", "shift_expression"})
# Stands for a package no file of the scope shows: no name is spelled so.
_MADE_HERE = " "
_JOINED = "a signal whose value a function of the design's own makes out of the ones it is given"
_VHDL_TYPES = frozenset(
    "bit bit_vector boolean character integer natural positive real string time std_logic std_ulogic std_logic_vector "
    "std_ulogic_vector unsigned signed u_unsigned u_signed".split())


class _Vhdl(_Reader):
    NAMES = frozenset({"identifier", "simple_name", "extended_identifier", "extended_simple_name"})
    UNITS = frozenset({"design_unit", "entity_declaration", "architecture_body", "package_declaration",
                       "package_body", "configuration_declaration"})
    SCOPES = frozenset({"process_statement", "block_statement", "function_body", "procedure_body",
                        "function_declaration", "procedure_declaration", "component_declaration",
                        "for_generate_statement", "generate_statement_body", "for_loop", "loop_statement",
                        "protected_type_body", "protected_type_declaration"})

    def __init__(self, views: list, sinks: set) -> None:
        self.units: dict = {}           # (view, unit) -> (kind, name, entity's name)
        self.components: dict = {}      # name -> [Module]
        self.operators: list = []       # where each operator the scope defines is seen
        super().__init__(views, sinks, True)

    @staticmethod
    def _outermost(node) -> bool:
        """Whether a unit stands on its own, and not inside another."""
        return _above(node.parent, _Vhdl.UNITS - {"design_unit"}) is None

    def _span(self, view: int, unit: int, node) -> Span:
        span = super()._span(view, unit, node)
        around = _above(node.parent, self.SCOPES | self.UNITS)
        if span.top and around is not None and around.type != "design_unit" and not self._outermost(around):
            return replace(span, top=False)
        return span

    def _note(self, view: int, unit: int, node) -> None:
        kind = node.type
        if kind in ("entity_declaration", "component_declaration"):
            module = self._entity(view, unit, node)
            (self.modules if kind == "entity_declaration" else self.components).setdefault(
                self._first(node), []).append(module)
        if kind in ("entity_declaration", "architecture_body", "package_declaration", "package_body") and (
                self._outermost(node)):
            names = [self.name(c) for c in node.children if c.type in self.NAMES]
            self.units[(view, unit)] = (kind, names[0] if names else "", names[1] if len(names) > 1 else "")
            if kind.startswith("package") and names:
                self.packages.setdefault(names[0], []).append((view, unit))
        elif kind == "use_clause":
            for used in _named(node):
                parts = [self.name(n) for n in _walk(used) if n.type in self.NAMES]
                every = any(n.type in ("all", "operator_symbol") for n in _walk(used))
                if len(parts) >= 2:
                    package = "" if parts[0] in ("ieee", "std") and parts[1] not in self.packages else parts[1]
                    self.imports.append((self._span(view, unit, node), package, None if every else parts[-1]))
                elif parts:                 # a package this unit makes for itself
                    self.imports.append((self._span(view, unit, node), _MADE_HERE, None))
        elif kind == "context_reference":
            for used in (n for n in _walk(node) if n.type == "selected_name"):
                if self.name(next(n for n in _walk(used) if n.type in self.NAMES)) not in ("ieee", "std"):
                    self.imports.append((self._span(view, unit, node), _MADE_HERE, None))
        elif kind == "operator_symbol":
            over = node.parent
            if over.type not in ("selected_name", "function_call", "ambiguous_name"):
                self.operators.append(self._span(view, unit, over if over.type in self.SCOPES else node))
        elif kind == "component_instantiation_statement":
            self.placed.append((view, unit, node, self._placed_name(node)))
        elif kind == "procedure_call_statement" and len(_named(node)) <= 2 and _named(node)[-1].type in self.NAMES:
            # A component placed with nothing connected is written as a call.
            self.placed.append((view, unit, node, (self.name(_named(node)[-1]), True, "")))
        elif kind in ("function_declaration", "function_body", "procedure_declaration", "procedure_body"):
            takes = not any(n.type == "mode" and _text(n).lower() != "in" for clause in node.children
                            if clause.type.endswith("parameter_clause") for n in _walk(clause))
            objects = any(n.type in ("variable_interface_declaration", "file_interface_declaration")
                          for clause in node.children if clause.type.endswith("parameter_clause")
                          for n in _walk(clause))
            self.functions.setdefault(self._first(node), []).append(
                (self._span(view, unit, node), takes and not objects))
        elif kind in ("full_type_declaration", "subtype_declaration"):
            self.types.setdefault(self._first(node), []).append(node)

    def _first(self, node) -> str:
        return next((self.name(c) for c in node.children if c.type in self.NAMES), "")

    def _entity(self, view: int, unit: int, node) -> Module:
        ports: dict = {}
        order: list = []
        for clause in _walk(node):
            if clause.type != "port_clause":
                continue
            for one in _named(clause):
                names = next((c for c in one.children if c.type == "identifier_list"), None)
                if names is None:
                    continue
                mode = next((_text(c).lower() for c in one.children if c.type == "mode"), "in")
                for c in names.children:
                    if c.type in self.NAMES:
                        ports[self.name(c)] = {"in": "in", "out": "out", "buffer": "out"}.get(mode, mode)
                        order.append(self.name(c))
        return Module(view, unit, ports, order, set(ports))

    def _placed_name(self, node) -> tuple:
        """``(its name, whether through a component, the architecture named)``.
        One a configuration names has no name here: what it places is not
        shown where it stands."""
        unit = next((c for c in node.children if c.type.endswith("_instantiation")), None)
        if unit is None or unit.type == "configuration_instantiation":
            return "", True, ""
        words = [c for c in unit.children if c.type in self.NAMES or c.type == "selected_name"]
        names = [n for n in _walk(words[0]) if n.type in self.NAMES] if words else []
        entity = unit.type == "entity_instantiation"
        return (self.name(names[-1]) if names else "", not entity,
                self.name(words[1]) if entity and len(words) > 1 else "")

    def _filled(self, entity: str, architecture: str) -> bool:
        """Whether the scope holds an entity and what is inside it."""
        inside = {own for kind, own, over in self.units.values() if kind == "architecture_body" and over == entity}
        return entity in self.modules and (architecture in inside if architecture else bool(inside))

    def _placed_port(self, placed: tuple, port: Optional[str], index: int = 0) -> tuple:
        """``(port, which way it goes, whether the scope holds what drives it)``."""
        name, component, architecture = placed
        held = (self.components if component else self.modules).get(name) or []
        if port is None:
            named = {m.order[index] if index < len(m.order) else None for m in held}
            port = named.pop() if len(named) == 1 else None
        if not held:
            return port or "", "missing", False
        ways = {m.ports.get(port, "absent") for m in held}
        way = ways.pop() if len(ways) == 1 else "unclear"
        shown = self._filled(name, architecture) and all(port in m.ports for m in self.modules[name])
        return port or "", way, shown

    # -- names --------------------------------------------------------------
    def _declaration(self, node) -> bool:
        parent = node.parent
        if parent.type == "enumeration_type_definition":
            return True
        return parent.type == "identifier_list" and parent.parent.type != "element_declaration"

    def _reference(self, node) -> bool:
        return node.type in ("simple_name", "extended_simple_name")

    def _visible(self, view: int, unit: int, node, name: str) -> bool:
        """Whether ``name`` at ``node`` is one declared around it, in the
        unit's entity or package, or in a package of the scope it uses."""
        around = self._around(view, unit, node.start_byte, name)
        if around is None:
            return False
        mine, near = around
        # A label of a type may be a function of another package as well, told
        # apart by its type alone. Of anything else two are none.
        labels = any(o.node.parent.type == "enumeration_type_definition" for o in self.at.get(name, ()))
        if labels and any(package and package not in self.packages for package in near):
            return False
        return self._seen(view, unit, node.start_byte, self._spans(name), mine, near)

    def _plain_operators(self, view: int, unit: int, node) -> bool:
        """Whether an operator at ``node`` can only be the language's own, or
        a standard package's: none the scope defines is seen there, nor any a
        package the scope does not hold might."""
        around = self._around(view, unit, node.start_byte, "")
        if around is None:
            return False
        mine, near = around
        return all(not package or package in self.packages for package in near) and not self._seen(
            view, unit, node.start_byte, self.operators, mine, near)

    def _seen(self, view: int, unit: int, at: int, declared: list, mine: set, near: list) -> bool:
        return any(d.holds(view, unit, at) or (d.top and (d.view, d.unit) in mine) for d in declared) or any(
            self._exports(package, declared) for package in near)

    def _around(self, view: int, unit: int, at: int, name: str) -> Optional[tuple]:
        """``(the units whose declarations are seen here, the packages used
        here for that name)``, or None where the scope does not hold the
        entity or package this is the inside of."""
        kind, own, entity = self.units.get((view, unit), ("", "", ""))
        mine = {(view, unit)}
        whose = entity if kind == "architecture_body" else own if kind == "package_body" else ""
        if whose:
            over = {u for u, (k, n, _e) in self.units.items()
                    if n == whose and k == ("entity_declaration" if kind == "architecture_body"
                                            else "package_declaration")}
            if not over:
                return None
            mine |= over
        return mine, [package for span, package, one in self.imports if one in (None, name)
                      and (span.holds(view, unit, at) or (span.top and (span.view, span.unit) in mine)
                           or (span.unit < 0 and span.view in {v for v, _unit in mine}))]

    def _use(self, leaf: Leaf) -> Use:
        node, parent = leaf.node, leaf.node.parent
        if parent.type == "enumeration_type_definition":
            return Use(CONSTANT)
        if parent.type == "identifier_list":
            return self._declared(leaf, parent.parent)
        if node.type in ("identifier", "extended_identifier"):
            return _unread("names something other than a signal")
        return self._climb(leaf)

    def _declared(self, leaf: Leaf, whole) -> Use:
        kind = whole.type
        default = next((c for c in whole.children if c.type == "default_expression"), None)
        value = _named(default)[-1:] if default is not None else []
        if kind in ("signal_declaration", "variable_declaration", "shared_variable_declaration"):
            if kind != "signal_declaration" and not self._plain_type(whole):
                return _unread("of a type the scope does not hold, or of a handle, which another name may stand for")
            if self._joined(whole, frozenset()):
                return _unread(_JOINED)
            return Use(GIVES, tuple(value)) if value else _DECLARES
        if kind == "constant_declaration":
            return Use(CONSTANT, tuple(value)) if value else _unread("a constant with no value here")
        clause = whole.parent
        if clause.type == "port_clause":
            over = _above(clause, ("entity_declaration", "component_declaration", "block_statement"))
            if over is not None and over.type == "component_declaration":
                return _READ
            mode = next((_text(c).lower() for c in whole.children if c.type == "mode"), "in")
            if over is not None and over.type == "entity_declaration":
                if self._joined(whole, frozenset()):
                    return _unread(_JOINED)
                if mode in ("out", "buffer"):
                    return Use(GIVES, tuple(value)) if value else _DECLARES
                if mode == "in":
                    return _INPUT if not value else _unread(
                        "a port with a value of its own where nothing is connected")
            return _unread("a port that goes both ways, or of a block")
        if clause.type == "generic_clause":
            return _unread("a generic, which whoever places the entity sets")
        return _unread("what a function or procedure is handed, or a field of a record")

    def _joined(self, whole, seen: frozenset) -> bool:
        """Whether a function of the design's own makes the value of what is
        declared out of the ones it is given."""
        for n in _walk(whole):
            if n.type.startswith(("resolution", "record_resolution", "element_resolution")):
                names = {self.name(k) for k in _walk(n) if k.type in self.NAMES}
                if names != {"resolved"} or "resolved" in self.functions:
                    return True
            if n.type == "type_mark":
                for name in {self.name(k) for k in _walk(n) if k.type in self.NAMES} - seen:
                    if any(self._joined(one, seen | {name}) for one in self.types.get(name, ())):
                        return True
        return False

    def _plain_type(self, whole) -> bool:
        mark = next((n for n in _walk(whole) if n.type == "type_mark"), None)
        names = [self.name(n) for n in _walk(mark) if n.type in self.NAMES] if mark is not None else []
        return bool(names) and self._holds_values(names[-1], frozenset())

    def _holds_values(self, name: str, seen: frozenset) -> bool:
        made = self.types.get(name)
        if made is None:
            return name in _VHDL_TYPES
        for one in made:
            if name in seen or any(n.type.startswith(("access", "protected", "file")) for n in _walk(one)):
                return False
            mark = next((n for n in one.children if n.type == "subtype_indication"), None)
            if one.type == "subtype_declaration" and mark is not None:
                names = [self.name(n) for n in _walk(mark) if n.type in self.NAMES]
                inner = next((n for n in _walk(mark) if n.type == "type_mark"), None)
                names = [self.name(n) for n in _walk(inner) if n.type in self.NAMES] if inner is not None else names
                if not names or not self._holds_values(names[-1], seen | {name}):
                    return False
        return True

    def _climb(self, leaf: Leaf) -> Use:
        node = leaf.node
        while True:
            parent = node.parent
            kind = parent.type
            first = _named(parent)[0] == node
            if kind == "selected_name":
                if not first:
                    names = [self.name(n) for n in _walk(_named(parent)[0]) if n.type in self.NAMES]
                    if not names or names[-1] not in self.packages:
                        return _unread("a field, or named through something the scope does not hold")
                elif any(c.type == "all" for c in parent.children):
                    return _unread("a handle's target")
            elif kind in ("ambiguous_name", "indexed_name", "slice_name", "function_call"):
                if not first:
                    return self._handed(leaf, parent)
                if kind == "function_call":
                    return _unread("something called")
            elif kind == "attribute_name":
                return _READ
            elif kind in _VHDL_ASSIGNMENTS:
                if self._target(parent) != node:
                    return _READ
                return self._stored(parent)
            elif kind == "association_list" or kind.endswith("association_element"):
                return self._associated(leaf, node if kind == "association_list" else parent, node)
            elif kind == "choices":
                if parent.parent.type == "named_element_association":
                    return _unread("a field or a place in an aggregate, which fills a whole")
                return _READ
            elif kind in ("alias_declaration",):
                return _unread("another name for a signal")
            elif kind == "parameter_specification":
                return _READ
            elif kind in _VHDL_READERS:
                return _READ
            elif kind not in _VHDL_THROUGH:
                return _unread({"simple_force_assignment": "forced", "simple_release_assignment": "released",
                                "absolute_pathname": "reached from outside by its path"}.get(
                                    kind, "used in a way that is not read"))
            node = parent

    @staticmethod
    def _target(put):
        """The node a value is assigned to."""
        last = None
        for c in put.children:
            if c.type in ("<=", ":="):
                return last
            if c.is_named:
                last = c
        return None

    def _stored(self, put) -> Use:
        values: list = []
        after = False
        for c in put.children:
            if c.type in ("<=", ":="):
                after = True
                continue
            if not after or not c.is_named:
                continue
            if put.type.endswith("variable_assignment"):
                if put.type != "simple_variable_assignment":
                    return _unread("given one of several values in a way that is not read")
                values.append(c)
                continue
            held = [n for n in _walk(c) if n.type == "waveform_element"]
            for one in held:
                values.append(_named(one)[0])
            if any(n.type in ("force", "release", "guarded") for n in _walk(c)):
                return _unread("given a value in a way that is not read")
        return Use(GIVES, tuple(values)) if values else _READ

    def _handed(self, leaf: Leaf, call) -> Use:
        """An index of an array, or what a function is handed: the same words."""
        whole = call
        while whole.parent.type in ("ambiguous_name", "indexed_name", "slice_name", "function_call", "selected_name"):
            whole = whole.parent
        element = whole.parent
        if element.type == "named_association_element" and _named(element)[0] == whole:
            # A port or a parameter, named through what turns its value into
            # the other side's: it is given a value there as by its own name.
            placing = _above(element, ("component_instantiation_statement",)) if _above(
                element, ("port_map_aspect",)) is not None else None
            if placing is None or self._placed_port(self._placed_name(placing), self.name(leaf.node))[1] != "out":
                return _unread("a port or a parameter, connected through a conversion")
            return _READ
        names = [self.name(n) for n in _walk(_named(call)[0]) if n.type in self.NAMES]
        if not names:
            return _unread("used in a way that is not read")
        name = names[-1]
        if name in self.functions:
            return _READ if all(takes for _span, takes in self.functions[name]) else _unread(
                f"handed to '{name}', which may store into it")
        if name in _VHDL_STANDARD or name in self.types:
            return _READ
        if self._visible(leaf.view, leaf.unit, leaf.node, names[0]):
            return _READ
        return _unread(f"handed to '{name}', which the scope does not hold")

    def _associated(self, leaf: Leaf, element, node) -> Use:
        aspect = _above(element, ("port_map_aspect", "generic_map_aspect", "procedure_call_statement",
                                  "function_call"))
        named = element.type == "named_association_element"
        label = named and _named(element)[0] == node
        if aspect is None:
            return _unread("used in a way that is not read")
        if aspect.type == "generic_map_aspect":
            return _unread("a generic set where an entity is placed") if label else _READ
        if aspect.type in ("procedure_call_statement", "function_call"):
            if label:
                return _unread("what a procedure is handed")
            names = [self.name(n) for n in _walk(_named(aspect)[0]) if n.type in self.NAMES]
            held = self.functions.get(names[-1], []) if names else []
            if held and all(takes for _span, takes in held):
                return _READ
            if aspect.type == "function_call" and names and names[-1] in _VHDL_STANDARD and not held:
                return _READ
            return _unread(f"handed to '{names[-1] if names else '?'}', which may store into it")
        placing = _above(aspect, ("component_instantiation_statement", "block_statement"))
        if placing is None or placing.type != "component_instantiation_statement":
            return _unread("connected by a configuration or a block")
        placed = self._placed_name(placing)
        if label:
            port, way, shown = self._placed_port(placed, self.name(leaf.node))
            return self._given(leaf, port, way, _named(element)[-1])
        if named:
            to = _named(element)[0]
            while to.type in ("ambiguous_name", "slice_name", "indexed_name", "selected_name") and to.type != "":
                to = _named(to)[0]
            if to.type not in self.NAMES or self._called(_named(element)[0]):
                return _unread("connected through a conversion")
            port, way, shown = self._placed_port(placed, self.name(to))
        else:
            port, way, shown = self._placed_port(placed, None, _position(element))
        if way == "in":
            return _READ
        if way == "out":
            return Use(GIVES, (FromPort(port, placed[0] if shown else ""),))
        return _unread(f"connected to '{port or 'a port'}' of {placed[0]}, whose direction the scope does not show")

    def _called(self, node) -> bool:
        """Whether a port's side of a connection is a conversion of the port."""
        if node.type not in ("ambiguous_name", "function_call"):
            return False
        first = _named(node)[0]
        name = self.name(first) if first.type in self.NAMES else ""
        return name in self.functions or name in _VHDL_STANDARD or name in self.types

    def _given(self, leaf: Leaf, port: str, way: str, value) -> Use:
        if value.type == "open":
            return _READ
        if way == "in":
            return Use(GIVES, (value,))
        if way == "out":
            return _READ        # an output shows its value and takes none
        form = self.form(leaf.view, leaf.unit, value).form
        if way == "missing" and form in (C.FORM_LITERAL, C.FORM_NAMED_CONSTANT, C.FORM_LITERAL_CONCAT):
            return Use(GIVES, (value,))
        return _unread("a port whose direction the scope does not show")

    # -- values -------------------------------------------------------------
    @staticmethod
    def _operates(node) -> bool:
        return node.type in _VHDL_OPERATIONS and len(node.children) > 1

    def form(self, view: int, unit: int, value) -> C.Form:
        if isinstance(value, FromPort):
            if value.name in self.sinks and value.module:
                return C.Form(C.FORM_DECLARED, f"'{value.name}' is a declared sink of its own", "")
            return C.Form(C.FORM_VIOLATION, f"what a placed entity puts on '{value.name}', which is not a declared "
                                            f"sink of an entity of the scope", "")
        kids = _named(value)
        kind = value.type
        if kind in _VHDL_LITERALS:
            return C.Form(C.FORM_LITERAL, "a literal", "")
        if kind in self.NAMES:
            name = self.name(value)
            if name in ("true", "false") and not any(self._declaration(o.node) for o in self.at.get(name, ())):
                return C.Form(C.FORM_LITERAL, "a literal", "")
            return self._named_value(self._visible(view, unit, value, name), name)
        if kind == "selected_name":
            names = [self.name(n) for n in _walk(value) if n.type in self.NAMES]
            return self._named_value(len(names) > 1 and names[-2] in self.packages
                                     and self._in_package(names[-2], names[-1]), names[-1] if names else "?")
        if kind in ("slice_name", "ambiguous_name", "indexed_name") and kids[0].type in self.NAMES:
            if self.name(kids[0]) in self.functions or self.name(kids[0]) in _VHDL_STANDARD:
                return C.Form(C.FORM_VIOLATION, "the result of a call", "")
            form = self.form(view, unit, kids[0])
            within = [n for k in kids[1:] for n in _walk(k)]
            if form.form == C.FORM_NAMED_CONSTANT and (
                    any(self.form(view, unit, n).form != C.FORM_NAMED_CONSTANT for n in within if n.type in self.NAMES)
                    or (any(self._operates(n) for n in within) and not self._plain_operators(view, unit, value))):
                return C.Form(C.FORM_VIOLATION, "a part of a constant that something else picks", "")
            return form
        if self._operates(value) and not self._plain_operators(view, unit, value):
            return C.Form(C.FORM_VIOLATION, "the result of an operator the design may define itself", "")
        if kind == "concatenation":
            return self._together([self.form(view, unit, k) for k in kids], True, False)
        if kind == "aggregate":
            given = [_named(k)[-1] for k in kids if k.type.endswith("element_association")]
            return self._together([self.form(view, unit, k) for k in given], True, False)
        if kind == "qualified_expression":
            return self.form(view, unit, kids[-1])
        if kind in ("expression", "parenthesized_expression", "simple_expression") and len(kids) == 1:
            return self.form(view, unit, kids[0])
        if kind in _VHDL_OPERATIONS:
            return self._together([self.form(view, unit, k) for k in kids], True, True)
        return C.Form(C.FORM_VIOLATION, f"{kind.replace('_', ' ')}", "")


# ---------------------------------------------------------------------------
# Judging
# ---------------------------------------------------------------------------

def _leaves_of(view: View, names: set, fold: bool) -> list:
    """Where a sink's name is written in the text itself."""
    if view.language == "vhdl":
        found = [(m.start(1), m.group(1)) for m in _VHDL_TOKEN.finditer(view.text) if m.group(1)]
    else:
        found = [(t.start, t.text) for t in preprocessor.names(view.text)]
    out: list = []
    for at, text in found:
        plain = text.strip().strip("\\")
        if (plain.lower() if fold else plain) in names:
            out.append(at)
    return out


class _Sites(_Places):
    """What an exception names a use by: the whole module, package or design
    unit it stands in, as it reads with its macros written out, since any line
    of it may decide what the names there stand for."""

    def __init__(self, view: View, units: frozenset) -> None:
        self.rel = view.rel
        self.units = units
        self._hold(view.text)

    def _span(self, node) -> tuple:
        return (*node.start_point, *node.end_point)

    def _place(self, node) -> tuple:
        chain = [node]
        while chain[-1].parent is not None and chain[-1].parent.parent is not None:
            chain.append(chain[-1].parent)
        whole = next((n for n in reversed(chain) if n.type in self.units), chain[-1])
        return whole.start_point[0], whole.end_point[0], ()


def examine(files: list, declared: list) -> tuple:
    """``([FileReport], problem, sinks no file gives a value)`` for the
    declared names."""
    views, problem = views_of(files)
    if problem:
        return [], problem, []
    mixed = any(v.language == "vhdl" for v in views)
    readers: list = []
    verilog = [v for v in views if v.language != "vhdl"]
    vhdl = [v for v in views if v.language == "vhdl"]
    names = {n.lower() if mixed else n for n in declared}
    if verilog:
        readers.append(_Verilog(verilog, names, mixed))
    if vhdl:
        readers.append(_Vhdl(vhdl, names))
    reports: dict = {}
    for rel, language, _content in files:
        reports[rel] = FileReport(rel, language, PARSER_TREE_SITTER)
    given: set = set()
    for reader in readers:
        places = [_Sites(v, reader.UNITS) for v in reader.views]
        found: list = []            # (view, node, name, Use, unit)
        seen: set = set()
        for name in sorted(names):
            for leaf in reader.at.get(name, ()):
                seen.add((leaf.view, leaf.node.start_byte))
                found.append((leaf.view, leaf.node, name, reader.use(leaf), leaf.unit))
        for index, view in enumerate(reader.views):
            for at in _leaves_of(view, names, reader.fold):
                if (index, at) not in seen:
                    node = view.root.descendant_for_byte_range(at, at + 1)
                    found.append((index, node, reader.name(node) or "?", _unread("written where it is not read"), -1))
        found += _unnamed(reader) + _in_strings(reader, names)
        taken: set = set()
        for view, node, name, use, unit in found:
            if use.kind in (READ, DECLARES):
                continue
            if use.kind == INPUT:
                if any(_places(reader, name, view, unit)):
                    continue
                use = _unread("an input of a module nothing in the scope places, so its value comes from outside")
            if use.kind == CONSTANT:
                use = Use(GIVES, use.values) if use.values else _unread("a constant or a label, not a signal")
            report = reports[reader.views[view].rel]
            if use.kind == GIVES:
                site = places[view]._record(node, C.KIND_ASSIGN, name, name)
                for i, value in enumerate(use.values):
                    form = reader.form(view, unit, value)
                    site.args.append(ArgRecord(i, "", True, form.form, form.reason))
                key = (site.file, site.site, tuple((a.form, a.reason) for a in site.args))
                bucket = report.sites
            else:
                site = places[view]._record(node, "escape", name, name, category="escape", note=use.why)
                site.args.append(ArgRecord(0, "", True, C.FORM_VIOLATION, use.why))
                key = (site.file, site.site, use.why)
                bucket = report.escapes
            given.add(name)
            if key not in taken:
                taken.add(key)
                bucket.append(site)
    return list(reports.values()), "", sorted(n for n in declared if (n.lower() if mixed else n) not in given)


def _places(reader: _Reader, name: str, view: int, unit: int) -> Iterable[bool]:
    """Whether each placing in the scope places the module at ``unit``."""
    mine = {n for table in (reader.modules, getattr(reader, "components", {})) for n, held in table.items()
            for m in held if (m.view, m.unit) == (view, unit) and name in m.ports}
    for _view, _unit, _node, placed in reader.placed:
        yield (placed[0] if isinstance(placed, tuple) else placed) in mine


_WORD = re2.compile(r"[A-Za-z_][\w$]*")


def _in_strings(reader: _Reader, names: set) -> list:
    """A declared name written in a string, which a simulator's own calls take
    as a path to what they force. What only prints or reports takes none."""
    out: list = []
    for index, view in enumerate(reader.views):
        for node in _walk(view.root):
            if node.type not in ("quoted_string", "triple_quoted_string", "string_literal") or (
                    node.parent.type == "string_literal"):
                continue
            words = {w.lower() if reader.fold else w for w in _WORD.findall(_text(node))}
            for name in sorted(words & names):
                call = _above(node, ("list_of_arguments", "assertion_statement", "report_statement",
                                     "concurrent_assertion_statement"))
                if call is not None and (call.type != "list_of_arguments" or _text(
                        call.parent.children[0]).strip() in READ_ONLY_CALLS):
                    continue
                out.append((index, node, name, _unread("named in a string, which a simulator may take as its path"),
                            -1))
    return out


def _unnamed(reader: _Reader) -> list:
    """Connections that may reach a declared name without writing it."""
    out: list = []
    for view, unit, node, placed in reader.placed:
        if isinstance(reader, _Vhdl):
            out += _unnamed_vhdl(reader, view, unit, node, placed)
            continue
        held = reader.modules.get(placed)
        listed = next((c for c in node.children if c.type == "list_of_port_connections"), None)
        out += [(view, node, port, _unread(_LEFT_OPEN.format(placed)), unit)
                for port in _inputs(reader, [placed]) if not _connects(reader, view, unit, node, listed, placed, port)]
        if listed is None:
            continue
        wild = [c for c in listed.children if c.type == "named_port_connection"
                and not any(k.type in _SV_NAMES for k in c.children)]
        if wild and not held:
            out.append((view, wild[0], placed, _unread(
                f"every port of {placed}, which the scope does not hold, connected to whatever has its name"), unit))
        ordered = [c for c in listed.children if c.type == "ordered_port_connection"]
        pieces = reader._in_pieces(view, listed)
        for connection in ordered:
            port = None if pieces else reader.port_at(placed, _position(connection))
            leaf = Leaf(view, connection, unit)
            if port is None:
                out.append((view, connection, placed, _unread(
                    f"connected by position to {placed}, whose ports the scope does not show"), unit))
            elif port in reader.sinks:
                out.append((view, connection, port, reader._given(
                    leaf, placed, port, reader.port(placed, port), _named(connection)[-1]), unit))
    if isinstance(reader, _Vhdl):
        for index, view in enumerate(reader.views):
            for node in _walk(view.root):
                if node.type != "binding_indication":
                    continue
                name, component, architecture = reader._placed_name(node)
                bound = any(c.type.endswith("_instantiation") or c.type == "open" for c in node.children)
                if any(n.type == "positional_association_element" for n in _walk(node)):
                    why = "a configuration that connects ports by position"
                elif bound and (component or not reader._filled(name, architecture)):
                    why = "a configuration that places what the scope does not hold"
                elif bound and _inputs(reader, [name]):
                    why = f"a configuration that places {name}, whose input it may leave unconnected"
                else:
                    continue
                out.append((index, node, "configuration", _unread(why), -1))
    return out


_LEFT_OPEN = "an input of {} with nothing connected to it here, or only under a condition"


def _inputs(reader: _Reader, placed: Iterable) -> list:
    """The declared names that are inputs of a module of one of these names."""
    tables = (reader.modules, getattr(reader, "components", {}))
    return sorted(s for s in reader.sinks if any(
        m.ports.get(s) == "in" for name in placed for table in tables for m in table.get(name, ())))


def _connects(reader, view: int, unit: int, node, listed, placed: str, port: str) -> bool:
    """Whether a placed Verilog module's input is connected to something,
    whatever the build sets."""
    for c in listed.children if listed is not None else ():
        if any(s <= c.start_byte and c.end_byte <= e and not (s <= node.start_byte and node.end_byte <= e)
               for s, e in reader.views[view].pieces):
            continue
        if c.type == "ordered_port_connection":
            if reader.port_at(placed, _position(c)) == port and _named(c):
                return True
        elif c.type == "named_port_connection":
            name = reader._first_name(c)
            if name == port and (len(_named(c)) > 1 or not any(k.type == "(" for k in c.children)):
                return True
            if not name and any((s.view, s.unit) == (view, unit) for s in reader._spans(port)):
                return True
    return False


def _unnamed_vhdl(reader: _Vhdl, view: int, unit: int, node, placed: tuple) -> list:
    out: list = []
    aspect = next((n for n in _walk(node) if n.type == "port_map_aspect"), None)
    connected: set = set()
    for element in _walk(aspect) if aspect is not None else ():
        if element.type.endswith("_association_element") and _named(element)[-1].type != "open":
            connected |= {reader._placed_port(placed, None, _position(element))[0]} if element.type.startswith(
                "positional") else {reader.name(n) for n in _walk(_named(element)[0]) if n.type in reader.NAMES}
    # What a configuration places is not shown where it stands.
    by_configuration = any(c.type == "configuration_instantiation" for c in node.children)
    out += [(view, node, port, _unread(_LEFT_OPEN.format(placed[0] or "what a configuration places")), unit)
            for port in _inputs(reader, list(reader.modules) if by_configuration else [placed[0]])
            if port not in connected]
    for element in _walk(aspect) if aspect is not None else ():
        if element.type != "positional_association_element":
            continue
        port, way, _shown = reader._placed_port(placed, None, _position(element))
        leaf = Leaf(view, element, unit)
        if way == "missing" or not port:
            out.append((view, element, placed[0] or "?", _unread(
                "connected by position to an entity whose ports the scope does not show"), unit))
        elif port in reader.sinks:
            out.append((view, element, port, reader._given(leaf, port, way, _named(element)[-1]), unit))
    return out
