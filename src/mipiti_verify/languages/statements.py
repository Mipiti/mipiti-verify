"""One function's own statements, read the same way in every language.

``verifiers.gate`` asks what a function does before a check it makes. This
module gives it the function's statements in one small form, whatever the
language: a name given a value, a condition that refuses, a block that
catches, a value returned, an error raised. Python is read by its own
``ast``, every other language by its tree-sitter grammar.

The form holds only what the question needs, and holds everything it leaves
out as :data:`UNREAD`: a statement or an expression no rule here names is
never dropped and never guessed at, so whoever asks can refuse it. Nothing
here decides anything.
"""

from __future__ import annotations

import ast
import json
from dataclasses import dataclass, field as dc_field
from typing import Iterator, Optional

from . import calls as C
from . import source_text
from . import uses as U
from .definitions import (
    _TS_GRAMMARS, _is_definition, _node_name, _owner_of, get_parser, node_text, parser_problem, walk,
)

# -- expressions ------------------------------------------------------------
NAME = "name"           # text: the name
MEMBER = "member"       # text: the member; parts: (what it is read from,)
CALL = "call"           # parts: (callee, *arguments); labels: one (label, unpacked) per argument
INDEX = "index"         # parts: (what is read, the key)
LITERAL = "literal"     # text: the value, as JSON writes it where JSON can
OPERATOR = "operator"   # text: the operator; parts: the operands
UNREAD = "unread"       # text: what was found

# Marks an expression may carry.
AWAITED = "awaited"     # waited for
PROPAGATED = "propagated"  # a refusal it gives leaves the function (Rust ``?``, Swift ``try``)
SKIPPABLE = "skippable"    # it may not run, or its refusal may be dropped (``a?.b()``, ``try?``)
ADDRESSED = "addressed"    # handed over so that it may be changed
CONVERTED = "converted"    # a comparison that first makes one kind of value of both (PHP ``==``)

NOT, AND, OR, EQUAL, UNEQUAL, LESS, AT_LEAST, EITHER, OTHER = (
    "not", "and", "or", "==", "!=", "<", ">=", "either", "other")


@dataclass(frozen=True)
class Expression:
    kind: str
    text: str = ""
    parts: tuple = ()
    labels: tuple = ()
    marks: frozenset = frozenset()
    line: int = 0

    def marked(self, *marks: str) -> "Expression":
        return Expression(self.kind, self.text, self.parts, self.labels, self.marks | set(marks), self.line)

    def every(self) -> Iterator["Expression"]:
        """This expression and every one in it."""
        yield self
        for part in self.parts:
            yield from part.every()


# -- statements -------------------------------------------------------------
BIND = "bind"           # targets: ((name, what is taken of the value), ...); value
RUN = "run"             # value
REFUSE_IF = "if"        # value: the condition; when: the truth it runs body under; before: BINDs
TRY = "try"             # body; handlers
RETURN = "return"       # values
RAISE = "raise"         # value, or None where the caught error is raised again
NOTHING = "nothing"     # runs nothing
# and UNREAD, with ``text``


@dataclass(frozen=True)
class Statement:
    kind: str
    line: int = 0
    text: str = ""
    value: Optional[Expression] = None
    values: tuple = ()
    targets: tuple = ()
    when: bool = True
    before: tuple = ()
    body: tuple = ()
    handlers: tuple = ()


@dataclass
class Function:
    """One function, and what its file says about the names it uses."""

    line: int
    parameters: frozenset
    body: tuple
    # How often each name is given a value anywhere in the function.
    bound: dict = dc_field(default_factory=dict)
    # Names the function imports for itself.
    imported: frozenset = frozenset()
    # Why the function a caller reaches may not be the one written here, or
    # may not run its body when it is called.
    problems: tuple = ()
    # Go: how many results it declares where the last is an error, else 0.
    error_result: int = 0


class Unread(Exception):
    """The file, or the function in it, cannot be read."""


class SourceFile:
    """One parsed file."""

    language = ""

    def __init__(self) -> None:
        # Every part of the code that was read, or that something refused
        # holds. A statement with a part that runs and is not here is refused:
        # no rule can leave out what it does not name.
        self.followed: set = set()

    def function(self, name: str) -> Function:
        raise NotImplementedError

    def check_problems(self, check: str, function: Function) -> list:
        """Why the name of a check may not stand for one function."""
        raise NotImplementedError

    def changes(self, function: str, check: str) -> list:
        """``(line, why)`` for every place in the file that may put another
        function in place of the one read, or of its check."""
        raise NotImplementedError

    def answers_at_once(self, check: str, function: str) -> bool:
        """Whether the file shows that the check has run when it returns:
        it defines the check, and what the check gives is written there, so
        it is no promise of a later answer."""
        raise NotImplementedError


_NOT_FOLLOWED = "a statement with a part that runs code of its own"
#: What a method calls its own object or class.
_OWN = frozenset({"this", "self", "super", "base", "static", "cls"})


def _kept(function: str, check: str) -> tuple:
    """``(the names one function each must stand for, the names on the way to
    the check)``."""
    *owners, leaf = function.replace("::", ".").replace("->", ".").replace("#", ".").split(".")
    root, *rest = [part.removesuffix("()") for part in check.split(".")]
    bare, members = {*owners}, set()
    (members if owners else bare).add(leaf)
    between = set(rest[:-1])
    if root.startswith("@"):
        between.add(root)
    elif root not in _OWN:
        bare.add(root)
    if rest:
        members.add(rest[-1])
    return U.Names(frozenset(bare), frozenset(members)), between


def _settled(e: Expression) -> bool:
    """Whether what an expression gives is there when it is read: a literal,
    or what an operator makes, and never what a name or a call gives."""
    if e.kind == OPERATOR and e.text in (AND, OR, EITHER):
        return all(_settled(p) for p in (e.parts[-2:] if e.text == EITHER else e.parts))
    return e.kind in (LITERAL, OPERATOR)


def written(value: str) -> str:
    """A literal's text, the same however its language quotes it."""
    text = value.strip()
    body = text.lstrip("bBrRuUfF@$") if text[-1:] in "\"'`" else text
    for quote in ('"""', "'''", '"', "'", "`"):
        if len(body) >= 2 * len(quote) and body.startswith(quote) and body.endswith(quote):
            return json.dumps(body[len(quote):-len(quote)])
    return {"True": "true", "False": "false", "None": "null", "nil": "null", "NULL": "null",
            "nullptr": "null"}.get(text, text)


def called(expression: Expression) -> str:
    """The dotted name of what is called or read (``self.auth.check``,
    ``Verifier().verify``), or ``""`` where it is no chain of names."""
    if expression.kind == NAME:
        return expression.text
    if expression.kind == MEMBER:
        base = called(expression.parts[0])
        return f"{base}.{expression.text}" if base else ""
    if expression.kind == CALL:
        base = called(expression.parts[0])
        return f"{base}()" if base else ""
    return ""


def root_of(path: str) -> str:
    return path.split(".")[0].removesuffix("()")


# ---------------------------------------------------------------------------
# Python
# ---------------------------------------------------------------------------

_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
_SCOPES = (*_FUNCTIONS, ast.Lambda, ast.ClassDef)
_PY_COMPARES = {ast.Eq: EQUAL, ast.Is: EQUAL, ast.NotEq: UNEQUAL, ast.IsNot: UNEQUAL, ast.Lt: LESS,
                ast.GtE: AT_LEAST}
#: Decorators that hand back the function itself.
_PY_KEEPS = frozenset({"staticmethod", "classmethod", "override", "typing.override"})
_PY_CLASS_KEEPS = frozenset({"dataclass", "dataclasses.dataclass", "final", "typing.final"})


class _PythonFile(SourceFile):
    language = "python"

    def __init__(self, content: str) -> None:
        try:
            self.tree = ast.parse(content)
        except (SyntaxError, ValueError, RecursionError, MemoryError) as e:
            raise Unread(f"the file does not parse ({type(e).__name__})") from None
        self.parents = {child: parent for parent in ast.walk(self.tree) for child in ast.iter_child_nodes(parent)}
        super().__init__()

    def function(self, name: str) -> Function:
        owner, _, leaf = name.rpartition(".")
        found = [n for n in ast.walk(self.tree) if isinstance(n, _FUNCTIONS) and n.name == leaf
                 and self._owner(n) == owner]
        if not found:
            raise Unread(f"the file defines no function '{name}'")
        if len(found) > 1:
            raise Unread(f"the file defines '{name}' {len(found)} times")
        node = found[0]
        problems = self._replaced(node)
        for n in ast.walk(node):
            if isinstance(n, (ast.Global, ast.Nonlocal)):
                problems.append((n.lineno, "it gives values to names outside it"))
        a = node.args
        parameters = frozenset(x.arg for x in [*a.posonlyargs, *a.args, *a.kwonlyargs, a.vararg, a.kwarg] if x)
        if owner:
            parameters -= {"self", "cls"}
        bound: dict = {}
        imported: set = set()
        for n in ast.walk(node):
            names: list = []
            if isinstance(n, ast.Name) and not isinstance(n.ctx, ast.Load):
                names = [n.id]
            elif isinstance(n, (ast.Import, ast.ImportFrom)):
                names = [(x.asname or x.name).split(".")[0] for x in n.names]
                imported |= set(names)
            elif isinstance(n, _SCOPES[:2] + (ast.ClassDef,)) and n is not node:
                names = [n.name]
            elif isinstance(n, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)):
                names = [n.name]
            for bind in names:
                if bind:
                    bound[bind] = bound.get(bind, 0) + 1
        return Function(node.lineno, parameters, self._block(node.body), bound, frozenset(imported),
                        tuple(problems))

    def _owner(self, node) -> str:
        names = []
        parent = self.parents[node]
        while not isinstance(parent, ast.Module):
            if isinstance(parent, ast.ClassDef):
                names.append(parent.name)
            parent = self.parents[parent]
        return ".".join(reversed(names))

    def _replaced(self, node) -> list:
        """``(line, why)`` a call may not run the function as it is written."""
        problems = [(d.lineno, "a decorator may put another function in its place") for d in node.decorator_list
                    if ast.unparse(d) not in _PY_KEEPS]
        if any(isinstance(n, (ast.Yield, ast.YieldFrom)) for n in self._own(node)):
            problems.append((node.lineno, "it is a generator, which runs nothing when it is called"))
        named, around = node, self.parents[node]
        while isinstance(around, (ast.ClassDef, ast.Module)):
            times = len(self._given(named.name, around))
            if times != 1:
                problems.append((named.lineno, f"'{named.name}' is given a value {times} times, not once"))
            if isinstance(around, ast.Module):
                return problems
            problems += [(d.lineno, "a decorator of its class may put another function in its place")
                         for d in around.decorator_list
                         if ast.unparse(d.func if isinstance(d, ast.Call) else d) not in _PY_CLASS_KEEPS]
            if any(ast.unparse(k.value).split(".")[-1] != "ABCMeta" for k in around.keywords):
                problems.append((around.lineno, "what makes its class may put another function in its place"))
            if self._given("__getattribute__", around):
                problems.append((around.lineno, "its class decides what reading a member gives"))
            named, around = around, self.parents[around]
        problems.append((node.lineno, "it is written inside a function or a condition"))
        return problems

    def _given(self, name: str, scope) -> set:
        """What gives ``name`` a value in ``scope``, a class or the file: each
        place, and one for every import of one package."""
        out = set()
        for n in ast.walk(self.tree):
            if isinstance(n, (ast.Import, ast.ImportFrom)):
                names = {(a.asname or a.name.split(".")[0]): "" if a.asname or isinstance(n, ast.ImportFrom)
                         else a.name.split(".")[0] for a in n.names}
            elif isinstance(n, (*_FUNCTIONS, ast.ClassDef, ast.ExceptHandler, ast.MatchAs, ast.MatchStar)):
                names = {n.name: ""}
            elif isinstance(n, ast.MatchMapping):
                names = {n.rest: ""}
            elif isinstance(n, ast.Name) and not isinstance(n.ctx, ast.Load):
                names = {n.id: ""}
            else:
                continue
            if (name in names or "*" in names) and (self._scope(n) is scope or isinstance(
                    scope, ast.Module) and self._shares(n, name)):
                out.add(names.get(name) or n)
                if "*" in names:                # it does not show what it brings
                    out.add((n, "*"))
        return out

    def _scope(self, node):
        node = self.parents[node]
        while not isinstance(node, (*_SCOPES, ast.Module)):
            node = self.parents[node]
        return node

    def changes(self, function: str, check: str) -> list:
        names, between = _kept(function, check)
        out = list(U.python_changes(self.tree, self.parents, names))
        stored = [n.attr for n in ast.walk(self.tree) if isinstance(n, ast.Attribute)
                  and not isinstance(n.ctx, ast.Load)]
        return out + [(0, f"'{n}', which the check is read from, is given a value more than once")
                      for n in sorted(between) if stored.count(n) > 1]

    def answers_at_once(self, check: str, function: str) -> bool:
        owner, _, leaf = check.rpartition(".")
        if owner in ("self", "cls"):
            owner = function.rpartition(".")[0]
        found = [n for n in ast.walk(self.tree) if isinstance(n, (*_FUNCTIONS, ast.ClassDef)) and n.name == leaf
                 and self._owner(n) == owner and not self._in_function(self.parents[n])]
        if len(found) != 1 or not isinstance(found[0], ast.FunctionDef) or self._replaced(found[0]):
            return False
        return all(n.value is None or _settled(self._read(n.value)) for n in self._own(found[0])
                   if isinstance(n, ast.Return))

    @staticmethod
    def _own(node) -> Iterator:
        """What a function holds, but not what the functions in it hold."""
        stack = list(ast.iter_child_nodes(node))
        while stack:
            n = stack.pop()
            yield n
            if not isinstance(n, _SCOPES):
                stack.extend(ast.iter_child_nodes(n))

    def check_problems(self, check: str, function: Function) -> list:
        root = root_of(check)
        if root in ("self", "cls"):
            return []
        if root in function.imported:
            return [] if function.bound.get(root) == 1 else [(0, "the function gives the check's name another value")]
        given = self._given(root, self.tree)
        if len(given) != 1:
            return [(0, f"the file gives the check's name '{root}' a value {len(given)} times, not once")]
        if any(isinstance(n, (*_FUNCTIONS, ast.ClassDef)) and not isinstance(self.parents[n], ast.Module)
               for n in given):
            return [(0, f"the file gives the check's name '{root}' a value under a condition")]
        return []

    def _in_function(self, node) -> bool:
        while node is not None and not isinstance(node, (*_FUNCTIONS, ast.Lambda)):
            node = self.parents.get(node)
        return node is not None

    def _shares(self, node, name: str) -> bool:
        while not isinstance(node, ast.Module):
            node = self.parents[node]
            if isinstance(node, _FUNCTIONS) and any(
                    isinstance(n, ast.Global) and name in n.names for n in ast.walk(node)):
                return True
        return False

    # -- statements -------------------------------------------------------
    def _block(self, body: list) -> tuple:
        return tuple(self._statement(s) for s in body)

    def _statement(self, s) -> Statement:
        read = self._statement_of(s)
        if read.kind != UNREAD and any(
                isinstance(n, ast.expr) and n not in self.followed and not isinstance(n, ast.Starred)
                and not (isinstance(n, (ast.Name, ast.Tuple, ast.List)) and isinstance(n.ctx, ast.Store))
                for n in ast.walk(s)):
            read = Statement(UNREAD, s.lineno, _NOT_FOLLOWED)
        self.followed.update(ast.walk(s))
        return read

    def _handler(self, handler) -> tuple:
        kinds = handler.type.elts if isinstance(handler.type, ast.Tuple) else [handler.type] if handler.type else []
        named = [called(self._read(k)) for k in kinds]
        if any(not n or "()" in n for n in named):      # finding what it catches runs code
            return (Statement(UNREAD, handler.lineno, _NOT_FOLLOWED),)
        self.followed.update(ast.walk(handler.type) if handler.type else ())
        return self._block(handler.body)

    def _statement_of(self, s) -> Statement:
        line = s.lineno
        if isinstance(s, ast.AnnAssign):        # a function does not run it
            self.followed.update(ast.walk(s.annotation))
        if isinstance(s, (ast.Pass, ast.Import, ast.ImportFrom)):
            star = isinstance(s, ast.ImportFrom) and any(a.name == "*" for a in s.names)
            return Statement(UNREAD, line, "an import of every name") if star else Statement(NOTHING, line)
        if isinstance(s, ast.Expr):
            value = self._read(s.value)
            return Statement(NOTHING, line) if value.kind == LITERAL else Statement(RUN, line, value=value)
        if isinstance(s, ast.Assign) and len(s.targets) == 1 or isinstance(s, ast.AnnAssign) and s.value is not None:
            target = s.targets[0] if isinstance(s, ast.Assign) else s.target
            if isinstance(target, ast.Name):
                return Statement(BIND, line, targets=((target.id, ""),), value=self._read(s.value))
            if isinstance(target, (ast.Tuple, ast.List)) and all(isinstance(e, ast.Name) for e in target.elts):
                return Statement(BIND, line, value=self._read(s.value),
                                 targets=tuple((e.id, f"[{i}]") for i, e in enumerate(target.elts)))
        if isinstance(s, ast.AnnAssign) and s.value is None:
            return Statement(NOTHING, line)
        if isinstance(s, ast.If) and not s.orelse:
            return Statement(REFUSE_IF, line, value=self._read(s.test), body=self._block(s.body))
        if isinstance(s, ast.Try) and not s.finalbody and not s.orelse:
            return Statement(TRY, line, body=self._block(s.body),
                             handlers=tuple(self._handler(h) for h in s.handlers))
        if isinstance(s, ast.Return):
            value = None if s.value is None else self._read(s.value)
            return Statement(RETURN, line, values=() if value is None else (value,))
        if isinstance(s, ast.Raise):
            value = None if s.exc is None else self._read(s.exc)
            cause = () if s.cause is None else (self._read(s.cause),)
            return Statement(RAISE, line, value=value, values=cause)
        return Statement(UNREAD, line, _said(type(s).__name__))

    # -- expressions ------------------------------------------------------
    def _read(self, e) -> Expression:
        read = self._read_of(e)
        self.followed.update(ast.walk(e) if read.kind == UNREAD else (e,))
        return read

    def _read_of(self, e) -> Expression:
        line = getattr(e, "lineno", 0)
        read = self._read
        if isinstance(e, ast.Name):
            return Expression(NAME, e.id, line=line)
        if isinstance(e, ast.Constant):
            value = json.dumps(e.value) if isinstance(e.value, (str, bool, int, float, type(None))) else repr(e.value)
            return Expression(LITERAL, value, line=line)
        if isinstance(e, ast.Attribute):
            return Expression(MEMBER, e.attr, (read(e.value),), line=line)
        if isinstance(e, ast.Await):
            return read(e.value).marked(AWAITED)
        if isinstance(e, ast.Call):
            given = [(read(a.value if isinstance(a, ast.Starred) else a), "", isinstance(a, ast.Starred))
                     for a in e.args] + [(read(k.value), k.arg or "", k.arg is None) for k in e.keywords]
            return Expression(CALL, "", (read(e.func), *(g[0] for g in given)),
                              tuple((label, spread) for _v, label, spread in given), line=line)
        if isinstance(e, ast.Subscript) and not isinstance(e.slice, ast.Slice):
            return Expression(INDEX, "", (read(e.value), read(e.slice)), line=line)
        if isinstance(e, ast.UnaryOp):
            inner = read(e.operand)
            if isinstance(e.op, ast.Not):
                return Expression(OPERATOR, NOT, (inner,), line=line)
            if isinstance(e.op, ast.USub) and inner.kind == LITERAL:
                return Expression(LITERAL, "-" + inner.text, line=line)
            return Expression(OPERATOR, OTHER, (inner,), line=line)
        if isinstance(e, ast.BoolOp):
            return Expression(OPERATOR, AND if isinstance(e.op, ast.And) else OR,
                              tuple(read(v) for v in e.values), line=line)
        if isinstance(e, ast.Compare):
            named = _PY_COMPARES.get(type(e.ops[0]), OTHER) if len(e.ops) == 1 else OTHER
            return Expression(OPERATOR, named, (read(e.left), *(read(c) for c in e.comparators)), line=line)
        if isinstance(e, ast.BinOp):
            return Expression(OPERATOR, OTHER, (read(e.left), read(e.right)), line=line)
        if isinstance(e, ast.IfExp):
            return Expression(OPERATOR, EITHER, (read(e.test), read(e.body), read(e.orelse)), line=line)
        if isinstance(e, ast.JoinedStr):
            return Expression(OPERATOR, OTHER, tuple(read(v) for v in e.values), line=line)
        if isinstance(e, ast.FormattedValue):
            parts = [read(e.value)] + ([read(e.format_spec)] if e.format_spec is not None else [])
            return Expression(OPERATOR, OTHER, tuple(parts), line=line)
        if isinstance(e, (ast.Tuple, ast.List, ast.Set)):
            return Expression(OPERATOR, OTHER, tuple(read(v) for v in e.elts), line=line)
        if isinstance(e, ast.Dict):
            return Expression(OPERATOR, OTHER, tuple(read(v) for v in [*e.keys, *e.values] if v is not None), line=line)
        return Expression(UNREAD, _said(type(e).__name__), line=line)


def _said(kind: str) -> str:
    """A node's type as words: a kind of code, never the code."""
    out = "".join(" " + c.lower() if c.isupper() else c for c in kind)
    return out.replace("_", " ").strip()


# ---------------------------------------------------------------------------
# tree-sitter
# ---------------------------------------------------------------------------

_COMMENTS = frozenset({"comment", "line_comment", "block_comment", "multiline_comment"})
_NAMES = frozenset({
    "identifier", "simple_identifier", "constant", "name", "variable_name", "this", "self", "this_expression",
    "self_expression", "instance_variable", "type_identifier", "namespace_identifier", "property_identifier",
    "field_identifier", "private_property_identifier", "predefined_type", "package_identifier", "super",
    "super_expression", "primitive_type", "class_variable", "global_variable", "user_type", "member_binding_expression"})
#: Where a grammar keeps what a member is read from, and the member.
_MEMBERS = {
    "member_expression": ("object", "property"), "selector_expression": ("operand", "field"),
    "field_access": ("object", "field"), "field_expression": ("value|argument", "field"),
    "member_access_expression": ("expression|object", "name"), "navigation_expression": ("target", "suffix"),
    "scoped_identifier": ("path", "name"), "qualified_identifier": ("scope", "name"),
    "scope_resolution": ("scope", "name"), "class_constant_access_expression": ("", ""),
    "scoped_property_access_expression": ("scope", "name"), "qualified_name": ("", ""),
    "generic_function": ("function", ""),
}
_INDEXES = frozenset({"subscript_expression", "index_expression", "array_access", "element_access_expression",
                      "element_reference", "indexing_expression"})
#: Written around one value, which they give as it is.
_AROUND = frozenset({"parenthesized_expression", "condition_clause", "as_expression", "satisfies_expression",
                     "non_null_expression", "expression_list", "argument", "value_argument",
                     "parenthesized_statements", "type_cast_expression", "cast_expression", "postfix_expression"})
_UNARY = frozenset({"unary_expression", "prefix_unary_expression", "unary_op_expression", "prefix_expression",
                    "unary", "pointer_expression", "not_operator"})
_BINARY = frozenset({
    "binary_expression", "binary", "equality_expression", "comparison_expression", "conjunction_expression",
    "disjunction_expression", "additive_expression", "multiplicative_expression", "elvis_expression",
    "nil_coalescing_expression", "infix_expression"})
_TERNARY = frozenset({"ternary_expression", "conditional_expression", "conditional"})
_OPERATORS = {"!": NOT, "not": NOT, "&&": AND, "and": AND, "||": OR, "or": OR, "==": EQUAL, "===": EQUAL,
              "!=": UNEQUAL, "!==": UNEQUAL, "<>": UNEQUAL, "<": LESS, ">=": AT_LEAST, "??": EITHER, "?:": EITHER}
#: Operators that run or change something.
_ACTING = frozenset({"++", "--", "<-", "delete", "&mut", "="})
#: Lists of values written where they are used.
_LISTS = frozenset({"array", "object", "pair", "hash", "tuple_expression", "array_expression", "array_literal",
                    "dictionary_literal", "tuple", "range_expression", "struct_expression", "keyword_argument",
                    "hash_key_symbol", "field_initializer_list", "field_initializer",
                    "array_creation_expression", "array_element_initializer"})
_BLOCKS = frozenset({"statement_block", "block", "compound_statement", "statements", "statement_list",
                     "control_structure_body", "then", "function_body", "body_statement"})
_DECLARES = frozenset({
    "lexical_declaration", "variable_declaration", "short_var_declaration", "var_declaration", "const_declaration",
    "local_variable_declaration", "local_declaration_statement", "property_declaration", "let_declaration"})
_ASSIGNS = frozenset({"assignment_expression", "assignment_statement", "assignment"})
_IFS = frozenset({"if_statement", "if_expression", "if", "if_modifier"})
_UNLESS = frozenset({"unless", "unless_modifier", "guard_statement"})
_RETURNS = frozenset({"return_statement", "return_expression", "return"})
_RAISES = frozenset({"throw_statement", "throw_expression"})
_TRIES = frozenset({"try_statement", "begin"})
_CATCHES = frozenset({"catch_clause", "catch_block", "rescue"})
_GENERATES = frozenset({"generator_function_declaration", "generator_function", "generator_function_expression",
                        "yield_expression", "yield_statement", "yield"})
#: What a function that always exists may be written in.
_STANDS_IN = frozenset({
    "program", "source_file", "translation_unit", "compilation_unit", "export_statement", "lexical_declaration",
    "variable_declarator", "class_declaration", "class", "class_body", "abstract_class_declaration", "module",
    "body_statement", "impl_item", "declaration_list", "mod_item", "interface_declaration", "interface_body",
    "enum_declaration", "enum_body", "enum_body_declarations", "enum_class_body", "record_declaration",
    "struct_declaration", "object_declaration", "companion_object", "trait_item", "trait_declaration",
    "namespace_declaration", "file_scoped_namespace_declaration", "namespace_definition", "namespace_body",
    "class_specifier", "struct_specifier", "field_declaration_list", "template_declaration",
    "linkage_specification", "public_field_definition", "field_definition", "protocol_declaration", "protocol_body",
    "singleton_class", "enum_declaration_list", "enum_item"})
#: Attributes that leave the function what it is written as.
_KEEPS = {
    "java": {"Override", "Deprecated", "SuppressWarnings", "SafeVarargs", "Nullable", "NonNull", "NotNull",
             "Nonnull", "CheckReturnValue", "VisibleForTesting"},
    "kotlin": {"Throws", "JvmStatic", "JvmOverloads", "JvmName", "Deprecated", "Suppress", "VisibleForTesting"},
    "swift": {"discardableResult", "available", "inlinable", "MainActor", "objc", "usableFromInline"},
    "rust": {"inline", "must_use", "doc", "allow", "warn", "deny", "track_caller", "cold"},
    "csharp": {"Obsolete", "MethodImpl", "Pure", "ExcludeFromCodeCoverage", "SuppressMessage"},
    "php": {"Override", "Deprecated", "Pure", "SensitiveParameter", "NoDiscard"},
}
_ATTRIBUTES = frozenset({"decorator", "annotation", "marker_annotation", "attribute", "attribute_item"})
#: Checks a release build, or a run without assertions, leaves out.
_LEFT_OUT = {
    "swift": {"assert", "assertionFailure"}, "kotlin": {"assert"}, "php": {"assert"},
    "csharp": {"Debug.Assert", "Trace.Assert", "Debug.Fail"}, "javascript": {"console.assert"},
}
#: What makes a declaration more than a new name in this call.
_DECLARED_OTHERWISE = frozenset({"using", "await", "static", "lazy"})
#: Names PHP gives every function the same value under.
_PHP_EVERYWHERE = frozenset({"GLOBALS", "_SERVER", "_GET", "_POST", "_FILES", "_COOKIE", "_SESSION", "_REQUEST",
                             "_ENV"})
_SCRIPTS = frozenset({"javascript", "typescript", "tsx"})
_SELF = _OWN - {"cls"}
_MEMBER_DEFINITIONS = frozenset({"method_definition", "field_definition", "public_field_definition"})
#: Declared as giving one of these, a function gives no promise: the compiler,
#: or PHP as it runs, holds it to that.
_GIVEN_AT_ONCE = {
    "java": {"void", "boolean", "Boolean", "int", "String"}, "csharp": {"void", "bool", "int", "string"},
    "php": {"void", "bool", "int", "string", "never"},
}
#: Languages in which one name stands for as many functions as take different
#: values: a class with a base may be given another, that another file holds.
_OVERLOADED = frozenset({"java", "csharp"})
#: Languages in which a preprocessor or a macro of a file that is not given may
#: change what any line of the code says.
_REWRITTEN = frozenset({"c", "cpp"})
#: Languages in which a build may leave out a part of a file.
_BUILT_BY_PARTS = frozenset({"rust", "swift", "csharp"})


def _kids(node) -> list:
    return [c for c in node.children if c.is_named and c.type not in _COMMENTS]


def _sign(node) -> str:
    """The operator written in an expression."""
    named = node.child_by_field_name("operator") or node.child_by_field_name("op") \
        or node.child_by_field_name("operation")
    if named is not None:
        return node_text(named).strip()
    return next((node_text(c).strip() for c in node.children if not c.is_named and c.type not in "()"), "")


class _ParsedFile(SourceFile):
    def __init__(self, language: str, content: str) -> None:
        self.language = language
        self.table = C.table_for(language)
        self.grammar = _TS_GRAMMARS.get(language)
        parser = get_parser(language)
        if self.table is None or self.grammar is None:
            raise Unread(f"functions in {language} are not read")
        if parser is None:
            raise Unread(f"no parser for {language} ({parser_problem(language)})")
        parsed = C.respelled(content, language)
        self.root = parser.parse(parsed.encode("utf-8")).root_node
        if self.root.has_error:
            raise Unread("the parser reports an error in the file")
        otherwise = source_text.differs(parsed, language, self.root)
        if otherwise:
            raise Unread(otherwise)
        self.functions = C.function_types(language)
        self.running = (self.table.calls | self.table.constructors | self.table.macros | _ASSIGNS | _GENERATES
                        | {"await_expression", "augmented_assignment_expression", "operator_assignment",
                           "update_expression", "postfix_unary_expression"})
        super().__init__()

    # -- the function -----------------------------------------------------
    def _named(self, node) -> tuple:
        """``(owner, name)`` of a definition."""
        around = _owner_of(node, self.language)
        if not around:
            names = []
            holder = node.parent
            while holder is not None:
                if holder.type in self.grammar.classes or holder.type in ("object_declaration", "module"):
                    names.append(_node_name(holder, self.language).split("<")[0])
                holder = holder.parent
            around = ".".join(reversed([n for n in names if n]))
        return around, _node_name(node, self.language)

    def _body(self, node):
        """``(function node, its block)``; the block is ``None`` where the
        function is one expression or is only declared."""
        whole = node
        if node.type not in self.grammar.functions:
            whole = node.child_by_field_name("value") or node
        body = whole.child_by_field_name("body")
        if body is None:
            body = next((c for c in whole.children if c.type in _BLOCKS), None)
        if body is not None and body.type == "function_body" and any(node_text(c) == "=" for c in body.children):
            body = None
        return whole, body if body is not None and body.type in _BLOCKS else None

    def function(self, name: str) -> Function:
        name = name.replace("::", ".").replace("->", ".").replace("#", ".")
        owner, _, leaf = name.rpartition(".")
        wanted = set(self.grammar.functions) | set(self.grammar.methods)
        same = str.lower if self.table.folds else str
        found = []
        for node in walk(self.root):
            if not _is_definition(node, self.language, self.grammar, wanted):
                continue
            around, called_ = self._named(node)
            if same(called_) != same(leaf):
                continue
            whole, body = self._body(node)
            only_declared = whole.type in ("function_signature_item", "protocol_function_declaration") or (
                whole.type in ("method_declaration", "function_declaration") and body is None
                and whole.child_by_field_name("body") is None
                and not any(c.type in ("function_body", "arrow_expression_clause") for c in whole.children))
            if around == owner or around.endswith("." + owner) or not (around and owner):
                if not only_declared:
                    found.append((node, around))
        exact = [n for n, around in found if around == owner or around.endswith("." + owner)]
        if not exact:
            raise Unread(f"the file defines no function '{name}'")
        if len(found) > 1:
            raise Unread(f"the file defines '{name}' {len(found)} times")
        node = self.gate = exact[0]
        whole, body = self._body(node)
        if body is None:
            raise Unread(f"'{name}' has no block of statements to read")
        line = node.start_point[0] + 1
        problems = [(line, text) for text in self._replaced(node, whole, leaf)]
        self.locals = self._parameters(whole)
        parameters = frozenset(self.locals)
        self.handed = parameters
        results, error_result = self._results(whole)
        self.names_results = any(r.child_by_field_name("name") is not None for r in results)
        bound = C.binding_counts(whole, self.table)
        for n in walk(whole):
            if n.id != whole.id and n.type in self.functions:
                inner = _node_name(n, self.language) if n.type in self.grammar.functions else ""
                if inner:
                    bound[inner] = bound.get(inner, 0) + 1
        bound = {k.lstrip("$"): v for k, v in bound.items()}
        return Function(line, parameters, self._block(body, tail=True), bound, frozenset(), tuple(problems),
                        error_result)

    def _results(self, whole) -> tuple:
        """Go: the results a function declares as a list, and how many it has
        where the last is an error (0 where it is not)."""
        given = whole.child_by_field_name("result") if self.language == "go" else None
        if given is None:
            return [], 0
        held = _kids(given) if given.type == "parameter_list" else []
        last = (held[-1].child_by_field_name("type") if held else None) if given.type == "parameter_list" else given
        renamed = any(n.type in ("type_spec", "type_alias") and node_text(n.child_by_field_name("name")) == "error"
                      for n in walk(self.root))
        if last is None or node_text(last) != "error" or renamed:
            return held, 0
        return held, sum(max(1, len(r.children_by_field_name("name"))) for r in held) or 1

    def _held_elsewhere(self, name: str) -> bool:
        """Whether a store under this name may reach what is outside the
        function: the name may stand for a value its caller holds."""
        if self.language == "php" and name in _PHP_EVERYWHERE:
            return True
        return self.language in ("csharp", "php", "swift") and name in self.handed

    def _parameters(self, whole) -> set:
        out: set = set()
        lists = [c for c in walk(whole) if c.type in self.table.parameters or c.type in (
            "parameter", "receiver", "self_parameter")]
        single = whole.child_by_field_name("parameter")
        for start in lists + ([single] if single is not None else []):
            holder = start.parent
            while holder is not None and holder.type not in self.functions:
                holder = holder.parent
            if holder is not None and holder.id != whole.id and start is not single:
                continue
            stack = [(start, "")]
            while stack:
                n, at = stack.pop()
                if at in ("type", "value", "right", "return_type") or n.type in (
                        "type_annotation", "user_type", "optional_type", "nullable_type"):
                    continue
                if not any(c.is_named for c in n.children):
                    if n.type in self.table.identifiers or n.type in (
                            "shorthand_property_identifier_pattern", "self", "identifier"):
                        out.add(node_text(n).lstrip("$"))
                    continue
                stack.extend((c, n.field_name_for_child(i) or "") for i, c in enumerate(n.children))
        return out - _SELF

    def _replaced(self, node, whole, leaf: str) -> Iterator[str]:
        """Why a call may not run the function as it is written."""
        holder = node.parent
        outer = node
        while holder is not None:
            if holder.type not in _STANDS_IN and holder.type not in self.grammar.classes:
                yield "it is written inside a function, a condition or a value"
                break
            if holder.type == "lexical_declaration" and not node_text(holder).startswith("const"):
                yield "its name may be given another value"
            if self.language in _SCRIPTS and holder.type in ("class_declaration", "class", "export_statement") \
                    and any(c.type == "decorator" for c in holder.children):
                yield "a decorator of its class may put another function in its place"
            if self.language == "rust" and holder.type in ("impl_item", "mod_item") and any(
                    a not in _KEEPS["rust"] for a in self._attributes(holder)):
                yield "an attribute around it may change it"
            outer, holder = holder, holder.parent
        keeps = _KEEPS.get(self.language, set())
        if any(a not in keeps for a in self._attributes(node)):
            yield "a decorator, an annotation or an attribute may put another function in its place"
        for n in walk(whole):
            if n.type in _GENERATES or n.type == "method_definition" and any(c.type == "*" for c in n.children):
                yield "it is a generator, which runs nothing when it is called"
                break
        if any(n.type.startswith("preproc") for n in walk(whole)):
            yield "a preprocessor line in it leaves some of it out, or puts something in"
        if whole.type in ("constructor_declaration", "init_declaration", "secondary_constructor") \
                or leaf == "constructor":
            yield "a constructor gives its members their first values before its own statements"
        if self._default_runs(whole):
            yield "the first value of a parameter may run something before its first statement"
        owner = self._class_of(node)
        if owner is not None and self.language in (*_SCRIPTS, "php") and sum(
                n.type in self.grammar.classes and _node_name(n, self.language) == _node_name(owner, self.language)
                for n in walk(self.root)) > 1:
            yield "another class has the name of its own"
        if self.language in _SCRIPTS:
            scope = owner or self.root
            for name, where in ((leaf, scope), *([(_node_name(owner, self.language), self.root)] if owner else [])):
                times = self._declared(name, where)
                if times != 1:
                    yield f"'{name}' is declared {times} times, not once"
            if owner is not None and any(
                    n.type == "computed_property_name" and not node_text(n).startswith("[Symbol.")
                    and self._class_of(n) == owner for n in walk(owner)):
                yield "its class has a member under a name computed when the code runs"

    def _class_of(self, node):
        """The class a definition stands in, or ``None``."""
        holder = node.parent
        while holder is not None and holder.type not in self.grammar.classes:
            holder = holder.parent
        return holder

    def _declared(self, name: str, scope) -> int:
        """JavaScript: how many times ``name`` is declared in ``scope``, a
        class or the file, whatever kind of thing is given it there."""
        holds = self.functions | self.grammar.classes | {"object", "interface_declaration", "object_type"}
        out = 0
        for n in walk(scope):
            if any(c.is_named for c in n.children) and n.type != "string" or n.parent is None \
                    or node_text(n).strip("\"'") != name:
                continue
            parent = n.parent
            named = any((parent.child_by_field_name(f) or parent).id == n.id for f in ("name", "property"))
            if parent.type in ("function_signature", "method_signature", "abstract_method_signature",
                               "interface_declaration", "type_alias_declaration"):
                continue
            if n.type == "string" and not (named and parent.type in _MEMBER_DEFINITIONS) \
                    or n.type != "string" and U.use_of(n, self.table, self.language) != U.DECLARED:
                continue
            holder = parent.parent if named and parent.type in holds | _MEMBER_DEFINITIONS else parent
            while holder is not None and holder.type not in holds:
                holder = holder.parent
            out += (holder if holder is not None else self.root) == scope
        return out

    def _default_runs(self, whole) -> bool:
        """Whether a parameter's default may run something: it holds more
        than a literal or, where reading a name runs nothing, a name."""
        body = self._body(whole)[1]
        runs = self.table.calls | self.table.constructors | self.table.macros | _ASSIGNS | {
            "update_expression", "await_expression", "yield_expression"}
        for n in walk(whole):
            if body is not None and body.start_byte <= n.start_byte:
                continue
            if n.type in ("decorator", "attribute_item", "attribute_list", "attribute", "annotation", "modifiers"):
                continue
            holder = n.parent
            while holder is not None and holder.id != whole.id and holder.type not in (
                    "decorator", "attribute_list", "attribute", "annotation", "modifiers"):
                holder = holder.parent
            if holder is None or holder.id != whole.id:
                continue
            if n.type in runs:
                return True
            if self.language == "ruby" and n.type in ("optional_parameter", "keyword_parameter"):
                given = n.child_by_field_name("value")
                if given is not None and given.type not in self.table.literals and given.type != "constant":
                    return True
        return False

    def _attributes(self, node) -> list:
        """The names of the attributes a definition carries."""
        held = [c for c in node.children if c.type in _ATTRIBUTES or c.type in (
            "modifiers", "attribute_list", "attribute_declaration")]
        before = node.prev_named_sibling
        while before is not None and before.type in ("attribute_item", "decorator", *_COMMENTS):
            if before.type not in _COMMENTS:
                held.append(before)
            before = before.prev_named_sibling
        out = []
        for one in held:
            for n in walk(one):
                if n.type not in _ATTRIBUTES or any(c.type in _ATTRIBUTES for c in n.children):
                    continue
                named = next((k for k in walk(n) if not any(c.is_named for c in k.children)
                              and k.type in _NAMES), None)
                out.append(node_text(named) if named is not None else "?")
        return out

    def changes(self, function: str, check: str) -> list:
        names, between = _kept(function, check)
        out = list(U.changes(self.root, self.table, self.language, names))
        out += [(n.start_point[0] + 1, "a word or an operator of the language is given another meaning here")
                for n in U.meanings_changed(self.root, self.language, self.table, refusals=True)]
        stored = U.stores(self.root, self.table, self.language, between) if between else {}
        return out + [(0, f"'{n}', which the check is read from, is given a value more than once")
                      for n, times in sorted(stored.items()) if times > 1]

    def _definition(self, check: str):
        """The one definition in the file a call of the check runs, or
        ``None`` where the file does not show which it is."""
        owner, _, leaf = check.rpartition(".")
        mine, own = self._class_of(self.gate), owner in ("this", "self", "static")
        if self.language == "kotlin" or own and self.language == "csharp":
            return None         # a function of another file is called where this one does not take the value
        if self.language == "php" and sum(n.type == "namespace_definition" for n in walk(self.root)) > 1:
            return None         # each holds functions of its own
        if own or not owner and self.language in ("java", "csharp", "ruby"):
            home = mine
        elif not owner:
            home = None
        else:
            home = [n for n in walk(self.root) if n.type in self.grammar.classes
                    and _node_name(n, self.language) == owner and self._class_of(n) is None]
            if len(home) != 1:
                return None
            home = home[0]
        same = str.lower if self.table.folds else str
        wanted = set(self.grammar.functions) | set(self.grammar.methods)
        found = [n for n in walk(self.root) if _is_definition(n, self.language, self.grammar, wanted)
                 and same(_node_name(n, self.language)) == same(leaf) and self._class_of(n) == home]
        if len(found) != 1:
            return None
        node = found[0]
        if home is not None and self.language in _OVERLOADED and (
                any(c.type in ("superclass", "super_interfaces", "extends_interfaces", "base_list")
                    for c in home.children)
                or any(node_text(c) == "partial" for c in home.children)):
            return None
        if self.language in (*_SCRIPTS, "ruby") and self._shared(node) != (
                self._shared(self.gate) if own or not owner else True):
            return None
        return node

    @staticmethod
    def _shared(node) -> bool:
        """Whether a method is its class's own, not each value's."""
        return node.type == "singleton_method" or any(node_text(c) == "static" for c in node.children)

    def answers_at_once(self, check: str, function: str) -> bool:
        node = self._definition(check)
        if node is None:
            return False
        whole, body = self._body(node)
        if body is None and whole.child_by_field_name("body") is None and not any(
                c.type == "arrow_expression_clause" for c in whole.children):
            return False            # only declared: what runs is written somewhere else
        if any(word == "async" for n in (node, whole) for c in n.children if c.type not in _BLOCKS
               for word in node_text(c).split()[:6]) \
                or any(self._replaced(node, whole, check.rpartition(".")[2])):
            return False
        given = whole.child_by_field_name("return_type") or whole.child_by_field_name("returns") \
            or whole.child_by_field_name("type")
        if given is not None and node_text(given).strip(" :?") in _GIVEN_AT_ONCE.get(self.language, ()):
            return True
        if body is None:
            value = whole.child_by_field_name("body")
            return self.language in _SCRIPTS and value is not None and _settled(self._read(value))
        self.locals = self._parameters(whole)
        if self.language == "ruby" and not _tail_settled(self._block(body, tail=True)):
            return False
        return all(all(_settled(v) for v in s.values) and s.kind == RETURN
                   for n in self._own_returns(body) for s in self._statement(n))

    def _own_returns(self, body) -> Iterator:
        stack = [body]
        while stack:
            n = stack.pop()
            if n.type in _RETURNS and n.is_named or n.type == "jump_expression" and node_text(n).startswith("return"):
                yield n
            stack.extend(c for c in n.children if c.type not in self.functions)

    # -- the check's name -------------------------------------------------
    def check_problems(self, check: str, function: Function) -> list:
        language = "javascript" if self.language in _SCRIPTS else self.language
        if check in _LEFT_OUT.get(language, ()) or check.split(".")[-1] in _LEFT_OUT.get(language, ()) \
                and "." not in check:
            return [(0, f"a release build may leave out '{check}'")]
        root = root_of(check)
        owner, _, leaf = check.rpartition(".")
        if self.language in _BUILT_BY_PARTS and owner in ("", "self", "Self", "this"):
            home = self._class_of(self.gate) if owner else None
            wanted = set(self.grammar.functions) | set(self.grammar.methods)
            found = [n for n in walk(self.root) if _is_definition(n, self.language, self.grammar, wanted)
                     and _node_name(n, self.language) == leaf
                     and (self.language == "csharp" or self._class_of(n) == home)]
            if self.language != "csharp" and len(found) > 1 or any(self._left_to_the_build(n) for n in found):
                return [(0, f"which function '{leaf}' is depends on how the file is built")]
        if self.language in ("ruby", "php") and "." not in check:
            defined = sum(node_text(n.child_by_field_name("name")) == check for n in walk(self.root)
                          if n.type in self.grammar.functions and n.child_by_field_name("name") is not None)
            if defined > 1:
                return [(0, f"the file defines '{check}' {defined} times")]
        if root in _SELF or root.startswith("@") or self.language not in _SCRIPTS:
            return []
        count = 0
        for n in walk(self.root):
            if self._within_function(n):
                continue
            if n.type == "variable_declarator":
                count += sum(node_text(i) == root for i in C._bound_in(n.child_by_field_name("name"), self.table))
            elif n.type in ("import_specifier", "namespace_import", "import_clause"):
                if n.type == "import_specifier":
                    named = n.child_by_field_name("alias") or n.child_by_field_name("name")
                    count += node_text(named) == root
                else:
                    count += sum(c.type == "identifier" and node_text(c) == root for c in n.children)
            elif n.type in self.grammar.functions or n.type in self.grammar.classes:
                if n.parent is not None and n.parent.type in (
                        "program", "source_file", "translation_unit", "export_statement", "compilation_unit") \
                        and _node_name(n, self.language) == root:
                    count += 1
        if count != 1:
            return [(0, f"the file gives the check's name '{root}' a value {count} times, not once")]
        return []

    def _left_to_the_build(self, node) -> bool:
        """Whether a build may leave a definition out."""
        if any(a in ("cfg", "cfg_attr") for a in self._attributes(node)):
            return True
        while node is not None:
            before = node.prev_sibling if self.language == "swift" else None
            while before is not None:
                if "directive" in before.type or node_text(before).startswith("#if"):
                    return True
                before = before.prev_sibling
            if node.type.startswith("preproc"):
                return True
            node = node.parent
        return False

    def _within_function(self, node) -> bool:
        holder = node.parent
        while holder is not None and holder.type not in self.functions:
            holder = holder.parent
        return holder is not None

    # -- statements -------------------------------------------------------
    def _block(self, node, tail: bool = False) -> tuple:
        """The statements of a block. ``tail``: what the last one gives is
        what the function gives."""
        seen = set(self.locals)
        read = self._block_of(node, tail)
        if not tail:                    # a name declared in a block is gone after it
            self.locals = seen
        return read

    def _block_of(self, node, tail: bool) -> tuple:
        kids = _kids(node)
        while len(kids) == 1 and kids[0].type in ("statements", "statement_list"):
            kids = _kids(kids[0])
        rescues = [c for c in kids if c.type in ("rescue", "ensure", "else")] if self.language == "ruby" else []
        if rescues:
            if any(c.type != "rescue" for c in rescues):
                return (Statement(UNREAD, self._line(rescues[0]), "code that runs either way"),)
            rest = [c for c in kids if c.type != "rescue"]
            return (Statement(TRY, self._line(node), body=self._statements(rest, tail),
                              handlers=tuple(self._handler(c) for c in rescues)),)
        return self._statements(kids, tail)

    def _statements(self, kids: list, tail: bool = False) -> tuple:
        out: list = []
        for kid in kids:
            read = self._statement(kid)
            for s in read:
                self.locals |= {n for n, _pick in s.targets if s.kind == BIND}
            out.extend(read)
        if tail and out and self.language in ("rust", "ruby", "swift") and out[-1].kind == RUN \
                and kids[-1].type != "expression_statement":
            out[-1] = Statement(RETURN, out[-1].line, values=(out[-1].value,))
        return tuple(out)

    @staticmethod
    def _line(node) -> int:
        return node.start_point[0] + 1

    def _unread(self, node) -> tuple:
        return (Statement(UNREAD, self._line(node), _said(node.type)),)

    def _statement(self, node) -> tuple:
        read = self._statement_of(node)
        self.followed.add(node.id)
        if not any(s.kind == UNREAD for s in read) and any(
                n.type in self.running and n.id not in self.followed for n in walk(node)):
            read = (Statement(UNREAD, self._line(node), _NOT_FOLLOWED),)
        self.followed.update(n.id for n in walk(node))
        return read

    def _statement_of(self, node) -> tuple:
        line, kind, kids = self._line(node), node.type, _kids(node)
        if kind in ("empty_statement", ";"):
            return (Statement(NOTHING, line),)
        if kind == "expression_statement":
            return self._statement(kids[0]) if len(kids) == 1 else self._unread(node)
        if kind in _DECLARES:
            return self._declaration(node)
        if kind in _ASSIGNS:
            return self._assignment(node)
        if kind in _IFS or kind in _UNLESS:
            return self._condition(node)
        if kind in _TRIES or kind == "do_statement" and self.language == "swift" \
                or kind == "try_expression" and self.language == "kotlin":
            return self._try(node)
        text = node_text(node)
        if kind in _RETURNS or kind in ("jump_expression", "control_transfer_statement") and text.startswith("return"):
            if self.language == "kotlin" and text.startswith("return@"):
                return self._unread(node)
            if len(kids) == 1 and kids[0].type in ("expression_list", "argument_list"):
                kids = _kids(kids[0])
            if not kids and self.names_results:
                return (Statement(UNREAD, line, "a return of whatever the named results hold"),)
            return (Statement(RETURN, line, values=tuple(self._read(k) for k in kids)),)
        if kind in _RAISES or kind in ("jump_expression", "control_transfer_statement") and text.startswith("throw"):
            given = [k for k in kids if k.type != "throw_keyword"]
            return (Statement(RAISE, line, value=self._read(given[0]) if given else None),) \
                if len(given) < 2 else self._unread(node)
        if kind == "macro_invocation" and text.startswith(("panic!", "unreachable!")):
            if any(c.type == "token_tree" for c in kids[-1].children):      # it may be given what a call gives
                return self._unread(node)
            return (Statement(RAISE, line),)
        value = self._read(node)
        if value.kind == UNREAD:
            return (Statement(UNREAD, line, value.text),)
        path = called(value.parts[0]) if value.kind == CALL else ""
        if self.language == "ruby" and path in ("raise", "fail") or self.language == "go" and path == "panic":
            given = value.parts[1:]
            return (Statement(RAISE, line, value=given[0] if given else None, values=given[1:]),)
        if value.kind in (LITERAL, NAME):
            return (Statement(NOTHING if value.kind == LITERAL else RUN, line, value=value),)
        return (Statement(RUN, line, value=value),)

    def _picks(self, target) -> Optional[tuple]:
        """Every name a target gives a value, with what it takes of it."""
        kids = _kids(target)
        if target.type in self.table.identifiers and target.type != "type_identifier" \
                and (not kids or target.type == "variable_name"):
            return ((node_text(target).lstrip("$"), ""),)
        if target.type in ("variable_declaration", "pointer_declarator", "reference_declarator", "mut_pattern",
                           "pattern", "expression_list", "directly_assignable_expression") and kids:
            named = [k for k in kids if k.type not in ("user_type", "nullable_type", "type_qualifier")]
            if len(named) == 1:
                return self._picks(named[0])
        if target.type in ("array_pattern", "tuple_pattern", "list_literal", "left_assignment_list", "expression_list",
                           "multi_variable_declaration", "structured_binding_declarator", "pattern"):
            picks = [self._picks(k) for k in kids]
            if all(p is not None and len(p) == 1 and p[0][1] == "" for p in picks) \
                    and "..." not in node_text(target) and ",," not in node_text(target).replace(" ", ""):
                return tuple((p[0][0], f"[{i}]") for i, p in enumerate(picks))
        if target.type == "object_pattern":
            out = []
            for k in kids:
                if k.type == "shorthand_property_identifier_pattern":
                    out.append((node_text(k), "." + node_text(k)))
                elif k.type == "pair_pattern" and k.child_by_field_name("value").type == "identifier" \
                        and k.child_by_field_name("key").type == "property_identifier":
                    out.append((node_text(k.child_by_field_name("value")),
                                "." + node_text(k.child_by_field_name("key"))))
                else:
                    return None
            return tuple(out)
        return None

    def _declaration(self, node) -> tuple:
        # A mark on a declaration may run code of its own (a Swift wrapper).
        if any(node_text(c) in _DECLARED_OTHERWISE or c.type in ("modifiers", "attribute") and "@" in node_text(c)
               for c in node.children) or node.child_by_field_name("alternative") is not None:
            return self._unread(node)
        pairs = []
        if node.child_by_field_name("left") is not None:
            pairs.append((node.child_by_field_name("left"), node.child_by_field_name("right")))
        elif node.type == "let_declaration":
            pairs.append((node.child_by_field_name("pattern"), node.child_by_field_name("value")))
        elif self.language in ("kotlin", "swift"):
            if any(n.type in ("getter", "setter", "property_delegate", "computed_property", "willset_didset_block")
                   for n in walk(node)):
                return self._unread(node)
            names = [c for c in node.children_by_field_name("name") if c.type == "pattern"]
            if self.language == "swift" and len(names) > 1:
                values = node.children_by_field_name("value")
                picked = [self._picks(n) for n in names]
                if len(values) != len(names) or None in picked:
                    return self._unread(node)
                return tuple(self._bind(node, p, v) for p, v in zip(picked, values))
            target = node.child_by_field_name("name") or next(
                (c for c in node.children if c.type in ("variable_declaration", "multi_variable_declaration")), None)
            value = node.child_by_field_name("value")
            if value is None and self.language == "kotlin":
                at = next((i for i, c in enumerate(node.children) if node_text(c) == "="), None)
                value = node.children[at + 1] if at is not None and at + 1 < len(node.children) else None
            pairs.append((target, value))
        else:
            for n in walk(node):
                if n.type in ("variable_declarator", "var_spec", "const_spec", "init_declarator"):
                    target = n.child_by_field_name("name") or n.child_by_field_name("declarator")
                    value = n.child_by_field_name("value")
                    if value is None and self.language == "csharp":
                        value = next((k for k in _kids(n)[1:] if k.type != "bracketed_argument_list"), None)
                    holder = n.parent
                    while holder is not None and holder.id != node.id and holder.type not in self.functions:
                        holder = holder.parent
                    if holder is not None and holder.id == node.id:
                        pairs.append((target, value))
        out = []
        for target, value in pairs:
            picks = self._picks(target) if target is not None else None
            if picks is not None and value is None:
                self.locals |= {name for name, _pick in picks}
                out.append(Statement(NOTHING, self._line(node)))
                continue
            if picks is None or value is None:
                return self._unread(node)
            out.append(self._bind(node, picks, value))
        return tuple(out) if out else self._unread(node)

    def _bind(self, node, picks: tuple, value) -> Statement:
        given = _kids(value) if value.type == "expression_list" else [value]
        if len(given) != 1:
            return self._unread(node)[0]
        return Statement(BIND, self._line(node), targets=picks, value=self._read(given[0]))

    def _assignment(self, node) -> tuple:
        target = node.child_by_field_name("left") or node.child_by_field_name("target")
        value = node.child_by_field_name("right") or node.child_by_field_name("result")
        kids = _kids(node)
        if target is None and self.language == "kotlin" and len(kids) == 2:
            target, value = kids
        if target is None or value is None or not any(node_text(c) in ("=", ":=") for c in node.children):
            return self._unread(node)
        picks = self._picks(target)
        # A name nothing here declares is a name outside the function.
        declares = self.language in ("ruby", "php")
        if picks is None or not declares and not all(
                name in self.locals or name == "_" for name, _p in picks) \
                or any(self._held_elsewhere(name) for name, _p in picks):
            return self._unread(node)
        return (self._bind(node, picks, value),)

    def _condition(self, node) -> tuple:
        line, kind = self._line(node), node.type
        when = kind not in _UNLESS
        if node.child_by_field_name("alternative") is not None or kind != "guard_statement" and any(
                node_text(c) == "else" or c.type in ("else", "elsif", "else_clause") for c in node.children):
            return self._unread(node)
        before: tuple = ()
        first = node.child_by_field_name("initializer")
        if first is not None:
            before = self._statement(first)
            self.locals |= {n for s in before for n, _p in s.targets}
        conditions = [c for i, c in enumerate(node.children) if node.field_name_for_child(i) == "condition"
                      and (c.is_named or c.type not in (",",))]
        if len(conditions) != 1 or any(c.type == "initializer" for c in _kids(conditions[0])) \
                or conditions[0].type == "condition_clause" and conditions[0].child_by_field_name("initializer"):
            return self._unread(node)
        if self.language == "swift":
            block = [c for c in _kids(node) if c.type == "statements"]
            body = self._block(block[0]) if len(block) == 1 else ()
        else:
            held = node.child_by_field_name("consequence") or node.child_by_field_name("body")
            if held is None:
                return self._unread(node)
            body = self._block(held) if held.type in _BLOCKS else self._statement(held)
        return (Statement(REFUSE_IF, line, value=self._read(conditions[0]), when=when, before=before, body=body),)

    def _try(self, node) -> tuple:
        kids = _kids(node)
        if any(c.type in ("finally_clause", "finally_block", "ensure", "else", "resource_specification") for c in kids):
            return self._unread(node)
        handlers = tuple(self._handler(c) for c in kids if c.type in _CATCHES)
        if node.type == "begin":
            body = self._statements([c for c in kids if c.type != "rescue"])
        else:
            blocks = [c for c in kids if c.type in _BLOCKS]
            if len(blocks) != 1 or len(blocks) + len(handlers) != len(kids):
                return self._unread(node)
            body = self._block(blocks[0])
        return (Statement(TRY, self._line(node), body=body, handlers=handlers),)

    def _handler(self, node) -> tuple:
        # What decides whether a handler runs may run something itself.
        if any(c.type in ("catch_filter_clause", "when_clause", "where_clause") for c in node.children):
            return self._unread(node)
        if self.language == "ruby":
            given = node.child_by_field_name("variable")
            kinds = node.child_by_field_name("exceptions")
            if given is not None and [k.type for k in _kids(given)] != ["identifier"] or kinds is not None and any(
                    k.type not in ("constant", "scope_resolution") for k in _kids(kinds)):
                return self._unread(node)
        blocks = [c for c in _kids(node) if c.type in _BLOCKS]
        return self._block(blocks[-1]) if blocks else ()

    # -- expressions ------------------------------------------------------
    def _read(self, node) -> Expression:
        read = self._read_of(node)
        self.followed.update([n.id for n in walk(node)] if read.kind == UNREAD else (node.id,))
        return read

    def _read_of(self, node) -> Expression:
        line, kind = self._line(node), node.type
        table = self.table

        def unread(what: str = "") -> Expression:
            return Expression(UNREAD, what or _said(kind), line=line)

        kids = _kids(node)
        if kind in table.templates or kind in table.literals:
            inside = [n for n in kids if n.type in table.substitutions]
            # Whatever else the text runs is written deeper in it.
            held = {id_ for n in inside for id_ in (d.id for d in walk(n))}
            if any(n.id not in held and (n.type in table.calls or n.type in table.constructors
                                         or n.type in table.substitutions) for n in walk(node) if n.id != node.id):
                return unread("text with code in it")
            if not inside:
                return Expression(LITERAL, written(node_text(node)), line=line)
            parts = [self._read(k) for n in inside for k in ([n] if kind == "encapsed_string" and n.type in (
                "variable_name", "member_access_expression", "subscript_expression") else _kids(n))]
            return Expression(OPERATOR, OTHER, tuple(parts), line=line)
        if kind in ("undefined", "null_literal", "nil_literal", "none"):
            return Expression(LITERAL, "null", line=line)
        if kind in _NAMES:
            text = node_text(node).lstrip("$").lstrip(".")
            if self.language == "ruby" and kind == "identifier" and text not in self.locals:
                return Expression(CALL, "", (Expression(NAME, text, line=line),), (), line=line)
            if self.language == "rust" and text == "None":
                return Expression(LITERAL, "null", line=line)
            return Expression(NAME, text, line=line)
        if kind in table.calls or kind in table.constructors:
            return self._call(node)
        if kind in _MEMBERS:
            base, member = self._member(node)
            if base is None:
                return unread()
            if member is None:
                return self._read(base)
            read = Expression(MEMBER, node_text(member).lstrip("?.$!:"), (self._read(base),), line=line)
            between = node_text(node)[len(node_text(base)):]
            return read.marked(SKIPPABLE) if between.lstrip().startswith("?") else read
        if kind in _INDEXES and kids:
            base = kids[0]
            keys = [k for c in kids[1:] for k in ([c] if c.type not in (
                "subscript_argument_list", "bracketed_argument_list", "indexing_suffix") else _kids(c))]
            if len(keys) == 1:
                return Expression(INDEX, "", (self._read(base), self._read(keys[0])), line=line)
            return unread()
        if kind == "await_expression":
            held = [k for k in kids if k.type != "await"]
            return self._read(held[0]).marked(AWAITED) if len(held) == 1 else unread()
        if kind == "try_expression":
            if self.language == "swift":
                sign = node_text(kids[0]).strip()
                return self._read(kids[-1]).marked(SKIPPABLE if sign == "try?" else PROPAGATED)
            return self._read(kids[0]).marked(PROPAGATED) if self.language == "rust" and len(kids) == 1 else unread()
        if kind == "reference_expression":
            return unread("a value handed over to be changed") if "mut" in [node_text(c) for c in node.children] \
                else self._read(kids[-1])
        if kind in _AROUND:
            if self.language == "csharp" and any(node_text(c) in ("ref", "out") for c in node.children):
                return self._read(kids[-1]).marked(ADDRESSED)
            if kind in ("cast_expression", "type_cast_expression"):
                held = node.child_by_field_name("value") or (kids[0] if self.language == "rust" else kids[-1])
                return self._read(held)
            if kind == "postfix_expression" and not node_text(node).endswith("!"):
                return unread()
            if kind == "argument" and node.child_by_field_name("name") is not None:
                return unread()
            return self._read(kids[0]) if kids and (len(kids) == 1 or kind in (
                "as_expression", "satisfies_expression")) else unread()
        if kind in _UNARY and kids:
            return self._unary(node, kids[-1])
        if kind in _BINARY and len(kids) >= 2:
            return self._binary(node)
        if kind == "is_pattern_expression":
            pattern = node_text(node.child_by_field_name("pattern")).split()
            sign = {("null",): EQUAL, ("not", "null"): UNEQUAL}.get(tuple(pattern))
            if sign is None:
                return unread()
            return Expression(OPERATOR, sign, (self._read(kids[0]), Expression(LITERAL, "null", line=line)), line=line)
        if kind in _TERNARY and len(kids) == 3:
            return Expression(OPERATOR, EITHER, tuple(self._read(k) for k in kids), line=line)
        if kind == "composite_literal":
            held = node.child_by_field_name("body")
            if held is not None and not _kids(held):
                return Expression(LITERAL, "{}", line=line)
            return unread()
        if kind in _LISTS:
            return Expression(OPERATOR, OTHER, tuple(self._read(k) for k in kids if k.type != "property_identifier"),
                              line=line)
        return unread()

    def _member(self, node) -> tuple:
        first, second = _MEMBERS[node.type]
        base = next((node.child_by_field_name(f) for f in first.split("|")
                     if f and node.child_by_field_name(f) is not None), None)
        member = node.child_by_field_name(second) if second else None
        kids = _kids(node)
        if node.type == "generic_function":
            return base, None
        if base is None and len(kids) == 2:
            base, member = kids
        elif base is not None and member is None:
            member = kids[-1]
        if member is None or base is None:
            return None, None
        while _kids(member) and member.type in ("navigation_suffix", "variable_name", "qualified_identifier"):
            if member.type == "qualified_identifier":
                return None, None
            member = _kids(member)[-1]
        return (base, member) if member.type in _NAMES or member.type in self.table.identifiers else (None, None)

    def _unary(self, node, operand) -> Expression:
        line, sign = self._line(node), _sign(node)
        inner = self._read(operand)
        if sign == "&":
            return inner.marked(ADDRESSED)
        if sign in _ACTING or not sign or node_text(node).rstrip().endswith(("++", "--")):
            return Expression(UNREAD, "an operator that changes something", line=line)
        if _OPERATORS.get(sign) == NOT:
            return Expression(OPERATOR, NOT, (inner,), line=line)
        if sign == "-" and inner.kind == LITERAL:
            return Expression(LITERAL, "-" + inner.text, line=line)
        return Expression(OPERATOR, OTHER, (inner,), line=line)

    def _binary(self, node) -> Expression:
        line, sign = self._line(node), _sign(node)
        kids = [k for k in _kids(node) if node_text(k) != sign or k.type not in ("custom_operator",)]
        if node.type == "infix_expression" and (self.language != "swift" or sign not in _OPERATORS):
            return Expression(UNREAD, "an operator that may be a function", line=line)
        if sign in ("<<", ">>") and self.language == "ruby" or sign in _ACTING or len(kids) != 2:
            return Expression(UNREAD, "an operator that changes something", line=line)
        left, right = kids
        parts = (self._read(left), self._read(right))
        named = _OPERATORS.get(sign, OTHER)
        if named in (EQUAL, UNEQUAL, LESS, AT_LEAST) and any(
                p.kind == OPERATOR and p.text in (AND, OR) for p in parts):
            # A comparison binds closer than these: the tree is not the code's.
            return Expression(UNREAD, "a condition with no parentheses to show its order", line=line)
        marks = frozenset({CONVERTED}) if self.language == "php" and sign in ("==", "!=", "<>") else frozenset()
        return Expression(OPERATOR, named, parts, marks=marks, line=line)

    def _call(self, node) -> Expression:
        line, table = self._line(node), self.table
        callee = C.callee_of(node, table)
        if callee is None:
            return Expression(UNREAD, _said(node.type), line=line)
        if callee.type in table.variable_callee:
            return Expression(UNREAD, "a call of something that is not a name", line=line)
        negated = False
        if self.language == "swift":
            # ``!check(v)`` is parsed as a call of ``!check``.
            suffix = next((c for c in _kids(node) if c.type == "call_suffix"), None)
            if suffix is None or node_text(suffix).startswith("["):
                return Expression(UNREAD, _said(node.type), line=line)
            negated = node_text(callee).startswith("!")
        read = self._callee(node, callee)
        if negated:
            read = self._without_not(read)
        if read is None or read.kind not in (NAME, MEMBER):
            return Expression(UNREAD, "a call of something that is not a name", line=line)
        arguments = self._arguments(node)
        if arguments is None:
            return Expression(UNREAD, "what a call is given", line=line)
        marks = {SKIPPABLE} if SKIPPABLE in read.marks or any(node_text(c) == "?." or c.type == "optional_chain"
                                                              for c in node.children) else set()
        if any(node_text(c) in ("&.", "?->") for c in node.children):
            marks = {SKIPPABLE}
        out = Expression(CALL, "", (read, *(a[0] for a in arguments)), tuple(a[1:] for a in arguments),
                         frozenset(marks), line)
        return Expression(OPERATOR, NOT, (out,), line=line) if negated else out

    def _callee(self, node, callee) -> Optional[Expression]:
        line = self._line(node)
        receiver = next((node.child_by_field_name(f) for f in ("object", "scope", "receiver")
                         if node.child_by_field_name(f) is not None), None)
        if self.language == "ruby" and callee.type in ("identifier", "constant") or receiver is not None:
            name = Expression(NAME, node_text(callee).lstrip("$"), line=line)
            if receiver is None or receiver.id == callee.id:
                return name
            return Expression(MEMBER, name.text, (self._read(receiver),), line=line)
        return self._read(callee)

    def _without_not(self, read: Expression) -> Optional[Expression]:
        """A callee written after ``!``, without it."""
        if read.kind == OPERATOR and read.text == NOT:
            return read.parts[0]
        if read.kind == MEMBER:
            base = self._without_not(read.parts[0])
            return None if base is None else Expression(MEMBER, read.text, (base,), marks=read.marks, line=read.line)
        return None

    def _arguments(self, node) -> Optional[list]:
        """``(value, label, unpacked)`` for everything a call is given."""
        given = node.child_by_field_name("arguments")
        if given is not None and given.type not in self.table.argument_lists:
            return None             # a template handed to the function before it
        lists = [c for c in _kids(node) if c.type in self.table.argument_lists]
        for suffix in (c for c in _kids(node) if c.type == "call_suffix"):
            held = _kids(suffix)
            if any(c.type not in self.table.argument_lists and c.type != "type_arguments" for c in held):
                return None         # a block handed over after the call
            lists += [c for c in held if c.type in self.table.argument_lists]
        if any(c.type in ("do_block", "block") for c in _kids(node)) or len(lists) > 1 \
                or node.child_by_field_name("body") is not None or any(
                    c.type in ("class_body", "initializer_expression", "declaration_list") for c in _kids(node)):
            return None
        out = []
        for item in _kids(lists[0]) if lists else ():
            if item.type == "template_substitution":
                return None
            label, value = "", item
            if item.type in self.table.argument_wrappers or item.type in ("pair", "keyword_argument"):
                named = item.child_by_field_name("name") or item.child_by_field_name("key")
                kids = _kids(item)
                if named is None and len(kids) == 2 and any(node_text(c) in ("=", ":") for c in item.children):
                    named = kids[0]
                if named is not None:
                    label, value = node_text(named).strip(" :$\"'"), item.child_by_field_name("value") or kids[-1]
                elif len(kids) == 1 and not (self.language == "csharp" and any(
                        node_text(c) in ("ref", "out") for c in item.children)):
                    value = kids[0]
            spread = C._is_spread(item) or node_text(item).startswith(("*", "...")) and self.language not in (
                "go", "rust", "csharp") or node_text(item).endswith("...") \
                or self.language == "go" and any(node_text(c) == "..." for c in lists[0].children)
            if spread:
                held = _kids(value)
                value = held[0] if len(held) == 1 else value
            out.append((self._read(value), label, bool(spread)))
        return out


def _tail_settled(body: tuple) -> bool:
    """Whether what a block's last statement gives is there when it is read,
    in a language where that is what the function gives."""
    last = body[-1] if body else Statement(NOTHING)
    if last.kind == RETURN:
        return all(_settled(v) for v in last.values)
    if last.kind == REFUSE_IF:
        return _tail_settled(last.body)
    if last.kind == TRY:
        return _tail_settled(last.body) and all(_tail_settled(h) for h in last.handlers)
    return last.kind in (RAISE, NOTHING) or last.kind == BIND and _settled(last.value)


def read_file(language: str, content: str) -> SourceFile:
    """A file ready to have its functions read. Raises :class:`Unread`."""
    try:
        source_text.examine(content, language)
    except source_text.Unreadable as e:
        raise Unread(str(e)) from None
    if language == "python":
        return _PythonFile(content)
    if language in _REWRITTEN:
        raise Unread("functions in C and C++ are not read: a macro in a file this check is not given may change "
                     "what any line of the function says")
    if not language:
        raise Unread("the file's language is not known")
    return _ParsedFile(language, content)
