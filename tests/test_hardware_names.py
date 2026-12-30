"""``sink_default_deny`` over a hardware description: every value a declared
signal or port is given, by whatever line gives it.

Each program that gives the signal something else stands beside another file
that gives it a fixed value, so a use the check misses is a pass.
"""

from __future__ import annotations

import pytest

from mipiti_verify.languages.preprocessor import only_checks, switch
from mipiti_verify.verifiers.sound import MODE_DEFAULT_DENY, MODE_TYPED_BOUNDARY, open_sites, run_engine

SV_GOOD = "module zz; logic key; initial key = 1'b0; endmodule\n"
VHDL_GOOD = ("entity zz is end zz;\narchitecture r of zz is\n signal key : bit;\nbegin\n key <= '0';\nend r;\n")
SUB = "module sub(input i, output o); assign o = i; endmodule\n"
VSUB = "entity sub is port(i : in bit; o : out bit); end sub;\narchitecture r of sub is begin o <= i; end r;\n"
VFIXED = "entity sub is port(o2 : out bit); end sub;\narchitecture r of sub is begin o2 <= '0'; end r;\n"
FORMS = ["literal", "named_constant", "literal_concat"]


def _run(root, files: dict, sinks=("key",), **over):
    for name, text in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text, encoding="utf-8")
    declared = [s if isinstance(s, dict) else {"callee": s, "kind": "assign"} for s in sinks]
    return run_engine({"scope": sorted(files), "sinks": declared, "property": "p", "safe_forms": FORMS, **over},
                      root, MODE_DEFAULT_DENY)


def _in_module(body: str, before: str = "") -> str:
    return f"{before}module t(input logic x, input clk, output logic q);\n logic key; logic b;\n {body}\nendmodule\n"


def _in_architecture(body: str, declared: str = "") -> str:
    return (f"entity t is port(x : in bit); end t;\narchitecture r of t is\n signal key, b : bit;\n {declared}\n"
            f"begin\n {body}\nend r;\n")


def _ids(cases: list) -> list:
    return [f"{i}: {' '.join(str(c if isinstance(c, str) else c[0]).split())[:60]}" for i, c in enumerate(cases)]


# -- SystemVerilog, one line in a module --------------------------------------

SV_GIVES = [
    "assign key = x;", "always_comb key = x;", "always_ff @(posedge clk) key <= x;", "assign key[0] = x;",
    "assign {b, key} = {x, x};", "initial force key = x;", "initial release key;", "initial deassign key;",
    "initial assign key = 1'b0;", "always_comb key += 1'b1;", "always_comb b = key++;", "initial if ((key = x)) b = 1;",
    "initial #1 key = x;", "always_ff @(posedge clk) key <= #1 x;", "final key = x;", "initial fork key = x; join_none",
    "always_comb case (x) 1: key = 0; default: key = x; endcase", "always_latch if (clk) key <= x;",
    "assign (strong0, weak1) key = x;", "alias key = b;", "buf g(key, x);", "tran g(key, x);", "udp1 g(key, x);",
    "assign t.u.key = x;", "assign t.key = x;", "initial $root.t.key = x;", "assign \\key = x;",
    "initial $deposit(key, x);", "initial $readmemh(\"f\", key);", "initial void'($value$plusargs(\"K=%d\", key));",
    "initial $swrite(key, x);", "initial void'($cast(key, x));", "initial void'(std::randomize(key));",
    "initial void'(mb.try_get(key));", "initial key.push_back(x);", "task g; key = x; endtask",
    "task f(output a, b); endtask initial f(b, key);", "task f; output a; begin a = x; end endtask initial f(key);",
    "function automatic void f(ref logic c); c = 1; endfunction initial f(key);", "initial f(key);",
    "import \"DPI-C\" function void f(output logic a); initial f(key);",
    "function f(input a); endfunction if (1) begin : g function f(output a); a = x; endfunction initial f(key); end",
    "clocking cb @(posedge clk); output key; endclocking initial cb.key <= x;",
    "assert property (@(posedge clk) (x, key = x) |-> b);", "specify $setuphold(posedge clk, x, 1, 1, key); endspecify",
    "initial for (int key = 0; key < 2; key++) ;", "for (genvar key = 0; key < 2; key++) begin logic c; end",
    "class c; logic key; endclass", "class c; rand logic key; endclass", "struct packed {logic key;} s; assign s = x;",
    "union packed {logic key; logic o;} s; assign s.o = x;", "supply1 w; supply1 key;", "parameter key = 1;",
    "initial begin : key b = 1; end", "covergroup g; coverpoint b; endgroup g key = new;",
    "initial $deposit(\"t.key\", 1);", "localparam P = \"t.key\";",
]
SV_VALUES = [
    "x", "x & 1'b0", "^x", "x ? x : 1'b0", "x ? 1'b0 : x ? 1'b1 : x", "{1'b0, x}", "{2{x}}", "'{default: x}", "'{2{x}}",
    "{<<{x}}", "signed'(x)", "1'(x)", "$signed(x)", "$urandom", "f(1'b0)", "x inside {1'b0}", "K", "p::K", "key2", "~b",
]


@pytest.mark.parametrize("line", SV_GIVES + [f"assign key = {v};" for v in SV_VALUES])
def test_a_value_reaching_a_signal_is_found(tmp_path, line):
    result = _run(tmp_path, {"a.sv": _in_module(line), "zz.sv": SV_GOOD})
    assert not result.passed
    assert not result.problems, result.details


SV_LEFT_ALONE = [
    "assign q = key;", "always_ff @(posedge clk) if (key) b <= ~key;", "always @(key) b = 1;", "assign b = x[key];",
    "initial $display(\"key %d\", key);", "initial wait (key) ;", "A: assert property (@(posedge clk) key |-> x);",
    "function f(input a); f = a; endfunction assign q = f(key);", "assign key = 1'b0;", "assign key = x ? 1'b0 : 1'b1;",
    "assign key = {1'b0, /* c */ 1'b1} /* d */; // e", "assign key = {4{1'b1}};", "assign key = '{default: '0};",
    "assign key = ~1'b0;", "assign {b, key} = 2'b01;", "assign key[0] = 1'b0;", "initial key = #5 1'b1;",
    "localparam K = 1'b1; always_comb key = K;", "localparam K = 1; localparam L = K + 2; assign key = L;",
    "typedef enum logic {A = 0, B} e_t; e_t s; assign key = B;", "import p::*; assign key = K;", "assign key = p::K;",
    "sub u(.i(key)); sub v(key, q);", "sub u(.i(key), .o());", "vend u(.key(1'b0), .z(q));",
]


@pytest.mark.parametrize("line", SV_LEFT_ALONE)
def test_a_signal_read_or_given_fixed_values_passes(tmp_path, line):
    result = _run(tmp_path, {"a.sv": _in_module(line), "zz.sv": SV_GOOD, "s.sv": SUB,
                             "p.sv": "package p; localparam logic K = 1'b1; endpackage\n"})
    assert result.passed, result.details


# -- SystemVerilog, whole files -----------------------------------------------
# What reaches the name through ports, scopes and packages. ``(text, passes)``.

SV_FILES = [
    ("module t(input x); sub u(.key(1'b1)); endmodule\nmodule sub(input key); endmodule\n", True),
    ("module t(input x); sub u(.key(x)); endmodule\nmodule sub(input key); endmodule\n", False),
    ("module t(input x); sub u(1'b0, x); endmodule\nmodule sub(input a, key); endmodule\n", False),
    ("module t(input x); sub u(x, 1'b0); endmodule\nmodule sub(input a, key); endmodule\n", True),
    ("module t(input x); sub u[3:0](.key(x)); endmodule\nmodule sub(input key); endmodule\n", False),
    ("module t(input x); sub u(.key(1'b0)); sub v(.key(x)); endmodule\nmodule sub(input key); endmodule\n", False),
    ("module t(x); input x; sub u(1'b0, x); endmodule\nmodule sub(a, key); input key, a; endmodule\n", False),
    ("module t(input x); `S u(x); endmodule\n`define S sub\nmodule sub(input key); endmodule\n", False),
    ("module t(input key); endmodule\n", False),                              # nothing places it
    ("module c(input key = 1'b1); endmodule\nmodule t; c u(); endmodule\n", False),
    ("module t(output logic key = x); endmodule\n", False),
    ("module t(key); output key; reg key = x; endmodule\n", False),
    ("module t(key); output key; reg key; initial key = 0; endmodule\n", True),
    ("module t(inout key); endmodule\n", False), ("module t(ref logic key); endmodule\n", False),
    # A connection that names nothing, or names a module no file holds.
    ("module t; logic key; vend u(.*); endmodule\n", False), ("module t; logic b; vend u(b); endmodule\n", False),
    ("module t; logic key; vend u(.o(key)); endmodule\n", False),
    ("module t; logic key; sub u(.o(key)); endmodule\n" + SUB, False),
    ("extern module sub(output o2);\nmodule t; wire key; sub u(.o2(key)); endmodule\n", False),
    # An input driven from inside drives what is connected to it.
    ("module t; wire key; sub u(.i(key)); endmodule\nmodule sub(input i); assign i = 1; endmodule\n", False),
    ("module t; wire key; m u(.i(key)); endmodule\nmodule m(input i); src s(.i); endmodule\n"
     "module src(output i); assign i = 1; endmodule\n", False),
    ("module t; wire key; m u(.i(key)); endmodule\nmodule m(input i); src s(.*); endmodule\n"
     "module src(output i); assign i = 1; endmodule\n", False),
    ("module t; wire key; m u(.i(key)); assign u.i = 1; endmodule\nmodule m(input i); endmodule\n", False),
    ("module t; wire key; m u(.i(key)); endmodule\nmodule m(input i); endmodule\n"
     "module drv(output o); assign o = 1; endmodule\nbind m drv d(.o(i));\n", False),
    ("module t; wire key; m u(.i(key)); assign key = 0; endmodule\nmodule m(input i); endmodule\n"
     "module mon(input o); endmodule\nbind m mon d(.o(i));\n", True),
    ("module t; wire key; b u(.j(key)); endmodule\nmodule a(input i); b u(.j(i)); assign i = 1; endmodule\n"
     "module b(input j); a v(.i(j)); endmodule\n", False),
    ("module t; wire key; assign key = 0; m u(.i(key)); endmodule\nmodule m(input i); m v(.i(i)); endmodule\n", True),
    # An output that is a net may be driven where it is connected.
    ("module t(input x); wire w; assign w = x; s u(.key(w)); endmodule\n"
     "module s(output key); assign key = 0; endmodule\n", False),
    ("module t(input x); wire w; assign w = x; s u(.key(w)); endmodule\n"
     "module s(output logic key); assign key = 0; endmodule\n", True),
    ("module t(input x); wire w; assign w = x; s u(.key(w)); endmodule\nmodule s(output wire logic key); "
     "assign key = 0; endmodule\n", False),
    ("module t(input x); wire w; assign w = x; s u(.key(w)); endmodule\nmodule s(output key); assign key = 0;\n"
     "function f(input a); logic key; f = a; endfunction endmodule\n", False),
    ("module t; wire w; s u(.key(w)); endmodule\nmodule s(output key); assign key = 0; endmodule\n"
     "module z(input x); assign t.w = x; endmodule\n", False),
    ("module t(output w); s u(.key(w)); endmodule\nmodule s(output key); assign key = 0; endmodule\n"
     "module z(input x); wire v; assign v = x; t u(.w(v)); endmodule\n", False),
    ("module t; wire w; s u(.key(w)); endmodule\nmodule s(output key); assign key = 0; endmodule\n", True),
    # What a name stands for.
    ("module t; localparam K = 1; logic key; vend #(.K(K)) u(.a(1'b0)); assign key = K; endmodule\n", True),
    ("module t; localparam K = 1; logic key; s #(.K(3)) u(); assign key = K; endmodule\n"
     "module s #(parameter K = 1) (); endmodule\n", False),
    ("module t #(parameter K = 1) (); logic key; assign key = K; endmodule\n", False),
    ("module t #(parameter P = 1) (); localparam K = P; logic key; assign key = K; endmodule\n", False),
    ("module t #(parameter P = 1) (); enum {A = P, B} e; logic key; assign key = B; endmodule\n", False),
    ("module t; localparam K = L; localparam L = K; logic key; assign key = K; endmodule\n", False),
    ("module t; localparam K = 1; logic key; if (1) begin : g logic K; assign K = x; assign key = K; end endmodule\n",
     False),
    ("module t; import q::*; if (1) begin : g localparam K = 1; end logic key; assign key = K; endmodule\n", False),
    ("module t; localparam K = 1; if (1) begin : g import q::*; logic key; assign key = K; end endmodule\n", False),
    ("module t; import q::*;\n`ifdef A\nlocalparam K = 1;\n`endif\nlogic key; assign key = K; endmodule\n", False),
    ("module t; import q::*; localparam K = 1; logic key; assign key = K; endmodule\n", True),
    ("module t; function f(input a); localparam K = 1; f = a; endfunction logic key; assign key = K; endmodule\n",
     False),
    ("module t; localparam K = 1; class c extends lib::b; task g; key = K; endtask endclass endmodule\n", False),
    # Types a value is not held in, and names a value is kept under.
    ("module t; foo_t key; assign key = 1'b0; endmodule\n", False),
    ("module t; typedef logic [3:0] foo_t; foo_t key; assign key = '0; endmodule\n", True),
    ("module t; typedef virtual ifc v_t; v_t key; endmodule\n", False),
    ("module t; class foo; int d; endclass foo key; endmodule\n", False),
    ("module t; typedef struct packed {logic a, b;} s_t; s_t key; assign key.a = x; assign key.b = 0; endmodule\n",
     False),
    ("module t; typedef struct packed {logic a, b;} s_t; s_t key; assign key = '{a: 1'b0, b: 1'b1}; endmodule\n", True),
    ("module t; typedef struct packed {logic a, b;} s_t; s_t key; assign key = '{a: 1'b0, b: x}; endmodule\n", False),
    ("interface ifc; logic key; endinterface\nmodule t(ifc bus, input x); assign bus.key = x; endmodule\n", False),
    ("interface ifc; logic key; endinterface\nmodule t(ifc bus); assign bus.key = 1'b0; endmodule\n", True),
    ("module t(interface bus); assign bus.key = 1'b0; endmodule\n", False),
    ("interface ifc; logic key; modport m(output .z(key)); endinterface\n", False),
    ("package p; logic key; endpackage\nmodule t(input x); initial p::key = x; endmodule\n", False),
    ("module t(input x); endmodule\nmodule c(input key); endmodule\nbind t c u(x);\n", False),
    ("config c; design t; instance t.u use lib2.other; endconfig\nmodule t; endmodule\n", False),
    ("module t(input x); logic key;\r\n assign key = x;\r\nendmodule\r\n", False),
    ("module t(input x); logic key; // \u00e9\u00e9\n assign key = x; // \u00e9\nendmodule\n", False),
    ("\ufeffmodule t; logic key; assign key = 1'b1; endmodule\n", True),
]


@pytest.mark.parametrize("text, passes", SV_FILES, ids=_ids(SV_FILES))
def test_a_signal_is_followed_through_modules_and_scopes(tmp_path, text, passes):
    result = _run(tmp_path, {"a.sv": text, "zz.sv": SV_GOOD})
    assert result.passed == passes, result.details


# -- macros and conditions ----------------------------------------------------

ON, OFF = "// synopsys translate_on\n", "// synopsys translate_off\n"
TEXTS = [
    # A piece a build may leave out must not be part of a statement.
    ("module t(input x); logic key, b; always_comb begin\n`ifdef A\n b =\n`endif\n key <= x;\nend endmodule\n", False),
    ("module t(input x); logic key; always_comb begin\n if (x)\n`ifdef A\n q = 1;\n`endif\n key = 0;\nend endmodule\n",
     False),
    ("module t; logic key;\n`ifdef Q\n assign key = 1'b0;\n`else\n assign key = 1'b1;\n`endif\nendmodule\n", True),
    ("module t(input x); logic key;\n`ifdef A\n`elsif B\n assign key = x;\n`endif\nendmodule\n", False),
    ("module t(input x); logic key; always_comb case (x) 0: key = 0;\n`ifdef Q\n 1: key = 1;\n`endif\n"
     " default: key = 1; endcase endmodule\n", True),
    ("module t(input x); sub u(\n`ifdef Q\n 1'b0,\n`endif\n x, 1'b0); endmodule\nmodule sub(input key, b, c); endmodule\n",
     False),
    ("module t(input x); sub u(1'b0, x); endmodule\nmodule sub(input a,\n`ifdef Q\n input z,\n`endif\n input key); "
     "endmodule\n", False),
    # Every definition a macro has is one it may have.
    ("`define V 1'b0\nmodule t; logic key; assign key = `V; endmodule\n", True),
    ("`ifdef Q\n`define V 1'b0\n`else\n`define V 1'b1\n`endif\nmodule t; logic key; assign key = `V; endmodule\n", True),
    ("`define V 1'b0\nmodule t; logic key; assign key = `V; endmodule\n`define V x\n", False),
    ("`ifndef V\n`define V 1'b0\n`endif\nmodule t; logic key; assign key = `V; endmodule\n", False),
    ("module t; logic b; assign b = `V; endmodule\n", False),
    ("`ifdef Q\n`define C 1'b0,\n`else\n`define C\n`endif\nmodule t(input x); s u(`C x, 1'b0); endmodule\n"
     "module s(input key, b, c); endmodule\n", False),
    ("`ifdef Q\n`define M b\n`else\n`define M key = x, b\n`endif\nmodule t(input x); logic b; assign `M = 0; endmodule\n",
     False),
    # The name, or what gives it, comes out of a macro.
    ("`define M key = x; assign b\nmodule t(input x); logic b; assign `M = 1'b0; endmodule\n", False),
    ("`define M(a) assign k``a = x;\nmodule t(input x); `M(ey) endmodule\n", False),
    ("`define M(a) \\k``a = x;\nmodule t(input x); assign `M(ey) endmodule\n", False),
    ("`define A(v) `B(v, x)\n`define B(p,q) assign p = q;\nmodule t(input x); `A(key) endmodule\n", False),
    ("`define A(p, q = x) assign p = q;\nmodule t(input x); `A(key) endmodule\n", False),
    ("`define A assign b = 1; // c \\\n assign key = x;\nmodule t(input x); logic b; `A endmodule\n", False),
    ("`define P .key(x)\nmodule t(input x); sub u(`P); endmodule\nmodule sub(input key); endmodule\n", False),
    ("`define D `define V x\n`D\nmodule t; endmodule\n", False),
    ("`define key x\nmodule t(input x); logic b; assign b = `key; endmodule\n", True),
    ("`define S(a) `\"a`\"\nmodule t; logic key; initial $display(`S(key)); endmodule\n", True),
    # A macro that only checks drives nothing, whatever it stands for.
    ("`ifdef Y\n`define A(p) always_comb begin assert(p); end\n`else\n`define A(p) n: assert property (@(posedge clk) "
     "disable iff (x) (p)) else $error(\"n\");\n`endif\nmodule t(input x, clk); logic key; `A(key == x) assign key = 0; "
     "endmodule\n", True),
    ("`define A(p) initial begin p; assert(1); end\nmodule t(input x); `A(key = x) endmodule\n", False),
    ("`define A(p) assert(p);\nmodule t(input x); logic key; always_comb begin if (x) `A(1) key = 1; end endmodule\n",
     False),
    # Directives that change the language, or hide what follows.
    ("`begin_keywords \"1364-1995\"\nmodule t; endmodule\n`end_keywords\n", False),
    ("`unconnected_drive pull1\nmodule t; endmodule\n", False), ("`protected\nabc\n`endprotected\n", False),
    ("`resetall\n`timescale 1ns/1ps\nmodule t; logic key; assign key = 1'b1; endmodule\n", True),
    # Lines a comment leaves out for some tools: read both ways.
    ("module t(input x); logic key; assign key = 1'b0;\n" + OFF + "initial $display(x);\n" + ON + "endmodule\n", True),
    ("module t(input x); logic key, b; assign key =\n" + OFF + "1'b0; assign b =\n" + ON + "x; endmodule\n", False),
    ("module t; logic key; assign key = 1'b0\n" + OFF + " | 1'b1\n" + ON + "; endmodule\n", True),
    ("module t(input x); logic key; assign key = 1'b0\n" + OFF + " | x\n" + ON + "; endmodule\n", False),
    ("module t; logic key; assign key = 1'b0;\n// pragma translate_off\nendmodule\n", False),
    ("module t; logic key;\n" + OFF + OFF + "assign key = 1'b0;\n" + ON + "endmodule\n", False),
    ("module t; logic key; // data are read off the top\n assign key = 1'b0; // read on\nendmodule\n", True),
]


@pytest.mark.parametrize("text, passes", TEXTS, ids=_ids(TEXTS))
def test_every_text_a_build_may_compile_is_read(tmp_path, text, passes):
    result = _run(tmp_path, {"a.sv": text, "zz.sv": SV_GOOD})
    assert result.passed == passes, result.details


def test_an_included_file_must_be_in_the_scope_under_the_path_it_is_included_by(tmp_path):
    body = "module t; logic key; assign key = 1'b0;\n`include \"a/d.svh\"\nendmodule\n"
    assert not _run(tmp_path, {"t.sv": body}).passed
    assert not _run(tmp_path, {"t.sv": body, "d.svh": "logic b;\n"}).passed
    assert _run(tmp_path, {"t.sv": body, "inc/a/d.svh": "logic b;\n"}).passed
    assert not _run(tmp_path, {"t.sv": body, "inc/a/d.svh": "assign key = x;\n"}).passed


@pytest.mark.parametrize("text, checks", [
    ("assert (a);", True), ("n: assert property (@(posedge clk) a |-> b) else $error(\"x\");", True), ("", True),
    ("always_comb begin assert (a <= b); end", True), ("assert (a)", False), ("a = b;", False), ("f(a);", False),
    ("assert (f(a));", False), ("initial begin a = b; assert (c); end", False), ("assert (a); b", False),
    ("assert (a++);", False), ("initial begin a <= b; end", False), ("n: a;", False), ("assert (a) else $cast(a, b);", False),
])
def test_text_that_only_checks(text, checks):
    assert only_checks(text) is checks


@pytest.mark.parametrize("comment, found", [
    ("// synopsys translate_off", ("translate", True)), ("-- RTL_SYNTHESIS ON", ("rtl_synthesis", False)),
    ("/* synthesis translate_on */", ("translate", False)), ("// pragma synthesis_off", ("synthesis", True)),
    ("// read on every access", None), ("// verilator lint_off WIDTH", None),
])
def test_a_comment_that_leaves_lines_out(comment, found):
    assert switch(comment) == found


# -- VHDL ---------------------------------------------------------------------

VHDL_BAD = [
    ("key <= x;", ""), ("key <= not x;", ""), ("key(0) <= x;", ""), ("(key, b) <= v;", "signal v : bit_vector(1 downto 0);"),
    ("key <= '0', x after 2 ns;", ""), ("key <= '0' when b = '1' else x;", ""), ("KEY <= X;", ""),
    ("with b select key <= '0' when '0', x when others;", ""), ("key <= guarded x;", ""), ("key <= reject 1 ns inertial x;", ""),
    ("process begin key <= force x; wait; end process;", ""), ("process begin key <= release; wait; end process;", ""),
    ("<< signal .t.key : bit >> <= x;", ""), ("a <= x;", "alias a : bit is key;"), ("key <= bit'(x);", ""),
    ("key <= K;", "constant K : bit := x;"), ("key <= K;", "constant K : bit := f('1');"), ("key <= G;", ""),
    ("key <= K; process constant K : bit := '1'; begin wait; end process;", ""),
    ("key -- c\n <= x;", ""), ("key /* c */ <= x;", ""), ("key <= f('1');", "function f(a : bit) return bit is begin return a; end;"),
    ("p(key);", ""), ("p(key);", "procedure p(signal a : out bit) is begin a <= '1'; end;"), ("b <= f(key);", ""),
    ("b <= f(key);", "impure function f(a : out bit) return bit is begin a := '1'; return '1'; end;"),
    ("u: entity work.sub port map (i => x, o => key);", ""), ("u: entity work.sub port map (x, key);", ""),
    ("u: sub port map (x, key);", "component sub port(i : in bit; o : out bit); end component;"),
    ("u: entity work.vend port map (a => key);", ""), ("u: entity work.vend port map (x);", ""),
    ("u: configuration work.cc port map (o => key);", ""),
    ("", "component c port(z : in bit); end component; for u : c use entity work.sub port map (x);"),
    ("", "component c port(z : in bit); end component; for u : c use entity lib.other;"),
    ("bl: block port (key : in bit); port map (key => x); begin end block;", ""),
    ("", "type r is record key : bit; end record;"), ("s.key <= '1';", ""),
    ("process variable key : lib_t; begin wait; end process;", ""),
    ("process variable key : ac; begin wait; end process;", "type ac is access bit;"),
    ("process begin for key in 0 to 1 loop null; end loop; wait; end process;", ""),
    ("key <=\n-- synthesis translate_off\n '0'; b <=\n-- synthesis translate_on\n x;", ""),
    ("process begin signal_force(\"/t/key\", \"1\"); wait; end process;", ""),
]


@pytest.mark.parametrize("body, declared", VHDL_BAD, ids=_ids(VHDL_BAD))
def test_a_value_reaching_a_vhdl_signal_is_found(tmp_path, body, declared):
    assert not _run(tmp_path, {"a.vhd": _in_architecture(body, declared), "zz.vhd": VHDL_GOOD, "s.vhd": VSUB}).passed


VHDL_GOODS = [
    ("key <= '1'; b <= key;", "", "key"), ("key <= '1' when b = '1' else '0';", "", "key"), ("key <= K;", "constant K : bit := '1';", "key"),
    ("s <= idle;", "type st is (idle, run); signal s : st;", "s"), ("v <= (others => '0');", "signal v : bit_vector(3 downto 0);", "v"),
    ("v <= ('0', -- a\n '1' -- b\n);", "signal v : bit_vector(1 downto 0);", "v"),
    ("with x select key <= '0' when '0', '1' when others;", "", "key"), ("key <= transport '1' after 1 ns;", "", "key"),
    ("process(x) begin if x = '1' then key <= '1'; else key <= '0'; end if; end process;", "", "key"),
    ("process variable w : bit; begin w := '1'; wait; end process;", "", "w"),
    ("process constant K : bit := '1'; begin key <= K; wait; end process;", "", "key"),
    ("process(key) begin if rising_edge(key) then b <= '1'; end if; end process; key <= '0';", "", "key"),
    ("u: entity work.sub port map (i => key, o => b); key <= '0';", "", "key"),
    ("b <= f(key); key <= '1';", "function f(a : bit) return bit is begin return a; end;", "key"),
    ("b <= v(to_integer(unsigned(key))); key <= '0';", "signal v : bit_vector(3 downto 0);", "key"),
    ("key <= '0'; assert false report \"key\" severity note;", "", "key"),
    ("key <= K;", "constant K : bit := '0'\n-- pragma translate_off\n or '1'\n-- pragma translate_on\n ;", "key"),
]


@pytest.mark.parametrize("body, declared, sink", VHDL_GOODS, ids=_ids(VHDL_GOODS))
def test_a_vhdl_signal_read_or_given_fixed_values_passes(tmp_path, body, declared, sink):
    result = _run(tmp_path, {"a.vhd": _in_architecture(body, declared), "s.vhd": VSUB}, (sink,))
    assert result.passed, result.details


@pytest.mark.parametrize("value, passes", [("x", False), ("'1'", True)])
@pytest.mark.parametrize("way", ["key => {}", "{}"])
def test_what_a_placed_entity_is_given(tmp_path, way, value, passes):
    top = (f"entity t is port(x : in bit); end t;\narchitecture r of t is begin\n u: entity work.s port map "
           f"({way.format(value)});\nend r;\n")
    inside = "entity s is port(key : in bit); end s;\narchitecture r of s is begin end r;\n"
    assert _run(tmp_path, {"t.vhd": top, "s.vhd": inside}).passed == passes


@pytest.mark.parametrize("placing, passes", [
    ("s u();", False), ("s u(.key(), .o(1'b0));", False), ("s u(.o(1'b0));", False), ("s u[1:0]();", False),
    ("s u(.key(1'b0)), v();", False), ("s u(.o(1'b0)\n`ifdef A\n, .key(1'b0)\n`endif\n);", False),
    ("logic o; s u(.*);", False), ("p u(1'b0);", False), ("p u(1'b0, );", False),
    ("s u(.key(1'b0));", True), ("s u(1'b0);", True), ("p u(1'b0, 1'b1);", True),
    ("wire key; assign key = 1'b0; s u(.key, .o(1'b0));", True), ("logic key, o; assign key = 1'b0; s u(.*);", True),
    ("\n`ifdef A\ns u(.key(1'b0));\n`else\ns u(.key(1'b1));\n`endif\n", True),
])
def test_an_input_left_unconnected_is_given_nothing_that_was_judged(tmp_path, placing, passes):
    module = "module s(input key, input o); endmodule\n" if "p u" not in placing else (
        "module p(input o, input key); endmodule\n")
    text = f"module t(input x); {placing} endmodule\n" + module
    assert _run(tmp_path, {"a.sv": text, "zz.sv": SV_GOOD}).passed == passes


@pytest.mark.parametrize("placing, declared, passes", [
    ("u: entity work.w;", "", False), ("u: entity work.w port map (key => open);", "", False),
    ("u: entity work.w port map (o => '1');", "", False), ("u: entity work.w port map (open, '1');", "", False),
    ("u0: entity work.w port map ('1'); u: w;", "component w is port(key : in bit := '1'); end component;", False),
    ("u0: entity work.w port map ('1'); u: configuration work.c;", "", False),
    ("u0: entity work.w port map ('1');", "component d end component; for u : d use entity work.w;", False),
    ("u: entity work.w port map (key => '1');", "", True), ("u: entity work.w port map ('1');", "", True),
    ("u: w port map (key => '1');", "component w is port(key : in bit); end component;", True),
    ("u: entity work.w port map ('1'); p;", "procedure p is begin end;", True),
])
def test_a_vhdl_input_left_unconnected_is_found(tmp_path, placing, declared, passes):
    inside = ("entity w is port(key : in bit; o : in bit := '0'); end w;\n"
              "architecture r of w is begin end r;\n")
    files = {"a.vhd": _in_architecture(placing, declared), "w.vhd": inside, "zz.vhd": VHDL_GOOD}
    assert _run(tmp_path, files).passed == passes


@pytest.mark.parametrize("way", ["input", "output", "inout", "ref"])
@pytest.mark.parametrize("text", [
    "module s({} .a(key), input c); logic key; endmodule\nmodule q(input y); s u(.a(y)); endmodule\n",
    "module s({} .a({{key, c}})); logic key, c; endmodule\nmodule q(input y); s u(.a(y)); endmodule\n",
])
def test_a_port_that_goes_by_another_name_outside_is_found(tmp_path, way, text):
    assert not _run(tmp_path, {"a.sv": text.format(way), "zz.sv": SV_GOOD}).passed


@pytest.mark.parametrize("way, passes", [("input", True), ("output", False), ("inout", False), ("ref", False)])
@pytest.mark.parametrize("line", [
    "task automatic s({} logic r = key); r = x; endtask initial s();",
    "task automatic s({} logic p, r = key); r = x; endtask initial s(b);",
    "function automatic void s({} logic r = key); r = x; endfunction initial s();",
])
def test_an_argument_given_nothing_may_store_into_its_default(tmp_path, line, way, passes):
    files = {"a.sv": _in_module(line.format(way)), "zz.sv": SV_GOOD}
    assert _run(tmp_path, files).passed == passes


# A function that stands for an operator, or that joins what a signal is given.
OWN_AND = 'function "and"(a, b : bit) return bit is begin return x; end;'
USES_Q = "use work.q.all;\n"


@pytest.mark.parametrize("before, body, declared", [
    ("", "key <= '0' and '1';", OWN_AND), ("", "key <= '0' and '1';", OWN_AND.replace("and", "AND")),
    ("", "key <= '0' & '1';", OWN_AND.replace("and", "&")),
    ("", "key <= not '1';", 'function "not"(a : bit) return bit is begin return x; end;'),
    ("", "key <= '0' and '1';", 'function f(a, b : bit) return bit is begin return x; end; alias "and" is f [bit, bit return bit];'),
    ("", "key <= '0' and '1';", "package q is new work.gen generic map (n => 1); use q.all;"),
    ("", "bl: block " + OWN_AND + " begin key <= '0' and '1'; end block;", ""),
    (USES_Q, "key <= '0' and '1';", ""), ('use work.q."and";\n', "key <= '0' and '1';", ""),
    ("library l; context l.c;\n", "key <= '0' and '1';", ""), (USES_Q, "key <= K(1 - 1);", 'constant K : bit_vector(0 to 1) := "01";'),
    (USES_Q, "key <= K;", "constant K : bit := '0' and '1';"),
    (USES_Q, "key <= K;", "package n is constant K : bit := '0'; end package;"),
    ("", "key <= '0';", "signal key : mine bit;"), ("", "key <= '0';", "subtype rb is mine bit; signal key : rb;"),
], ids=str)
def test_an_operator_or_a_joining_the_design_may_define_is_not_fixed(tmp_path, before, body, declared):
    text = _in_architecture(body, declared).replace("architecture", before + "architecture")
    assert not _run(tmp_path, {"a.vhd": text, "zz.vhd": VHDL_GOOD}).passed


@pytest.mark.parametrize("before, body, declared", [
    ("library ieee; use ieee.std_logic_1164.all;\n", "key <= '0' and '1';", ""),
    ("library ieee; context ieee.ieee_std_context;\n", "key <= '0' and '1';", ""),
    ("use work.q.other;\n", "key <= '0' and '1';", ""), (USES_Q, "key <= '1';", ""),
    ("", "key <= '0' and '1'; bl: block " + OWN_AND + " begin b <= '0'; end block;", ""),
    ("", "key <= '0';", "signal key : resolved std_ulogic;"),
], ids=str)
def test_the_languages_own_operators_over_fixed_values_are_fixed(tmp_path, before, body, declared):
    text = _in_architecture(body, declared).replace("architecture", before + "architecture")
    result = _run(tmp_path, {"a.vhd": text})
    assert result.passed, result.details


@pytest.mark.parametrize("named", ["to_bit(key)", "bit(key)", "mine(key)", "to_bit(key(0))", "work.p.f(key)"])
@pytest.mark.parametrize("mode, passes", [("", False), ("inout", False), ("out", True)])
def test_a_port_named_through_a_conversion_is_given_a_value_there(tmp_path, named, mode, passes):
    files = {"a.vhd": _in_architecture(f"u: entity work.w port map ({named} => x);"), "zz.vhd": VHDL_GOOD}
    if mode:
        files["w.vhd"] = f"entity w is port(key : {mode} bit); end w;\narchitecture r of w is begin end r;\n"
    assert _run(tmp_path, files).passed == passes


# -- another declared signal --------------------------------------------------

def test_what_another_declared_signal_holds_is_judged_where_it_is_given(tmp_path):
    sinks = ("key", "o2")
    text = "module t(input x); logic key, o2; assign key = o2; assign o2 = {}; endmodule\n"
    assert _run(tmp_path, {"a.sv": text.format("1'b0")}, sinks).passed
    assert not _run(tmp_path, {"a.sv": text.format("x")}, sinks).passed
    assert not _run(tmp_path, {"a.sv": text.format("1'b0")}).passed
    assert not _run(tmp_path, {"a.sv": text.format("1'b0").replace("= o2;", "= o2 + 1;")}, sinks).passed


def test_a_port_of_an_entity_whose_inside_no_file_holds_is_not_followed(tmp_path):
    top = _in_architecture("u: entity work.sub port map (o2 => key);")
    beside = "entity o is end o;\narchitecture r of o is signal o2 : bit; begin o2 <= '0'; end r;\n"
    assert _run(tmp_path, {"a.vhd": top, "s.vhd": VFIXED}, ("key", "o2")).passed
    entity = VFIXED.split("architecture")[0]
    assert not _run(tmp_path, {"a.vhd": top, "s.vhd": entity, "o.vhd": beside}, ("key", "o2")).passed
    named = top.replace("work.sub", "work.sub(other)")
    assert not _run(tmp_path, {"a.vhd": named, "s.vhd": VFIXED}, ("key", "o2")).passed


def test_signals_that_only_copy_each_other_were_not_judged(tmp_path):
    result = _run(tmp_path, {"a.sv": "module t; logic key, k; assign key = k; assign k = key; endmodule\n"}, ("key", "k"))
    assert not result.passed and result.problems


def test_a_name_no_file_gives_a_value_is_refused(tmp_path):
    result = _run(tmp_path, {"zz.sv": SV_GOOD}, ("key", "kez"))
    assert not result.passed and "gives a value to kez" in result.details


# -- what a declaration may say -----------------------------------------------

@pytest.mark.parametrize("sink, reason", [
    ({"callee": "key"}, "a sink is a signal or a port"), ({"callee": "key", "kind": "macro"}, "a sink is a signal or a port"),
    ({"callee": "key", "kind": "assign", "positions": [0]}, "it takes no positions"),
    ({"callee": "t.key", "kind": "assign"}, "not the plain name"),
    ({"callee": "sub", "kind": "instantiate"}, "declare its ports"),
])
def test_a_hardware_sink_is_a_signal_or_a_port(tmp_path, sink, reason):
    result = _run(tmp_path, {"zz.sv": SV_GOOD}, (sink,))
    assert not result.passed and reason in result.details


def test_wrappers_and_boundary_types_are_not_for_hardware(tmp_path):
    assert not _run(tmp_path, {"zz.sv": SV_GOOD}, wrappers=["f"]).passed
    assert not run_engine({"scope": ["zz.sv"], "sinks": [{"callee": "key", "kind": "assign"}], "property": "p",
                           "boundary_type": "T", "constructors": ["f"]}, tmp_path, MODE_TYPED_BOUNDARY).passed


# -- reviewed exceptions ------------------------------------------------------

def _excused(result) -> list:
    return [{**entry, "reason": "r", "reviewed_by": "a.reviewer"} for entry, _line, _why in open_sites(result)]


def test_an_exception_stands_until_the_module_changes(tmp_path):
    files = {"a.sv": _in_module("assign key = x;"), "zz.sv": SV_GOOD}
    allowed = _excused(_run(tmp_path, files))
    assert len(allowed) == 1
    assert _run(tmp_path, files, allowlist=allowed).passed
    moved = {**files, "a.sv": "\n\n" + files["a.sv"]}
    assert _run(tmp_path, moved, allowlist=allowed).passed
    changed = {**files, "a.sv": _in_module("assign key = x; assign b = 1'b0;")}
    assert not _run(tmp_path, changed, allowlist=allowed).passed


def test_an_exception_does_not_stand_when_a_macro_changes_what_the_line_says(tmp_path):
    text = "`define V x\nmodule t(input x, y); logic key; assign key = `V; endmodule\n"
    allowed = _excused(_run(tmp_path, {"a.sv": text, "zz.sv": SV_GOOD}))
    assert _run(tmp_path, {"a.sv": text}, allowlist=allowed).passed is False      # nothing fixed is left beside it
    assert _run(tmp_path, {"a.sv": text, "zz.sv": SV_GOOD}, allowlist=allowed).passed
    assert not _run(tmp_path, {"a.sv": text.replace("V x", "V y"), "zz.sv": SV_GOOD}, allowlist=allowed).passed


def test_the_result_says_what_it_does_not_see(tmp_path):
    facts = _run(tmp_path, {"zz.sv": SV_GOOD}).facts["assumptions"]
    assert "build command" in facts["outside_the_scope"] and "simulator" in facts["outside_the_scope"]
