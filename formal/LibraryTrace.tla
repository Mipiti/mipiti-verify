---------------------------- MODULE LibraryTrace ----------------------------
(***************************************************************************)
(* typed_boundary with a sink that names its library                       *)
(* (verifiers/library_trace.py): only the calls made on what the library   *)
(* gave are judged, so the run has to know everywhere that can be.         *)
(*                                                                         *)
(* A program is any set of statements that move a value from one holder    *)
(* (a name in a file) to another. Statement kinds:                         *)
(*   read    an import, a rebinding, an attribute, a call's result: the    *)
(*           receiving name is written in the statement                    *)
(*   hand    an argument, a return, a store in a container or an object:   *)
(*           written, but where it goes is not a name                      *)
(*   hidden  a name computed when it runs (a dynamic import, evaluated     *)
(*           code): neither end can be read                                *)
(*   open    a name taken from the library by a file that opens all of it  *)
(*           (an include, a wildcard import): the file shows the name and  *)
(*           that it opens the library, not that the name is from there    *)
(* ``shown`` is what the text shows of each name: "apart", its file does   *)
(* not open the library; "own", the repository declares the name, or the   *)
(* declaration lists it as giving no access; "listed", the declaration     *)
(* lists it as giving access; "unlisted", none of these. A name the        *)
(* repository declares is the repository's, which is the language's rule.  *)
(* A statement lies in a file: a read in the receiver's, a hand in the     *)
(* giver's, a hidden one in either. ``scope`` is the holders in the        *)
(* scope's files, the rest are in other files of the repository. ``good``  *)
(* is the holders whose every call, if one is made there on the library's  *)
(* object, passes what the declaration admits.                             *)
(*                                                                         *)
(* The run reads the program first; the program then runs, any statement   *)
(* whose giver holds the object moving it, any number of times.            *)
(*                                                                         *)
(* PassedCallsAreGood: after a pass, no call the scope's code makes on     *)
(* the library's object, itself or through a repository file it shares a   *)
(* statement with, passes anything else. It says what the program does     *)
(* and nothing of how the run decides.                                     *)
(*                                                                         *)
(* Not modelled, and stated in every report as what is left: code outside  *)
(* the repository that holds the object (compiled code, another package    *)
(* using the library), and a repository file the scope does not run (a     *)
(* test, a script that calls into it) that reaches the object only by a    *)
(* name computed when it runs.                                             *)
(***************************************************************************)
EXTENDS FiniteSets, Naturals, TLC

CONSTANTS
    Holders,    \* names in the repository's files
    Lib,        \* the library itself
    MaxEdges,   \* statements in a program (a bound for TLC alone)
    NameKinds,  \* what a name's text may show of it (all four, or fewer for TLC)
    Mutant      \* "none", or the guard a mutant drops

Kinds == {"read", "hand", "hidden", "open"}

VARIABLES
    edges, scope, good, shown,      \* the program
    linked,     \* files outside the scope found joined to it by imports
    needed,     \* those of them the scope runs: it imports them, or they are
                \* imported by one it does
    traced,     \* holders found to hold the library's object
    phase,      \* "scan", then "passed" or "failed"
    at,         \* holders the object has reached, running
    made        \* holders a call on it was made at

program == <<edges, scope, good, shown>>
vars == <<program, linked, needed, traced, phase, at, made>>

M(name) == Mutant = name

Edge == [from: Holders \cup {Lib}, to: Holders, kind: Kinds, loc: Holders]

WellPlaced(e) ==
    /\ e.kind = "read" => e.loc = e.to
    /\ e.kind = "hand" => e.from # Lib /\ e.loc = e.from
    /\ e.kind = "hidden" => e.loc \in {e.from, e.to}
    /\ e.kind = "open" => e.from = Lib /\ e.loc = e.to

\* What an opened library gives a name is not shown as anything else.
OpenShown == \A e \in edges: e.kind = "open" => shown[e.to] \in {"listed", "unlisted"}

Outside == Holders \ scope
Seen == scope \cup linked
Runs == scope \cup needed

TypeOK ==
    /\ edges \subseteq Edge /\ \A e \in edges: WellPlaced(e)
    /\ scope \subseteq Holders /\ good \subseteq Holders
    /\ shown \in [Holders -> NameKinds] /\ OpenShown
    /\ linked \subseteq Outside /\ needed \subseteq linked /\ traced \subseteq Holders
    /\ phase \in {"scan", "passed", "failed"}
    /\ at \subseteq Holders \cup {Lib} /\ made \subseteq Holders

\* Every set of at most MaxEdges statements.
Programs ==
    {{}} \cup {{f[i]: i \in 1..MaxEdges}: f \in [1..MaxEdges -> {e \in Edge: WellPlaced(e)}]}

Init ==
    /\ edges \in Programs
    /\ scope \in SUBSET Holders /\ good \in SUBSET Holders
    /\ shown \in [Holders -> NameKinds] /\ OpenShown
    /\ linked = {} /\ needed = {} /\ traced = {} /\ phase = "scan" /\ at = {Lib} /\ made = {}

(* Reading the program. *)

\* Two files one imports the other of are joined, whichever is in the scope.
Joins(e) ==
    /\ e.kind # "hidden" /\ e.from # Lib
    /\ ~M("outside_unread")
    /\ \/ e.loc \in Seen
       \/ {e.from, e.to} \cap Seen # {} /\ ~M("callers_unread")

Link(e) ==
    /\ phase = "scan" /\ Joins(e)
    /\ linked' = linked \cup ({e.from, e.to} \cap Outside)
    /\ UNCHANGED <<program, needed, traced, phase, at, made>>

\* The file a statement is in imports the other's.
Imports(e) == e.kind # "hidden" /\ e.from # Lib /\ e.loc \in Runs

Need(e) ==
    /\ phase = "scan" /\ Imports(e) /\ {e.from, e.to} \cap Outside \subseteq linked
    /\ needed' = needed \cup ({e.from, e.to} \cap Outside)
    /\ UNCHANGED <<program, linked, traced, phase, at, made>>

Follows(e) ==
    /\ e.kind = "read" /\ e.loc \in Seen
    /\ e.from = Lib \/ (e.from \in traced /\ ~M("alias_unfollowed"))

Trace(e) ==
    /\ phase = "scan" /\ Follows(e)
    /\ traced' = traced \cup {e.to}
    /\ UNCHANGED <<program, linked, needed, phase, at, made>>

\* A listed name in a file that opens the library is taken to be its.
Listed(h) == h \in Seen /\ shown[h] = "listed" /\ ~M("open_untraced")

TraceListed(h) ==
    /\ phase = "scan" /\ Listed(h)
    /\ traced' = traced \cup {h}
    /\ UNCHANGED <<program, linked, needed, phase, at, made>>

Closed ==
    /\ \A h \in Holders: Listed(h) => h \in traced
    /\ \A e \in edges: Joins(e) => {e.from, e.to} \cap Outside \subseteq linked
    /\ \A e \in edges: Imports(e) => {e.from, e.to} \cap Outside \subseteq needed
                                     \/ M("needed_unread")
    /\ \A e \in edges: Follows(e) => e.to \in traced

Clean ==
    /\ \A e \in edges: e.kind = "hand" /\ e.loc \in Seen =>
           e.from \notin traced \/ M("hand_unflagged")
    /\ \A e \in edges: e.kind = "hidden" => e.loc \notin Runs \/ M("hidden_unflagged")
    /\ \A h \in Seen: shown[h] # "unlisted" \/ M("unlisted_unflagged")
    /\ traced \subseteq scope \/ M("outside_unflagged")
    /\ traced \cap scope \subseteq good

Decide ==
    /\ phase = "scan" /\ (Closed \/ M("stops_early"))
    /\ phase' = IF Clean THEN "passed" ELSE "failed"
    /\ UNCHANGED <<program, linked, needed, traced, at, made>>

(* The program running. *)

\* What the scope runs, by the program alone: its files, those they import,
\* and so on, which is what is in every set holding the scope and closed
\* under importing.
Ran == {h \in Holders: \A s \in SUBSET Holders:
           (/\ scope \subseteq s
            /\ \A e \in edges: e.kind # "hidden" /\ e.from # Lib /\ e.loc \in s =>
                   {e.from, e.to} \subseteq s)
           => h \in s}

Move(e) ==
    /\ phase = "passed" /\ e.from \in at
    /\ e.kind = "hidden" => e.loc \in Ran    \* the stated remainder
    /\ at' = at \cup {e.to}
    /\ UNCHANGED <<program, linked, needed, traced, phase, made>>

Call(h) ==
    /\ phase = "passed" /\ h \in at
    /\ made' = made \cup {h}
    /\ UNCHANGED <<program, linked, needed, traced, phase, at>>

Next ==
    \/ \E e \in edges: Link(e) \/ Need(e) \/ Trace(e) \/ Move(e)
    \/ Decide
    \/ \E h \in Holders: Call(h) \/ TraceListed(h)

Spec == Init /\ [][Next]_vars

\* The scope's code, and what it shares a written statement with.
Near(h) ==
    \/ h \in scope
    \/ \E e \in edges: e.kind # "hidden" /\ e.from # Lib /\ h \in {e.from, e.to}
                       /\ {e.from, e.to} \cap scope # {}

PassedCallsAreGood == \A h \in made: Near(h) => h \in good

\* For TLC: holders are alike.
Symmetric == Permutations(Holders)

\* Witnesses: each must be violated, showing the behaviour is reached.
WitCalled == made = {}
WitFar == ~(\E e \in edges: e.from \in at /\ e.from # Lib /\ e.to \in made /\ e.from # e.to)
WitFailed == phase # "failed"
WitOpened == ~(\E e \in edges: e.kind = "open" /\ e.to \in made)
=============================================================================
