--------------------------- MODULE PathKeyCopies ---------------------------
(***************************************************************************)
(* Who can open the key a repository's paths are encrypted with. The file  *)
(* the repository commits lists holders, each with a copy of the keys that *)
(* only its own private key opens, and a seal over the whole list made     *)
(* with the key in use. Anyone may read every version ever committed, so   *)
(* `ever` is every copy anyone was made.                                   *)
(*                                                                         *)
(* A holder's command writes the file whole. A person may also change it   *)
(* by hand, and a merge may take each line from any earlier version and    *)
(* the seal from any (`Edit`). `Settle` is a holder giving everyone then   *)
(* listed a new key, a person having been shown the list.                  *)
(*                                                                         *)
(* `barred` holds the keys made to shut a holder out, by its removal; one  *)
(* leaves it only when a holder names that machine again, or a person      *)
(* settles a list it is on. `shed` says a command took a holder off the    *)
(* list and left in use a key it has.                                      *)
(*                                                                         *)
(* Not here: a machine that asked and waits, which has no copy; and the    *)
(* reviewers' part, an earlier version put back whole.                     *)
(*                                                                         *)
(* `Mutant` names a guard a regression drops ("none" for the shipped       *)
(* code). `check_path_key_copies.py` walks the shipped functions along     *)
(* these actions; `PathKeyCopiesProofs.tla` proves the properties for any  *)
(* machines and number of keys.                                            *)
(***************************************************************************)
EXTENDS Naturals

CONSTANTS
    Machines,   \* the machines, each with a secret of its own
    Ci,         \* the CI, with a secret that opens copies only
    MaxKey,     \* how many keys may be made
    Mutant

ASSUME Domain == Ci \notin Machines /\ MaxKey \in Nat \ {0}

M(name) == Mutant = name
Holders == Machines \cup {Ci}
Keys == 1..MaxKey

\* A holder's line: the keys it has copies of, and the first, which encrypts.
Line == [keys : SUBSET Keys, use : Keys \cup {0}]
NoLine == [keys |-> {}, use |-> 0]
Files == [Holders -> Line]
Copies(f) == {c \in Keys \X Holders : c[1] \in f[c[2]].keys}
Listed(f) == {h \in Holders : f[h].keys # {}}

VARIABLES
    made,       \* how many keys were made
    lines,      \* the file's lines
    seal,       \* the lines its seal was made over
    written,    \* every file a command wrote
    ever,       \* every copy ever committed
    clear,      \* the keys the repository holds in clear
    barred,     \* <<a key, a holder it was made to shut out>>
    signed,     \* who approved a check
    shed
vars == <<made, lines, seal, written, ever, clear, barred, signed, shed>>

TypeOK ==
    /\ made \in Keys /\ lines \in Files /\ seal \in written /\ written \in SUBSET Files
    /\ ever \in SUBSET (Keys \X Holders) /\ barred \in SUBSET (Keys \X Holders)
    /\ clear \in SUBSET Keys /\ signed \in SUBSET Holders /\ shed \in BOOLEAN

First(m) == [h \in Holders |-> IF h = m THEN [keys |-> {1}, use |-> 1] ELSE NoLine]

Init ==
    /\ made = 1
    /\ \E m \in Machines : lines = First(m)
    /\ seal = lines /\ written = {lines} /\ ever = Copies(lines)
    /\ clear = IF M("clear_committed") THEN {1} ELSE {}
    /\ barred = {} /\ signed = {} /\ shed = FALSE

\* The holder opens the file: it has a copy, and the seal is over these lines.
Opens(h) == lines[h].keys # {} /\ (seal = lines \/ M("seal_unchecked"))

Write(f) ==
    /\ lines' = f /\ seal' = f /\ written' = written \cup {f}
    /\ ever' = ever \cup Copies(f)
\* What a command of `a` that opened the file did to who is listed.
Kept(a, f) == shed' = (shed \/ (f[a].use = lines[a].use /\ ~(Listed(lines) \subseteq Listed(f))))

Give(a, to) ==
    /\ Opens(a)
    /\ LET f == [h \in Holders |-> IF h \in to THEN lines[a] ELSE lines[h]]
       IN  Write(f) /\ Kept(a, f)
    /\ barred' = barred \ (lines[a].keys \X to)
    /\ UNCHANGED <<made, clear, signed>>

\* The lines with key k in use, given by `a` to everyone listed but `out`.
Anew(a, k, out) == [h \in Holders |->
    IF h \in out \/ lines[h].keys = {} THEN NoLine
    ELSE [keys |-> lines[a].keys \cup {k}, use |-> k]]

Rotate(a, out) ==
    /\ Opens(a) /\ a \notin out /\ made < MaxKey
    /\ LET k == made + 1
           f == IF M("remove_without_rotation") /\ out # {}
                THEN [h \in Holders |-> IF h \in out THEN NoLine ELSE lines[h]]
                ELSE Anew(a, k, IF M("removed_given") THEN {} ELSE out)
       IN  /\ Write(f) /\ Kept(a, f)
           /\ barred' = barred \cup ({k} \X out)
           /\ made' = k
    /\ UNCHANGED <<clear, signed>>

Settle(a) ==
    /\ lines[a].keys # {} /\ seal # lines /\ made < MaxKey
    /\ \A h \in Holders : lines[h].keys \subseteq lines[a].keys
    /\ LET k == made + 1
           f == Anew(a, k, {})
       IN  /\ Write(f)
           /\ barred' = IF M("settled_unasked") THEN barred
                        ELSE barred \ (Keys \X Listed(lines))
           /\ made' = k
    /\ UNCHANGED <<clear, signed, shed>>

Retire(a, k) ==
    /\ Opens(a) /\ k \in lines[a].keys /\ k # lines[a].use
    /\ LET f == [h \in Holders |-> [lines[h] EXCEPT !.keys = @ \ {k}]]
       IN  Write(f) /\ Kept(a, f)
    /\ UNCHANGED <<made, clear, barred, signed>>

\* By hand, or by a merge: each line deleted or any earlier one of its
\* holder's (`from` says of which file), the seal any earlier one.
Blank == [h \in Holders |-> NoLine]
Edit(from, s) ==
    /\ lines' = [h \in Holders |-> from[h][h]] /\ seal' = s
    /\ UNCHANGED <<made, written, ever, clear, barred, signed, shed>>

Approve(h) ==
    /\ h \in Machines \/ M("ci_approves")
    /\ signed' = signed \cup {h}
    /\ UNCHANGED <<made, lines, seal, written, ever, clear, barred, shed>>

Next ==
    \/ \E a \in Holders :
        \/ \E to \in SUBSET Holders : Give(a, to)
        \/ \E out \in SUBSET Holders : Rotate(a, out)
        \/ Settle(a) \/ Approve(a)
        \/ \E k \in Keys : Retire(a, k)
    \/ \E from \in [Holders -> written \cup {Blank}], s \in written : Edit(from, s)

Spec == Init /\ [][Next]_vars

\* The repository holds no key anyone can read without a private key.
NothingInClear == clear = {}
\* A key made to shut a machine out was never given to it, whatever was
\* merged or changed by hand, until someone let it in again.
RemovedStayOut == ever \cap barred = {}
\* Everyone who opens the file writes a path with the same key.
OneKeyInUse == \A g, h \in Holders : Opens(g) /\ Opens(h) => lines[g] = lines[h]
\* The file that is opened is one a holder's command wrote, whole.
OpenedAsWritten == \A h \in Holders : Opens(h) => lines \in written
\* No command takes a machine off the list and leaves in use a key it has.
NoneShed == ~shed
\* CI's secret approves nothing.
OnlyMachinesApprove == signed \subseteq Machines

\* Witnesses: each must be reachable (TLC finds it violated).
WitCiOpens == ~Opens(Ci)
WitRemoved == barred = {}
WitTornFile == seal = lines
WitLetInAgain == ~(made = MaxKey /\ barred = {} /\ \E w \in written : w[Ci].use = 0
                   /\ \E v \in written : v[Ci].use = 1)
=============================================================================
