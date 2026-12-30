------------------------------ MODULE KeptNames ------------------------------
(***************************************************************************)
(* When a name read in one place can only be what the file declares it as *)
(* (src/mipiti_verify/languages/uses.py, constants.py, statements.py): the *)
(* function a gate is claimed of, the check it makes, a constant or a      *)
(* construction handed to a sink.                                          *)
(*                                                                         *)
(* A file writes the name in a set of places. Each reads it, declares it   *)
(* or stores something else in it. The reader tells what a place does only *)
(* where it knows that kind of place; any other it tells as unknown. The   *)
(* name may also be found nearer to the read than where it is declared: in *)
(* a class with a base, in a type others extend, or because the            *)
(* declaration has not run yet. The reader knows there is no such nearer   *)
(* one only where the file shows it.                                       *)
(*                                                                         *)
(* The reader trusts the name when it knows every place, one of them alone *)
(* declares it, none stores into it and nothing nearer may supply it. Then *)
(* the places run in any order, any number of times, and the name is read. *)
(* OnlyDeclared: a trusted name is never read as anything but the value of *)
(* the declaration the reader read. What code in another file does to the  *)
(* name is not in the model.                                               *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Places,     \* where the file writes the name
    Unset,      \* no value yet
    Another,    \* a value the declaration does not give
    Mutant      \* "none", or the rule a mutant drops

ASSUME NotPlaces == Unset \notin Places /\ Another \notin Places /\ Unset # Another

VARIABLES
    does,       \* what each place does
    told,       \* what the reader says it does
    nearer,     \* whether the read finds the name somewhere nearer
    shown,      \* whether the file shows that it does not
    verdict,    \* "none", "trusted" or "refused"
    kept,       \* the declaration the reader read
    value,      \* what the name holds: a declaration's value is the place itself
    got         \* what the last read of the name gave

vars == <<does, told, nearer, shown, verdict, kept, value, got>>

Doing == {"reads", "declares", "stores"}
Telling == Doing \cup {"unknown"}
Values == Places \cup {Unset, Another}

Init ==
    /\ does \in [Places -> Doing]
    /\ told \in [Places -> Telling]
    /\ \A p \in Places : told[p] \in {does[p], "unknown"}
    /\ nearer \in BOOLEAN /\ shown \in BOOLEAN /\ (shown => ~nearer)
    /\ verdict = "none"
    /\ kept = Unset
    /\ value = Unset
    /\ got = Unset

Known(p) == told[p] \in {"reads", "declares"} \/ (Mutant = "unknown_is_read" /\ told[p] = "unknown")

Alone(d) == \A p \in Places : told[p] = "declares" => p = d

Trusted(d) ==
    /\ told[d] = "declares"
    /\ Alone(d) \/ Mutant = "declared_twice"
    /\ \A p \in Places : Known(p) \/ (Mutant = "stores_ignored" /\ told[p] = "stores")
    /\ shown \/ Mutant = "nearer_unasked"

Trust(d) ==
    /\ verdict = "none" /\ Trusted(d)
    /\ verdict' = "trusted" /\ kept' = d
    /\ UNCHANGED <<does, told, nearer, shown, value, got>>

Refuse ==
    /\ verdict = "none" /\ \A d \in Places : ~Trusted(d)
    /\ verdict' = "refused"
    /\ UNCHANGED <<does, told, nearer, shown, kept, value, got>>

Run(p) ==
    /\ verdict # "none"
    /\ value' = CASE does[p] = "declares" -> p
                  [] does[p] = "stores" -> Another
                  [] OTHER -> value
    /\ UNCHANGED <<does, told, nearer, shown, verdict, kept, got>>

\* The read the reader was asked about. With no value yet and none nearer the
\* program stops, or reads nothing.
Read ==
    /\ verdict # "none"
    /\ got' = IF nearer THEN Another ELSE value
    /\ UNCHANGED <<does, told, nearer, shown, verdict, kept, value>>

Next ==
    \/ \E d \in Places : Trust(d)
    \/ Refuse
    \/ \E p \in Places : Run(p)
    \/ Read

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ does \in [Places -> Doing] /\ told \in [Places -> Telling]
    /\ nearer \in BOOLEAN /\ shown \in BOOLEAN
    /\ verdict \in {"none", "trusted", "refused"}
    /\ kept \in Places \cup {Unset}
    /\ value \in Values /\ got \in Values

OnlyDeclared == verdict = "trusted" => got \in {Unset, kept}

\* States the check must be able to reach, each stated as its denial.
WitRead == ~(verdict = "trusted" /\ got = kept)
WitRefused == ~(verdict = "refused" /\ got = Another)
=============================================================================
