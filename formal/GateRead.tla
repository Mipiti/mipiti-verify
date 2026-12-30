------------------------------ MODULE GateRead ------------------------------
(***************************************************************************)
(* Reading one function to decide that it does nothing and gives nothing   *)
(* until its check has passed (src/mipiti_verify/verifiers/gate.py).       *)
(*                                                                         *)
(* A function is a set of places and of steps between them. A step out of  *)
(* a check is taken because the check passed on the declared value, or     *)
(* because it refused. A step may also be out of a check of some other     *)
(* value, out of one that may not have answered yet (a promise nothing     *)
(* waits for), or of no check at all. ``steps`` is what the code can do;   *)
(* ``seen`` is what the reader found. The reader refuses a function        *)
(* holding anything it cannot follow, so where it does not refuse it has   *)
(* seen every step.                                                        *)
(*                                                                         *)
(* A place may end the call with a value. It is a refusal where that value *)
(* is an error, or the one the assertion states; the reader takes it for   *)
(* one only where it has read the value. At a guarded place the function   *)
(* ends with anything else, or does something the assertion did not name   *)
(* as done before the check, such as a store its caller can see. The       *)
(* reader collects                                                         *)
(* the places that can be reached with no check of the declared value      *)
(* passed, and accepts the function when it can collect no more and none   *)
(* of them is guarded. Then the function runs, for any caller.             *)
(* OnlyChecked: an accepted function is at a guarded place only after the  *)
(* check passed on the declared value.                                     *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Places,     \* the places in the function
    Start,      \* where a call begins
    Ends,       \* the places that end the call with a value
    Refusals,   \* those where the value is an error or the stated one
    Unread,     \* those where the reader could not tell what the value is
    Acts,       \* the places that do something not named beforehand
    Mutant      \* "none", or the rule a mutant drops

ASSUME PlacesArePlaces ==
    /\ Start \in Places /\ Ends \subseteq Places /\ Acts \subseteq Places
    /\ Refusals \subseteq Ends /\ Unread \subseteq Ends

\* The places that give the caller what the check guards.
Gives == Ends \ Refusals

VARIABLES
    steps,      \* what the code can do
    seen,       \* the steps the reader found
    open,       \* places found reachable with no check passed
    verdict,    \* "none", "accepted" or "refused"
    at,         \* where the running call is
    checked     \* whether the check passed on the declared value in this call

vars == <<steps, seen, open, verdict, at, checked>>

Kinds == {"plain", "passed", "turned_down", "other_value", "unwaited"}
Steps == [from : Places, to : Places, kind : Kinds]

\* The model checker is given functions of at most three steps.
Functions == SUBSET Steps
SmallFunctions == {{a, b, c} : a \in Steps, b \in Steps, c \in Steps}

Init ==
    /\ steps \in Functions
    /\ seen \in SUBSET steps
    /\ open = {Start}
    /\ verdict = "none"
    /\ at = Start
    /\ checked = FALSE

\* A step that carries on with no check of the declared value passed. A
\* refusal the function does not act on carries on like any other step.
Unchecked(s) ==
    \/ s.kind = "plain"
    \/ s.kind = "turned_down" /\ Mutant # "refusal_ignored"
    \/ s.kind = "other_value" /\ Mutant # "any_value_counts"
    \/ s.kind = "unwaited" /\ Mutant # "unwaited_counts"

\* The ends the reader takes for a refusal.
Taken == IF Mutant = "unread_is_stated" THEN Refusals \cup Unread ELSE Refusals \ Unread

Guarded == (Ends \ Taken) \cup (IF Mutant = "acts_first" THEN {} ELSE Acts)

Follow(s) ==
    /\ verdict = "none"
    /\ s.from \in open /\ s.to \notin open /\ Unchecked(s)
    /\ open' = open \cup {s.to}
    /\ UNCHANGED <<steps, seen, verdict, at, checked>>

Settled == \A s \in seen : s.from \in open /\ Unchecked(s) => s.to \in open

Decide ==
    /\ verdict = "none"
    /\ Settled \/ Mutant = "stops_early"
    /\ verdict' = IF /\ seen = steps \/ Mutant = "unread_accepted"
                     /\ open \cap Guarded = {}
                  THEN "accepted" ELSE "refused"
    /\ UNCHANGED <<steps, seen, open, at, checked>>

Run(s) ==
    /\ verdict # "none"
    /\ s.from = at
    /\ at' = s.to
    /\ checked' = (checked \/ s.kind = "passed")
    /\ UNCHANGED <<steps, seen, open, verdict>>

Next ==
    \/ \E s \in seen : Follow(s)
    \/ Decide
    \/ \E s \in steps : Run(s)

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ steps \subseteq Steps /\ seen \subseteq steps
    /\ open \subseteq Places
    /\ verdict \in {"none", "accepted", "refused"}
    /\ at \in Places /\ checked \in BOOLEAN

OnlyChecked == verdict = "accepted" /\ at \in Gives \cup Acts => checked

\* States the check must be able to reach, each stated as its denial.
WitGiven == ~(verdict = "accepted" /\ at \in Gives)
WitActed == ~(verdict = "accepted" /\ at \in Acts)
WitTurnedDown == ~(verdict = "accepted" /\ at # Start /\ ~checked)
WitRefused == ~(verdict = "refused" /\ seen = steps)
=============================================================================
