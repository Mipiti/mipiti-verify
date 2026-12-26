--------------------------- MODULE FiledStatuses ---------------------------
(***************************************************************************)
(* What an audit may take from the statuses a package files with a check.  *)
(*                                                                         *)
(* A CI run reads its time once, then runs the check's two tiers, each     *)
(* signed on its own: the first looks for the evidence, the second judges  *)
(* it and says which evidence that was. The package is the server's. It    *)
(* files a status for each tier and the run each is of, and holds whichever*)
(* signed results it likes; those it leaves out it need not admit to. What *)
(* a statement it holds says is the customer's (that the statement is      *)
(* theirs, and that the rows shown are its own, is                         *)
(* OriginalsAndApprovals.tla's and audit.tla's).                           *)
(*                                                                         *)
(* `SpecAny` is every package over every history of runs: what an audit    *)
(* passes must be true (FiledIsSigned, NothingShownDenies,                 *)
(* JudgedWhatWasFound). `SpecHonest` is a server that keeps the result     *)
(* signed last and files what it keeps: the audit refuses none of it       *)
(* (HonestPasses).                                                         *)
(*                                                                         *)
(* Runs are numbered in the order they began, which is the truth the audit *)
(* does not see: it reads the time a row carries.                          *)
(*                                                                         *)
(* `Mutant` names a guard a regression drops ("none" for the shipped       *)
(* code). `check_filed_statuses.py` ties the runner and the audit to this  *)
(* module; `FiledStatusesProofs.tla` proves the properties for any number  *)
(* of runs, checks and fingerprints.                                       *)
(***************************************************************************)
EXTENDS Naturals

CONSTANTS
    Runs,       \* the runs, numbered in the order they began
    Checks,     \* what a run may have signed the check to be
    Filed,      \* the check as the package files it
    Prints,     \* fingerprints of evidence
    NoPrint,    \* the check's evidence has none
    Same,       \* pairs of fingerprints of one evidence, under two keys
    Mutant

ASSUME Domain ==
    /\ Runs \subseteq Nat \ {0} /\ Filed \in Checks /\ NoPrint \notin Prints
    /\ Same \subseteq Prints \X Prints
    /\ \A p \in Prints : <<p, p>> \in Same
    /\ \A p, q \in Prints : <<p, q>> \in Same => <<q, p>> \in Same
    /\ \A p, q, r \in Prints : <<p, q>> \in Same /\ <<q, r>> \in Same => <<p, r>> \in Same

M(name) == Mutant = name
Tiers == {1, 2}
NoRun == 0
AnyPrint == Prints \cup {NoPrint}
\* Two fingerprints, or none twice, are of one evidence.
SameEvidence(p, q) == p = q \/ <<p, q>> \in Same

\* What a run did: each tier's result ("none": that tier sent nothing), the
\* evidence it found, the earlier fingerprint it says that is the same as, and
\* the check it ran. `late` and `other` are a regression's.
Results == {"none", "pass", "fail", "not_run"}
Made == [one : Results, two : Results, found : AnyPrint, was : AnyPrint,
         check : Checks, late : Runs, other : AnyPrint]

\* A runner says two fingerprints are of one evidence only where they are.
Honest(m) == m.was = NoPrint \/ <<m.found, m.was>> \in Same

VARIABLES
    made,       \* what each run did
    status,     \* the status filed for each tier
    named,      \* the run each status is said to be of
    shown,      \* the signed results the package holds, <<run, tier>>
    kept        \* the honest server's own record
vars == <<made, status, named, shown, kept>>

Result(r, t) == IF t = 1 THEN made[r].one ELSE made[r].two

\* The fields of a signed row.
At(r, t) == IF t = 2 /\ M("time_per_tier") THEN made[r].late ELSE r
Print(r, t) == IF t = 2 /\ M("judged_unsaid") THEN made[r].other ELSE made[r].found
Restates(r) == made[r].was

-----------------------------------------------------------------------------
\* The audit.

Statuses == {"pass", "fail", "pending", "unfiled"}
Claims(t) == status[t] \in {"pass", "fail"}
Held(t) == named[t] # NoRun /\ <<named[t], t>> \in shown /\ Result(named[t], t) # "none"

\* From when a run that did not run the check counts against tier t: a first
\* tier that ran it since ends that.
Since(t) == IF Claims(1) /\ Held(1) THEN At(named[1], 1) ELSE At(named[t], t)

Contradicted(t) ==
    /\ Claims(t) /\ Held(t)
    /\ \/ Result(named[t], t) # status[t] /\ ~M("result_unread")
       \/ \E q \in shown :
            /\ q # <<named[t], t>>
            /\ \/ /\ q[2] = t /\ Result(q[1], t) \in {"pass", "fail"} \ {status[t]}
                  /\ At(q[1], t) >= At(named[t], t) /\ ~M("later_unread")
               \/ /\ Result(q[1], q[2]) = "not_run" /\ At(q[1], q[2]) >= Since(t)
                  /\ ~M("not_run_unread")

\* The second tier judged what the first one filed beside it found.
Tied ==
    \/ M("evidence_unread")
    \/ status[1] = "fail"
    \/ status[1] = "pending" /\ Print(named[2], 2) = NoPrint
    \/ /\ status[1] = "pass" /\ Held(1)
       /\ \/ Print(named[2], 2) = Print(named[1], 1)
          \/ Restates(named[1]) # NoPrint /\ Print(named[2], 2) = Restates(named[1])

NotShown(t) ==
    \/ status[t] = "unfiled" /\ ~M("unfiled_unsaid")
    \/ /\ status[t] = "pass"
       /\ \/ ~Held(t) /\ ~M("missing_unsaid")
          \/ Held(t) /\ made[named[t]].check # Filed /\ ~M("check_unread")
          \/ Held(t) /\ t = 2 /\ ~Tied

Refused == \E t \in Tiers : Contradicted(t) \/ NotShown(t)
Passes == ~Refused /\ \A t \in Tiers : status[t] # "fail"

-----------------------------------------------------------------------------
\* The honest server. It keeps the result signed last: of the first tier
\* against first tiers, of the second against both, and a run that did not run
\* the check against the tier it says so for. It takes a second tier's pass
\* only for the evidence it holds from the first, and lets a pass go when the
\* first finds other evidence. Until a first tier runs the check again, one
\* that was not run has no status.

Kept == [s : [Tiers -> {"pass", "fail", "pending"}], n : [Tiers -> Runs \cup {NoRun}],
         at : [Tiers -> Nat], seen : AnyPrint, pin : AnyPrint, idle : BOOLEAN,
         \* ghosts: a run changed the pinned fingerprint for another of the
         \* same evidence; and a first tier was taken since it did
         moved : BOOLEAN, lagged : BOOLEAN]

Nothing == [s |-> [t \in Tiers |-> "pending"], n |-> [t \in Tiers |-> NoRun],
            at |-> [t \in Tiers |-> 0], seen |-> NoPrint, pin |-> NoPrint, idle |-> FALSE,
            moved |-> FALSE, lagged |-> FALSE]

Later(a, b) == IF a >= b THEN a ELSE b
Bar(k, t) == IF t = 1 THEN k.at[1] ELSE Later(k.at[1], k.at[2])

First(k, r, a, res, p, was) ==
    LET says == p # NoPrint \/ res = "pass"
        seen == IF says THEN p ELSE k.seen
        moves == p # NoPrint /\ was # NoPrint /\ was = k.pin /\ p # was
        pin == IF moves THEN p ELSE k.pin
        gone == says /\ k.s[2] = "pass" /\ seen # pin
    IN  [k EXCEPT !.s = [t \in Tiers |-> IF t = 1 THEN res
                                         ELSE IF gone THEN "pending" ELSE k.s[2]],
                  !.n = [t \in Tiers |-> IF t = 1 THEN r ELSE IF gone THEN NoRun ELSE k.n[2]],
                  !.at = [k.at EXCEPT ![1] = a],
                  !.seen = seen, !.pin = pin, !.idle = FALSE,
                  !.moved = k.moved \/ moves, !.lagged = k.moved]

Second(k, r, a, res, p) ==
    LET takes == res # "pass" \/ p = k.seen
    IN  [k EXCEPT !.s = [k.s EXCEPT ![2] = IF takes THEN res ELSE "pending"],
                  !.n = [k.n EXCEPT ![2] = IF takes THEN r ELSE NoRun],
                  !.at = [k.at EXCEPT ![2] = a],
                  !.pin = IF res = "pass" /\ takes THEN p ELSE k.pin,
                  !.moved = FALSE, !.lagged = FALSE]

Idle(k, a) == [k EXCEPT !.at = [t \in Tiers |-> Later(k.at[t], a)], !.idle = TRUE]

Taken(k, r, t, a, res, p, was) ==
    IF res = "not_run" THEN Idle(k, a)
    ELSE IF t = 1 THEN First(k, r, a, res, p, was) ELSE Second(k, r, a, res, p)

-----------------------------------------------------------------------------
TypeOK ==
    /\ made \in [Runs -> Made] /\ \A r \in Runs : Honest(made[r])
    /\ status \in [Tiers -> Statuses] /\ named \in [Tiers -> Runs \cup {NoRun}]
    /\ shown \subseteq Runs \X Tiers
    /\ \A q \in shown : Result(q[1], q[2]) # "none"
    /\ kept \in Kept

\* For the model checker, runs that differ in nothing the audit reads are one:
\* a run restates only another fingerprint than its own, and one that ran
\* neither tier found nothing. The proofs need none of it.
CONSTANT Every      \* TRUE: every run, as the proofs have it
Told(m) == Every \/
    /\ m.was # NoPrint => m.was # m.found
    /\ {m.one, m.two} \subseteq {"none", "not_run"} => m.found = NoPrint
    /\ m.check # Filed => m.found = NoPrint

InitAny ==
    /\ made \in [Runs -> {m \in Made :
            /\ Honest(m) /\ Told(m)
            /\ M("time_per_tier") \/ m.late = CHOOSE r \in Runs : TRUE
            /\ M("judged_unsaid") \/ m.other = NoPrint}]
    /\ \A r \in Runs : made[r].late >= r \/ ~M("time_per_tier")
    /\ status \in [Tiers -> Statuses]
    /\ named \in [Tiers -> Runs \cup {NoRun}]
    /\ \A t \in Tiers : named[t] = NoRun \/ Claims(t)
    /\ shown \in SUBSET {q \in Runs \X Tiers : Result(q[1], q[2]) # "none"}
    /\ kept = Nothing
SpecAny == InitAny /\ [][UNCHANGED vars]_vars

\* For the model checker: two of its fingerprints are of one evidence.
TwoOfOne == {<<p, p>> : p \in Prints} \cup {<<"a1", "a2">>, <<"a2", "a1">>}

Unmade == [one |-> "none", two |-> "none", found |-> NoPrint, was |-> NoPrint,
           check |-> Filed, late |-> CHOOSE r \in Runs : TRUE, other |-> NoPrint]

\* What a run of the shipped code may have done with the check as filed.
Shipped == {m \in [one : Results, two : Results, found : AnyPrint, was : AnyPrint,
                   check : {Filed}, late : {Unmade.late}, other : {NoPrint}] : Told(m)}

InitHonest ==
    /\ made = [r \in Runs |-> Unmade] /\ shown = {} /\ kept = Nothing
    /\ status = [t \in Tiers |-> "pending"] /\ named = [t \in Tiers |-> NoRun]

\* What the server files of what it keeps.
Files ==
    /\ status' = [t \in Tiers |-> IF kept'.idle THEN "pending" ELSE kept'.s[t]]
    /\ named' = [t \in Tiers |-> IF kept'.idle THEN NoRun ELSE kept'.n[t]]

\* A run's result of tier t is taken, its first tier's before its second's.
Take(r, t, m) ==
    /\ IF made[r] = Unmade THEN m \in Shipped /\ Honest(m) ELSE m = made[r]
    /\ <<r, t>> \notin shown /\ <<r, 2>> \notin shown
    /\ (IF t = 1 THEN m.one ELSE m.two) # "none"
    /\ t = 2 => (m.one = "none" \/ <<r, 1>> \in shown)
    /\ r >= Bar(kept, t)
    /\ made' = [made EXCEPT ![r] = m]
    /\ shown' = shown \cup {<<r, t>>}
    /\ kept' = Taken(kept, r, t, r, IF t = 1 THEN m.one ELSE m.two, m.found, m.was)
    /\ Files

NextHonest ==
    \E r \in Runs, t \in Tiers : \E m \in Shipped \cup {made[r]} : Take(r, t, m)
SpecHonest == InitHonest /\ [][NextHonest]_vars

-----------------------------------------------------------------------------
\* Every tier a passing audit counts was signed as passing, in the run it
\* names, for the check as filed; no other is claimed.
FiledIsSigned ==
    Passes => \A t \in Tiers :
        \/ status[t] = "pending"
        \/ /\ status[t] = "pass" /\ named[t] \in Runs
           /\ Result(named[t], t) = "pass" /\ made[named[t]].check = Filed

\* The results shown that speak of tier t: its own, and runs that did not run
\* the check, but where a first tier that began later did.
Speaks(q, t) ==
    \/ q[2] = t /\ Result(q[1], t) \in {"pass", "fail"}
    \/ /\ Result(q[1], q[2]) = "not_run"
       /\ ~\E p \in shown : p[2] = 1 /\ Result(p[1], 1) \in {"pass", "fail"} /\ p[1] > q[1]

\* Of those, the run that began last says it passed.
NothingShownDenies ==
    Passes => \A t \in Tiers : status[t] = "pass" =>
        \A q \in shown :
            /\ Speaks(q, t)
            /\ \A p \in shown : Speaks(p, t) => p[1] <= q[1]
            => Result(q[1], q[2]) = "pass"

\* The verdict is of the evidence that was found.
JudgedWhatWasFound ==
    Passes /\ status[1] = "pass" /\ status[2] = "pass" =>
        SameEvidence(made[named[1]].found, made[named[2]].found)

\* What the server files of the runs it took is refused nowhere, unless a
\* second run in a row left out its second tier after the key changed.
HonestPasses == ~kept.lagged => ~Refused

\* Reachable: with one of these as the only invariant, TLC must violate it.
WitPasses == ~(Passes /\ \A t \in Tiers : status[t] = "pass")
WitTwoRuns == ~(Passes /\ (\A t \in Tiers : status[t] = "pass") /\ named[1] # named[2])
WitRestated == ~(Passes /\ (\A t \in Tiers : status[t] = "pass")
                 /\ made[named[1]].found # made[named[2]].found)
WitNotRunSince == ~(Passes /\ status[1] = "pass" /\ status[2] = "pass"
                    /\ \E q \in shown : Result(q[1], q[2]) = "not_run")
WitContradicted == ~\E t \in Tiers : Contradicted(t)

=============================================================================
