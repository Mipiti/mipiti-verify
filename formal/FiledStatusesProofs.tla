------------------------ MODULE FiledStatusesProofs ------------------------
(***************************************************************************)
(* What an audit passes is true of the runs, whatever package it is given: *)
(* FiledStatuses.tla's three safety properties of `SpecAny`, for any       *)
(* number of runs, checks and fingerprints. That an honest server's        *)
(* package is refused nowhere (HonestPasses) is TLC's, at its bounds.      *)
(***************************************************************************)
EXTENDS FiledStatuses, TLAPS

ASSUME Shipping == Mutant = "none"

THEOREM Typed == InitAny => TypeOK
<1> SUFFICES ASSUME InitAny PROVE TypeOK  OBVIOUS
<1>1. made \in [Runs -> Made] /\ \A r \in Runs : Honest(made[r])
  BY DEF InitAny
<1>2. named \in [Tiers -> Runs \cup {NoRun}] /\ status \in [Tiers -> Statuses]
  BY DEF InitAny
<1>3. shown \subseteq Runs \X Tiers /\ \A q \in shown : Result(q[1], q[2]) # "none"
  BY DEF InitAny
<1>4. kept \in Kept
  BY DEF InitAny, Nothing, Kept, Tiers, AnyPrint, NoRun
<1> QED  BY <1>1, <1>2, <1>3, <1>4 DEF TypeOK

\* A tier a passing audit counts: its run is held, signed it as passing, and
\* signed the check as it is filed.
LEMMA Counted ==
    ASSUME TypeOK, Passes, NEW t \in Tiers, status[t] = "pass"
    PROVE  /\ named[t] \in Runs /\ <<named[t], t>> \in shown
           /\ Result(named[t], t) = "pass" /\ made[named[t]].check = Filed
           /\ Held(t) /\ Claims(t)
<1>1. ~NotShown(t) /\ ~Contradicted(t)  BY DEF Passes, Refused
<1>2. Held(t)  BY <1>1, Shipping DEF NotShown, M
<1>3. Claims(t)  BY DEF Claims
<1>4. named[t] \in Runs  BY <1>2 DEF Held, TypeOK
<1>5. Result(named[t], t) = "pass"  BY <1>1, <1>2, <1>3, Shipping DEF Contradicted, M
<1>6. made[named[t]].check = Filed  BY <1>1, <1>2, Shipping DEF NotShown, M
<1> QED  BY <1>2, <1>3, <1>4, <1>5, <1>6 DEF Held

LEMMA Signed == TypeOK => FiledIsSigned
<1> SUFFICES ASSUME TypeOK, Passes, NEW t \in Tiers, status[t] # "pending"
             PROVE  /\ status[t] = "pass" /\ named[t] \in Runs
                    /\ Result(named[t], t) = "pass" /\ made[named[t]].check = Filed
  BY DEF FiledIsSigned
<1>1. status[t] \in Statuses /\ status[t] # "fail"  BY DEF TypeOK, Passes
<1>2. status[t] # "unfiled"  BY Shipping DEF Passes, Refused, NotShown, M
<1>3. status[t] = "pass"  BY <1>1, <1>2 DEF Statuses
<1> QED  BY <1>3, Counted

LEMMA Undenied == TypeOK => NothingShownDenies
<1> SUFFICES ASSUME TypeOK, Passes, NEW t \in Tiers, status[t] = "pass",
                    NEW q \in shown, Speaks(q, t),
                    \A p \in shown : Speaks(p, t) => p[1] <= q[1],
                    Result(q[1], q[2]) # "pass"
             PROVE  FALSE
  BY DEF NothingShownDenies
<1> DEFINE n == <<named[t], t>>
<1>1. /\ named[t] \in Runs /\ n \in shown /\ Result(named[t], t) = "pass"
      /\ Held(t) /\ Claims(t)
  BY Counted
<1>2. n[1] = named[t] /\ n[2] = t  OBVIOUS
<1>3. Speaks(n, t)  BY <1>1, <1>2 DEF Speaks
<1>4. named[t] <= q[1]  BY <1>1, <1>2, <1>3
<1>5. q # n  BY <1>1, <1>2
<1>6. q[1] \in Runs /\ q[2] \in Tiers /\ Runs \subseteq Nat  BY Domain DEF TypeOK
<1>7. \A r, u : At(r, u) = r  BY Shipping DEF At, M
<1>8. ~Contradicted(t)  BY DEF Passes, Refused
<1>9. CASE q[2] = t /\ Result(q[1], t) \in {"pass", "fail"}
  <2>1. Result(q[1], t) \in {"pass", "fail"} \ {status[t]}  BY <1>9
  <2>2. At(q[1], t) >= At(named[t], t)  BY <1>1, <1>4, <1>6, <1>7
  <2>3. Contradicted(t)  BY <1>1, <1>5, <1>9, <2>1, <2>2, Shipping DEF Contradicted, M
  <2> QED  BY <1>8, <2>3
<1>10. CASE /\ Result(q[1], q[2]) = "not_run"
            /\ ~\E p \in shown : /\ p[2] = 1 /\ Result(p[1], 1) \in {"pass", "fail"}
                                 /\ p[1] > q[1]
  <2>1. At(q[1], q[2]) >= Since(t)
    <3>1. CASE Claims(1) /\ Held(1)
      <4>1. 1 \in Tiers /\ status[1] \in Statuses  BY DEF Tiers, TypeOK
      <4>2. status[1] = "pass"  BY <3>1, <4>1 DEF Claims, Passes
      <4>3. named[1] \in Runs /\ <<named[1], 1>> \in shown /\ Result(named[1], 1) = "pass"
        BY <4>1, <4>2, Counted
      <4>4. ~(named[1] > q[1])  BY <1>10, <4>3
      <4>5. Since(t) = named[1]  BY <3>1, <1>7 DEF Since
      <4> QED  BY <1>6, <1>7, <4>3, <4>4, <4>5
    <3>2. CASE ~(Claims(1) /\ Held(1))
      <4>1. Since(t) = named[t]  BY <3>2, <1>7 DEF Since
      <4> QED  BY <1>1, <1>4, <1>6, <1>7, <4>1
    <3> QED  BY <3>1, <3>2
  <2>2. Contradicted(t)  BY <1>1, <1>5, <1>10, <2>1, Shipping DEF Contradicted, M
  <2> QED  BY <1>8, <2>2
<1> QED  BY <1>9, <1>10 DEF Speaks

LEMMA Judged == TypeOK => JudgedWhatWasFound
<1> SUFFICES ASSUME TypeOK, Passes, status[1] = "pass", status[2] = "pass"
             PROVE  SameEvidence(made[named[1]].found, made[named[2]].found)
  BY DEF JudgedWhatWasFound
<1>1. 1 \in Tiers /\ 2 \in Tiers  BY DEF Tiers
<1>2. named[1] \in Runs /\ Held(2)  BY <1>1, Counted
<1>3. Tied  BY <1>1, <1>2 DEF Passes, Refused, NotShown
<1>4. \A r, u : Print(r, u) = made[r].found  BY Shipping DEF Print, M
<1>5. \/ made[named[2]].found = made[named[1]].found
      \/ /\ made[named[1]].was # NoPrint
         /\ made[named[2]].found = made[named[1]].was
  BY <1>3, <1>4, Shipping DEF Tied, Restates, M
<1>6. Honest(made[named[1]])  BY <1>2 DEF TypeOK
<1> QED  BY <1>5, <1>6 DEF SameEvidence, Honest

THEOREM Safety ==
    SpecAny => [](TypeOK /\ FiledIsSigned /\ NothingShownDenies /\ JudgedWhatWasFound)
<1>1. InitAny => TypeOK  BY Typed
<1>2. TypeOK /\ [UNCHANGED vars]_vars => TypeOK'
  <2> SUFFICES ASSUME TypeOK, UNCHANGED vars PROVE TypeOK'
    BY DEF vars
  <2> QED  BY DEF TypeOK, vars, Result, Honest
<1>3. SpecAny => []TypeOK  BY <1>1, <1>2, PTL DEF SpecAny
<1>4. TypeOK => FiledIsSigned /\ NothingShownDenies /\ JudgedWhatWasFound
  BY Signed, Undenied, Judged
<1> QED  BY <1>3, <1>4, PTL
=============================================================================
