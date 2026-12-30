--------------------------- MODULE KeptNamesProofs ---------------------------
(***************************************************************************)
(* Proof of KeptNames.tla's OnlyDeclared for a name written in any number  *)
(* of places, checked by TLAPS. TLC checks it at four. Only the shipped    *)
(* rule is proved (Mutant = "none").                                       *)
(***************************************************************************)
EXTENDS KeptNames, TLAPS

ASSUME Shipped == Mutant = "none"

Honest == \A p \in Places : told[p] \in {does[p], "unknown"}
Closed == shown => ~nearer
Waiting == verdict = "none" => value = Unset /\ got = Unset
Held == verdict = "trusted" =>
    /\ kept \in Places /\ shown
    /\ \A p \in Places : does[p] = "reads" \/ p = kept
    /\ does[kept] # "stores"
    /\ value \in {Unset, kept} /\ got \in {Unset, kept}

Inv == TypeOK /\ Honest /\ Closed /\ Waiting /\ Held

USE Shipped, NotPlaces DEF Doing, Telling, Values

LEMMA InitInv == Init => Inv
BY DEF Init, Inv, TypeOK, Honest, Closed, Waiting, Held

LEMMA TrustStep == ASSUME Inv, NEW d \in Places, Trust(d) PROVE Inv'
<1>1. TypeOK' /\ Honest' /\ Closed' /\ Waiting'
    BY DEF Inv, TypeOK, Honest, Closed, Waiting, Trust
<1>2. told[d] = "declares" /\ does[d] = "declares" BY DEF Inv, Honest, TypeOK, Trust, Trusted
<1>3. ASSUME NEW p \in Places PROVE does[p] = "reads" \/ p = d
    BY DEF Inv, Honest, TypeOK, Trust, Trusted, Known, Alone
<1>4. Held' BY <1>2, <1>3 DEF Inv, Waiting, Held, Trust, Trusted
<1> QED BY <1>1, <1>4 DEF Inv

LEMMA RefuseStep == ASSUME Inv, Refuse PROVE Inv'
BY DEF Inv, TypeOK, Honest, Closed, Waiting, Held, Refuse

LEMMA RunStep == ASSUME Inv, NEW p \in Places, Run(p) PROVE Inv'
<1>1. TypeOK' BY DEF Inv, TypeOK, Run
<1>2. Honest' /\ Closed' /\ Waiting' BY DEF Inv, Honest, Closed, Waiting, Run
<1>3. Held' BY DEF Inv, TypeOK, Held, Run
<1> QED BY <1>1, <1>2, <1>3 DEF Inv

LEMMA ReadStep == ASSUME Inv, Read PROVE Inv'
BY DEF Inv, TypeOK, Honest, Closed, Waiting, Held, Read

LEMMA NextInv == Inv /\ [Next]_vars => Inv'
<1> SUFFICES ASSUME Inv, [Next]_vars PROVE Inv' OBVIOUS
<1>1. CASE UNCHANGED vars
    BY <1>1 DEF vars, Inv, TypeOK, Honest, Closed, Waiting, Held
<1>2. CASE Next BY <1>2, TrustStep, RefuseStep, RunStep, ReadStep DEF Next
<1> QED BY <1>1, <1>2

THEOREM Spec => []OnlyDeclared
<1>1. Inv => OnlyDeclared BY DEF Inv, Held, OnlyDeclared
<1> QED BY InitInv, NextInv, <1>1, PTL DEF Spec
=============================================================================
