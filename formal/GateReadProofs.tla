--------------------------- MODULE GateReadProofs ---------------------------
(***************************************************************************)
(* Proof of GateRead.tla's OnlyChecked for a function of any size, checked *)
(* by TLAPS. TLC checks it at four places and three steps. Only the        *)
(* shipped rule is proved (Mutant = "none").                               *)
(***************************************************************************)
EXTENDS GateRead, TLAPS

ASSUME Shipped == Mutant = "none"

Whole == verdict = "accepted" => seen = steps /\ Settled /\ open \cap (Gives \cup Acts) = {}
Waiting == verdict = "none" => at = Start
Inside == ~checked => (verdict = "accepted" => at \in open)

Inv == TypeOK /\ Start \in open /\ Whole /\ Waiting /\ Inside

USE Shipped, PlacesArePlaces DEF Functions, Kinds, Steps, Gives, Taken

LEMMA InitInv == Init => Inv
BY DEF Init, Inv, TypeOK, Whole, Waiting, Inside

LEMMA FollowStep == ASSUME Inv, NEW s \in seen, Follow(s) PROVE Inv'
BY DEF Inv, TypeOK, Whole, Waiting, Inside, Follow

LEMMA DecideStep == ASSUME Inv, Decide PROVE Inv'
BY DEF Inv, TypeOK, Whole, Waiting, Inside, Decide, Settled, Unchecked, Guarded

LEMMA RunStep == ASSUME Inv, NEW s \in steps, Run(s) PROVE Inv'
<1>1. TypeOK' /\ (Start \in open)' /\ Waiting' BY DEF Inv, TypeOK, Waiting, Run
<1>2. Whole' BY DEF Inv, Whole, Run, Settled, Unchecked
<1>3. ASSUME ~checked', verdict' = "accepted" PROVE at' \in open'
    <2>1. ~checked /\ s.kind # "passed" /\ verdict = "accepted" /\ s.from = at
        BY <1>3 DEF Run, Inv, TypeOK
    <2>2. at \in open /\ s \in seen /\ Settled BY <2>1 DEF Inv, Inside, Whole
    <2>3. Unchecked(s) BY <2>1 DEF Unchecked, Inv, TypeOK
    <2> QED BY <2>1, <2>2, <2>3 DEF Settled, Run
<1> QED BY <1>1, <1>2, <1>3 DEF Inv, Inside

LEMMA NextInv == Inv /\ [Next]_vars => Inv'
<1> SUFFICES ASSUME Inv, [Next]_vars PROVE Inv' OBVIOUS
<1>1. CASE UNCHANGED vars
    BY <1>1 DEF vars, Inv, TypeOK, Whole, Waiting, Inside, Settled, Unchecked
<1>2. CASE Next BY <1>2, FollowStep, DecideStep, RunStep DEF Next
<1> QED BY <1>1, <1>2

THEOREM Spec => []OnlyChecked
<1>1. Inv => OnlyChecked BY DEF Inv, Whole, Inside, OnlyChecked
<1> QED BY InitInv, NextInv, <1>1, PTL DEF Spec
=============================================================================
